const statusEl = document.getElementById("status");
const previewBox = document.getElementById("preview-box");
const previewTextEl = document.getElementById("preview-text");
const uriInput = document.getElementById("uri-input");
// Bind preview tightly to (tabId, origin) to prevent cross-origin insertion TOCTOU.
let latestPreview = null;

function parseHttpUrl(raw) {
  try {
    const u = new URL(raw);
    return u.protocol === "http:" || u.protocol === "https:" ? u : null;
  } catch {
    return null;
  }
}

document.getElementById("btn-capture").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const parsedUrl = tab?.url ? parseHttpUrl(tab.url) : null;
  if (!tab || tab.incognito || !parsedUrl) {
    statusEl.textContent = "Private or restricted tabs are excluded.";
    return;
  }
  let selected = "";
  try {
    const [{ result }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => (window.getSelection()?.toString() || (document.body?.innerText ?? "").slice(0, 4000)),
    });
    selected = result || "";
  } catch {
    statusEl.textContent = "Unable to read selection from this page.";
    return;
  }
  chrome.runtime.sendMessage(
    {
      action: "capture_tabs",
      userGesture: true,
      tabs: [
        {
          tabId: tab.id,
          frameId: 0,
          origin: parsedUrl.origin,
          url: parsedUrl.toString(),
          title: tab.title || "",
          text: selected,
          isIncognito: false,
          isExcerpt: true,
        },
      ],
    },
    (resp) => {
      statusEl.textContent = resp?.ok ? `Captured: ${resp.result.uri}` : `Error: ${resp?.error?.message || "host offline"}`;
    },
  );
});

document.getElementById("btn-preview").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const parsedUrl = tab?.url ? parseHttpUrl(tab.url) : null;
  if (!tab || tab.incognito || !parsedUrl) {
    statusEl.textContent = "Cannot preview insertion on private or restricted tabs.";
    return;
  }
  chrome.runtime.sendMessage(
    {
      action: "preview_insert",
      userGesture: true,
      uri: uriInput.value.trim(),
      origin: parsedUrl.origin,
    },
    (resp) => {
      if (!resp?.ok) {
        latestPreview = null;
        statusEl.textContent = `Preview failed: ${resp?.error?.message || "host offline"}`;
        return;
      }
      latestPreview = {
        text: resp.result.text,
        tabId: tab.id,
        origin: parsedUrl.origin,
      };
      previewTextEl.textContent = latestPreview.text;
      previewBox.hidden = false;
    },
  );
});

document.getElementById("btn-confirm-insert").addEventListener("click", async () => {
  if (!latestPreview) return;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const parsedUrl = tab?.url ? parseHttpUrl(tab.url) : null;
  if (!tab || tab.incognito || !parsedUrl) {
    statusEl.textContent = "Insertion blocked on private or restricted tab; use copy fallback.";
    return;
  }
  if (tab.id !== latestPreview.tabId || parsedUrl.origin !== latestPreview.origin) {
    latestPreview = null;
    previewBox.hidden = true;
    statusEl.textContent = "Active tab or origin changed since preview; preview again.";
    return;
  }
  let result;
  try {
    [{ result }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      args: [latestPreview.text],
      func: (text) => {
        const el = document.activeElement;
        if (!el) return { inserted: false, reason: "no_focused_editor" };
        if (el.tagName === "TEXTAREA" || (el.tagName === "INPUT" && el.type === "text")) {
          const start = el.selectionStart ?? el.value.length;
          const end = el.selectionEnd ?? el.value.length;
          el.focus();
          el.setRangeText(text, start, end, "end");
          el.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText", data: text }));
          return { inserted: true };
        }
        if (el.isContentEditable) {
          el.focus();
          return { inserted: Boolean(document.execCommand("insertText", false, text)) };
        }
        return { inserted: false, reason: "unsupported_editor" };
      },
    });
  } catch {
    statusEl.textContent = "Insertion failed on this page; use Copy Snapshot Fallback.";
    return;
  }
  statusEl.textContent = result?.inserted
    ? "Inserted into active field (never autosubmitted)."
    : "Editor unsupported; use Copy Snapshot Fallback.";
});

document.getElementById("btn-copy-fallback").addEventListener("click", async () => {
  if (!latestPreview) return;
  await navigator.clipboard.writeText(latestPreview.text);
  statusEl.textContent = "Copied masked snapshot to clipboard.";
});
