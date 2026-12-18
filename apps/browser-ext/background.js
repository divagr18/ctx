// Chromium MV3 service worker: validates extension sender and action allowlist before relaying.
const NATIVE_HOST_NAME = "com.ctx.native_host";
const ALLOWED_ACTIONS = new Set(["ping", "capture_tabs", "preview_insert"]);

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!sender || sender.id !== chrome.runtime.id) {
    sendResponse({ ok: false, error: { code: "UNAUTHORIZED", message: "Untrusted message sender" } });
    return false;
  }
  if (!msg || msg.userGesture !== true || !ALLOWED_ACTIONS.has(msg.action)) {
    sendResponse({ ok: false, error: { code: "POLICY_BLOCKED", message: "Explicit user gesture and allowed action required" } });
    return false;
  }

  try {
    chrome.runtime.sendNativeMessage(NATIVE_HOST_NAME, msg, (response) => {
      if (chrome.runtime.lastError) {
        sendResponse({
          ok: false,
          error: {
            code: "STORAGE_UNAVAILABLE",
            message: chrome.runtime.lastError.message || "Native host unavailable; use copy/export fallback",
          },
        });
        return;
      }
      sendResponse(response);
    });
    return true;
  } catch (err) {
    sendResponse({
      ok: false,
      error: { code: "STORAGE_UNAVAILABLE", message: String(err) },
    });
    return false;
  }
});
