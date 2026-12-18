/**
 * Shared TypeScript browser capture, URL sanitization, origin-bound Web Bridge,
 * and optional WebMCP adapter logic (Phases 6.3–6.4 & 9.2–9.3).
 */

const SENSITIVE_PARAMS = new Set([
  "token",
  "key",
  "api_key",
  "apikey",
  "secret",
  "sig",
  "signature",
  "auth",
  "password",
  "session",
  "access_token",
  "id_token",
]);

export interface TabCandidate {
  tabId: number;
  frameId: number;
  url: string;
  title: string;
  selectionText?: string;
  excerptText?: string;
  isIncognito: boolean;
}

export interface SanitizedCaptureResult {
  captured: Array<{
    tabId: number;
    frameId: number;
    origin: string;
    url: string;
    title: string;
    text: string;
    isIncognito: false;
    isExcerpt: boolean;
  }>;
  skipped: Array<{ tabId: number; reason: string }>;
}

export function stripSensitiveQueryParams(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  // Strip Basic Auth credentials (userinfo).
  if (parsed.username || parsed.password) {
    parsed.username = "REDACTED";
    parsed.password = "";
  }
  for (const key of [...parsed.searchParams.keys()]) {
    if (SENSITIVE_PARAMS.has(key.toLowerCase())) {
      parsed.searchParams.set(key, "REDACTED_PARAM");
    }
  }
  // Also strip OAuth/OIDC tokens from URL fragments (#access_token=..., #token=...).
  if (parsed.hash.length > 1) {
    const fragParams = new URLSearchParams(parsed.hash.slice(1));
    let mutated = false;
    for (const key of [...fragParams.keys()]) {
      if (SENSITIVE_PARAMS.has(key.toLowerCase())) {
        fragParams.set(key, "REDACTED_PARAM");
        mutated = true;
      }
    }
    if (mutated) {
      parsed.hash = `#${fragParams.toString()}`;
    }
  }
  return parsed.toString();
}

export function prepareTabCaptures(tabs: TabCandidate[]): SanitizedCaptureResult {
  const captured: SanitizedCaptureResult["captured"] = [];
  const skipped: SanitizedCaptureResult["skipped"] = [];

  for (const tab of tabs) {
    if (tab.isIncognito) {
      skipped.push({ tabId: tab.tabId, reason: "private_window_excluded" });
      continue;
    }
    let parsed: URL;
    try {
      parsed = new URL(tab.url);
    } catch {
      skipped.push({ tabId: tab.tabId, reason: "invalid_url" });
      continue;
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      skipped.push({ tabId: tab.tabId, reason: "restricted_scheme" });
      continue;
    }
    const text = (tab.selectionText ?? tab.excerptText ?? "").trim();
    if (!text) {
      skipped.push({ tabId: tab.tabId, reason: "empty_selection" });
      continue;
    }
    captured.push({
      tabId: tab.tabId,
      frameId: tab.frameId,
      origin: parsed.origin,
      url: stripSensitiveQueryParams(tab.url),
      title: tab.title,
      text,
      isIncognito: false,
      isExcerpt: true,
    });
  }

  return { captured, skipped };
}

/**
 * Opt-in origin- and tab-bound Web Bridge grant manager (Phase 9.3).
 * Keyed by `(tabId, frameId)` so Tab 1 grants never authorize Tab 2, and any navigation
 * on `(tabId, frameId)` revokes all grants for that frame regardless of destination origin.
 */
export interface WebBridgeGrant {
  grantId: string;
  tabId: number;
  origin: string;
  frameId: number;
  capsuleId: string;
  operations: ReadonlySet<string>;
  expiresAtMs: number;
}

export class WebBridgeGuard {
  #grants = new Map<string, WebBridgeGrant>();

  issue(grant: WebBridgeGrant): void {
    this.#grants.set(grant.grantId, grant);
  }

  revokeForNavigation(tabId: number, frameId: number): number {
    let removed = 0;
    for (const [id, g] of this.#grants) {
      if (g.tabId === tabId && g.frameId === frameId) {
        this.#grants.delete(id);
        removed++;
      }
    }
    return removed;
  }

  authorize(
    grantId: string,
    tabId: number,
    origin: string,
    frameId: number,
    operation: string,
    nowMs = Date.now(),
  ): { ok: true; grant: WebBridgeGrant } | { ok: false; reason: string } {
    const g = this.#grants.get(grantId);
    if (!g) return { ok: false, reason: "grant_not_found" };
    if (nowMs >= g.expiresAtMs) {
      this.#grants.delete(grantId);
      return { ok: false, reason: "grant_expired" };
    }
    if (g.tabId !== tabId) return { ok: false, reason: "tab_mismatch" };
    if (g.origin !== origin) return { ok: false, reason: "origin_mismatch" };
    if (g.frameId !== frameId) return { ok: false, reason: "unexpected_frame" };
    if (!g.operations.has(operation)) return { ok: false, reason: "operation_denied" };
    return { ok: true, grant: g };
  }
}
