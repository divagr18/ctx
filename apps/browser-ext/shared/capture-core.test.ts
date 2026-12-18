import test from "node:test";
import assert from "node:assert/strict";
import {
  prepareTabCaptures,
  stripSensitiveQueryParams,
  WebBridgeGuard,
} from "./capture-core.ts";

test("prepareTabCaptures skips incognito/internal schemes and strips query, fragment, and userinfo secrets", () => {
  const res = prepareTabCaptures([
    {
      tabId: 1,
      frameId: 0,
      url: "https://user:pass@docs.example.test/page?token=abc&ref=nav#access_token=oauth99",
      title: "Docs",
      selectionText: "Important excerpt",
      isIncognito: false,
    },
    {
      tabId: 2,
      frameId: 0,
      url: "https://private.example.test/",
      title: "Private",
      selectionText: "Secret",
      isIncognito: true,
    },
    {
      tabId: 3,
      frameId: 0,
      url: "chrome://settings",
      title: "Settings",
      selectionText: "Internal",
      isIncognito: false,
    },
  ]);

  assert.equal(res.captured.length, 1);
  assert.equal(res.skipped.length, 2);
  assert.ok(!res.captured[0].url.includes("pass"));
  assert.ok(!res.captured[0].url.includes("token=abc"));
  assert.ok(!res.captured[0].url.includes("oauth99"));
  assert.equal(stripSensitiveQueryParams("https://a.test/?api_key=xyz"), "https://a.test/?api_key=REDACTED_PARAM");
});

test("WebBridgeGuard enforces tabId, origin, frameId, expiry, and cross-origin navigation revocation", () => {
  const guard = new WebBridgeGuard();
  const now = 1_700_000_000_000;
  guard.issue({
    grantId: "wg-1",
    tabId: 10,
    origin: "https://app.example.test",
    frameId: 0,
    capsuleId: "cap-1",
    operations: new Set(["inspect"]),
    expiresAtMs: now + 60_000,
  });

  assert.equal(guard.authorize("wg-1", 10, "https://app.example.test", 0, "inspect", now).ok, true);
  // Different tab on same origin MUST be rejected!
  assert.equal(guard.authorize("wg-1", 11, "https://app.example.test", 0, "inspect", now).ok, false);
  assert.equal(guard.authorize("wg-1", 10, "https://evil.example.test", 0, "inspect", now).ok, false);
  assert.equal(guard.authorize("wg-1", 10, "https://app.example.test", 99, "inspect", now).ok, false);
  assert.equal(guard.authorize("wg-1", 10, "https://app.example.test", 0, "commit", now).ok, false);
  // Navigation on (tabId=10, frameId=0) revokes active grant regardless of destination origin!
  assert.equal(guard.revokeForNavigation(10, 0), 1);
  assert.equal(guard.authorize("wg-1", 10, "https://app.example.test", 0, "inspect", now).ok, false);

  // Expiry check on a fresh grant
  guard.issue({
    grantId: "wg-exp",
    tabId: 10,
    origin: "https://app.example.test",
    frameId: 0,
    capsuleId: "cap-1",
    operations: new Set(["inspect"]),
    expiresAtMs: now + 60_000,
  });
  assert.equal(guard.authorize("wg-exp", 10, "https://app.example.test", 0, "inspect", now + 70_000).ok, false);
});
