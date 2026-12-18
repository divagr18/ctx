import test from "node:test";
import assert from "node:assert/strict";
import { MobileCompanionClient, parseQrInvitation } from "./mobile-client.ts";
import { ProtocolError } from "../../sdk/ts/src/errors.ts";

test("mobile companion enforces lock, offline queue, metered deferral, voice consent, and revocation", async () => {
  const mobile = new MobileCompanionClient(1024);

  // Locked phone rejects capture.
  assert.throws(
    () =>
      mobile.queueOfflineCapture({
        idempotencyKey: "k0",
        capsuleId: "cap-1",
        mediaType: "text/plain",
        bytes: new Uint8Array([1, 2, 3]),
        createdAt: "2026-12-17T10:00:00Z",
      }),
    (e: unknown) => e instanceof ProtocolError && e.code === "STORAGE_UNAVAILABLE",
  );

  mobile.unlockWithBiometric(true);

  // Voice capture enforces microphone permission + recording indicator + review.
  assert.throws(
    () =>
      mobile.captureVoiceNote({
        idempotencyKey: "v-denied",
        capsuleId: "cap-1",
        micPermissionGranted: false,
        recordingIndicatorVisible: true,
        transcriptReviewed: true,
        transcriptText: "hello",
        retentionChoice: "active",
      }),
    (e: unknown) => e instanceof ProtocolError && e.code === "FORBIDDEN",
  );

  mobile.captureVoiceNote({
    idempotencyKey: "v-ok",
    capsuleId: "cap-1",
    micPermissionGranted: true,
    recordingIndicatorVisible: true,
    transcriptReviewed: true,
    transcriptText: "Reviewed field note",
    retentionChoice: "active",
  });

  // Queue large photo that should defer on metered network.
  mobile.queueOfflineCapture({
    idempotencyKey: "big-photo",
    capsuleId: "cap-1",
    mediaType: "image/jpeg",
    bytes: new Uint8Array(4096),
    createdAt: "2026-12-17T10:01:00Z",
  });

  const sent: string[] = [];
  const flush1 = await mobile.flushQueue(
    async (item) => {
      sent.push(item.idempotencyKey);
      return { revision: "rev-10" };
    },
    { meteredNetwork: true },
  );
  assert.deepEqual(flush1.uploaded, ["v-ok"]);
  assert.deepEqual(flush1.deferredMetered, ["big-photo"]);
  assert.equal(mobile.pendingCount, 1);

  // Unmetered Wi-Fi uploads deferred photo cleanly.
  const flush2 = await mobile.flushQueue(
    async (item) => {
      sent.push(item.idempotencyKey);
      return { revision: "rev-11" };
    },
    { meteredNetwork: false },
  );
  assert.deepEqual(flush2.uploaded, ["big-photo"]);
  assert.equal(mobile.pendingCount, 0);
  assert.equal(mobile.lastSyncedRevision, "rev-11");

  // Revoking pairing wipes pending state, clears lastSyncedRevision, and blocks unlock.
  mobile.handlePairingRevoked();
  assert.equal(mobile.isLocked, true);
  assert.equal(mobile.lastSyncedRevision, null);
  assert.throws(
    () => mobile.unlockWithBiometric(true),
    (e: unknown) => e instanceof ProtocolError && e.code === "UNAUTHORIZED",
  );

  // Mid-flush revocation stops subsequent uploads immediately!
  const mobile2 = new MobileCompanionClient(1024);
  mobile2.unlockWithBiometric(true);
  mobile2.queueOfflineCapture({
    idempotencyKey: "k1",
    capsuleId: "cap-1",
    mediaType: "text/plain",
    bytes: new Uint8Array([1]),
    createdAt: "2026-12-17T10:02:00Z",
  });
  mobile2.queueOfflineCapture({
    idempotencyKey: "k2",
    capsuleId: "cap-1",
    mediaType: "text/plain",
    bytes: new Uint8Array([2]),
    createdAt: "2026-12-17T10:03:00Z",
  });
  const sent2: string[] = [];
  await assert.rejects(
    () =>
      mobile2.flushQueue(
        async (item) => {
          sent2.push(item.idempotencyKey);
          mobile2.handlePairingRevoked();
          return { revision: "rev-should-not-stick" };
        },
        { meteredNetwork: false },
      ),
    (e: unknown) => e instanceof ProtocolError && e.code === "UNAUTHORIZED",
  );
  assert.deepEqual(sent2, ["k1"]);
  assert.equal(mobile2.pendingCount, 0);
  assert.equal(mobile2.lastSyncedRevision, null);
});

test("mobile companion Phase 11 QR handoff enforces trusted profiles, manual fallback, consent, and clean suspension", () => {
  const trusted = [{ serviceId: "corp", endpoint: "wss://share.corp.example" }];
  const qr = "ctx-qr:v1|live|corp|wss://share.corp.example|amber.velvet.north.river";

  const parsedTrusted = parseQrInvitation(qr, trusted);
  assert.equal(parsedTrusted.trusted, true);
  assert.equal(parsedTrusted.requiresEndpointConfirmation, false);

  const parsedUntrusted = parseQrInvitation(qr, []);
  assert.equal(parsedUntrusted.trusted, false);
  assert.equal(parsedUntrusted.requiresEndpointConfirmation, true);

  const mobile = new MobileCompanionClient(1024);
  mobile.unlockWithBiometric(true);

  // Scanning alone MUST NOT auto-import without user confirmation.
  assert.throws(
    () =>
      mobile.beginHandoff(parsedTrusted, {
        cameraGranted: true,
        userConfirmedImport: false,
        meteredNetwork: false,
        estimatedBytes: 512,
      }),
    (e: unknown) => e instanceof ProtocolError && e.code === "POLICY_BLOCKED",
  );

  // Unfamiliar endpoint MUST require explicit endpoint confirmation.
  assert.throws(
    () =>
      mobile.beginHandoff(parsedUntrusted, {
        cameraGranted: true,
        confirmedUntrustedEndpoint: false,
        userConfirmedImport: true,
        meteredNetwork: false,
        estimatedBytes: 512,
      }),
    (e: unknown) => e instanceof ProtocolError && e.code === "POLICY_BLOCKED",
  );

  // Camera denial without manual fallback fails cleanly; manual fallback succeeds!
  assert.throws(
    () =>
      mobile.beginHandoff(parsedTrusted, {
        cameraGranted: false,
        usedManualFallback: false,
        userConfirmedImport: true,
        meteredNetwork: false,
        estimatedBytes: 512,
      }),
    (e: unknown) => e instanceof ProtocolError && e.code === "FORBIDDEN",
  );

  const active = mobile.beginHandoff(parsedTrusted, {
    cameraGranted: false,
    usedManualFallback: true,
    userConfirmedImport: true,
    meteredNetwork: false,
    estimatedBytes: 512,
  });
  assert.equal(active.status, "active");

  // App suspension cancels cleanly and NEVER switches live share into cloud storage.
  const suspended = mobile.handleAppSuspended();
  assert.equal(suspended.status, "cancelled_suspended");
  assert.equal(suspended.switchedToCloud, false);
});
