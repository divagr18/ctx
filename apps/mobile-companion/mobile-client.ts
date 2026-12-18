/**
 * Phase 14 iOS & Android Companion Client Surface.
 *
 * Provides biometric lock gating, durable offline capture queueing with
 * idempotent foreground flush, metered-network large-object deferral,
 * explicit voice capture consent/retention controls, and pairing revocation wipe.
 */

import { ProtocolError } from "../../sdk/ts/src/errors.ts";

export interface QueuedCapture {
  idempotencyKey: string;
  capsuleId: string;
  mediaType: string;
  bytes: Uint8Array;
  createdAt: string;
  isVoiceTranscript?: boolean;
  retentionChoice?: "ephemeral" | "active";
}

export interface FlushResult {
  uploaded: string[];
  deferredMetered: string[];
}

export class MobileCompanionClient {
  #locked = true;
  #pairingRevoked = false;
  #flushing = false;
  #lastSyncedRevision: string | null = null;
  #queue: QueuedCapture[] = [];
  #uploadedKeys = new Set<string>();
  readonly meteredThresholdBytes: number;

  constructor(meteredThresholdBytes = 256 * 1024) {
    this.meteredThresholdBytes = meteredThresholdBytes;
  }

  get isLocked(): boolean {
    return this.#locked;
  }

  get pendingCount(): number {
    return this.#queue.length;
  }

  get lastSyncedRevision(): string | null {
    return this.#lastSyncedRevision;
  }

  unlockWithBiometric(verified: boolean): void {
    if (this.#pairingRevoked) {
      throw new ProtocolError("UNAUTHORIZED", "device pairing has been revoked");
    }
    if (!verified) {
      throw new ProtocolError("UNAUTHORIZED", "biometric unlock failed");
    }
    this.#locked = false;
  }

  lock(): void {
    this.#locked = true;
  }

  #assertUnlocked(): void {
    if (this.#pairingRevoked) {
      throw new ProtocolError("UNAUTHORIZED", "device pairing has been revoked");
    }
    if (this.#locked) {
      throw new ProtocolError("STORAGE_UNAVAILABLE", "companion vault is locked");
    }
  }

  queueOfflineCapture(item: QueuedCapture): void {
    this.#assertUnlocked();
    if (this.#queue.some((q) => q.idempotencyKey === item.idempotencyKey)) {
      return; // Idempotent queue deduplication
    }
    this.#queue.push(item);
  }

  captureVoiceNote(opts: {
    idempotencyKey: string;
    capsuleId: string;
    micPermissionGranted: boolean;
    recordingIndicatorVisible: boolean;
    transcriptReviewed: boolean;
    transcriptText: string;
    retentionChoice: "ephemeral" | "active";
  }): void {
    this.#assertUnlocked();
    if (!opts.micPermissionGranted) {
      throw new ProtocolError("FORBIDDEN", "microphone permission denied");
    }
    if (!opts.recordingIndicatorVisible || !opts.transcriptReviewed) {
      throw new ProtocolError(
        "POLICY_BLOCKED",
        "voice capture requires active recording indicator and explicit transcript review",
      );
    }
    this.queueOfflineCapture({
      idempotencyKey: opts.idempotencyKey,
      capsuleId: opts.capsuleId,
      mediaType: "text/plain; charset=utf-8",
      bytes: new TextEncoder().encode(opts.transcriptText),
      createdAt: new Date().toISOString(),
      isVoiceTranscript: true,
      retentionChoice: opts.retentionChoice,
    });
  }

  async flushQueue(
    transport: (item: QueuedCapture) => Promise<{ revision: string }>,
    opts: { meteredNetwork: boolean },
  ): Promise<FlushResult> {
    this.#assertUnlocked();
    if (this.#flushing) {
      throw new ProtocolError("INVALID_REQUEST", "flush already in progress");
    }
    this.#flushing = true;
    const uploaded: string[] = [];
    const deferredMetered: string[] = [];

    try {
      const snapshot = [...this.#queue];
      for (const item of snapshot) {
        this.#assertUnlocked();
        if (this.#uploadedKeys.has(item.idempotencyKey)) {
          this.#queue = this.#queue.filter((q) => q.idempotencyKey !== item.idempotencyKey);
          continue;
        }
        if (opts.meteredNetwork && item.bytes.byteLength > this.meteredThresholdBytes) {
          deferredMetered.push(item.idempotencyKey);
          continue;
        }
        const res = await transport(item);
        if (this.#pairingRevoked || this.#locked) {
          this.#assertUnlocked();
        }
        this.#uploadedKeys.add(item.idempotencyKey);
        this.#lastSyncedRevision = res.revision;
        this.#queue = this.#queue.filter((q) => q.idempotencyKey !== item.idempotencyKey);
        uploaded.push(item.idempotencyKey);
      }
      return { uploaded, deferredMetered };
    } finally {
      this.#flushing = false;
    }
  }

  handlePairingRevoked(): void {
    this.#pairingRevoked = true;
    this.#queue = [];
    this.#uploadedKeys.clear();
    this.#lastSyncedRevision = null;
    this.#locked = true;
  }
}
