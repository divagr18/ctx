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

export interface TrustedServiceProfile {
  serviceId: string;
  endpoint: string;
}

export interface ParsedQrInvitation {
  mode: "live" | "link";
  serviceId: string;
  endpoint: string;
  invitation: string;
  trusted: boolean;
  requiresEndpointConfirmation: boolean;
}

export interface LiveHandoffState {
  status: "idle" | "active" | "cancelled_suspended" | "completed";
  mode: "live" | "link" | null;
  switchedToCloud: boolean;
  manualFallbackAvailable: boolean;
}

export function parseQrInvitation(
  rawQr: string,
  trustedProfiles: TrustedServiceProfile[],
): ParsedQrInvitation {
  const trimmed = rawQr.trim();
  if (!trimmed.startsWith("ctx-qr:v1|")) {
    throw new ProtocolError("INVALID_REQUEST", "unsupported QR invitation format");
  }
  const parts = trimmed.slice("ctx-qr:v1|".length).split("|");
  if (parts.length !== 4) {
    throw new ProtocolError("INVALID_REQUEST", "malformed ctx-qr:v1 invitation");
  }
  const [mode, serviceId, endpoint, invitation] = parts;
  if (mode !== "live" && mode !== "link") {
    throw new ProtocolError("INVALID_REQUEST", `unknown QR mode '${mode}'`);
  }
  if (!endpoint.startsWith("wss://") && !endpoint.startsWith("ws://")) {
    throw new ProtocolError("INVALID_REQUEST", "QR endpoint must use ws:// or wss://");
  }
  if (mode === "live" && invitation.split(".").length !== 4) {
    throw new ProtocolError("INVALID_REQUEST", "live QR invitation must carry a 4-word code");
  }
  if (mode === "link" && !invitation.startsWith("ctxlink://v1/")) {
    throw new ProtocolError("INVALID_REQUEST", "link QR invitation must carry a ctxlink://v1/ URI");
  }
  const trusted = trustedProfiles.some(
    (p) => p.serviceId === serviceId && p.endpoint === endpoint,
  );
  return {
    mode,
    serviceId,
    endpoint,
    invitation,
    trusted,
    requiresEndpointConfirmation: !trusted,
  };
}

export class MobileCompanionClient {
  #locked = true;
  #pairingRevoked = false;
  #flushing = false;
  #lastSyncedRevision: string | null = null;
  #queue: QueuedCapture[] = [];
  #uploadedKeys = new Set<string>();
  #handoff: LiveHandoffState = {
    status: "idle",
    mode: null,
    switchedToCloud: false,
    manualFallbackAvailable: true,
  };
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

  get handoffState(): LiveHandoffState {
    return { ...this.#handoff };
  }

  /**
   * Starts a mobile handoff after scanning a QR code or entering a manual 4-word fallback.
   * Scanning alone NEVER starts an import; explicit consent and untrusted-endpoint confirmation
   * are enforced here.
   */
  beginHandoff(
    invitation: ParsedQrInvitation,
    opts: {
      cameraGranted: boolean;
      usedManualFallback?: boolean;
      confirmedUntrustedEndpoint?: boolean;
      userConfirmedImport: boolean;
      meteredNetwork: boolean;
      estimatedBytes: number;
      allowMeteredOverride?: boolean;
    },
  ): LiveHandoffState {
    this.#assertUnlocked();
    if (!opts.cameraGranted && !opts.usedManualFallback) {
      throw new ProtocolError(
        "FORBIDDEN",
        "camera permission denied; enter the four words manually instead",
      );
    }
    if (invitation.requiresEndpointConfirmation && !opts.confirmedUntrustedEndpoint) {
      throw new ProtocolError(
        "POLICY_BLOCKED",
        "unfamiliar sharing endpoint requires explicit user confirmation",
      );
    }
    if (!opts.userConfirmedImport) {
      throw new ProtocolError(
        "POLICY_BLOCKED",
        "scanning a QR code never imports automatically; user confirmation required",
      );
    }
    if (
      opts.meteredNetwork &&
      opts.estimatedBytes > this.meteredThresholdBytes &&
      !opts.allowMeteredOverride
    ) {
      throw new ProtocolError(
        "POLICY_BLOCKED",
        "large transfer deferred on metered network until confirmed or on Wi-Fi",
      );
    }
    this.#handoff = {
      status: "active",
      mode: invitation.mode,
      switchedToCloud: false,
      manualFallbackAvailable: true,
    };
    return this.handoffState;
  }

  /**
   * Handles mobile OS app suspension during an active live handoff.
   * Cancels cleanly and NEVER auto-switches a suspended live share into cloud storage.
   */
  handleAppSuspended(): LiveHandoffState {
    if (this.#handoff.status === "active") {
      this.#handoff = {
        status: "cancelled_suspended",
        mode: this.#handoff.mode,
        switchedToCloud: false,
        manualFallbackAvailable: true,
      };
    }
    return this.handoffState;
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
