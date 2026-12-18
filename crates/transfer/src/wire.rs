//! Versioned wire contracts for rendezvous pairing and the encrypted application protocol (Phase 3.1).
//!
//! Privacy invariant:
//! - Rendezvous frames NEVER carry permanent aliases, capsule titles, filenames, secret words,
//!   encryption keys, or plaintext payloads.
//! - Application frames travel exclusively inside the SPAKE2-authenticated AEAD channel.

use serde::{Deserialize, Serialize};

/// Dedicated application identifier for `ctx` snapshot transfers.
pub const SHARE_APP_ID: &str = "ctx.share.v1";

/// Current application transfer protocol version.
pub const TRANSFER_PROTOCOL_VERSION: u32 = 1;

/// Supported `.ctxpack` bundle protocol version.
pub const SUPPORTED_BUNDLE_VERSION: &str = "1.0";

/// Hard cap on a single encrypted wire frame (256 KiB).
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

/// Chunk size for streaming bundle payloads inside encrypted `Data` frames (48 KiB).
pub const DATA_CHUNK_BYTES: usize = 48 * 1024;

/// Default waiting TTL for a live sender invitation (10 minutes).
pub const DEFAULT_WAIT_TTL_SECS: u64 = 10 * 60;

/// Maximum waiting TTL accepted by the rendezvous service (30 minutes).
pub const MAX_WAIT_TTL_SECS: u64 = 30 * 60;

/// Default maximum lifetime for an asynchronous pickup link (24 hours).
pub const DEFAULT_PICKUP_TTL_SECS: u64 = 24 * 60 * 60;

/// Maximum lifetime for an asynchronous pickup link (7 days).
pub const MAX_PICKUP_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// Opaque encrypted event stored in a live collaboration room relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveRoomEnvelope {
    pub seq: u64,
    pub epoch: u64,
    pub sender_peer_id: String,
    pub ciphertext_b64: String,
}

/// Unencrypted control messages exchanged with the rendezvous/transit server.
///
/// Strictly limited to public slot routing, opaque SPAKE2 handshake bytes, opaque
/// AEAD-encrypted application frames, opaque pickup ciphertext chunks, and opaque live room events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RendezvousClientMsg {
    /// Sender requests a fresh bounded public slot (`1..=4096`) for `app_id`.
    Allocate {
        app_id: String,
        ttl_secs: u64,
    },
    /// Receiver joins an existing public slot (`1..=4096`) for `app_id`.
    Join {
        app_id: String,
        slot: u16,
    },
    /// Opaque SPAKE2 public message forwarded verbatim to the paired peer.
    Pake {
        payload_b64: String,
    },
    /// Opaque SPAKE2 mutual key-confirmation tag forwarded to the paired peer.
    KeyConfirm {
        tag_b64: String,
    },
    /// Opaque AEAD-encrypted application frame forwarded verbatim through the relay.
    RelayFrame {
        ciphertext_b64: String,
    },
    /// Best-effort clean session close.
    Close {
        reason: String,
    },

    // --- Phase 10: Asynchronous encrypted pickup links ---
    PickupPutInit {
        pickup_id: String,
        token_salt_hex: String,
        download_token_hash: String,
        revoke_token_hash: String,
        ttl_secs: u64,
        max_downloads: u32,
        total_ciphertext_bytes: u64,
        chunk_count: u32,
        header_ciphertext_b64: String,
    },
    PickupPutChunk {
        pickup_id: String,
        seq: u32,
        ciphertext_b64: String,
    },
    PickupPutCommit {
        pickup_id: String,
    },
    /// Non-consuming preview metadata check (prevents link previews from burning downloads).
    PickupStat {
        pickup_id: String,
        download_token: String,
    },
    /// Explicit download claim (decrements remaining download count).
    PickupDownload {
        pickup_id: String,
        download_token: String,
    },
    /// Explicit owner revocation using the separate high-entropy revoke capability.
    PickupRevoke {
        pickup_id: String,
        revoke_token: String,
    },

    // --- Phase 12: Live encrypted collaboration rooms ---
    LiveRoomOpen {
        room_id: String,
        owner_peer_id: String,
        token_salt_hex: String,
        owner_token_hash: String,
        initial_epoch: u64,
    },
    LiveRoomAuthorizePeer {
        room_id: String,
        owner_token: String,
        peer_id: String,
        peer_token_hash: String,
        can_write: bool,
    },
    LiveRoomRevokePeer {
        room_id: String,
        owner_token: String,
        peer_id: String,
        new_epoch: u64,
    },
    LiveRoomPush {
        room_id: String,
        peer_id: String,
        auth_token: String,
        epoch: u64,
        ciphertext_b64: String,
    },
    LiveRoomPull {
        room_id: String,
        peer_id: String,
        auth_token: String,
        after_seq: u64,
    },
}

/// Messages sent by the rendezvous/transit server to clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RendezvousServerMsg {
    /// Confirms bounded slot allocation to the sender.
    Allocated {
        slot: u16,
        expires_in_secs: u64,
    },
    /// Notifies both sender and receiver that the pair is matched and the slot is retired.
    Paired {
        slot: u16,
    },
    /// Forwarded opaque SPAKE2 public message from peer.
    Pake {
        payload_b64: String,
    },
    /// Forwarded opaque SPAKE2 key-confirmation tag from peer.
    KeyConfirm {
        tag_b64: String,
    },
    /// Forwarded opaque AEAD-encrypted application frame from peer.
    RelayFrame {
        ciphertext_b64: String,
    },
    /// Peer disconnected or closed the session.
    PeerClosed {
        reason: String,
    },

    // --- Phase 10: Asynchronous pickup responses ---
    PickupReadyForChunks {
        pickup_id: String,
    },
    PickupChunkAck {
        pickup_id: String,
        seq: u32,
    },
    PickupCommitted {
        pickup_id: String,
        expires_in_secs: u64,
    },
    PickupMetadata {
        pickup_id: String,
        header_ciphertext_b64: String,
        total_ciphertext_bytes: u64,
        chunk_count: u32,
        remaining_downloads: u32,
        expires_in_secs: u64,
    },
    PickupChunk {
        pickup_id: String,
        seq: u32,
        ciphertext_b64: String,
    },
    PickupDownloadEnd {
        pickup_id: String,
        remaining_downloads: u32,
    },
    PickupRevoked {
        pickup_id: String,
    },

    // --- Phase 12: Live room responses ---
    LiveRoomOk {
        room_id: String,
        epoch: u64,
        seq: u64,
    },
    LiveRoomEvents {
        room_id: String,
        epoch: u64,
        events: Vec<LiveRoomEnvelope>,
    },

    /// Server-side error with stable reason code.
    Error {
        code: ServerErrorCode,
        message: String,
    },
}

/// Stable server error classification for rendezvous, pickup, and live room operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerErrorCode {
    CapacityExhausted,
    SlotNotFound,
    SlotAlreadyPaired,
    Expired,
    RateLimited,
    InvalidMessage,
    AppMismatch,
    Unauthorized,
    Revoked,
    EpochMismatch,
    InternalError,
}

/// Stable application-level error / cancellation reason codes (Phase 3.1 & 5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferReasonCode {
    UserCancelled,
    OfferDeclined,
    VersionIncompatible,
    LimitExceeded,
    PolicyDenied,
    DigestMismatch,
    MalformedBundle,
    StorageFailed,
    ProtocolViolation,
    Timeout,
}

/// Optional direct transport hint sent ONLY inside the authenticated channel and ONLY when
/// `relay_only == false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectTcpHint {
    pub addrs: Vec<String>,
    pub token_hex: String,
}

/// Logical application messages carried exclusively over an authenticated [`EncryptedChannel`].
///
/// Transport-agnostic: works identically over WSS relay, direct TCP, or a future Iroh QUIC stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AppMessage {
    /// Negotiates protocol version, supported bundle versions, byte limits, and optional direct hint.
    Capabilities {
        protocol_version: u32,
        bundle_versions: Vec<String>,
        max_bundle_bytes: u64,
        relay_only: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        direct_hint: Option<DirectTcpHint>,
    },
    /// Sender offers a frozen, verified `.ctxpack` snapshot.
    Offer {
        transfer_id: String,
        bundle_sha256: String,
        packed_bytes: u64,
        item_count: usize,
        edge_count: usize,
        object_count: usize,
        external_ref_count: usize,
        original_content: bool,
    },
    /// Receiver accepts the offered snapshot and authorizes byte streaming.
    Accept { transfer_id: String },
    /// Receiver declines the offered snapshot; zero payload bytes are sent.
    Decline {
        transfer_id: String,
        reason: TransferReasonCode,
    },
    /// Ordered chunk of raw `.ctxpack` bytes.
    Data {
        transfer_id: String,
        seq: u64,
        chunk_b64: String,
    },
    /// Signals end-of-stream with exact expected byte length and digest.
    Finish {
        transfer_id: String,
        total_bytes: u64,
        bundle_sha256: String,
    },
    /// Durable post-commit confirmation sent ONLY after transactional vault import succeeds.
    /// Never leaks receiver's local alias, paths, or vault IDs!
    Saved {
        transfer_id: String,
        bundle_sha256: String,
    },
    /// Clean cancellation or error with stable reason code.
    Cancel {
        reason: TransferReasonCode,
        retryable: bool,
        message: String,
    },
}

/// Validates and serializes an `AppMessage` within `MAX_FRAME_BYTES`.
pub fn encode_app_message(msg: &AppMessage) -> Result<Vec<u8>, String> {
    let bytes = serde_json::to_vec(msg).map_err(|e| format!("encode app message: {e}"))?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(format!(
            "encoded application frame ({} bytes) exceeds hard limit ({MAX_FRAME_BYTES} bytes)",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// Deserializes an `AppMessage` after enforcing `MAX_FRAME_BYTES`.
pub fn decode_app_message(bytes: &[u8]) -> Result<AppMessage, String> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(format!(
            "incoming application frame ({} bytes) exceeds hard limit ({MAX_FRAME_BYTES} bytes)",
            bytes.len()
        ));
    }
    serde_json::from_slice(bytes).map_err(|e| format!("decode app message: {e}"))
}
