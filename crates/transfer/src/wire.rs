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

/// Unencrypted control messages exchanged with the rendezvous/transit server.
///
/// Strictly limited to public slot routing, opaque SPAKE2 handshake bytes, and opaque
/// AEAD-encrypted application frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RendezvousClientMsg {
    /// Sender requests a fresh bounded public slot (`1..=4096`) for `app_id`.
    Allocate { app_id: String, ttl_secs: u64 },
    /// Receiver joins an existing public slot (`1..=4096`) for `app_id`.
    Join { app_id: String, slot: u16 },
    /// Opaque SPAKE2 public message forwarded verbatim to the paired peer.
    Pake { payload_b64: String },
    /// Opaque SPAKE2 mutual key-confirmation tag forwarded to the paired peer.
    KeyConfirm { tag_b64: String },
    /// Opaque AEAD-encrypted application frame forwarded verbatim through the relay.
    RelayFrame { ciphertext_b64: String },
    /// Best-effort clean session close.
    Close { reason: String },
}

/// Messages sent by the rendezvous/transit server to clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RendezvousServerMsg {
    /// Confirms bounded slot allocation to the sender.
    Allocated { slot: u16, expires_in_secs: u64 },
    /// Notifies both sender and receiver that the pair is matched and the slot is retired.
    Paired { slot: u16 },
    /// Forwarded opaque SPAKE2 public message from peer.
    Pake { payload_b64: String },
    /// Forwarded opaque SPAKE2 key-confirmation tag from peer.
    KeyConfirm { tag_b64: String },
    /// Forwarded opaque AEAD-encrypted application frame from peer.
    RelayFrame { ciphertext_b64: String },
    /// Peer disconnected or closed the session.
    PeerClosed { reason: String },
    /// Server-side error with stable reason code.
    Error {
        code: ServerErrorCode,
        message: String,
    },
}

/// Stable server error classification for rendezvous operations.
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
