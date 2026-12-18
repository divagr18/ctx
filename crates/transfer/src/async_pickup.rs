//! Phase 10: Asynchronous offline pickup links (`ctx share --link` / `ctx receive <ctxlink://...>`).
//!
//! Security model (Phase 10.1 & 10.2):
//! - NEVER uses 4 spoken words to encrypt stored ciphertext!
//! - Generates three independent high-entropy capabilities:
//!   1. `pickup_id` (128-bit random server locator)
//!   2. `download_token` (256-bit download authorization; server stores only salted SHA-256 hash)
//!   3. `content_key` (256-bit AES-256-GCM decryption key; lives ONLY in the `#k=...` URI fragment
//!      and is NEVER sent to the server)
//!   4. `revoke_token` (256-bit separate owner-only revocation capability)
//! - `stat_pickup_link` previews encrypted offer metadata WITHOUT consuming download count (so link
//!   previews and interactive consent never burn a one-time link!).
//! - Bounded chunked AES-256-GCM binds `pickup_id`, chunk index, and final-chunk flag in AAD.

use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_store::bundle::import_ctxpack_with_receipt;
use ctx_store::vault::{CapsuleSummary, VaultStore};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::server::compute_token_hash;
use crate::session::freeze_and_stage_snapshot;
use crate::staging::{BoundedBundleWriter, PrivateStagingDir};
use crate::transport::{
    connect_rendezvous, map_server_error, recv_rendezvous_msg, send_rendezvous_msg,
};
use crate::wire::{
    RendezvousClientMsg, RendezvousServerMsg, DATA_CHUNK_BYTES, DEFAULT_PICKUP_TTL_SECS,
};

const PICKUP_TIMEOUT: Duration = Duration::from_secs(30);
const LINK_SCHEME: &str = "ctxlink://v1/";

/// Parsed high-entropy asynchronous pickup capability link.
///
/// Format: `ctxlink://v1/<pickup_id>#k=<b64url(key)>&t=<b64url(download_token)>`
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PickupCapability {
    #[zeroize(skip)]
    pub pickup_id: String,
    content_key: [u8; 32],
    download_token: String,
}

impl std::fmt::Debug for PickupCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PickupCapability")
            .field("pickup_id", &self.pickup_id)
            .field("content_key", &"[REDACTED]")
            .field("download_token", &"[REDACTED]")
            .finish()
    }
}

impl PickupCapability {
    /// Returns true if `raw` begins with the `ctxlink://` scheme.
    pub fn is_pickup_link(raw: &str) -> bool {
        raw.trim().starts_with("ctxlink://")
    }

    /// Formats the full capability link URI (keep private; anyone with it can download & decrypt).
    pub fn expose_uri(&self) -> String {
        let k = URL_SAFE_NO_PAD.encode(self.content_key);
        let t = URL_SAFE_NO_PAD.encode(self.download_token.as_bytes());
        format!("{LINK_SCHEME}{}#k={k}&t={t}", self.pickup_id)
    }

    /// Parses a `ctxlink://v1/<pickup_id>#k=...&t=...` URI strictly.
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let trimmed = raw.trim();
        let rest = trimmed.strip_prefix(LINK_SCHEME).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::InvalidRequest,
                "invalid pickup link; expected ctxlink://v1/<id>#k=...&t=...",
            )
        })?;
        let (pickup_id, frag) = rest.split_once('#').ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::InvalidRequest,
                "pickup link is missing fragment decryption capability (#k=...&t=...)",
            )
        })?;
        if pickup_id.is_empty()
            || !pickup_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "invalid pickup_id in link",
            ));
        }

        let mut key_b64 = None;
        let mut tok_b64 = None;
        for pair in frag.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                match k {
                    "k" => key_b64 = Some(v),
                    "t" => tok_b64 = Some(v),
                    _ => {}
                }
            }
        }
        let key_bytes = URL_SAFE_NO_PAD
            .decode(key_b64.ok_or_else(|| {
                ProtocolError::new(ErrorCode::InvalidRequest, "pickup link missing #k key")
            })?)
            .map_err(|_| ProtocolError::new(ErrorCode::InvalidRequest, "invalid #k encoding"))?;
        let content_key: [u8; 32] = key_bytes.try_into().map_err(|_| {
            ProtocolError::new(ErrorCode::InvalidRequest, "pickup #k key must be 256 bits")
        })?;
        let tok_bytes = URL_SAFE_NO_PAD
            .decode(tok_b64.ok_or_else(|| {
                ProtocolError::new(ErrorCode::InvalidRequest, "pickup link missing #t token")
            })?)
            .map_err(|_| ProtocolError::new(ErrorCode::InvalidRequest, "invalid #t encoding"))?;
        let download_token = String::from_utf8(tok_bytes).map_err(|_| {
            ProtocolError::new(ErrorCode::InvalidRequest, "invalid UTF-8 in #t token")
        })?;

        Ok(Self {
            pickup_id: pickup_id.to_string(),
            content_key,
            download_token,
        })
    }
}

/// Encrypted header stored alongside ciphertext chunks (decrypted only by client holding `content_key`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PickupOfferHeader {
    pub transfer_id: String,
    pub bundle_sha256: String,
    pub packed_bytes: u64,
    pub item_count: usize,
    pub edge_count: usize,
    pub object_count: usize,
    pub external_ref_count: usize,
    pub original_content: bool,
}

/// Options for uploading an asynchronous pickup link (`ctx share --link`).
#[derive(Debug, Clone)]
pub struct PickupUploadOptions {
    pub rendezvous_url: String,
    pub ttl_secs: u64,
    pub max_downloads: u32,
    pub max_bundle_bytes: u64,
    pub staging_root: Option<PathBuf>,
}

impl Default for PickupUploadOptions {
    fn default() -> Self {
        Self {
            rendezvous_url: String::new(),
            ttl_secs: DEFAULT_PICKUP_TTL_SECS,
            max_downloads: 1,
            max_bundle_bytes: ctx_store::bundle::DEFAULT_SHARE_MAX_PACKED_BYTES,
            staging_root: None,
        }
    }
}

/// Result returned when an asynchronous encrypted pickup link is uploaded and committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PickupLinkCreated {
    pub pickup_id: String,
    pub link_uri: String,
    pub revoke_token: String,
    pub expires_in_secs: u64,
    pub max_downloads: u32,
    pub packed_bytes: u64,
    pub item_count: usize,
    pub bundle_sha256: String,
}

/// Non-consuming preview of an asynchronous pickup link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PickupPreview {
    pub pickup_id: String,
    pub header: PickupOfferHeader,
    pub remaining_downloads: u32,
    pub expires_in_secs: u64,
}

/// Result returned when an asynchronous pickup link is downloaded, verified, and imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickupDownloaded {
    pub pickup_id: String,
    pub transfer_id: String,
    pub bundle_sha256: String,
    pub capsule: CapsuleSummary,
    pub item_count: usize,
    pub already_imported: bool,
    pub remaining_downloads: u32,
}

/// Freezes a snapshot, encrypts bounded chunks client-side with a fresh 256-bit key, uploads
/// ciphertext to the relay, and verifies upload commit before returning the capability link.
pub async fn upload_pickup_link(
    store: &VaultStore,
    capsule_id: &str,
    revision: &str,
    options: PickupUploadOptions,
) -> Result<PickupLinkCreated, ProtocolError> {
    let (_staging, bundle_path, report) = freeze_and_stage_snapshot(
        store,
        capsule_id,
        revision,
        options.max_bundle_bytes,
        options.staging_root.as_deref(),
    )?;

    let mut pickup_raw = [0u8; 16];
    let mut content_key = [0u8; 32];
    let mut dl_raw = [0u8; 32];
    let mut rev_raw = [0u8; 32];
    let mut salt_raw = [0u8; 16];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut pickup_raw);
    rng.fill_bytes(&mut content_key);
    rng.fill_bytes(&mut dl_raw);
    rng.fill_bytes(&mut rev_raw);
    rng.fill_bytes(&mut salt_raw);

    let pickup_id = URL_SAFE_NO_PAD.encode(pickup_raw);
    let download_token = URL_SAFE_NO_PAD.encode(dl_raw);
    let revoke_token = URL_SAFE_NO_PAD.encode(rev_raw);
    let token_salt_hex = hex::encode(salt_raw);
    let download_token_hash = compute_token_hash(&token_salt_hex, "download", &download_token);
    let revoke_token_hash = compute_token_hash(&token_salt_hex, "revoke", &revoke_token);

    let transfer_id = Uuid::now_v7().hyphenated().to_string();
    let header = PickupOfferHeader {
        transfer_id,
        bundle_sha256: report.bundle_sha256.clone(),
        packed_bytes: report.packed_bytes,
        item_count: report.node_count,
        edge_count: report.edge_count,
        object_count: report.bundled_objects,
        external_ref_count: report.external_ref_count,
        original_content: true,
    };
    let header_plain = serde_json::to_vec(&header)
        .map_err(|e| ProtocolError::new(ErrorCode::InternalError, format!("encode header: {e}")))?;
    let header_ct = seal_pickup_piece(&content_key, &pickup_id, u32::MAX, true, &header_plain)?;

    // Encrypt bounded chunks from the frozen bundle file.
    let mut file = File::open(&bundle_path).map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("open staged snapshot: {e}"),
        )
    })?;
    let mut plain_chunks = Vec::new();
    let mut buf = vec![0u8; DATA_CHUNK_BYTES];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("read staged snapshot: {e}"),
            )
        })?;
        if n == 0 {
            break;
        }
        plain_chunks.push(buf[..n].to_vec());
    }
    let chunk_count = u32::try_from(plain_chunks.len()).map_err(|_| {
        ProtocolError::new(
            ErrorCode::LimitExceeded,
            "too many chunks for pickup upload",
        )
    })?;
    let mut encrypted_chunks = Vec::with_capacity(plain_chunks.len());
    let mut total_ciphertext_bytes = 0u64;
    for (idx, chunk) in plain_chunks.iter().enumerate() {
        let seq = u32::try_from(idx).expect("fits u32");
        let is_last = idx + 1 == plain_chunks.len();
        let ct = seal_pickup_piece(&content_key, &pickup_id, seq, is_last, chunk)?;
        total_ciphertext_bytes = total_ciphertext_bytes.saturating_add(ct.len() as u64);
        encrypted_chunks.push((seq, STANDARD.encode(ct)));
    }

    let mut ws = connect_rendezvous(&options.rendezvous_url, PICKUP_TIMEOUT).await?;
    send_rendezvous_msg(
        &mut ws,
        &RendezvousClientMsg::PickupPutInit {
            pickup_id: pickup_id.clone(),
            token_salt_hex,
            download_token_hash,
            revoke_token_hash,
            ttl_secs: options.ttl_secs,
            max_downloads: options.max_downloads,
            total_ciphertext_bytes,
            chunk_count,
            header_ciphertext_b64: STANDARD.encode(header_ct),
        },
    )
    .await?;

    match tokio::time::timeout(PICKUP_TIMEOUT, recv_rendezvous_msg(&mut ws))
        .await
        .map_err(|_| ProtocolError::new(ErrorCode::Timeout, "pickup init timed out"))??
    {
        RendezvousServerMsg::PickupReadyForChunks { .. } => {}
        RendezvousServerMsg::Error { code, message } => {
            return Err(map_server_error(code, &message))
        }
        _ => {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "unexpected reply to pickup init",
            ));
        }
    }

    for (seq, ciphertext_b64) in encrypted_chunks {
        send_rendezvous_msg(
            &mut ws,
            &RendezvousClientMsg::PickupPutChunk {
                pickup_id: pickup_id.clone(),
                seq,
                ciphertext_b64,
            },
        )
        .await?;
        match tokio::time::timeout(PICKUP_TIMEOUT, recv_rendezvous_msg(&mut ws))
            .await
            .map_err(|_| ProtocolError::new(ErrorCode::Timeout, "pickup chunk ack timed out"))??
        {
            RendezvousServerMsg::PickupChunkAck { seq: ack_seq, .. } if ack_seq == seq => {}
            RendezvousServerMsg::Error { code, message } => {
                return Err(map_server_error(code, &message));
            }
            _ => {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    "unexpected reply to pickup chunk upload",
                ));
            }
        }
    }

    send_rendezvous_msg(
        &mut ws,
        &RendezvousClientMsg::PickupPutCommit {
            pickup_id: pickup_id.clone(),
        },
    )
    .await?;

    let expires_in_secs = match tokio::time::timeout(PICKUP_TIMEOUT, recv_rendezvous_msg(&mut ws))
        .await
        .map_err(|_| ProtocolError::new(ErrorCode::Timeout, "pickup commit timed out"))??
    {
        RendezvousServerMsg::PickupCommitted {
            expires_in_secs, ..
        } => expires_in_secs,
        RendezvousServerMsg::Error { code, message } => {
            return Err(map_server_error(code, &message))
        }
        _ => {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "unexpected reply to pickup commit",
            ));
        }
    };
    let _ = ws.close(None).await;

    let cap = PickupCapability {
        pickup_id: pickup_id.clone(),
        content_key,
        download_token,
    };

    Ok(PickupLinkCreated {
        pickup_id,
        link_uri: cap.expose_uri(),
        revoke_token,
        expires_in_secs,
        max_downloads: options.max_downloads,
        packed_bytes: report.packed_bytes,
        item_count: report.node_count,
        bundle_sha256: report.bundle_sha256,
    })
}

/// Safely previews an asynchronous pickup link WITHOUT consuming its download count.
pub async fn stat_pickup_link(
    rendezvous_url: &str,
    cap: &PickupCapability,
) -> Result<PickupPreview, ProtocolError> {
    let mut ws = connect_rendezvous(rendezvous_url, PICKUP_TIMEOUT).await?;
    send_rendezvous_msg(
        &mut ws,
        &RendezvousClientMsg::PickupStat {
            pickup_id: cap.pickup_id.clone(),
            download_token: cap.download_token.clone(),
        },
    )
    .await?;

    let preview = match tokio::time::timeout(PICKUP_TIMEOUT, recv_rendezvous_msg(&mut ws))
        .await
        .map_err(|_| ProtocolError::new(ErrorCode::Timeout, "pickup stat timed out"))??
    {
        RendezvousServerMsg::PickupMetadata {
            header_ciphertext_b64,
            remaining_downloads,
            expires_in_secs,
            ..
        } => {
            let ct = STANDARD.decode(&header_ciphertext_b64).map_err(|_| {
                ProtocolError::new(ErrorCode::IntegrityMismatch, "invalid header encoding")
            })?;
            let plain = open_pickup_piece(&cap.content_key, &cap.pickup_id, u32::MAX, true, &ct)?;
            let header: PickupOfferHeader = serde_json::from_slice(&plain).map_err(|_| {
                ProtocolError::new(ErrorCode::IntegrityMismatch, "corrupt pickup header")
            })?;
            PickupPreview {
                pickup_id: cap.pickup_id.clone(),
                header,
                remaining_downloads,
                expires_in_secs,
            }
        }
        RendezvousServerMsg::Error { code, message } => {
            return Err(map_server_error(code, &message))
        }
        _ => {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "unexpected reply to pickup stat",
            ));
        }
    };
    let _ = ws.close(None).await;
    Ok(preview)
}

/// Previews, requests consent, downloads, decrypts, verifies, and transactionally imports an
/// asynchronous pickup link with durable receipt protection.
pub async fn download_pickup_link<C>(
    store: &VaultStore,
    rendezvous_url: &str,
    cap: &PickupCapability,
    max_bundle_bytes: u64,
    mut confirm: C,
) -> Result<Option<PickupDownloaded>, ProtocolError>
where
    C: FnMut(&PickupPreview) -> Result<bool, ProtocolError>,
{
    let preview = stat_pickup_link(rendezvous_url, cap).await?;
    if preview.header.packed_bytes > max_bundle_bytes {
        return Err(ProtocolError::new(
            ErrorCode::LimitExceeded,
            format!(
                "pickup snapshot ({} bytes) exceeds local limit ({max_bundle_bytes} bytes)",
                preview.header.packed_bytes
            ),
        ));
    }
    if !confirm(&preview)? {
        return Ok(None);
    }

    let staging = PrivateStagingDir::create(None)?;
    let staged_path = staging.bundle_path("pickup.ctxpack");
    let mut writer =
        BoundedBundleWriter::create(staged_path, preview.header.packed_bytes, max_bundle_bytes)?;

    let mut ws = connect_rendezvous(rendezvous_url, PICKUP_TIMEOUT).await?;
    send_rendezvous_msg(
        &mut ws,
        &RendezvousClientMsg::PickupDownload {
            pickup_id: cap.pickup_id.clone(),
            download_token: cap.download_token.clone(),
        },
    )
    .await?;

    let mut chunks = Vec::new();
    let remaining_downloads = loop {
        match tokio::time::timeout(PICKUP_TIMEOUT, recv_rendezvous_msg(&mut ws))
            .await
            .map_err(|_| ProtocolError::new(ErrorCode::Timeout, "pickup download timed out"))??
        {
            RendezvousServerMsg::PickupChunk {
                seq,
                ciphertext_b64,
                ..
            } => {
                chunks.push((seq, ciphertext_b64));
            }
            RendezvousServerMsg::PickupDownloadEnd {
                remaining_downloads,
                ..
            } => break remaining_downloads,
            RendezvousServerMsg::Error { code, message } => {
                return Err(map_server_error(code, &message));
            }
            _ => {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    "unexpected message during pickup download",
                ));
            }
        }
    };
    let _ = ws.close(None).await;

    if chunks.is_empty() {
        return Err(ProtocolError::new(
            ErrorCode::IntegrityMismatch,
            "pickup download contained zero chunks",
        ));
    }
    let total = chunks.len();
    for (idx, (seq, ct_b64)) in chunks.into_iter().enumerate() {
        if seq != u32::try_from(idx).unwrap_or(u32::MAX) {
            return Err(ProtocolError::new(
                ErrorCode::IntegrityMismatch,
                "out-of-order pickup chunk",
            ));
        }
        let ct = STANDARD.decode(&ct_b64).map_err(|_| {
            ProtocolError::new(ErrorCode::IntegrityMismatch, "invalid pickup chunk base64")
        })?;
        let is_last = idx + 1 == total;
        let plain = open_pickup_piece(&cap.content_key, &cap.pickup_id, seq, is_last, &ct)?;
        writer.write_chunk(&plain)?;
    }

    let (verified_path, _, actual_digest) = writer.finish(&preview.header.bundle_sha256)?;
    let (report, already_imported) = import_ctxpack_with_receipt(
        store,
        &verified_path,
        "local",
        None,
        &preview.header.transfer_id,
        &actual_digest,
    )?;

    Ok(Some(PickupDownloaded {
        pickup_id: cap.pickup_id.clone(),
        transfer_id: preview.header.transfer_id,
        bundle_sha256: actual_digest,
        capsule: report.capsule,
        item_count: report.imported_nodes,
        already_imported,
        remaining_downloads,
    }))
}

/// Immediately revokes an asynchronous pickup link on the server using its separate revoke token.
pub async fn revoke_pickup_link(
    rendezvous_url: &str,
    pickup_id: &str,
    revoke_token: &str,
) -> Result<(), ProtocolError> {
    let mut ws = connect_rendezvous(rendezvous_url, PICKUP_TIMEOUT).await?;
    send_rendezvous_msg(
        &mut ws,
        &RendezvousClientMsg::PickupRevoke {
            pickup_id: pickup_id.to_string(),
            revoke_token: revoke_token.to_string(),
        },
    )
    .await?;
    match tokio::time::timeout(PICKUP_TIMEOUT, recv_rendezvous_msg(&mut ws))
        .await
        .map_err(|_| ProtocolError::new(ErrorCode::Timeout, "pickup revoke timed out"))??
    {
        RendezvousServerMsg::PickupRevoked { .. } => {
            let _ = ws.close(None).await;
            Ok(())
        }
        RendezvousServerMsg::Error { code, message } => Err(map_server_error(code, &message)),
        _ => Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "unexpected reply to pickup revoke",
        )),
    }
}

fn pickup_nonce(seq: u32, is_last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..7].copy_from_slice(b"ctxlnk1");
    n[7] = u8::from(is_last);
    n[8..12].copy_from_slice(&seq.to_be_bytes());
    n
}

fn pickup_aad(pickup_id: &str, seq: u32, is_last: bool) -> Vec<u8> {
    format!("ctx:pickup:v1:{pickup_id}:{seq}:{}", u8::from(is_last)).into_bytes()
}

fn seal_pickup_piece(
    key: &[u8; 32],
    pickup_id: &str,
    seq: u32,
    is_last: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = pickup_nonce(seq, is_last);
    let aad = pickup_aad(pickup_id, seq, is_last);
    cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "pickup encrypt failed"))
}

fn open_pickup_piece(
    key: &[u8; 32],
    pickup_id: &str,
    seq: u32,
    is_last: bool,
    ciphertext: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = pickup_nonce(seq, is_last);
    let aad = pickup_aad(pickup_id, seq, is_last);
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            ProtocolError::new(
                ErrorCode::IntegrityMismatch,
                "pickup ciphertext failed decryption or tampering check",
            )
        })
}
