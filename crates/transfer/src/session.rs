//! Transport-agnostic sender and receiver state machines with progress events, cancellation,
//! direct-or-relay transit selection, and durable post-commit receipts (Phases 3 & 4).

use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_store::bundle::{
    export_scoped_ctxpack, import_ctxpack_with_receipt, ScopedExportOptions, ScopedExportReport,
};
use ctx_store::vault::{CapsuleSummary, VaultStore};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use uuid::Uuid;

use crate::codes::{PublicSlot, ShareCode};
use crate::pake::{PakeHandshake, PeerRole};
use crate::staging::{sweep_abandoned_staging, BoundedBundleWriter, PrivateStagingDir};
use crate::transport::{
    accept_direct_tcp, bind_direct_tcp_listener, connect_rendezvous, dial_direct_tcp,
    map_server_error, recv_rendezvous_msg, send_rendezvous_msg, DirectTcpChannel, EncryptedChannel,
    RelayChannel, TransportPath,
};
use crate::wire::{
    AppMessage, DirectTcpHint, RendezvousClientMsg, RendezvousServerMsg, TransferReasonCode,
    DATA_CHUNK_BYTES, DEFAULT_WAIT_TTL_SECS, SHARE_APP_ID, SUPPORTED_BUNDLE_VERSION,
    TRANSFER_PROTOCOL_VERSION,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const IO_STEP_TIMEOUT: Duration = Duration::from_secs(60);
const DIRECT_TCP_TIMEOUT: Duration = Duration::from_millis(750);

/// Typed progress and lifecycle events emitted by [`send_snapshot`] and [`receive_snapshot`].
///
/// Serializes cleanly to newline-delimited JSON (`--json`). The four-word secret code appears
/// ONLY in [`TransferEvent::CodeReady`], never in error or diagnostic events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum TransferEvent {
    Packaged {
        item_count: usize,
        edge_count: usize,
        object_count: usize,
        packed_bytes: u64,
        stripped_extensions: usize,
        external_ref_count: usize,
    },
    CodeReady {
        code: String,
        expires_in_secs: u64,
    },
    Pairing,
    Paired {
        transport: TransportPath,
    },
    OfferReceived {
        transfer_id: String,
        item_count: usize,
        edge_count: usize,
        object_count: usize,
        packed_bytes: u64,
        external_ref_count: usize,
        original_content: bool,
    },
    Progress {
        transferred_bytes: u64,
        total_bytes: u64,
    },
    WaitingForReceipt,
    Delivered {
        transfer_id: String,
        bundle_sha256: String,
        transport: TransportPath,
    },
    UncertainDelivery {
        transfer_id: String,
        reason: String,
    },
    Saved {
        transfer_id: String,
        capsule_id: String,
        alias: Option<String>,
        item_count: usize,
        already_imported: bool,
        transport: TransportPath,
    },
    Cancelled {
        reason: String,
    },
}

/// Fault injection switches used strictly in automated tests (Phase 4 & 7).
#[derive(Debug, Clone, Copy, Default)]
pub struct SessionFaults {
    /// Receiver commits vault import + receipt, then drops connection before sending `Saved`.
    pub drop_before_saved_receipt: bool,
    /// Forces receiver's direct TCP dial to fail, exercising automatic authenticated relay fallback.
    pub block_direct_tcp: bool,
}

/// Options for [`send_snapshot`].
#[derive(Debug, Clone)]
pub struct SendOptions {
    pub rendezvous_url: String,
    pub ttl_secs: u64,
    pub relay_only: bool,
    pub max_bundle_bytes: u64,
    pub staging_root: Option<PathBuf>,
    pub faults: SessionFaults,
}

impl Default for SendOptions {
    fn default() -> Self {
        Self {
            rendezvous_url: String::new(),
            ttl_secs: DEFAULT_WAIT_TTL_SECS,
            relay_only: false,
            max_bundle_bytes: ctx_store::bundle::DEFAULT_SHARE_MAX_PACKED_BYTES,
            staging_root: None,
            faults: SessionFaults::default(),
        }
    }
}

/// Terminal outcome of a sender transfer session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendOutcome {
    /// Receiver durably imported the snapshot and returned a matching authenticated `Saved` receipt.
    Delivered {
        transfer_id: String,
        bundle_sha256: String,
        packed_bytes: u64,
        item_count: usize,
        transport: TransportPath,
    },
    /// All bytes were sent, but the connection dropped before the `Saved` receipt arrived.
    UncertainDelivery {
        transfer_id: String,
        bundle_sha256: String,
        reason: String,
    },
    /// Receiver explicitly declined the offer; zero payload bytes were sent.
    Declined { reason: TransferReasonCode },
    /// Cancelled locally before transfer completed.
    Cancelled,
}

/// Summary of an incoming offer presented to the receiver's consent callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferSummary {
    pub transfer_id: String,
    pub bundle_sha256: String,
    pub packed_bytes: u64,
    pub item_count: usize,
    pub edge_count: usize,
    pub object_count: usize,
    pub external_ref_count: usize,
    pub original_content: bool,
}

/// Options for [`receive_snapshot`].
#[derive(Debug, Clone)]
pub struct ReceiveOptions {
    pub rendezvous_url: String,
    pub relay_only: bool,
    pub max_bundle_bytes: u64,
    pub staging_root: Option<PathBuf>,
    pub faults: SessionFaults,
}

/// Terminal outcome of a receiver transfer session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiveOutcome {
    /// Verified and durably imported as a new local fork (with durable transfer receipt).
    Saved {
        transfer_id: String,
        bundle_sha256: String,
        capsule: Box<CapsuleSummary>,
        item_count: usize,
        already_imported: bool,
        receipt_sent: bool,
        transport: TransportPath,
    },
    /// User declined the offered snapshot before any payload transfer.
    Declined,
    /// Cancelled before import commit; zero partial state left in vault.
    Cancelled,
}

/// Packages a frozen snapshot locally for `--preview` or before starting an internet send session.
pub fn freeze_and_stage_snapshot(
    store: &VaultStore,
    capsule_id: &str,
    revision: &str,
    max_bundle_bytes: u64,
    staging_root: Option<&std::path::Path>,
) -> Result<(PrivateStagingDir, PathBuf, ScopedExportReport), ProtocolError> {
    let _ = sweep_abandoned_staging(staging_root, Duration::from_secs(3600));
    let staging = PrivateStagingDir::create(staging_root)?;
    let bundle_path = staging.bundle_path("snapshot.ctxpack");
    let report = export_scoped_ctxpack(
        store,
        capsule_id,
        &bundle_path,
        &ScopedExportOptions {
            revision: Some(revision.to_string()),
            max_packed_bytes: max_bundle_bytes,
            ..ScopedExportOptions::default()
        },
    )?;
    Ok((staging, bundle_path, report))
}

/// Executes the complete sender state machine:
/// `freeze -> stage -> verify -> allocate -> display code -> SPAKE2 -> capabilities -> offer -> stream -> await Saved`.
#[allow(clippy::too_many_lines)]
pub async fn send_snapshot<F>(
    store: &VaultStore,
    capsule_id: &str,
    revision: &str,
    options: SendOptions,
    mut cancel_rx: watch::Receiver<bool>,
    mut on_event: F,
) -> Result<SendOutcome, ProtocolError>
where
    F: FnMut(TransferEvent),
{
    let (_staging, bundle_path, report) = freeze_and_stage_snapshot(
        store,
        capsule_id,
        revision,
        options.max_bundle_bytes,
        options.staging_root.as_deref(),
    )?;

    on_event(TransferEvent::Packaged {
        item_count: report.node_count,
        edge_count: report.edge_count,
        object_count: report.bundled_objects,
        packed_bytes: report.packed_bytes,
        stripped_extensions: report.stripped_extensions,
        external_ref_count: report.external_ref_count,
    });

    if *cancel_rx.borrow() {
        return Ok(SendOutcome::Cancelled);
    }

    let mut ws = connect_rendezvous(&options.rendezvous_url, CONNECT_TIMEOUT).await?;
    send_rendezvous_msg(
        &mut ws,
        &RendezvousClientMsg::Allocate {
            app_id: SHARE_APP_ID.to_string(),
            ttl_secs: options.ttl_secs,
        },
    )
    .await?;

    let (slot, expires_in_secs) =
        match tokio::time::timeout(CONNECT_TIMEOUT, recv_rendezvous_msg(&mut ws))
            .await
            .map_err(|_| {
                ProtocolError::new(ErrorCode::Timeout, "timed out waiting for slot allocation")
            })?? {
            RendezvousServerMsg::Allocated {
                slot,
                expires_in_secs,
            } => (PublicSlot::from_u16(slot)?, expires_in_secs),
            RendezvousServerMsg::Error { code, message } => {
                return Err(map_server_error(code, &message));
            }
            other => {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    format!("unexpected reply to allocate: {other:?}"),
                ));
            }
        };

    let code = ShareCode::generate_for_slot(slot);
    on_event(TransferEvent::CodeReady {
        code: code.expose_display(),
        expires_in_secs,
    });

    // Wait up to `expires_in_secs` (monotonic) for a receiver to join, honoring Ctrl+C cancellation.
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(expires_in_secs);
    loop {
        let remaining = wait_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let _ = send_rendezvous_msg(
                &mut ws,
                &RendezvousClientMsg::Close {
                    reason: "expired".to_string(),
                },
            )
            .await;
            return Err(ProtocolError::new(
                ErrorCode::Timeout,
                "share code expired before anyone joined",
            ));
        }
        tokio::select! {
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    let _ = send_rendezvous_msg(&mut ws, &RendezvousClientMsg::Close {
                        reason: "sender_cancelled".to_string(),
                    }).await;
                    on_event(TransferEvent::Cancelled { reason: "cancelled by sender".to_string() });
                    return Ok(SendOutcome::Cancelled);
                }
            }
            msg = tokio::time::timeout(remaining, recv_rendezvous_msg(&mut ws)) => {
                match msg {
                    Ok(Ok(RendezvousServerMsg::Paired { slot: paired_slot })) if paired_slot == slot.as_u16() => {
                        break;
                    }
                    Ok(Ok(RendezvousServerMsg::Error { code: sc, message })) => {
                        return Err(map_server_error(sc, &message));
                    }
                    Ok(Ok(RendezvousServerMsg::PeerClosed { reason })) => {
                        return Err(ProtocolError::new(ErrorCode::Cancelled, format!("closed while waiting: {reason}")));
                    }
                    Ok(Ok(_)) => {
                        return Err(ProtocolError::new(ErrorCode::InvalidRequest, "unexpected message while waiting for peer"));
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        return Err(ProtocolError::new(ErrorCode::Timeout, "share code expired before anyone joined"));
                    }
                }
            }
        }
    }

    on_event(TransferEvent::Pairing);

    // Run single-attempt SPAKE2 + mutual key confirmation.
    let handshake = PakeHandshake::start(PeerRole::Sender, &code);
    send_rendezvous_msg(
        &mut ws,
        &RendezvousClientMsg::Pake {
            payload_b64: STANDARD.encode(handshake.outbound_message()),
        },
    )
    .await?;

    let peer_pake = match tokio::time::timeout(HANDSHAKE_TIMEOUT, recv_rendezvous_msg(&mut ws))
        .await
        .map_err(|_| ProtocolError::new(ErrorCode::Timeout, "pairing handshake timed out"))??
    {
        RendezvousServerMsg::Pake { payload_b64 } => {
            STANDARD.decode(&payload_b64).map_err(|_| {
                ProtocolError::new(ErrorCode::Unauthorized, "invalid peer PAKE payload")
            })?
        }
        RendezvousServerMsg::Error { code: sc, message } => {
            return Err(map_server_error(sc, &message));
        }
        _ => {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "pairing failed before key exchange completed",
            ));
        }
    };

    let derived = handshake.finish(&peer_pake)?;
    send_rendezvous_msg(
        &mut ws,
        &RendezvousClientMsg::KeyConfirm {
            tag_b64: STANDARD.encode(derived.local_confirm_tag()),
        },
    )
    .await?;

    let peer_confirm = match tokio::time::timeout(HANDSHAKE_TIMEOUT, recv_rendezvous_msg(&mut ws))
        .await
        .map_err(|_| ProtocolError::new(ErrorCode::Timeout, "key confirmation timed out"))??
    {
        RendezvousServerMsg::KeyConfirm { tag_b64 } => STANDARD.decode(&tag_b64).map_err(|_| {
            ProtocolError::new(ErrorCode::Unauthorized, "invalid key confirmation tag")
        })?,
        RendezvousServerMsg::PeerClosed { .. } => {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "pairing failed: code mismatch. Create a new code to try again",
            ));
        }
        RendezvousServerMsg::Error { code: sc, message } => {
            return Err(map_server_error(sc, &message));
        }
        _ => {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "unexpected message during key confirmation",
            ));
        }
    };

    let cipher = derived.verify_peer_and_upgrade(&peer_confirm, PeerRole::Sender)?;
    let direct_token = derived.direct_token_hex();
    let mut relay_channel = RelayChannel::new(ws, cipher);

    // Optional direct TCP listener (strictly skipped when relay_only == true!).
    let (direct_listener, direct_hint) = if options.relay_only {
        (None, None)
    } else if let Some((listener, addrs)) = bind_direct_tcp_listener().await {
        (
            Some(listener),
            Some(DirectTcpHint {
                addrs,
                token_hex: direct_token.clone(),
            }),
        )
    } else {
        (None, None)
    };

    // Exchange encrypted Capabilities.
    relay_channel
        .send(&AppMessage::Capabilities {
            protocol_version: TRANSFER_PROTOCOL_VERSION,
            bundle_versions: vec![SUPPORTED_BUNDLE_VERSION.to_string()],
            max_bundle_bytes: options.max_bundle_bytes,
            relay_only: options.relay_only,
            direct_hint,
        })
        .await?;

    let peer_caps = tokio::time::timeout(HANDSHAKE_TIMEOUT, relay_channel.recv())
        .await
        .map_err(|_| {
            ProtocolError::new(ErrorCode::Timeout, "capabilities negotiation timed out")
        })??;

    let peer_relay_only = match peer_caps {
        AppMessage::Capabilities {
            protocol_version,
            bundle_versions,
            max_bundle_bytes,
            relay_only,
            ..
        } => {
            if protocol_version != TRANSFER_PROTOCOL_VERSION
                || !bundle_versions
                    .iter()
                    .any(|v| v == SUPPORTED_BUNDLE_VERSION)
            {
                let _ = relay_channel
                    .send(&AppMessage::Cancel {
                        reason: TransferReasonCode::VersionIncompatible,
                        retryable: false,
                        message: "incompatible transfer or bundle protocol version".to_string(),
                    })
                    .await;
                return Err(ProtocolError::new(
                    ErrorCode::UnsupportedVersion,
                    "recipient is running an incompatible ctx transfer version",
                ));
            }
            if report.packed_bytes > max_bundle_bytes {
                let _ = relay_channel
                    .send(&AppMessage::Cancel {
                        reason: TransferReasonCode::LimitExceeded,
                        retryable: false,
                        message: "snapshot exceeds recipient maximum transfer limit".to_string(),
                    })
                    .await;
                return Err(ProtocolError::new(
                    ErrorCode::LimitExceeded,
                    "snapshot exceeds recipient maximum transfer size",
                ));
            }
            relay_only
        }
        AppMessage::Cancel { message, .. } => {
            return Err(ProtocolError::new(ErrorCode::Cancelled, message));
        }
        _ => {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "expected capabilities from recipient",
            ));
        }
    };

    // Upgrade to direct TCP only if BOTH sides allow direct AND receiver connects within bounded timeout.
    let mut channel = if !options.relay_only && !peer_relay_only {
        if let Some(listener) = direct_listener {
            if let Some(tcp_stream) =
                accept_direct_tcp(listener, &direct_token, DIRECT_TCP_TIMEOUT).await
            {
                let (mut ws_old, cipher_state) = relay_channel.into_parts();
                let _ = ws_old.close(None).await;
                EncryptedChannel::DirectTcp(DirectTcpChannel::new(tcp_stream, cipher_state))
            } else {
                EncryptedChannel::Relay(Box::new(relay_channel))
            }
        } else {
            EncryptedChannel::Relay(Box::new(relay_channel))
        }
    } else {
        EncryptedChannel::Relay(Box::new(relay_channel))
    };

    let transport_path = channel.transport_path();
    on_event(TransferEvent::Paired {
        transport: transport_path,
    });

    // Send Offer with fresh random transfer_id and authenticated bundle digest.
    let transfer_id = Uuid::now_v7().hyphenated().to_string();
    channel
        .send(&AppMessage::Offer {
            transfer_id: transfer_id.clone(),
            bundle_sha256: report.bundle_sha256.clone(),
            packed_bytes: report.packed_bytes,
            item_count: report.node_count,
            edge_count: report.edge_count,
            object_count: report.bundled_objects,
            external_ref_count: report.external_ref_count,
            original_content: true,
        })
        .await?;

    // Wait for Accept or Decline (cancellable while recipient reviews offer).
    let decision = tokio::select! {
        _ = cancel_rx.changed() => {
            if *cancel_rx.borrow() {
                let _ = channel.send(&AppMessage::Cancel {
                    reason: TransferReasonCode::UserCancelled,
                    retryable: false,
                    message: "sender cancelled".to_string(),
                }).await;
                channel.close("sender_cancelled").await;
                return Ok(SendOutcome::Cancelled);
            }
            channel.recv_timeout(IO_STEP_TIMEOUT).await?
        }
        msg = channel.recv_timeout(Duration::from_secs(300)) => msg?,
    };

    match decision {
        AppMessage::Accept {
            transfer_id: ack_id,
        } if ack_id == transfer_id => {}
        AppMessage::Decline { reason, .. } => {
            channel.close("declined").await;
            return Ok(SendOutcome::Declined { reason });
        }
        AppMessage::Cancel { message, .. } => {
            channel.close("cancelled").await;
            return Err(ProtocolError::new(ErrorCode::Cancelled, message));
        }
        _ => {
            channel.close("protocol_error").await;
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "unexpected message waiting for recipient acceptance",
            ));
        }
    }

    // Stream encrypted .ctxpack chunks from private staging.
    let mut file = File::open(&bundle_path).map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("open staged snapshot: {e}"),
        )
    })?;
    let mut buf = vec![0u8; DATA_CHUNK_BYTES];
    let mut seq = 0u64;
    let mut sent_bytes = 0u64;
    loop {
        if *cancel_rx.borrow() {
            let _ = channel
                .send(&AppMessage::Cancel {
                    reason: TransferReasonCode::UserCancelled,
                    retryable: false,
                    message: "sender cancelled during transfer".to_string(),
                })
                .await;
            channel.close("sender_cancelled").await;
            return Ok(SendOutcome::Cancelled);
        }
        let n = file.read(&mut buf).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("read staged snapshot: {e}"),
            )
        })?;
        if n == 0 {
            break;
        }
        channel
            .send(&AppMessage::Data {
                transfer_id: transfer_id.clone(),
                seq,
                chunk_b64: STANDARD.encode(&buf[..n]),
            })
            .await?;
        seq += 1;
        sent_bytes = sent_bytes.saturating_add(n as u64);
        on_event(TransferEvent::Progress {
            transferred_bytes: sent_bytes,
            total_bytes: report.packed_bytes,
        });
    }

    channel
        .send(&AppMessage::Finish {
            transfer_id: transfer_id.clone(),
            total_bytes: report.packed_bytes,
            bundle_sha256: report.bundle_sha256.clone(),
        })
        .await?;

    on_event(TransferEvent::WaitingForReceipt);

    // Wait strictly for durable post-commit Saved receipt matching transfer_id + bundle_sha256.
    // If connection drops here, report UncertainDelivery (NEVER false success!).
    match channel.recv_timeout(IO_STEP_TIMEOUT).await {
        Ok(AppMessage::Saved {
            transfer_id: saved_id,
            bundle_sha256: saved_digest,
        }) => {
            if saved_id != transfer_id || saved_digest != report.bundle_sha256 {
                channel.close("receipt_mismatch").await;
                return Err(ProtocolError::new(
                    ErrorCode::IntegrityMismatch,
                    "recipient receipt did not match sent snapshot digest",
                ));
            }
            channel.close("delivered").await;
            on_event(TransferEvent::Delivered {
                transfer_id: transfer_id.clone(),
                bundle_sha256: report.bundle_sha256.clone(),
                transport: transport_path,
            });
            Ok(SendOutcome::Delivered {
                transfer_id,
                bundle_sha256: report.bundle_sha256,
                packed_bytes: report.packed_bytes,
                item_count: report.node_count,
                transport: transport_path,
            })
        }
        Ok(AppMessage::Cancel { message, .. }) => {
            channel.close("recipient_failed").await;
            Err(ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("recipient could not save: {message}"),
            ))
        }
        Ok(_) => {
            channel.close("protocol_error").await;
            Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "unexpected message while awaiting save confirmation",
            ))
        }
        Err(err) => {
            channel.close("receipt_lost").await;
            let reason = format!(
                "delivery unconfirmed ({}): check with recipient before resending",
                err.message
            );
            on_event(TransferEvent::UncertainDelivery {
                transfer_id: transfer_id.clone(),
                reason: reason.clone(),
            });
            Ok(SendOutcome::UncertainDelivery {
                transfer_id,
                bundle_sha256: report.bundle_sha256,
                reason,
            })
        }
    }
}

/// Executes the complete receiver state machine:
/// `parse -> connect -> join -> SPAKE2 -> capabilities -> validate offer -> consent -> stage -> verify -> atomic import -> send Saved`.
#[allow(clippy::too_many_lines)]
pub async fn receive_snapshot<C, F>(
    store: &VaultStore,
    code: &ShareCode,
    options: ReceiveOptions,
    mut cancel_rx: watch::Receiver<bool>,
    mut confirm_offer: C,
    mut on_event: F,
) -> Result<ReceiveOutcome, ProtocolError>
where
    C: FnMut(&OfferSummary) -> Result<bool, ProtocolError>,
    F: FnMut(TransferEvent),
{
    let _ = sweep_abandoned_staging(options.staging_root.as_deref(), Duration::from_secs(3600));
    if *cancel_rx.borrow() {
        return Ok(ReceiveOutcome::Cancelled);
    }

    let mut ws = connect_rendezvous(&options.rendezvous_url, CONNECT_TIMEOUT).await?;
    send_rendezvous_msg(
        &mut ws,
        &RendezvousClientMsg::Join {
            app_id: SHARE_APP_ID.to_string(),
            slot: code.slot().as_u16(),
        },
    )
    .await?;

    match tokio::time::timeout(CONNECT_TIMEOUT, recv_rendezvous_msg(&mut ws))
        .await
        .map_err(|_| ProtocolError::new(ErrorCode::Timeout, "timed out joining share code"))??
    {
        RendezvousServerMsg::Paired { slot } if slot == code.slot().as_u16() => {}
        RendezvousServerMsg::Error { code: sc, message } => {
            return Err(map_server_error(sc, &message));
        }
        other => {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("unexpected reply joining share: {other:?}"),
            ));
        }
    }

    on_event(TransferEvent::Pairing);

    // Run single-attempt SPAKE2 + mutual key confirmation.
    let handshake = PakeHandshake::start(PeerRole::Receiver, code);
    let peer_pake = match tokio::time::timeout(HANDSHAKE_TIMEOUT, recv_rendezvous_msg(&mut ws))
        .await
        .map_err(|_| ProtocolError::new(ErrorCode::Timeout, "pairing handshake timed out"))??
    {
        RendezvousServerMsg::Pake { payload_b64 } => {
            STANDARD.decode(&payload_b64).map_err(|_| {
                ProtocolError::new(ErrorCode::Unauthorized, "invalid sender PAKE payload")
            })?
        }
        RendezvousServerMsg::Error { code: sc, message } => {
            return Err(map_server_error(sc, &message));
        }
        _ => {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "pairing failed before key exchange completed",
            ));
        }
    };

    send_rendezvous_msg(
        &mut ws,
        &RendezvousClientMsg::Pake {
            payload_b64: STANDARD.encode(handshake.outbound_message()),
        },
    )
    .await?;

    let derived = handshake.finish(&peer_pake)?;
    let peer_confirm = match tokio::time::timeout(HANDSHAKE_TIMEOUT, recv_rendezvous_msg(&mut ws))
        .await
        .map_err(|_| ProtocolError::new(ErrorCode::Timeout, "key confirmation timed out"))??
    {
        RendezvousServerMsg::KeyConfirm { tag_b64 } => STANDARD.decode(&tag_b64).map_err(|_| {
            ProtocolError::new(ErrorCode::Unauthorized, "invalid sender confirmation tag")
        })?,
        RendezvousServerMsg::Error { code: sc, message } => {
            return Err(map_server_error(sc, &message));
        }
        _ => {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "pairing failed: ask sender for fresh words",
            ));
        }
    };

    let cipher = derived.verify_peer_and_upgrade(&peer_confirm, PeerRole::Receiver)?;
    send_rendezvous_msg(
        &mut ws,
        &RendezvousClientMsg::KeyConfirm {
            tag_b64: STANDARD.encode(derived.local_confirm_tag()),
        },
    )
    .await?;

    let mut relay_channel = RelayChannel::new(ws, cipher);

    // Receive sender Capabilities, then send receiver Capabilities.
    let sender_caps = tokio::time::timeout(HANDSHAKE_TIMEOUT, relay_channel.recv())
        .await
        .map_err(|_| {
            ProtocolError::new(ErrorCode::Timeout, "capabilities negotiation timed out")
        })??;

    let (sender_relay_only, direct_hint) = match sender_caps {
        AppMessage::Capabilities {
            protocol_version,
            bundle_versions,
            relay_only,
            direct_hint,
            ..
        } => {
            if protocol_version != TRANSFER_PROTOCOL_VERSION
                || !bundle_versions
                    .iter()
                    .any(|v| v == SUPPORTED_BUNDLE_VERSION)
            {
                let _ = relay_channel
                    .send(&AppMessage::Cancel {
                        reason: TransferReasonCode::VersionIncompatible,
                        retryable: false,
                        message: "incompatible transfer or bundle protocol version".to_string(),
                    })
                    .await;
                return Err(ProtocolError::new(
                    ErrorCode::UnsupportedVersion,
                    "sender is running an incompatible ctx transfer version",
                ));
            }
            (relay_only, direct_hint)
        }
        AppMessage::Cancel { message, .. } => {
            return Err(ProtocolError::new(ErrorCode::Cancelled, message));
        }
        _ => {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "expected capabilities from sender",
            ));
        }
    };

    relay_channel
        .send(&AppMessage::Capabilities {
            protocol_version: TRANSFER_PROTOCOL_VERSION,
            bundle_versions: vec![SUPPORTED_BUNDLE_VERSION.to_string()],
            max_bundle_bytes: options.max_bundle_bytes,
            relay_only: options.relay_only,
            direct_hint: None,
        })
        .await?;

    // Attempt direct TCP upgrade ONLY if both sides permit it AND fault injection didn't block it.
    let mut channel =
        if !options.relay_only && !sender_relay_only && !options.faults.block_direct_tcp {
            if let Some(hint) = direct_hint {
                if let Some(tcp_stream) =
                    dial_direct_tcp(&hint.addrs, &hint.token_hex, DIRECT_TCP_TIMEOUT).await
                {
                    let (mut ws_old, cipher_state) = relay_channel.into_parts();
                    let _ = ws_old.close(None).await;
                    EncryptedChannel::DirectTcp(DirectTcpChannel::new(tcp_stream, cipher_state))
                } else {
                    EncryptedChannel::Relay(Box::new(relay_channel))
                }
            } else {
                EncryptedChannel::Relay(Box::new(relay_channel))
            }
        } else {
            EncryptedChannel::Relay(Box::new(relay_channel))
        };

    let transport_path = channel.transport_path();
    on_event(TransferEvent::Paired {
        transport: transport_path,
    });

    // Receive and validate Offer.
    let offer = match channel.recv_timeout(IO_STEP_TIMEOUT).await? {
        AppMessage::Offer {
            transfer_id,
            bundle_sha256,
            packed_bytes,
            item_count,
            edge_count,
            object_count,
            external_ref_count,
            original_content,
        } => {
            if packed_bytes == 0 || packed_bytes > options.max_bundle_bytes {
                let _ = channel
                    .send(&AppMessage::Decline {
                        transfer_id,
                        reason: TransferReasonCode::LimitExceeded,
                    })
                    .await;
                channel.close("limit_exceeded").await;
                return Err(ProtocolError::new(
                    ErrorCode::LimitExceeded,
                    format!(
                        "offered snapshot ({packed_bytes} bytes) exceeds local limit ({} bytes)",
                        options.max_bundle_bytes
                    ),
                ));
            }
            OfferSummary {
                transfer_id,
                bundle_sha256,
                packed_bytes,
                item_count,
                edge_count,
                object_count,
                external_ref_count,
                original_content,
            }
        }
        AppMessage::Cancel { message, .. } => {
            channel.close("sender_cancelled").await;
            return Err(ProtocolError::new(ErrorCode::Cancelled, message));
        }
        _ => {
            channel.close("protocol_error").await;
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "expected offer message from sender",
            ));
        }
    };

    on_event(TransferEvent::OfferReceived {
        transfer_id: offer.transfer_id.clone(),
        item_count: offer.item_count,
        edge_count: offer.edge_count,
        object_count: offer.object_count,
        packed_bytes: offer.packed_bytes,
        external_ref_count: offer.external_ref_count,
        original_content: offer.original_content,
    });

    if *cancel_rx.borrow() {
        let _ = channel
            .send(&AppMessage::Decline {
                transfer_id: offer.transfer_id,
                reason: TransferReasonCode::UserCancelled,
            })
            .await;
        channel.close("cancelled").await;
        return Ok(ReceiveOutcome::Cancelled);
    }

    // Ask local consent callback before accepting any payload bytes.
    if !confirm_offer(&offer)? {
        let _ = channel
            .send(&AppMessage::Decline {
                transfer_id: offer.transfer_id,
                reason: TransferReasonCode::OfferDeclined,
            })
            .await;
        channel.close("declined").await;
        return Ok(ReceiveOutcome::Declined);
    }

    // Prepare private per-session staging BEFORE sending Accept.
    let staging = PrivateStagingDir::create(options.staging_root.as_deref())?;
    let staged_path = staging.bundle_path("incoming.ctxpack");
    let mut writer =
        BoundedBundleWriter::create(staged_path, offer.packed_bytes, options.max_bundle_bytes)?;

    channel
        .send(&AppMessage::Accept {
            transfer_id: offer.transfer_id.clone(),
        })
        .await?;

    // Stream Data chunks into private staging while checking order, bounds, and cancellation.
    let mut expected_seq = 0u64;
    loop {
        let msg = tokio::select! {
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    let _ = channel.send(&AppMessage::Cancel {
                        reason: TransferReasonCode::UserCancelled,
                        retryable: false,
                        message: "recipient cancelled".to_string(),
                    }).await;
                    channel.close("cancelled").await;
                    return Ok(ReceiveOutcome::Cancelled);
                }
                channel.recv_timeout(IO_STEP_TIMEOUT).await?
            }
            m = channel.recv_timeout(IO_STEP_TIMEOUT) => m?,
        };

        match msg {
            AppMessage::Data {
                transfer_id,
                seq,
                chunk_b64,
            } => {
                if transfer_id != offer.transfer_id || seq != expected_seq {
                    let _ = channel
                        .send(&AppMessage::Cancel {
                            reason: TransferReasonCode::ProtocolViolation,
                            retryable: false,
                            message: "out-of-order or mismatched transfer chunk".to_string(),
                        })
                        .await;
                    channel.close("protocol_error").await;
                    return Err(ProtocolError::new(
                        ErrorCode::IntegrityMismatch,
                        "received out-of-order transfer chunk; incomplete transfer discarded",
                    ));
                }
                expected_seq += 1;
                let chunk = STANDARD.decode(&chunk_b64).map_err(|_| {
                    ProtocolError::new(ErrorCode::IntegrityMismatch, "corrupt chunk encoding")
                })?;
                let written = match writer.write_chunk(&chunk) {
                    Ok(w) => w,
                    Err(err) => {
                        let _ = channel
                            .send(&AppMessage::Cancel {
                                reason: TransferReasonCode::LimitExceeded,
                                retryable: false,
                                message: err.message.clone(),
                            })
                            .await;
                        channel.close("limit_exceeded").await;
                        return Err(err);
                    }
                };
                on_event(TransferEvent::Progress {
                    transferred_bytes: written,
                    total_bytes: offer.packed_bytes,
                });
            }
            AppMessage::Finish {
                transfer_id,
                total_bytes,
                bundle_sha256,
            } => {
                if transfer_id != offer.transfer_id
                    || total_bytes != offer.packed_bytes
                    || bundle_sha256 != offer.bundle_sha256
                {
                    let _ = channel
                        .send(&AppMessage::Cancel {
                            reason: TransferReasonCode::DigestMismatch,
                            retryable: false,
                            message: "finish metadata disagreed with offer".to_string(),
                        })
                        .await;
                    channel.close("digest_mismatch").await;
                    return Err(ProtocolError::new(
                        ErrorCode::IntegrityMismatch,
                        "transfer finish header disagreed with offer; discarded",
                    ));
                }
                break;
            }
            AppMessage::Cancel { message, .. } => {
                channel.close("sender_cancelled").await;
                return Err(ProtocolError::new(
                    ErrorCode::Cancelled,
                    format!("transfer cancelled by sender: {message}"),
                ));
            }
            _ => {
                channel.close("protocol_error").await;
                return Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    "unexpected message during transfer",
                ));
            }
        }
    }

    // Verify exact byte count and SHA-256 digest before touching the vault.
    let (verified_path, _, actual_digest) = match writer.finish(&offer.bundle_sha256) {
        Ok(v) => v,
        Err(err) => {
            let _ = channel
                .send(&AppMessage::Cancel {
                    reason: TransferReasonCode::DigestMismatch,
                    retryable: false,
                    message: err.message.clone(),
                })
                .await;
            channel.close("digest_mismatch").await;
            return Err(err);
        }
    };

    // Transactional verify + fork import + durable receipt commit.
    let (import_report, already_imported) = match import_ctxpack_with_receipt(
        store,
        &verified_path,
        "local",
        None,
        &offer.transfer_id,
        &actual_digest,
    ) {
        Ok(res) => res,
        Err(err) => {
            let _ = channel
                .send(&AppMessage::Cancel {
                    reason: TransferReasonCode::StorageFailed,
                    retryable: false,
                    message: "local storage or verification error".to_string(),
                })
                .await;
            channel.close("import_failed").await;
            return Err(err);
        }
    };

    // Fault injection point: simulate crash/network loss AFTER durable commit BEFORE Saved receipt.
    let receipt_sent = if options.faults.drop_before_saved_receipt {
        channel.close("simulated_drop_before_receipt").await;
        false
    } else {
        let sent = channel
            .send(&AppMessage::Saved {
                transfer_id: offer.transfer_id.clone(),
                bundle_sha256: actual_digest.clone(),
            })
            .await
            .is_ok();
        channel.close("saved").await;
        sent
    };

    on_event(TransferEvent::Saved {
        transfer_id: offer.transfer_id.clone(),
        capsule_id: import_report.capsule.id.clone(),
        alias: import_report.capsule.alias.clone(),
        item_count: import_report.imported_nodes,
        already_imported,
        transport: transport_path,
    });

    Ok(ReceiveOutcome::Saved {
        transfer_id: offer.transfer_id,
        bundle_sha256: actual_digest,
        capsule: Box::new(import_report.capsule),
        item_count: import_report.imported_nodes,
        already_imported,
        receipt_sent,
        transport: transport_path,
    })
}
