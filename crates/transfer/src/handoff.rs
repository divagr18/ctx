//! Phase 11: Desktop, QR, and mobile handoff bindings.
//!
//! Security properties:
//! - Encodes versioned `ctx-qr:v1` invitations with explicit mode (`live` or `link`),
//!   service profile identity, and endpoint.
//! - Resolves only trusted service profiles automatically; unfamiliar endpoints require explicit
//!   user confirmation (`QrScanOutcome::RequiresEndpointConfirmation`).
//! - Scanning a QR code NEVER starts an import automatically.
//! - Always provides manual 4-word fallback alongside QR handoff.
//! - Keeps secret codes and pickup fragment keys strictly out of OS notifications and activity logs.

use ctx_protocol::error::{ErrorCode, ProtocolError};
use serde::{Deserialize, Serialize};

use crate::async_pickup::PickupCapability;
use crate::codes::ShareCode;
use crate::config::validate_relay_url;
use crate::session::TransferEvent;

/// Version prefix for QR handoff payloads.
pub const QR_INVITATION_PREFIX: &str = "ctx-qr:v1|";

/// Explicit transfer mode encoded inside a QR invitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QrMode {
    Live,
    Link,
}

/// Configured trusted service profile used to verify scanned QR endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedServiceProfile {
    pub service_id: String,
    pub endpoint: String,
}

/// Decoded versioned QR invitation payload (secrets redacted in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct QrInvitation {
    pub mode: QrMode,
    pub service_id: String,
    pub endpoint: String,
    invitation: String,
}

impl std::fmt::Debug for QrInvitation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QrInvitation")
            .field("mode", &self.mode)
            .field("service_id", &self.service_id)
            .field("endpoint", &self.endpoint)
            .field("invitation", &"[REDACTED]")
            .finish()
    }
}

impl QrInvitation {
    /// Builds a live 4-word QR invitation with manual 4-word fallback.
    pub fn for_live(
        service_id: &str,
        endpoint: &str,
        code: &ShareCode,
    ) -> Result<Self, ProtocolError> {
        validate_service_id(service_id)?;
        validate_relay_url(endpoint)?;
        Ok(Self {
            mode: QrMode::Live,
            service_id: service_id.to_string(),
            endpoint: endpoint.to_string(),
            invitation: code.expose_display(),
        })
    }

    /// Builds an asynchronous pickup link QR invitation.
    pub fn for_link(
        service_id: &str,
        endpoint: &str,
        cap: &PickupCapability,
    ) -> Result<Self, ProtocolError> {
        validate_service_id(service_id)?;
        validate_relay_url(endpoint)?;
        Ok(Self {
            mode: QrMode::Link,
            service_id: service_id.to_string(),
            endpoint: endpoint.to_string(),
            invitation: cap.expose_uri(),
        })
    }

    /// Encodes the QR string payload (`ctx-qr:v1|<mode>|<service_id>|<endpoint>|<invitation>`).
    pub fn encode(&self) -> String {
        let mode = match self.mode {
            QrMode::Live => "live",
            QrMode::Link => "link",
        };
        format!(
            "{QR_INVITATION_PREFIX}{mode}|{}|{}|{}",
            self.service_id, self.endpoint, self.invitation
        )
    }

    /// Parses and validates a scanned `ctx-qr:v1` payload without triggering any network I/O or import.
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let trimmed = raw.trim();
        let rest = trimmed.strip_prefix(QR_INVITATION_PREFIX).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::InvalidRequest,
                "unsupported QR payload; expected ctx-qr:v1",
            )
        })?;
        let parts: Vec<&str> = rest.splitn(4, '|').collect();
        let [mode_str, service_id, endpoint, invitation] = parts.as_slice() else {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "malformed ctx-qr:v1 invitation",
            ));
        };
        let mode = match *mode_str {
            "live" => QrMode::Live,
            "link" => QrMode::Link,
            other => {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    format!("unknown QR transfer mode '{other}'"),
                ));
            }
        };
        validate_service_id(service_id)?;
        validate_relay_url(endpoint)?;

        match mode {
            QrMode::Live => {
                let _ = ShareCode::parse(invitation)?;
            }
            QrMode::Link => {
                let _ = PickupCapability::parse(invitation)?;
            }
        }

        Ok(Self {
            mode,
            service_id: (*service_id).to_string(),
            endpoint: (*endpoint).to_string(),
            invitation: (*invitation).to_string(),
        })
    }

    /// Exposes the underlying 4-word code or `ctxlink://` URI for local handoff execution.
    pub fn expose_invitation(&self) -> &str {
        &self.invitation
    }
}

/// Result of evaluating a scanned QR invitation against local trusted service profiles.
///
/// Scanning NEVER auto-imports; callers must always present offer consent before receiving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QrScanOutcome {
    /// Endpoint matches a configured trusted profile; ready to prompt user before connecting.
    TrustedReady {
        invitation: QrInvitation,
        manual_fallback_available: bool,
    },
    /// Endpoint is unfamiliar; UI MUST obtain explicit user confirmation before connecting.
    RequiresEndpointConfirmation {
        invitation: QrInvitation,
        untrusted_endpoint: String,
    },
}

/// Evaluates a scanned QR payload against the user's trusted service profiles.
pub fn evaluate_scanned_qr(
    raw_qr: &str,
    trusted_profiles: &[TrustedServiceProfile],
) -> Result<QrScanOutcome, ProtocolError> {
    let invitation = QrInvitation::parse(raw_qr)?;
    let trusted = trusted_profiles
        .iter()
        .any(|p| p.service_id == invitation.service_id && p.endpoint == invitation.endpoint);
    if trusted {
        Ok(QrScanOutcome::TrustedReady {
            manual_fallback_available: invitation.mode == QrMode::Live,
            invitation,
        })
    } else {
        let untrusted_endpoint = invitation.endpoint.clone();
        Ok(QrScanOutcome::RequiresEndpointConfirmation {
            invitation,
            untrusted_endpoint,
        })
    }
}

/// UI-ready desktop/mobile share card metadata (manual fallback always included for live shares).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopShareCard {
    pub mode: QrMode,
    pub service_id: String,
    pub qr_payload: String,
    pub manual_fallback_code: Option<String>,
    pub item_count: usize,
    pub packed_bytes: u64,
    pub expires_in_secs: u64,
    pub original_content_warning: bool,
    pub exclude_from_clipboard_history: bool,
}

/// Secret-free notification message safe for OS toast notifications and activity logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeNotification {
    pub title: String,
    pub body: String,
}

/// Produces a strictly secret-free notification for any [`TransferEvent`].
///
/// Guarantees that 4-word codes, pickup link fragments, and capsule contents NEVER appear in
/// OS notifications or activity logs.
pub fn notification_for_event(event: &TransferEvent) -> SafeNotification {
    match event {
        TransferEvent::Packaged {
            item_count,
            packed_bytes,
            ..
        } => SafeNotification {
            title: "ctx share ready".to_string(),
            body: format!("Prepared {item_count} item(s) ({packed_bytes} bytes)."),
        },
        TransferEvent::CodeReady {
            expires_in_secs, ..
        } => SafeNotification {
            title: "ctx share waiting".to_string(),
            body: format!(
                "Share invitation active (expires in {}m). Open ctx to view code.",
                expires_in_secs.div_ceil(60)
            ),
        },
        TransferEvent::Pairing | TransferEvent::Paired { .. } => SafeNotification {
            title: "ctx transfer pairing".to_string(),
            body: "Peer connected and authenticating.".to_string(),
        },
        TransferEvent::OfferReceived { item_count, .. } => SafeNotification {
            title: "Incoming ctx transfer".to_string(),
            body: format!("Review offer for {item_count} item(s) before saving."),
        },
        TransferEvent::Progress {
            transferred_bytes,
            total_bytes,
        } => SafeNotification {
            title: "ctx transfer in progress".to_string(),
            body: format!("Transferred {transferred_bytes} of {total_bytes} bytes."),
        },
        TransferEvent::WaitingForReceipt => SafeNotification {
            title: "ctx share finishing".to_string(),
            body: "Waiting for recipient save confirmation.".to_string(),
        },
        TransferEvent::Delivered { .. } => SafeNotification {
            title: "ctx share complete".to_string(),
            body: "Saved by recipient.".to_string(),
        },
        TransferEvent::UncertainDelivery { .. } => SafeNotification {
            title: "ctx share unconfirmed".to_string(),
            body: "Connection closed before receipt arrived. Check with recipient.".to_string(),
        },
        TransferEvent::Saved { item_count, .. } => SafeNotification {
            title: "ctx context saved".to_string(),
            body: format!("Imported {item_count} item(s) into your local vault."),
        },
        TransferEvent::Cancelled { .. } => SafeNotification {
            title: "ctx transfer cancelled".to_string(),
            body: "Transfer stopped and temporary staging cleared.".to_string(),
        },
    }
}

fn validate_service_id(id: &str) -> Result<(), ProtocolError> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!("invalid service_id '{id}'"),
        ));
    }
    Ok(())
}
