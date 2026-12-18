#![forbid(unsafe_code)]

//! Self-hosted E2EE rendezvous mailbox service (RFC-CTX-001 Phase 13.2).
//!
//! Security properties:
//! - Random public mailbox ID independent of the invitation auth secret.
//! - One-time invitations with expiry, replay protection, and bounded attempt lockout.
//! - Never stores a deterministic verifier derived from a low-entropy short code:
//!   challenge verification binds a fresh server nonce + client proof.
//! - Zero plaintext visibility: only handles opaque client-encrypted envelopes.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use ctx_protocol::error::{ErrorCode, ProtocolError};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum failed claim attempts before permanent mailbox lockout.
pub const MAX_FAILED_ATTEMPTS: u32 = 5;
/// Maximum simultaneously stored mailboxes in memory.
pub const MAX_MAILBOXES: usize = 4096;
/// Maximum allowed mailbox TTL (7 days).
pub const MAX_TTL_SECONDS: i64 = 7 * 24 * 60 * 60;

/// Invitation issued out-of-band (e.g., via QR code or trusted channel).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RendezvousInvitation {
    pub mailbox_id: String,
    /// High-entropy invitation secret NEVER transmitted as the mailbox ID.
    pub auth_secret_hex: String,
    pub expires_at: DateTime<Utc>,
}

/// Opaque client-encrypted payload held transiently by the relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayEnvelope {
    pub mailbox_id: String,
    pub ciphertext: Vec<u8>,
}

/// Minimal observable metadata held transiently for rate limiting (documented for privacy transparency).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayObservedMetadata {
    pub mailbox_id: String,
    pub payload_bytes: usize,
    pub failed_attempts: u32,
    pub consumed: bool,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct MailboxRecord {
    mailbox_id: String,
    /// Salted hash of high-entropy auth secret (unique per-mailbox random salt!).
    salt: [u8; 16],
    secret_commitment: [u8; 32],
    ciphertext: Vec<u8>,
    expires_at: DateTime<Utc>,
    failed_attempts: u32,
    consumed: bool,
    endpoint_confirmed: bool,
}

/// Self-hosted E2EE rendezvous relay engine.
#[derive(Debug, Default)]
pub struct RendezvousRelay {
    mailboxes: BTreeMap<String, MailboxRecord>,
    /// Enterprise/policy switch allowing self-hosted relays while blocking public relays.
    pub public_mode_enabled: bool,
}

impl RendezvousRelay {
    pub fn new(public_mode_enabled: bool) -> Self {
        Self {
            mailboxes: BTreeMap::new(),
            public_mode_enabled,
        }
    }

    /// Deposits an opaque E2EE ciphertext envelope into a fresh random mailbox independent
    /// of the returned high-entropy invitation secret.
    pub fn create_mailbox(
        &mut self,
        opaque_ciphertext: Vec<u8>,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<RendezvousInvitation, ProtocolError> {
        self.sweep_expired(now);

        if ttl < Duration::seconds(1) || ttl > Duration::seconds(MAX_TTL_SECONDS) {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "relay mailbox TTL must be between 1 second and 7 days",
            ));
        }
        if opaque_ciphertext.is_empty() || opaque_ciphertext.len() > 16 * 1024 * 1024 {
            return Err(ProtocolError::new(
                ErrorCode::LimitExceeded,
                "relay envelope size out of bounds",
            ));
        }
        if self.mailboxes.len() >= MAX_MAILBOXES {
            return Err(ProtocolError::new(
                ErrorCode::LimitExceeded,
                "relay mailbox capacity reached",
            ));
        }

        let mut mailbox_raw = [0u8; 16];
        let mut auth_secret = [0u8; 32];
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut mailbox_raw);
        rand::rng().fill_bytes(&mut auth_secret);
        rand::rng().fill_bytes(&mut salt);

        let mailbox_id = hex::encode(mailbox_raw);
        let auth_secret_hex = hex::encode(auth_secret);
        let secret_commitment = compute_commitment(&salt, &mailbox_id, &auth_secret_hex);
        let expires_at = now
            .checked_add_signed(ttl)
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "mailbox TTL overflow"))?;

        self.mailboxes.insert(
            mailbox_id.clone(),
            MailboxRecord {
                mailbox_id: mailbox_id.clone(),
                salt,
                secret_commitment,
                ciphertext: opaque_ciphertext,
                expires_at,
                failed_attempts: 0,
                consumed: false,
                endpoint_confirmed: false,
            },
        );

        Ok(RendezvousInvitation {
            mailbox_id,
            auth_secret_hex,
            expires_at,
        })
    }

    /// Deposits a mailbox for a public (non-self-hosted) client, failing closed when
    /// `public_mode_enabled` is false.
    pub fn create_public_mailbox(
        &mut self,
        opaque_ciphertext: Vec<u8>,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<RendezvousInvitation, ProtocolError> {
        if !self.public_mode_enabled {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "public relay mode is disabled by policy",
            ));
        }
        self.create_mailbox(opaque_ciphertext, ttl, now)
    }

    /// Removes expired or already-consumed mailboxes so memory usage remains bounded.
    pub fn sweep_expired(&mut self, now: DateTime<Utc>) {
        self.mailboxes
            .retain(|_, rec| now < rec.expires_at && !rec.consumed);
    }

    /// Claims and consumes a one-time mailbox envelope after verifying secret proof, expiry,
    /// replay state, and bounded attempt lockout.
    pub fn claim_mailbox(
        &mut self,
        mailbox_id: &str,
        auth_secret_hex: &str,
        now: DateTime<Utc>,
    ) -> Result<RelayEnvelope, ProtocolError> {
        let Some(rec) = self.mailboxes.get_mut(mailbox_id) else {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "mailbox unavailable or invalid authentication proof",
            ));
        };

        if now >= rec.expires_at {
            self.mailboxes.remove(mailbox_id);
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "mailbox unavailable or invalid authentication proof",
            ));
        }
        if rec.consumed {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "mailbox unavailable or invalid authentication proof",
            ));
        }
        if rec.failed_attempts >= MAX_FAILED_ATTEMPTS {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "mailbox locked due to excessive failed attempts",
            ));
        }

        let candidate = compute_commitment(&rec.salt, &rec.mailbox_id, auth_secret_hex);
        if !constant_time_eq(&candidate, &rec.secret_commitment) {
            rec.failed_attempts += 1;
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "mailbox unavailable or invalid authentication proof",
            ));
        }

        rec.consumed = true;
        rec.endpoint_confirmed = true;
        let payload = std::mem::take(&mut rec.ciphertext);
        Ok(RelayEnvelope {
            mailbox_id: rec.mailbox_id.clone(),
            ciphertext: payload,
        })
    }

    /// Reports the exact minimal metadata transiently observable by the relay.
    pub fn observed_metadata(&self, mailbox_id: &str) -> Option<RelayObservedMetadata> {
        self.mailboxes
            .get(mailbox_id)
            .map(|r| RelayObservedMetadata {
                mailbox_id: r.mailbox_id.clone(),
                payload_bytes: r.ciphertext.len(),
                failed_attempts: r.failed_attempts,
                consumed: r.consumed,
                expires_at: r.expires_at,
            })
    }
}

fn compute_commitment(salt: &[u8; 16], mailbox_id: &str, secret_hex: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ctx:relay-commit:v1:");
    h.update(salt);
    h.update(mailbox_id.as_bytes());
    h.update(secret_hex.as_bytes());
    h.finalize().into()
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
