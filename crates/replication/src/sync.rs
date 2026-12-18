//! Paired-device enrollment, short authentication string (SAS) pairing,
//! authenticated LAN sync exchange, and revocation (RFC-CTX-001 Phase 12).

use std::collections::{BTreeMap, BTreeSet};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use chrono::Utc;
use ctx_protocol::error::{ErrorCode, ProtocolError};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::branch::{ReplicaOp, ReplicaState};

/// Enrolled peer device record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrolledDevice {
    pub device_id: String,
    pub display_name: String,
    pub shared_secret_hex: String,
    pub allowed_capsules: BTreeSet<String>,
    pub revoked: bool,
    pub key_generation: u32,
    pub paired_at: String,
}

/// Computes a human-verifiable 6-digit Short Authentication String (SAS) from a pairing transcript.
pub fn compute_pairing_sas(device_a: &str, device_b: &str, shared_secret: &[u8; 32]) -> String {
    let (first, second) = if device_a <= device_b {
        (device_a, device_b)
    } else {
        (device_b, device_a)
    };
    let mut h = Sha256::new();
    h.update(b"ctx:pairing-sas:v1:");
    h.update((first.len() as u64).to_be_bytes());
    h.update(first.as_bytes());
    h.update((second.len() as u64).to_be_bytes());
    h.update(second.as_bytes());
    h.update(shared_secret);
    let digest = h.finalize();
    let val = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{val:06}")
}

/// Derives an AEAD LAN session key for two paired devices.
fn derive_sync_key(shared_secret: &[u8], generation: u32) -> [u8; 32] {
    let salt = format!("ctx-lan-sync-gen-{generation}");
    let hk = Hkdf::<Sha256>::new(Some(salt.as_bytes()), shared_secret);
    let mut out = [0u8; 32];
    hk.expand(b"ctx:lan-sync-aead:v1", &mut out)
        .expect("32-byte HKDF");
    out
}

/// Device pairing & revocation registry.
#[derive(Debug, Default)]
pub struct DeviceRegistry {
    devices: BTreeMap<String, EnrolledDevice>,
}

impl DeviceRegistry {
    pub fn enroll_paired_device(
        &mut self,
        device_id: impl Into<String>,
        display_name: impl Into<String>,
        shared_secret: [u8; 32],
        allowed_capsules: BTreeSet<String>,
    ) -> EnrolledDevice {
        let dev = EnrolledDevice {
            device_id: device_id.into(),
            display_name: display_name.into(),
            shared_secret_hex: hex::encode(shared_secret),
            allowed_capsules,
            revoked: false,
            key_generation: 1,
            paired_at: Utc::now().to_rfc3339(),
        };
        self.devices.insert(dev.device_id.clone(), dev.clone());
        dev
    }

    pub fn revoke_device(&mut self, device_id: &str) -> bool {
        if let Some(d) = self.devices.get_mut(device_id) {
            d.revoked = true;
            return true;
        }
        false
    }

    pub fn rotate_device_key(
        &mut self,
        device_id: &str,
        new_secret: [u8; 32],
    ) -> Result<u32, ProtocolError> {
        let dev = self
            .devices
            .get_mut(device_id)
            .ok_or_else(|| ProtocolError::new(ErrorCode::NotFound, "device not enrolled"))?;
        if dev.revoked {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "revoked device must re-enroll",
            ));
        }
        dev.shared_secret_hex = hex::encode(new_secret);
        dev.key_generation += 1;
        Ok(dev.key_generation)
    }

    pub fn get_active(&self, device_id: &str) -> Result<&EnrolledDevice, ProtocolError> {
        let dev = self
            .devices
            .get(device_id)
            .ok_or_else(|| ProtocolError::new(ErrorCode::Unauthorized, "unknown peer device"))?;
        if dev.revoked {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "peer device has been revoked",
            ));
        }
        Ok(dev)
    }
}

/// Encrypted LAN sync wire packet containing missing replica operations and tombstones.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedSyncPacket {
    pub protocol_version: String,
    pub sender_device_id: String,
    pub capsule_id: String,
    pub key_generation: u32,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncPayload {
    ops: Vec<ReplicaOp>,
    #[serde(default)]
    deleted_nodes: BTreeMap<String, u64>,
    #[serde(default)]
    compacted_before_lamport: u64,
}

fn sync_aad(sender_device_id: &str, capsule_id: &str, key_generation: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"ctx:sync:v1");
    for part in [sender_device_id.as_bytes(), capsule_id.as_bytes()] {
        out.extend_from_slice(&(part.len() as u64).to_be_bytes());
        out.extend_from_slice(part);
    }
    out.extend_from_slice(&key_generation.to_be_bytes());
    out
}

/// Builds an authenticated, AEAD-encrypted sync delta packet for a paired peer.
pub fn build_sync_packet(
    registry: &DeviceRegistry,
    target_peer_id: &str,
    local_device_id: &str,
    local_state: &ReplicaState,
    peer_known_op_ids: &BTreeSet<String>,
) -> Result<EncryptedSyncPacket, ProtocolError> {
    let peer = registry.get_active(target_peer_id)?;
    if !peer.allowed_capsules.contains(&local_state.capsule_id) {
        return Err(ProtocolError::new(
            ErrorCode::Forbidden,
            "capsule not authorized for this peer device",
        ));
    }

    let missing_ops: Vec<ReplicaOp> = local_state
        .applied_ops
        .values()
        .filter(|op| !peer_known_op_ids.contains(&op.op_id))
        .cloned()
        .collect();

    let payload = SyncPayload {
        ops: missing_ops,
        deleted_nodes: local_state.deleted_nodes.clone(),
        compacted_before_lamport: local_state.compacted_before_lamport,
    };
    let plain = serde_json::to_vec(&payload)
        .map_err(|e| ProtocolError::new(ErrorCode::InternalError, format!("sync encode: {e}")))?;
    let secret = hex::decode(&peer.shared_secret_hex)
        .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "corrupt peer secret"))?;
    let key = derive_sync_key(&secret, peer.key_generation);

    let mut nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce);
    let aad = sync_aad(
        local_device_id,
        &local_state.capsule_id,
        peer.key_generation,
    );
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "sync encrypt failed"))?;

    Ok(EncryptedSyncPacket {
        protocol_version: ctx_protocol::PROTOCOL_VERSION.to_string(),
        sender_device_id: local_device_id.to_string(),
        capsule_id: local_state.capsule_id.clone(),
        key_generation: peer.key_generation,
        nonce,
        ciphertext,
    })
}

/// Verifies, decrypts, and applies an incoming LAN sync packet from an enrolled peer.
/// Rejects revoked peers, stale key generations, tampered packets, and unauthorized capsules.
pub fn receive_sync_packet(
    registry: &DeviceRegistry,
    local_state: &mut ReplicaState,
    packet: &EncryptedSyncPacket,
) -> Result<usize, ProtocolError> {
    if packet.protocol_version != ctx_protocol::PROTOCOL_VERSION {
        return Err(ProtocolError::new(
            ErrorCode::UnsupportedVersion,
            "sync packet protocol version mismatch",
        ));
    }
    let sender = registry.get_active(&packet.sender_device_id)?;
    if !sender.allowed_capsules.contains(&packet.capsule_id)
        || packet.capsule_id != local_state.capsule_id
    {
        return Err(ProtocolError::new(
            ErrorCode::Forbidden,
            "peer not authorized to sync this capsule",
        ));
    }
    if packet.key_generation != sender.key_generation {
        return Err(ProtocolError::new(
            ErrorCode::Unauthorized,
            "sync packet key generation does not match active device key",
        ));
    }

    let secret = hex::decode(&sender.shared_secret_hex)
        .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "corrupt peer secret"))?;
    let key = derive_sync_key(&secret, sender.key_generation);
    let aad = sync_aad(
        &packet.sender_device_id,
        &packet.capsule_id,
        sender.key_generation,
    );
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&packet.nonce),
            Payload {
                msg: &packet.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            ProtocolError::new(
                ErrorCode::IntegrityMismatch,
                "sync packet authentication failed",
            )
        })?;

    let payload: SyncPayload = serde_json::from_slice(&plain).map_err(|e| {
        ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!("invalid sync payload: {e}"),
        )
    })?;

    // Stage all incoming ops and tombstones atomically so partial failures never corrupt local_state.
    let mut staged = local_state.clone();
    let sender_is_author = staged.authorized_authors.contains(&packet.sender_device_id);
    if (!payload.deleted_nodes.is_empty() || payload.compacted_before_lamport > 0)
        && !sender_is_author
    {
        return Err(ProtocolError::new(
            ErrorCode::Forbidden,
            "read-only peer cannot inject deletion tombstones or advance compaction horizon",
        ));
    }

    let mut applied = 0usize;
    for op in payload.ops {
        if staged.apply_with_peer_horizon(op, payload.compacted_before_lamport)? {
            applied += 1;
        }
    }
    if sender_is_author {
        for (node_id, del_lamport) in payload.deleted_nodes {
            let entry = staged.deleted_nodes.entry(node_id).or_insert(0);
            *entry = (*entry).max(del_lamport);
        }
        staged.compacted_before_lamport = staged
            .compacted_before_lamport
            .max(payload.compacted_before_lamport);
    }

    *local_state = staged;
    Ok(applied)
}
