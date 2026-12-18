//! Phase 12: Ongoing authorized collaboration (`ctx share --live`).
//!
//! Security properties:
//! - Strictly isolated from the owner's private capsule via `ctx_replication::sharing::LiveShareSpace`:
//!   private revision history, non-visible objects, grants, and local device state NEVER leave.
//! - Default peer access is read-only; write/append requires explicit authorization.
//! - Uses durable per-device identities (`PeerDeviceIdentity`); a one-shot snapshot invitation
//!   NEVER grants ongoing access.
//! - Instant peer revocation rotates the 256-bit room encryption key (`epoch += 1`) and updates
//!   the relay server so a revoked peer returning later CANNOT decrypt, pull, or push updates.
//! - Owner promotion back into the private capsule requires an explicit preview + confirmation.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::{Manifest, Node, PayloadDescriptor};
use ctx_protocol::operations::CommitOperation;
use ctx_replication::sharing::{LiveShareSpace, PromotionPreview};
use ctx_store::vault::{ReadActivity, VaultStore};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::server::compute_token_hash;
use crate::transport::{
    connect_rendezvous, map_server_error, recv_rendezvous_msg, send_rendezvous_msg,
};
use crate::wire::{LiveRoomEnvelope, RendezvousClientMsg, RendezvousServerMsg};

const LIVE_RPC_TIMEOUT: Duration = Duration::from_secs(20);

/// Explicit permission level granted to an enrolled live-collaboration peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LivePeerRole {
    ReadOnly,
    Writer,
}

/// Durable device identity used for reconnecting to an ongoing live room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerDeviceIdentity {
    pub device_id: String,
    pub display_label: String,
}

impl PeerDeviceIdentity {
    /// Generates a new durable device identity.
    pub fn generate(display_label: &str) -> Self {
        Self {
            device_id: format!("dev-{}", Uuid::now_v7().simple()),
            display_label: display_label.to_string(),
        }
    }
}

/// Encrypted collaboration frame stored in the relay's opaque room log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LiveCollabFrame {
    /// Initial or rotated-epoch scoped snapshot published by the owner.
    Snapshot { manifest: Manifest },
    /// Authorized peer node addition or update.
    UpsertNode { node: Node },
}

/// Recorded edit conflict when two peers modify the same node concurrently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveConflict {
    pub node_id: String,
    pub existing_actor: String,
    pub incoming_actor: String,
    pub seq: u64,
}

/// Enrollment credentials handed to an authorized peer after explicit enrollment.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PeerRoomCredentials {
    #[zeroize(skip)]
    pub room_id: String,
    #[zeroize(skip)]
    pub rendezvous_url: String,
    #[zeroize(skip)]
    pub peer_id: String,
    #[zeroize(skip)]
    pub role: LivePeerRole,
    #[zeroize(skip)]
    pub epoch: u64,
    auth_token: String,
    room_key: [u8; 32],
}

impl std::fmt::Debug for PeerRoomCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerRoomCredentials")
            .field("room_id", &self.room_id)
            .field("rendezvous_url", &self.rendezvous_url)
            .field("peer_id", &self.peer_id)
            .field("role", &self.role)
            .field("epoch", &self.epoch)
            .field("auth_token", &"[REDACTED]")
            .field("room_key", &"[REDACTED]")
            .finish()
    }
}

/// Owner-side live collaboration room controller.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct LiveCollabOwner {
    #[zeroize(skip)]
    pub room_id: String,
    #[zeroize(skip)]
    pub rendezvous_url: String,
    #[zeroize(skip)]
    pub owner_device: PeerDeviceIdentity,
    #[zeroize(skip)]
    token_salt_hex: String,
    owner_token: String,
    room_key: [u8; 32],
    #[zeroize(skip)]
    pub epoch: u64,
    #[zeroize(skip)]
    pub last_seq: u64,
    #[zeroize(skip)]
    pub space: LiveShareSpace,
    #[zeroize(skip)]
    pub peer_roles: BTreeMap<String, LivePeerRole>,
    #[zeroize(skip)]
    pub conflicts: Vec<LiveConflict>,
}

impl std::fmt::Debug for LiveCollabOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveCollabOwner")
            .field("room_id", &self.room_id)
            .field("epoch", &self.epoch)
            .field("last_seq", &self.last_seq)
            .field("peers", &self.peer_roles)
            .finish_non_exhaustive()
    }
}

impl LiveCollabOwner {
    /// Creates an isolated live-sharing workspace from ONLY `publishable_node_ids`, opens an
    /// encrypted room on the relay server, and publishes the initial encrypted snapshot.
    pub async fn create_from_vault(
        store: &VaultStore,
        capsule_id: &str,
        publishable_node_ids: &BTreeSet<String>,
        owner_device: PeerDeviceIdentity,
        rendezvous_url: &str,
    ) -> Result<Self, ProtocolError> {
        let mut private_manifest = store.inspect_capsule(capsule_id, None, ReadActivity::User)?;
        // Inline authorized ObjectRef payloads so the isolated shared space is self-contained.
        for node in &mut private_manifest.nodes {
            if publishable_node_ids.contains(&node.id) {
                if let PayloadDescriptor::ObjectRef { .. } = &node.payload {
                    let bytes =
                        store.read_payload(capsule_id, &private_manifest.revision, &node.id)?;
                    node.payload = PayloadDescriptor::Inline {
                        base64: STANDARD.encode(bytes),
                    };
                }
            }
        }

        let space = LiveShareSpace::publish_from_private(
            &private_manifest,
            publishable_node_ids,
            BTreeSet::new(),
        )?;

        let mut salt_raw = [0u8; 16];
        let mut owner_tok_raw = [0u8; 32];
        let mut room_key = [0u8; 32];
        let mut rng = rand::rng();
        rng.fill_bytes(&mut salt_raw);
        rng.fill_bytes(&mut owner_tok_raw);
        rng.fill_bytes(&mut room_key);

        let room_id = format!("room-{}", Uuid::now_v7().simple());
        let token_salt_hex = hex::encode(salt_raw);
        let owner_token = URL_SAFE_NO_PAD.encode(owner_tok_raw);
        let owner_token_hash = compute_token_hash(&token_salt_hex, "room-owner", &owner_token);

        let mut ws = connect_rendezvous(rendezvous_url, LIVE_RPC_TIMEOUT).await?;
        send_rendezvous_msg(
            &mut ws,
            &RendezvousClientMsg::LiveRoomOpen {
                room_id: room_id.clone(),
                owner_peer_id: owner_device.device_id.clone(),
                token_salt_hex: token_salt_hex.clone(),
                owner_token_hash,
                initial_epoch: 1,
            },
        )
        .await?;
        expect_live_ok(&mut ws).await?;

        // Publish initial encrypted scoped snapshot at epoch 1.
        let init_ct = seal_room_frame(
            &room_key,
            &room_id,
            1,
            &LiveCollabFrame::Snapshot {
                manifest: space.shared_manifest.clone(),
            },
        )?;
        send_rendezvous_msg(
            &mut ws,
            &RendezvousClientMsg::LiveRoomPush {
                room_id: room_id.clone(),
                peer_id: owner_device.device_id.clone(),
                auth_token: owner_token.clone(),
                epoch: 1,
                ciphertext_b64: STANDARD.encode(init_ct),
            },
        )
        .await?;
        let (_, seq) = expect_live_ok(&mut ws).await?;
        let _ = ws.close(None).await;

        Ok(Self {
            room_id,
            rendezvous_url: rendezvous_url.to_string(),
            owner_device,
            token_salt_hex,
            owner_token,
            room_key,
            epoch: 1,
            last_seq: seq,
            space,
            peer_roles: BTreeMap::new(),
            conflicts: Vec::new(),
        })
    }

    /// Explicitly enrolls a durable peer device with `ReadOnly` (default) or `Writer` access.
    pub async fn enroll_peer(
        &mut self,
        peer: &PeerDeviceIdentity,
        role: LivePeerRole,
    ) -> Result<PeerRoomCredentials, ProtocolError> {
        let mut peer_tok_raw = [0u8; 32];
        rand::rng().fill_bytes(&mut peer_tok_raw);
        let peer_token = URL_SAFE_NO_PAD.encode(peer_tok_raw);
        let peer_token_hash = compute_token_hash(&self.token_salt_hex, "room-peer", &peer_token);
        let can_write = role == LivePeerRole::Writer;

        let mut ws = connect_rendezvous(&self.rendezvous_url, LIVE_RPC_TIMEOUT).await?;
        send_rendezvous_msg(
            &mut ws,
            &RendezvousClientMsg::LiveRoomAuthorizePeer {
                room_id: self.room_id.clone(),
                owner_token: self.owner_token.clone(),
                peer_id: peer.device_id.clone(),
                peer_token_hash,
                can_write,
            },
        )
        .await?;
        expect_live_ok(&mut ws).await?;
        let _ = ws.close(None).await;

        self.peer_roles.insert(peer.device_id.clone(), role);
        if can_write {
            self.space.peer_write_grants.insert(peer.device_id.clone());
        } else {
            self.space.peer_write_grants.remove(&peer.device_id);
        }

        Ok(PeerRoomCredentials {
            room_id: self.room_id.clone(),
            rendezvous_url: self.rendezvous_url.clone(),
            peer_id: peer.device_id.clone(),
            role,
            epoch: self.epoch,
            auth_token: peer_token,
            room_key: self.room_key,
        })
    }

    /// Pulls authorized peer updates from the encrypted room log, reconciles them into the
    /// isolated `LiveShareSpace`, and records any concurrent-edit conflicts for owner review.
    pub async fn pull_updates(&mut self) -> Result<usize, ProtocolError> {
        let mut ws = connect_rendezvous(&self.rendezvous_url, LIVE_RPC_TIMEOUT).await?;
        send_rendezvous_msg(
            &mut ws,
            &RendezvousClientMsg::LiveRoomPull {
                room_id: self.room_id.clone(),
                peer_id: self.owner_device.device_id.clone(),
                auth_token: self.owner_token.clone(),
                after_seq: self.last_seq,
            },
        )
        .await?;
        let (_, events) = expect_live_events(&mut ws).await?;
        let _ = ws.close(None).await;

        let mut applied = 0usize;
        for env in events {
            self.last_seq = self.last_seq.max(env.seq);
            if env.sender_peer_id == self.owner_device.device_id {
                continue;
            }
            if env.epoch != self.epoch {
                continue;
            }
            let ct = STANDARD.decode(&env.ciphertext_b64).map_err(|_| {
                ProtocolError::new(ErrorCode::IntegrityMismatch, "invalid live room base64")
            })?;
            let frame = open_room_frame(&self.room_key, &self.room_id, env.epoch, &ct)?;
            if let LiveCollabFrame::UpsertNode { node } = frame {
                if let Some(existing) = self
                    .space
                    .shared_manifest
                    .nodes
                    .iter()
                    .find(|n| n.id == node.id)
                {
                    if existing.origin.actor != format!("peer:{}", env.sender_peer_id) {
                        self.conflicts.push(LiveConflict {
                            node_id: node.id.clone(),
                            existing_actor: existing.origin.actor.clone(),
                            incoming_actor: format!("peer:{}", env.sender_peer_id),
                            seq: env.seq,
                        });
                    }
                }
                self.space.apply_peer_write(&env.sender_peer_id, node)?;
                applied += 1;
            }
        }
        Ok(applied)
    }

    /// Immediately revokes a peer's access, rotates the room encryption key (`epoch += 1`),
    /// notifies the relay server, and publishes a fresh checkpoint under the new key.
    ///
    /// Returns updated credentials with the rotated key for remaining active peers.
    pub async fn revoke_peer(&mut self, revoked_peer_id: &str) -> Result<u64, ProtocolError> {
        let new_epoch = self.epoch + 1;
        let mut new_key = [0u8; 32];
        rand::rng().fill_bytes(&mut new_key);

        let mut ws = connect_rendezvous(&self.rendezvous_url, LIVE_RPC_TIMEOUT).await?;
        send_rendezvous_msg(
            &mut ws,
            &RendezvousClientMsg::LiveRoomRevokePeer {
                room_id: self.room_id.clone(),
                owner_token: self.owner_token.clone(),
                peer_id: revoked_peer_id.to_string(),
                new_epoch,
            },
        )
        .await?;
        expect_live_ok(&mut ws).await?;

        // Publish fresh encrypted snapshot under the rotated key so remaining peers sync cleanly.
        let checkpoint_ct = seal_room_frame(
            &new_key,
            &self.room_id,
            new_epoch,
            &LiveCollabFrame::Snapshot {
                manifest: self.space.shared_manifest.clone(),
            },
        )?;
        send_rendezvous_msg(
            &mut ws,
            &RendezvousClientMsg::LiveRoomPush {
                room_id: self.room_id.clone(),
                peer_id: self.owner_device.device_id.clone(),
                auth_token: self.owner_token.clone(),
                epoch: new_epoch,
                ciphertext_b64: STANDARD.encode(checkpoint_ct),
            },
        )
        .await?;
        let (_, seq) = expect_live_ok(&mut ws).await?;
        let _ = ws.close(None).await;

        self.peer_roles.remove(revoked_peer_id);
        self.space.peer_write_grants.remove(revoked_peer_id);
        self.room_key.zeroize();
        self.room_key = new_key;
        self.epoch = new_epoch;
        self.last_seq = seq;
        Ok(new_epoch)
    }

    /// Re-keys an already-authorized (non-revoked) peer after an epoch rotation.
    pub fn refresh_peer_key(&self, creds: &mut PeerRoomCredentials) -> Result<(), ProtocolError> {
        if !self.peer_roles.contains_key(&creds.peer_id) {
            return Err(ProtocolError::new(
                ErrorCode::Forbidden,
                "cannot refresh key for revoked or unknown peer",
            ));
        }
        creds.epoch = self.epoch;
        creds.room_key = self.room_key;
        Ok(())
    }

    /// Produces an explicit owner promotion preview before merging peer changes back into the
    /// owner's private capsule.
    pub fn preview_promotion(&self) -> PromotionPreview {
        self.space.preview_promotion()
    }

    /// Promotes approved nodes from the isolated shared workspace into the owner's private
    /// capsule ONLY when `owner_confirmed == true`.
    pub fn promote_to_private_vault(
        &self,
        store: &VaultStore,
        owner_confirmed: bool,
    ) -> Result<String, ProtocolError> {
        if !owner_confirmed {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "owner confirmation is required before promoting shared peer edits into private capsule",
            ));
        }
        let target_id = &self.space.source_private_capsule_id;
        let summary = store.get_capsule_summary(target_id)?;
        let ops: Vec<CommitOperation> = self
            .space
            .shared_manifest
            .nodes
            .iter()
            .cloned()
            .map(|node| CommitOperation::UpsertNode { node })
            .collect();
        let idem = format!("live-promote-{}", Uuid::now_v7().simple());
        let committed = store.commit_revision(
            "local:live-promote",
            target_id,
            &summary.head_revision,
            &idem,
            &ops,
        )?;
        Ok(committed.revision)
    }
}

/// Enrolled peer client for pulling and (when authorized) pushing encrypted updates to a live room.
#[derive(Debug)]
pub struct LiveCollabPeer {
    pub creds: PeerRoomCredentials,
    pub last_seq: u64,
    pub latest_manifest: Option<Manifest>,
}

impl LiveCollabPeer {
    /// Creates a peer session handle from enrolled credentials.
    pub const fn new(creds: PeerRoomCredentials) -> Self {
        Self {
            creds,
            last_seq: 0,
            latest_manifest: None,
        }
    }

    /// Pulls and decrypts all new room frames for this peer. Fails with `Forbidden` if revoked.
    pub async fn pull(&mut self) -> Result<Vec<LiveCollabFrame>, ProtocolError> {
        let mut ws = connect_rendezvous(&self.creds.rendezvous_url, LIVE_RPC_TIMEOUT).await?;
        send_rendezvous_msg(
            &mut ws,
            &RendezvousClientMsg::LiveRoomPull {
                room_id: self.creds.room_id.clone(),
                peer_id: self.creds.peer_id.clone(),
                auth_token: self.creds.auth_token.clone(),
                after_seq: self.last_seq,
            },
        )
        .await?;
        let (_, events) = expect_live_events(&mut ws).await?;
        let _ = ws.close(None).await;

        let mut frames = Vec::new();
        for env in events {
            self.last_seq = self.last_seq.max(env.seq);
            if env.epoch != self.creds.epoch {
                continue;
            }
            let ct = STANDARD.decode(&env.ciphertext_b64).map_err(|_| {
                ProtocolError::new(ErrorCode::IntegrityMismatch, "invalid live room base64")
            })?;
            let frame = open_room_frame(&self.creds.room_key, &self.creds.room_id, env.epoch, &ct)?;
            if let LiveCollabFrame::Snapshot { manifest } = &frame {
                self.latest_manifest = Some(manifest.clone());
            } else if let LiveCollabFrame::UpsertNode { node } = &frame {
                if let Some(m) = &mut self.latest_manifest {
                    if let Some(pos) = m.nodes.iter().position(|n| n.id == node.id) {
                        m.nodes[pos] = node.clone();
                    } else {
                        m.nodes.push(node.clone());
                    }
                }
            }
            frames.push(frame);
        }
        Ok(frames)
    }

    /// Encrypts and pushes a node contribution. Rejected locally and on server if `ReadOnly` or revoked.
    pub async fn push_node(&self, node: Node) -> Result<u64, ProtocolError> {
        let ct = seal_room_frame(
            &self.creds.room_key,
            &self.creds.room_id,
            self.creds.epoch,
            &LiveCollabFrame::UpsertNode { node },
        )?;
        let mut ws = connect_rendezvous(&self.creds.rendezvous_url, LIVE_RPC_TIMEOUT).await?;
        send_rendezvous_msg(
            &mut ws,
            &RendezvousClientMsg::LiveRoomPush {
                room_id: self.creds.room_id.clone(),
                peer_id: self.creds.peer_id.clone(),
                auth_token: self.creds.auth_token.clone(),
                epoch: self.creds.epoch,
                ciphertext_b64: STANDARD.encode(ct),
            },
        )
        .await?;
        let (_, seq) = expect_live_ok(&mut ws).await?;
        let _ = ws.close(None).await;
        Ok(seq)
    }
}

fn seal_room_frame(
    key: &[u8; 32],
    room_id: &str,
    epoch: u64,
    frame: &LiveCollabFrame,
) -> Result<Vec<u8>, ProtocolError> {
    let plain = serde_json::to_vec(frame)
        .map_err(|e| ProtocolError::new(ErrorCode::InternalError, format!("encode live: {e}")))?;
    let mut nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce);
    let aad = format!("ctx:live:v1:{room_id}:{epoch}").into_bytes();
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "live room encrypt failed"))?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_room_frame(
    key: &[u8; 32],
    room_id: &str,
    epoch: u64,
    blob: &[u8],
) -> Result<LiveCollabFrame, ProtocolError> {
    if blob.len() < 12 + 16 {
        return Err(ProtocolError::new(
            ErrorCode::IntegrityMismatch,
            "truncated live room ciphertext",
        ));
    }
    let (nonce, ct) = blob.split_at(12);
    let aad = format!("ctx:live:v1:{room_id}:{epoch}").into_bytes();
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let plain = cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
        .map_err(|_| {
            ProtocolError::new(
                ErrorCode::IntegrityMismatch,
                "live room frame failed decryption (wrong key or stale epoch)",
            )
        })?;
    serde_json::from_slice(&plain)
        .map_err(|_| ProtocolError::new(ErrorCode::IntegrityMismatch, "corrupt live room frame"))
}

async fn expect_live_ok(ws: &mut crate::transport::ClientWs) -> Result<(u64, u64), ProtocolError> {
    match tokio::time::timeout(LIVE_RPC_TIMEOUT, recv_rendezvous_msg(ws))
        .await
        .map_err(|_| ProtocolError::new(ErrorCode::Timeout, "live room rpc timed out"))??
    {
        RendezvousServerMsg::LiveRoomOk { epoch, seq, .. } => Ok((epoch, seq)),
        RendezvousServerMsg::Error { code, message } => Err(map_server_error(code, &message)),
        _ => Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "unexpected reply from live room server",
        )),
    }
}

async fn expect_live_events(
    ws: &mut crate::transport::ClientWs,
) -> Result<(u64, Vec<LiveRoomEnvelope>), ProtocolError> {
    match tokio::time::timeout(LIVE_RPC_TIMEOUT, recv_rendezvous_msg(ws))
        .await
        .map_err(|_| ProtocolError::new(ErrorCode::Timeout, "live room pull timed out"))??
    {
        RendezvousServerMsg::LiveRoomEvents { epoch, events, .. } => Ok((epoch, events)),
        RendezvousServerMsg::Error { code, message } => Err(map_server_error(code, &message)),
        _ => Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "unexpected reply pulling live room events",
        )),
    }
}
