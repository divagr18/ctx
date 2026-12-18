//! Bounded 4,096-slot WebSocket rendezvous, encrypted transit relay, bounded asynchronous
//! pickup ciphertext store (Phase 10), and epoch-enforced encrypted live rooms (Phase 12).
//!
//! Security and operational invariants:
//! - Allocates exclusive public slots strictly in `1..=max_slots` (hard upper bound `4096`).
//!   Never wraps modulo 4096; returns `CapacityExhausted` when full.
//! - Retires a slot immediately upon pairing so a 3rd participant cannot join or observe it.
//! - Expires abandoned waiting slots, expired pickup links, and orphan incomplete uploads
//!   independently via monotonic timers.
//! - Zero plaintext visibility across every mode: never logs or inspects secret words,
//!   decryption keys, aliases, filenames, titles, or payload bytes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;

use crate::codes::MAX_PUBLIC_SLOT;
use crate::wire::{
    LiveRoomEnvelope, RendezvousClientMsg, RendezvousServerMsg, ServerErrorCode,
    DEFAULT_PICKUP_TTL_SECS, DEFAULT_WAIT_TTL_SECS, MAX_FRAME_BYTES, MAX_PICKUP_TTL_SECS,
    MAX_WAIT_TTL_SECS,
};

const MAX_PICKUP_CHUNKS: u32 = 1024;
const MAX_PICKUP_DOWNLOADS: u32 = 100;
const ORPHAN_UPLOAD_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const MAX_LIVE_ROOM_EVENTS: usize = 2048;

/// Server configuration for local, staging, and production rendezvous/transit deployments.
#[derive(Debug, Clone)]
pub struct ShareServerConfig {
    /// Allow only ctx four-word rendezvous and transient forwarding. Disable all storage RPCs.
    pub transfers_only: bool,
    /// Maximum concurrent waiting public slots (`1..=4096`, hard-clamped at 4096).
    pub max_slots: u16,
    /// Maximum active simultaneous connections allowed from a single source IP.
    pub max_connections_per_ip: usize,
    /// Maximum relayed encrypted bytes per paired session (default: 24 MiB).
    pub max_session_relay_bytes: u64,
    /// Hard upper bound on a single session's total lifetime after pairing.
    pub max_paired_lifetime: Duration,
    /// Total memory/storage cost cap for stored asynchronous pickup ciphertexts (default: 128 MiB).
    pub max_pickup_storage_bytes: u64,
    /// Maximum single asynchronous pickup ciphertext size (default: 24 MiB).
    pub max_single_pickup_bytes: u64,
    /// Sweep interval for cleaning expired waiting slots and pickup links.
    pub sweep_interval: Duration,
    /// Optional operational log sink (strictly non-secret metadata only; useful for canary audits).
    pub log_sink: Option<Arc<Mutex<Vec<String>>>>,
}

impl Default for ShareServerConfig {
    fn default() -> Self {
        Self {
            transfers_only: false,
            max_slots: MAX_PUBLIC_SLOT,
            max_connections_per_ip: 64,
            max_session_relay_bytes: 24 * 1024 * 1024,
            max_paired_lifetime: Duration::from_secs(15 * 60),
            max_pickup_storage_bytes: 128 * 1024 * 1024,
            max_single_pickup_bytes: 24 * 1024 * 1024,
            sweep_interval: Duration::from_secs(2),
            log_sink: None,
        }
    }
}

/// Snapshot of non-secret operational metrics exposed by [`ShareServerHandle`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShareServerStats {
    pub allocations: u64,
    pub paired_sessions: u64,
    pub capacity_rejections: u64,
    pub relayed_frames: u64,
    pub relayed_bytes: u64,
    pub waiting_slots: usize,
    pub active_pickups: usize,
    pub pickup_storage_bytes: u64,
    pub active_live_rooms: usize,
}

/// Sanitized server storage snapshot for privacy audits (proves zero plaintext or keys stored).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickupStorageAuditEntry {
    pub pickup_id: String,
    pub committed: bool,
    pub chunk_count: usize,
    pub total_ciphertext_bytes: u64,
    pub remaining_downloads: u32,
}

struct WaitingSlot {
    app_id: String,
    expires_at: Instant,
    pair_tx: oneshot::Sender<mpsc::Sender<RendezvousServerMsg>>,
    sender_outbound: mpsc::Sender<RendezvousServerMsg>,
}

struct PickupRecord {
    token_salt_hex: String,
    download_token_hash: String,
    revoke_token_hash: String,
    header_ciphertext_b64: String,
    expected_total_bytes: u64,
    expected_chunk_count: u32,
    stored_bytes: u64,
    chunks: BTreeMap<u32, String>,
    committed: bool,
    remaining_downloads: u32,
    created_at: Instant,
    expires_at: Instant,
}

struct LiveRoomPeer {
    token_hash: String,
    can_write: bool,
}

struct LiveRoomRecord {
    owner_peer_id: String,
    token_salt_hex: String,
    owner_token_hash: String,
    epoch: u64,
    next_seq: u64,
    peers: HashMap<String, LiveRoomPeer>,
    revoked_peers: HashSet<String>,
    events: Vec<LiveRoomEnvelope>,
}

struct ServerState {
    config: ShareServerConfig,
    slots: Mutex<BTreeMap<u16, WaitingSlot>>,
    pickups: Mutex<HashMap<String, PickupRecord>>,
    live_rooms: Mutex<HashMap<String, LiveRoomRecord>>,
    ip_counts: Mutex<HashMap<IpAddr, usize>>,
    accepting_new: AtomicBool,
    allocations: AtomicU64,
    paired_sessions: AtomicU64,
    capacity_rejections: AtomicU64,
    relayed_frames: AtomicU64,
    relayed_bytes: AtomicU64,
}

impl ServerState {
    fn log_event(&self, line: String) {
        if let Some(sink) = &self.config.log_sink {
            if let Ok(mut guard) = sink.lock() {
                guard.push(line);
            }
        }
    }

    fn sweep_expired(&self) {
        let now = Instant::now();
        let mut expired_senders = Vec::new();
        if let Ok(mut slots) = self.slots.lock() {
            let expired_keys: Vec<u16> = slots
                .iter()
                .filter_map(|(&slot, entry)| (now >= entry.expires_at).then_some(slot))
                .collect();
            for slot in expired_keys {
                if let Some(entry) = slots.remove(&slot) {
                    expired_senders.push((slot, entry.sender_outbound));
                }
            }
        }
        for (slot, tx) in expired_senders {
            self.log_event(format!("event=slot_expired slot={slot}"));
            let _ = tx.try_send(RendezvousServerMsg::Error {
                code: ServerErrorCode::Expired,
                message: "share invitation expired".to_string(),
            });
        }

        if let Ok(mut pickups) = self.pickups.lock() {
            let mut expired_ids = Vec::new();
            for (id, rec) in pickups.iter() {
                let expired = now >= rec.expires_at;
                let orphan =
                    !rec.committed && now.duration_since(rec.created_at) >= ORPHAN_UPLOAD_TIMEOUT;
                if expired || orphan || (rec.committed && rec.remaining_downloads == 0) {
                    expired_ids.push(id.clone());
                }
            }
            for id in expired_ids {
                pickups.remove(&id);
                self.log_event(format!("event=pickup_purged id={id}"));
            }
        }
    }

    fn allocate_slot(
        &self,
        app_id: String,
        ttl_secs: u64,
        sender_outbound: mpsc::Sender<RendezvousServerMsg>,
    ) -> Result<
        (
            u16,
            u64,
            oneshot::Receiver<mpsc::Sender<RendezvousServerMsg>>,
        ),
        ServerErrorCode,
    > {
        if self.config.transfers_only && app_id != crate::wire::SHARE_APP_ID {
            return Err(ServerErrorCode::AppMismatch);
        }
        if !self.accepting_new.load(Ordering::Relaxed) {
            return Err(ServerErrorCode::CapacityExhausted);
        }
        self.sweep_expired();

        let clamped_ttl = ttl_secs.clamp(5, MAX_WAIT_TTL_SECS);
        let max_slot = self.config.max_slots.clamp(1, MAX_PUBLIC_SLOT);
        let mut slots = self
            .slots
            .lock()
            .map_err(|_| ServerErrorCode::InternalError)?;

        if slots.len() >= usize::from(max_slot) {
            self.capacity_rejections.fetch_add(1, Ordering::Relaxed);
            self.log_event("event=capacity_exhausted".to_string());
            return Err(ServerErrorCode::CapacityExhausted);
        }

        let start = rand::rng().random_range(1..=max_slot);
        let mut chosen = None;
        for offset in 0..max_slot {
            let candidate = ((u32::from(start - 1) + u32::from(offset)) % u32::from(max_slot)) + 1;
            let candidate = u16::try_from(candidate).expect("bounded within max_slot");
            if !slots.contains_key(&candidate) {
                chosen = Some(candidate);
                break;
            }
        }
        let Some(slot) = chosen else {
            self.capacity_rejections.fetch_add(1, Ordering::Relaxed);
            return Err(ServerErrorCode::CapacityExhausted);
        };

        let (pair_tx, pair_rx) = oneshot::channel();
        slots.insert(
            slot,
            WaitingSlot {
                app_id,
                expires_at: Instant::now() + Duration::from_secs(clamped_ttl),
                pair_tx,
                sender_outbound,
            },
        );
        self.allocations.fetch_add(1, Ordering::Relaxed);
        self.log_event(format!(
            "event=slot_allocated slot={slot} ttl={clamped_ttl}"
        ));
        Ok((slot, clamped_ttl, pair_rx))
    }

    fn release_waiting_slot(&self, slot: u16) {
        if let Ok(mut slots) = self.slots.lock() {
            if slots.remove(&slot).is_some() {
                self.log_event(format!("event=slot_released slot={slot}"));
            }
        }
    }

    fn join_slot(
        &self,
        app_id: &str,
        slot: u16,
        receiver_outbound: mpsc::Sender<RendezvousServerMsg>,
    ) -> Result<mpsc::Sender<RendezvousServerMsg>, ServerErrorCode> {
        self.sweep_expired();
        let mut slots = self
            .slots
            .lock()
            .map_err(|_| ServerErrorCode::InternalError)?;

        let Some(entry) = slots.get(&slot) else {
            return Err(ServerErrorCode::SlotNotFound);
        };
        if entry.app_id != app_id {
            return Err(ServerErrorCode::AppMismatch);
        }
        let entry = slots.remove(&slot).expect("present");
        drop(slots);

        let sender_tx = entry.sender_outbound.clone();
        if entry.pair_tx.send(receiver_outbound).is_err() {
            return Err(ServerErrorCode::SlotNotFound);
        }
        self.paired_sessions.fetch_add(1, Ordering::Relaxed);
        self.log_event(format!("event=slot_paired slot={slot}"));
        Ok(sender_tx)
    }

    fn handle_pickup_and_live(&self, msg: RendezvousClientMsg) -> Vec<RendezvousServerMsg> {
        self.sweep_expired();
        match msg {
            RendezvousClientMsg::PickupPutInit {
                pickup_id,
                token_salt_hex,
                download_token_hash,
                revoke_token_hash,
                ttl_secs,
                max_downloads,
                total_ciphertext_bytes,
                chunk_count,
                header_ciphertext_b64,
            } => {
                if !self.accepting_new.load(Ordering::Relaxed) {
                    return vec![err_msg(ServerErrorCode::CapacityExhausted)];
                }
                if !is_safe_id(&pickup_id)
                    || chunk_count == 0
                    || chunk_count > MAX_PICKUP_CHUNKS
                    || total_ciphertext_bytes == 0
                    || total_ciphertext_bytes > self.config.max_single_pickup_bytes
                    || header_ciphertext_b64.len() > 8192
                {
                    return vec![err_msg(ServerErrorCode::InvalidMessage)];
                }
                let ttl = if ttl_secs == 0 {
                    DEFAULT_PICKUP_TTL_SECS
                } else {
                    ttl_secs.clamp(1, MAX_PICKUP_TTL_SECS)
                };
                let max_dl = max_downloads.clamp(1, MAX_PICKUP_DOWNLOADS);
                let Ok(mut pickups) = self.pickups.lock() else {
                    return vec![err_msg(ServerErrorCode::InternalError)];
                };
                if pickups.contains_key(&pickup_id) {
                    return vec![err_msg(ServerErrorCode::SlotAlreadyPaired)];
                }
                let current_used: u64 = pickups.values().map(|r| r.expected_total_bytes).sum();
                if current_used.saturating_add(total_ciphertext_bytes)
                    > self.config.max_pickup_storage_bytes
                {
                    return vec![err_msg(ServerErrorCode::CapacityExhausted)];
                }
                let now = Instant::now();
                pickups.insert(
                    pickup_id.clone(),
                    PickupRecord {
                        token_salt_hex,
                        download_token_hash,
                        revoke_token_hash,
                        header_ciphertext_b64,
                        expected_total_bytes: total_ciphertext_bytes,
                        expected_chunk_count: chunk_count,
                        stored_bytes: 0,
                        chunks: BTreeMap::new(),
                        committed: false,
                        remaining_downloads: max_dl,
                        created_at: now,
                        expires_at: now + Duration::from_secs(ttl),
                    },
                );
                self.log_event(format!(
                    "event=pickup_init id={pickup_id} bytes={total_ciphertext_bytes} chunks={chunk_count} ttl={ttl}"
                ));
                vec![RendezvousServerMsg::PickupReadyForChunks { pickup_id }]
            }
            RendezvousClientMsg::PickupPutChunk {
                pickup_id,
                seq,
                ciphertext_b64,
            } => {
                let Ok(mut pickups) = self.pickups.lock() else {
                    return vec![err_msg(ServerErrorCode::InternalError)];
                };
                let Some(rec) = pickups.get_mut(&pickup_id) else {
                    return vec![err_msg(ServerErrorCode::SlotNotFound)];
                };
                if rec.committed || seq >= rec.expected_chunk_count {
                    return vec![err_msg(ServerErrorCode::InvalidMessage)];
                }
                let sz = ciphertext_b64.len() as u64;
                if rec.stored_bytes.saturating_add(sz) > rec.expected_total_bytes.saturating_mul(2)
                {
                    return vec![err_msg(ServerErrorCode::RateLimited)];
                }
                rec.stored_bytes = rec.stored_bytes.saturating_add(sz);
                rec.chunks.insert(seq, ciphertext_b64);
                vec![RendezvousServerMsg::PickupChunkAck { pickup_id, seq }]
            }
            RendezvousClientMsg::PickupPutCommit { pickup_id } => {
                let Ok(mut pickups) = self.pickups.lock() else {
                    return vec![err_msg(ServerErrorCode::InternalError)];
                };
                let Some(rec) = pickups.get_mut(&pickup_id) else {
                    return vec![err_msg(ServerErrorCode::SlotNotFound)];
                };
                if rec.chunks.len() != rec.expected_chunk_count as usize {
                    pickups.remove(&pickup_id);
                    return vec![err_msg(ServerErrorCode::InvalidMessage)];
                }
                rec.committed = true;
                let rem_secs = rec
                    .expires_at
                    .saturating_duration_since(Instant::now())
                    .as_secs();
                self.log_event(format!("event=pickup_committed id={pickup_id}"));
                vec![RendezvousServerMsg::PickupCommitted {
                    pickup_id,
                    expires_in_secs: rem_secs,
                }]
            }
            RendezvousClientMsg::PickupStat {
                pickup_id,
                download_token,
            } => {
                let Ok(pickups) = self.pickups.lock() else {
                    return vec![err_msg(ServerErrorCode::InternalError)];
                };
                let Some(rec) = pickups.get(&pickup_id) else {
                    return vec![err_msg(ServerErrorCode::SlotNotFound)];
                };
                if !rec.committed || Instant::now() >= rec.expires_at {
                    return vec![err_msg(ServerErrorCode::Expired)];
                }
                if !verify_token_hash(
                    &rec.token_salt_hex,
                    "download",
                    &download_token,
                    &rec.download_token_hash,
                ) {
                    return vec![err_msg(ServerErrorCode::Unauthorized)];
                }
                let rem_secs = rec
                    .expires_at
                    .saturating_duration_since(Instant::now())
                    .as_secs();
                // Non-consuming preview: remaining_downloads is NOT decremented here!
                vec![RendezvousServerMsg::PickupMetadata {
                    pickup_id,
                    header_ciphertext_b64: rec.header_ciphertext_b64.clone(),
                    total_ciphertext_bytes: rec.expected_total_bytes,
                    chunk_count: rec.expected_chunk_count,
                    remaining_downloads: rec.remaining_downloads,
                    expires_in_secs: rem_secs,
                }]
            }
            RendezvousClientMsg::PickupDownload {
                pickup_id,
                download_token,
            } => {
                let Ok(mut pickups) = self.pickups.lock() else {
                    return vec![err_msg(ServerErrorCode::InternalError)];
                };
                let Some(rec) = pickups.get_mut(&pickup_id) else {
                    return vec![err_msg(ServerErrorCode::SlotNotFound)];
                };
                if !rec.committed || Instant::now() >= rec.expires_at {
                    pickups.remove(&pickup_id);
                    return vec![err_msg(ServerErrorCode::Expired)];
                }
                if !verify_token_hash(
                    &rec.token_salt_hex,
                    "download",
                    &download_token,
                    &rec.download_token_hash,
                ) {
                    return vec![err_msg(ServerErrorCode::Unauthorized)];
                }
                if rec.remaining_downloads == 0 {
                    pickups.remove(&pickup_id);
                    return vec![err_msg(ServerErrorCode::Expired)];
                }
                rec.remaining_downloads -= 1;
                let left = rec.remaining_downloads;
                let mut out = Vec::with_capacity(rec.chunks.len() + 1);
                for (&seq, ct) in &rec.chunks {
                    out.push(RendezvousServerMsg::PickupChunk {
                        pickup_id: pickup_id.clone(),
                        seq,
                        ciphertext_b64: ct.clone(),
                    });
                }
                if left == 0 {
                    pickups.remove(&pickup_id);
                }
                self.log_event(format!(
                    "event=pickup_downloaded id={pickup_id} remaining={left}"
                ));
                out.push(RendezvousServerMsg::PickupDownloadEnd {
                    pickup_id,
                    remaining_downloads: left,
                });
                out
            }
            RendezvousClientMsg::PickupRevoke {
                pickup_id,
                revoke_token,
            } => {
                let Ok(mut pickups) = self.pickups.lock() else {
                    return vec![err_msg(ServerErrorCode::InternalError)];
                };
                let Some(rec) = pickups.get(&pickup_id) else {
                    return vec![err_msg(ServerErrorCode::SlotNotFound)];
                };
                if !verify_token_hash(
                    &rec.token_salt_hex,
                    "revoke",
                    &revoke_token,
                    &rec.revoke_token_hash,
                ) {
                    return vec![err_msg(ServerErrorCode::Unauthorized)];
                }
                pickups.remove(&pickup_id);
                self.log_event(format!("event=pickup_revoked id={pickup_id}"));
                vec![RendezvousServerMsg::PickupRevoked { pickup_id }]
            }
            RendezvousClientMsg::LiveRoomOpen {
                room_id,
                owner_peer_id,
                token_salt_hex,
                owner_token_hash,
                initial_epoch,
            } => {
                if !is_safe_id(&room_id) || !is_safe_id(&owner_peer_id) {
                    return vec![err_msg(ServerErrorCode::InvalidMessage)];
                }
                let Ok(mut rooms) = self.live_rooms.lock() else {
                    return vec![err_msg(ServerErrorCode::InternalError)];
                };
                if rooms.contains_key(&room_id) {
                    return vec![err_msg(ServerErrorCode::SlotAlreadyPaired)];
                }
                let mut peers = HashMap::new();
                peers.insert(
                    owner_peer_id.clone(),
                    LiveRoomPeer {
                        token_hash: owner_token_hash.clone(),
                        can_write: true,
                    },
                );
                rooms.insert(
                    room_id.clone(),
                    LiveRoomRecord {
                        owner_peer_id,
                        token_salt_hex,
                        owner_token_hash,
                        epoch: initial_epoch,
                        next_seq: 1,
                        peers,
                        revoked_peers: HashSet::new(),
                        events: Vec::new(),
                    },
                );
                self.log_event(format!(
                    "event=live_room_opened room={room_id} epoch={initial_epoch}"
                ));
                vec![RendezvousServerMsg::LiveRoomOk {
                    room_id,
                    epoch: initial_epoch,
                    seq: 0,
                }]
            }
            RendezvousClientMsg::LiveRoomAuthorizePeer {
                room_id,
                owner_token,
                peer_id,
                peer_token_hash,
                can_write,
            } => {
                if !is_safe_id(&peer_id) {
                    return vec![err_msg(ServerErrorCode::InvalidMessage)];
                }
                let Ok(mut rooms) = self.live_rooms.lock() else {
                    return vec![err_msg(ServerErrorCode::InternalError)];
                };
                let Some(room) = rooms.get_mut(&room_id) else {
                    return vec![err_msg(ServerErrorCode::SlotNotFound)];
                };
                if !verify_token_hash(
                    &room.token_salt_hex,
                    "room-owner",
                    &owner_token,
                    &room.owner_token_hash,
                ) {
                    return vec![err_msg(ServerErrorCode::Unauthorized)];
                }
                room.revoked_peers.remove(&peer_id);
                room.peers.insert(
                    peer_id.clone(),
                    LiveRoomPeer {
                        token_hash: peer_token_hash,
                        can_write,
                    },
                );
                self.log_event(format!(
                    "event=live_peer_authorized room={room_id} write={can_write}"
                ));
                vec![RendezvousServerMsg::LiveRoomOk {
                    room_id,
                    epoch: room.epoch,
                    seq: room.next_seq.saturating_sub(1),
                }]
            }
            RendezvousClientMsg::LiveRoomRevokePeer {
                room_id,
                owner_token,
                peer_id,
                new_epoch,
            } => {
                let Ok(mut rooms) = self.live_rooms.lock() else {
                    return vec![err_msg(ServerErrorCode::InternalError)];
                };
                let Some(room) = rooms.get_mut(&room_id) else {
                    return vec![err_msg(ServerErrorCode::SlotNotFound)];
                };
                if !verify_token_hash(
                    &room.token_salt_hex,
                    "room-owner",
                    &owner_token,
                    &room.owner_token_hash,
                ) {
                    return vec![err_msg(ServerErrorCode::Unauthorized)];
                }
                if peer_id == room.owner_peer_id || new_epoch <= room.epoch {
                    return vec![err_msg(ServerErrorCode::InvalidMessage)];
                }
                room.peers.remove(&peer_id);
                room.revoked_peers.insert(peer_id);
                room.epoch = new_epoch;
                self.log_event(format!(
                    "event=live_peer_revoked room={room_id} epoch={new_epoch}"
                ));
                vec![RendezvousServerMsg::LiveRoomOk {
                    room_id,
                    epoch: room.epoch,
                    seq: room.next_seq.saturating_sub(1),
                }]
            }
            RendezvousClientMsg::LiveRoomPush {
                room_id,
                peer_id,
                auth_token,
                epoch,
                ciphertext_b64,
            } => {
                let Ok(mut rooms) = self.live_rooms.lock() else {
                    return vec![err_msg(ServerErrorCode::InternalError)];
                };
                let Some(room) = rooms.get_mut(&room_id) else {
                    return vec![err_msg(ServerErrorCode::SlotNotFound)];
                };
                if room.revoked_peers.contains(&peer_id) {
                    return vec![err_msg(ServerErrorCode::Revoked)];
                }
                let Some(peer) = room.peers.get(&peer_id) else {
                    return vec![err_msg(ServerErrorCode::Unauthorized)];
                };
                let domain = if peer_id == room.owner_peer_id {
                    "room-owner"
                } else {
                    "room-peer"
                };
                if !verify_token_hash(&room.token_salt_hex, domain, &auth_token, &peer.token_hash) {
                    return vec![err_msg(ServerErrorCode::Unauthorized)];
                }
                if !peer.can_write {
                    return vec![err_msg(ServerErrorCode::Unauthorized)];
                }
                if epoch != room.epoch {
                    return vec![err_msg(ServerErrorCode::EpochMismatch)];
                }
                if room.events.len() >= MAX_LIVE_ROOM_EVENTS {
                    return vec![err_msg(ServerErrorCode::CapacityExhausted)];
                }
                let seq = room.next_seq;
                room.next_seq += 1;
                room.events.push(LiveRoomEnvelope {
                    seq,
                    epoch,
                    sender_peer_id: peer_id,
                    ciphertext_b64,
                });
                self.log_event(format!(
                    "event=live_room_push room={room_id} seq={seq} epoch={epoch}"
                ));
                vec![RendezvousServerMsg::LiveRoomOk {
                    room_id,
                    epoch: room.epoch,
                    seq,
                }]
            }
            RendezvousClientMsg::LiveRoomPull {
                room_id,
                peer_id,
                auth_token,
                after_seq,
            } => {
                let Ok(rooms) = self.live_rooms.lock() else {
                    return vec![err_msg(ServerErrorCode::InternalError)];
                };
                let Some(room) = rooms.get(&room_id) else {
                    return vec![err_msg(ServerErrorCode::SlotNotFound)];
                };
                if room.revoked_peers.contains(&peer_id) {
                    return vec![err_msg(ServerErrorCode::Revoked)];
                }
                let Some(peer) = room.peers.get(&peer_id) else {
                    return vec![err_msg(ServerErrorCode::Unauthorized)];
                };
                let domain = if peer_id == room.owner_peer_id {
                    "room-owner"
                } else {
                    "room-peer"
                };
                if !verify_token_hash(&room.token_salt_hex, domain, &auth_token, &peer.token_hash) {
                    return vec![err_msg(ServerErrorCode::Unauthorized)];
                }
                let events: Vec<LiveRoomEnvelope> = room
                    .events
                    .iter()
                    .filter(|e| e.seq > after_seq)
                    .cloned()
                    .collect();
                vec![RendezvousServerMsg::LiveRoomEvents {
                    room_id,
                    epoch: room.epoch,
                    events,
                }]
            }
            _ => vec![err_msg(ServerErrorCode::InvalidMessage)],
        }
    }

    fn try_acquire_ip(&self, ip: IpAddr) -> bool {
        let Ok(mut guard) = self.ip_counts.lock() else {
            return false;
        };
        let count = guard.entry(ip).or_insert(0);
        if *count >= self.config.max_connections_per_ip {
            return false;
        }
        *count += 1;
        true
    }

    fn release_ip(&self, ip: IpAddr) {
        if let Ok(mut guard) = self.ip_counts.lock() {
            if let Some(count) = guard.get_mut(&ip) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    guard.remove(&ip);
                }
            }
        }
    }
}

/// Handle to a running [`ShareServer`] instance with stats, stop switch, and graceful shutdown.
pub struct ShareServerHandle {
    addr: SocketAddr,
    state: Arc<ServerState>,
    shutdown_tx: watch::Sender<bool>,
}

impl std::fmt::Debug for ShareServerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareServerHandle")
            .field("addr", &self.addr)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl ShareServerHandle {
    /// Returns the bound local socket address.
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the `ws://` URL pointing to this running server.
    pub fn ws_url(&self) -> String {
        format!("ws://{}", self.addr)
    }

    /// Enables or disables new allocations/uploads (operational stop switch).
    pub fn set_accepting_new(&self, accepting: bool) {
        self.state.accepting_new.store(accepting, Ordering::Relaxed);
    }

    /// Returns a snapshot of non-secret server operational metrics.
    pub fn stats(&self) -> ShareServerStats {
        let waiting_slots = self.state.slots.lock().map_or(0, |s| s.len());
        let (active_pickups, pickup_storage_bytes) =
            self.state.pickups.lock().map_or((0, 0), |p| {
                let bytes = p.values().map(|r| r.stored_bytes).sum();
                (p.len(), bytes)
            });
        let active_live_rooms = self.state.live_rooms.lock().map_or(0, |r| r.len());
        ShareServerStats {
            allocations: self.state.allocations.load(Ordering::Relaxed),
            paired_sessions: self.state.paired_sessions.load(Ordering::Relaxed),
            capacity_rejections: self.state.capacity_rejections.load(Ordering::Relaxed),
            relayed_frames: self.state.relayed_frames.load(Ordering::Relaxed),
            relayed_bytes: self.state.relayed_bytes.load(Ordering::Relaxed),
            waiting_slots,
            active_pickups,
            pickup_storage_bytes,
            active_live_rooms,
        }
    }

    /// Returns a privacy-audit listing of all stored pickup entries (and raw ciphertext bytes
    /// joined as string for canary verification in tests).
    pub fn audit_pickup_storage(&self) -> (Vec<PickupStorageAuditEntry>, String) {
        let Ok(pickups) = self.state.pickups.lock() else {
            return (Vec::new(), String::new());
        };
        let mut entries = Vec::new();
        let mut raw_blob = String::new();
        for (id, rec) in pickups.iter() {
            entries.push(PickupStorageAuditEntry {
                pickup_id: id.clone(),
                committed: rec.committed,
                chunk_count: rec.chunks.len(),
                total_ciphertext_bytes: rec.expected_total_bytes,
                remaining_downloads: rec.remaining_downloads,
            });
            raw_blob.push_str(&rec.header_ciphertext_b64);
            for ct in rec.chunks.values() {
                raw_blob.push_str(ct);
            }
        }
        (entries, raw_blob)
    }

    /// Signals graceful shutdown of the listener and background sweeper.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Starts a live WebSocket rendezvous, transit, pickup, and live room server bound to `bind_addr`.
pub async fn start_share_server(
    bind_addr: &str,
    config: ShareServerConfig,
) -> Result<ShareServerHandle, std::io::Error> {
    let listener = TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;
    let state = Arc::new(ServerState {
        config,
        slots: Mutex::new(BTreeMap::new()),
        pickups: Mutex::new(HashMap::new()),
        live_rooms: Mutex::new(HashMap::new()),
        ip_counts: Mutex::new(HashMap::new()),
        accepting_new: AtomicBool::new(true),
        allocations: AtomicU64::new(0),
        paired_sessions: AtomicU64::new(0),
        capacity_rejections: AtomicU64::new(0),
        relayed_frames: AtomicU64::new(0),
        relayed_bytes: AtomicU64::new(0),
    });
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let sweep_state = Arc::clone(&state);
    let mut sweep_shutdown = shutdown_tx.subscribe();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(sweep_state.config.sweep_interval);
        loop {
            tokio::select! {
                _ = interval.tick() => sweep_state.sweep_expired(),
                _ = sweep_shutdown.changed() => break,
            }
        }
    });

    let accept_state = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, peer_addr)) = accepted else { break; };
                    let ip = peer_addr.ip();
                    if !accept_state.try_acquire_ip(ip) {
                        drop(stream);
                        continue;
                    }
                    let conn_state = Arc::clone(&accept_state);
                    tokio::spawn(async move {
                        let _ = handle_connection(stream, Arc::clone(&conn_state)).await;
                        conn_state.release_ip(ip);
                    });
                }
                _ = shutdown_rx.changed() => break,
            }
        }
    });

    Ok(ShareServerHandle {
        addr,
        state,
        shutdown_tx,
    })
}

async fn handle_connection(stream: TcpStream, state: Arc<ServerState>) -> Result<(), ()> {
    let _ = stream.set_nodelay(true);
    let ws = accept_async(stream).await.map_err(|_| ())?;
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (out_tx, mut out_rx) = mpsc::channel::<RendezvousServerMsg>(64);

    let writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            let Ok(txt) = serde_json::to_string(&msg) else {
                break;
            };
            if ws_tx.send(Message::Text(txt.into())).await.is_err() {
                break;
            }
        }
        let _ = ws_tx.close().await;
    });

    let Ok(Ok(Some(first))) =
        tokio::time::timeout(Duration::from_secs(15), read_client_msg(&mut ws_rx)).await
    else {
        drop(out_tx);
        let _ = writer.await;
        return Ok(());
    };

    // Route request-response pickup and live-room commands on a dedicated command loop.
    if is_rpc_msg(&first) {
        // Every pickup and room operation enters through this single dispatch point.
        // Refuse the whole connection before any state lookup, allocation or reply with data.
        if state.config.transfers_only {
            let _ = out_tx.send(RendezvousServerMsg::Error {
                code: ServerErrorCode::Unauthorized,
                message: "Pickup links and live rooms require a self-hosted relay. Use ctx share --internet for a four-word transfer.".into(),
            }).await;
            drop(out_tx);
            let _ = writer.await;
            return Ok(());
        }
        let mut current = Some(first);
        while let Some(cmd) = current {
            if matches!(cmd, RendezvousClientMsg::Close { .. }) {
                break;
            }
            for reply in state.handle_pickup_and_live(cmd) {
                if out_tx.send(reply).await.is_err() {
                    drop(out_tx);
                    let _ = writer.await;
                    return Ok(());
                }
            }
            match tokio::time::timeout(Duration::from_secs(60), read_client_msg(&mut ws_rx)).await {
                Ok(Ok(Some(next))) => current = Some(next),
                _ => break,
            }
        }
        drop(out_tx);
        let _ = writer.await;
        return Ok(());
    }

    // Live 4-word pairing flow.
    let (slot, peer_tx) = match first {
        RendezvousClientMsg::Allocate { app_id, ttl_secs } => {
            let ttl = if ttl_secs == 0 {
                DEFAULT_WAIT_TTL_SECS
            } else {
                ttl_secs
            };
            let (slot, expires_in_secs, mut pair_rx) =
                match state.allocate_slot(app_id, ttl, out_tx.clone()) {
                    Ok(v) => v,
                    Err(code) => {
                        let _ = out_tx.send(err_msg(code)).await;
                        drop(out_tx);
                        let _ = writer.await;
                        return Ok(());
                    }
                };
            if out_tx
                .send(RendezvousServerMsg::Allocated {
                    slot,
                    expires_in_secs,
                })
                .await
                .is_err()
            {
                state.release_waiting_slot(slot);
                drop(out_tx);
                let _ = writer.await;
                return Ok(());
            }

            let paired_peer = tokio::select! {
                res = &mut pair_rx => {
                    if let Ok(peer) = res {
                        peer
                    } else {
                        state.release_waiting_slot(slot);
                        drop(out_tx);
                        let _ = writer.await;
                        return Ok(());
                    }
                }
                incoming = read_client_msg(&mut ws_rx) => {
                    match incoming {
                        Ok(Some(RendezvousClientMsg::Close { .. }) | None) | Err(()) => {
                            state.release_waiting_slot(slot);
                            drop(out_tx);
                            let _ = writer.await;
                            return Ok(());
                        }
                        Ok(Some(_)) => {
                            let _ = out_tx.send(RendezvousServerMsg::Error {
                                code: ServerErrorCode::InvalidMessage,
                                message: "cannot send session frames before pairing".to_string(),
                            }).await;
                            state.release_waiting_slot(slot);
                            drop(out_tx);
                            let _ = writer.await;
                            return Ok(());
                        }
                    }
                }
            };
            let _ = out_tx.send(RendezvousServerMsg::Paired { slot }).await;
            (slot, paired_peer)
        }
        RendezvousClientMsg::Join { app_id, slot } => {
            let sender_tx = match state.join_slot(&app_id, slot, out_tx.clone()) {
                Ok(tx) => tx,
                Err(code) => {
                    let _ = out_tx.send(err_msg(code)).await;
                    drop(out_tx);
                    let _ = writer.await;
                    return Ok(());
                }
            };
            let _ = out_tx.send(RendezvousServerMsg::Paired { slot }).await;
            (slot, sender_tx)
        }
        _ => {
            let _ = out_tx
                .send(RendezvousServerMsg::Error {
                    code: ServerErrorCode::InvalidMessage,
                    message: "expected allocate, join, pickup, or live room command".to_string(),
                })
                .await;
            drop(out_tx);
            let _ = writer.await;
            return Ok(());
        }
    };

    let deadline = tokio::time::Instant::now() + state.config.max_paired_lifetime;
    let mut forwarded_bytes = 0u64;
    let mut close_reason = "peer disconnected".to_string();

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            close_reason = "session lifetime exceeded".to_string();
            break;
        }
        let next = tokio::time::timeout(remaining, read_client_msg(&mut ws_rx)).await;
        let Ok(Ok(Some(msg))) = next else {
            break;
        };

        let forwarded = match msg {
            RendezvousClientMsg::Pake { payload_b64 } => RendezvousServerMsg::Pake { payload_b64 },
            RendezvousClientMsg::KeyConfirm { tag_b64 } => {
                RendezvousServerMsg::KeyConfirm { tag_b64 }
            }
            RendezvousClientMsg::RelayFrame { ciphertext_b64 } => {
                let sz = ciphertext_b64.len() as u64;
                forwarded_bytes = forwarded_bytes.saturating_add(sz);
                if forwarded_bytes > state.config.max_session_relay_bytes {
                    let _ = out_tx.send(err_msg(ServerErrorCode::RateLimited)).await;
                    close_reason = "relay byte limit exceeded".to_string();
                    break;
                }
                state.relayed_frames.fetch_add(1, Ordering::Relaxed);
                state.relayed_bytes.fetch_add(sz, Ordering::Relaxed);
                RendezvousServerMsg::RelayFrame { ciphertext_b64 }
            }
            RendezvousClientMsg::Close { reason } => {
                close_reason = reason;
                break;
            }
            _ => {
                let _ = out_tx.send(err_msg(ServerErrorCode::InvalidMessage)).await;
                break;
            }
        };

        if peer_tx.send(forwarded).await.is_err() {
            break;
        }
    }

    let _ = peer_tx
        .send(RendezvousServerMsg::PeerClosed {
            reason: close_reason,
        })
        .await;
    state.log_event(format!(
        "event=session_closed slot={slot} bytes={forwarded_bytes}"
    ));
    drop(out_tx);
    let _ = writer.await;
    Ok(())
}

const fn is_rpc_msg(msg: &RendezvousClientMsg) -> bool {
    matches!(
        msg,
        RendezvousClientMsg::PickupPutInit { .. }
            | RendezvousClientMsg::PickupPutChunk { .. }
            | RendezvousClientMsg::PickupPutCommit { .. }
            | RendezvousClientMsg::PickupStat { .. }
            | RendezvousClientMsg::PickupDownload { .. }
            | RendezvousClientMsg::PickupRevoke { .. }
            | RendezvousClientMsg::LiveRoomOpen { .. }
            | RendezvousClientMsg::LiveRoomAuthorizePeer { .. }
            | RendezvousClientMsg::LiveRoomRevokePeer { .. }
            | RendezvousClientMsg::LiveRoomPush { .. }
            | RendezvousClientMsg::LiveRoomPull { .. }
    )
}

async fn read_client_msg<S>(ws_rx: &mut S) -> Result<Option<RendezvousClientMsg>, ()>
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        match ws_rx.next().await {
            Some(Ok(Message::Text(txt))) => {
                if txt.len() > MAX_FRAME_BYTES * 2 {
                    return Err(());
                }
                let parsed = serde_json::from_str::<RendezvousClientMsg>(&txt).map_err(|_| ())?;
                return Ok(Some(parsed));
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            Some(Ok(Message::Close(_))) | None => return Ok(None),
            Some(Ok(Message::Binary(_) | Message::Frame(_)) | Err(_)) => return Err(()),
        }
    }
}

/// Computes the salted SHA-256 commitment for pickup and live-room auth tokens.
pub fn compute_token_hash(salt_hex: &str, domain: &str, token: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"ctx:share-token:v1:");
    h.update(domain.as_bytes());
    h.update(b":");
    h.update(salt_hex.as_bytes());
    h.update(b":");
    h.update(token.as_bytes());
    hex::encode(h.finalize())
}

fn verify_token_hash(salt_hex: &str, domain: &str, candidate: &str, expected_hex: &str) -> bool {
    let actual = compute_token_hash(salt_hex, domain, candidate);
    if actual.len() != expected_hex.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in actual.as_bytes().iter().zip(expected_hex.as_bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn err_msg(code: ServerErrorCode) -> RendezvousServerMsg {
    RendezvousServerMsg::Error {
        code,
        message: server_error_text(code).to_string(),
    }
}

const fn server_error_text(code: ServerErrorCode) -> &'static str {
    match code {
        ServerErrorCode::CapacityExhausted => {
            "share service is at capacity; please try again shortly"
        }
        ServerErrorCode::SlotNotFound => {
            "no active share or link found (expired, revoked, already used, or check input)"
        }
        ServerErrorCode::SlotAlreadyPaired => "identifier is already in use or claimed",
        ServerErrorCode::Expired => "share invitation or link has expired",
        ServerErrorCode::RateLimited => "rate or size limit exceeded",
        ServerErrorCode::InvalidMessage => "invalid protocol message",
        ServerErrorCode::AppMismatch => "incompatible application protocol",
        ServerErrorCode::Unauthorized => "authentication or write authorization failed",
        ServerErrorCode::Revoked => "access to this shared resource has been revoked",
        ServerErrorCode::EpochMismatch => "stale room encryption epoch; refresh or check access",
        ServerErrorCode::InternalError => "internal relay error",
    }
}
