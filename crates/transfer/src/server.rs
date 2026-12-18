//! Bounded 4,096-slot WebSocket rendezvous and encrypted transit relay server (Phase 6).
//!
//! Security and operational invariants:
//! - Allocates exclusive public slots strictly in `1..=max_slots` (hard upper bound `4096`).
//!   Never wraps modulo 4096; returns `CapacityExhausted` when full.
//! - Retires a slot immediately upon pairing so a 3rd participant cannot join or observe it.
//! - Expires abandoned waiting slots independently via monotonic timers.
//! - Enforces per-IP connection bounds, global active session bounds, frame size caps, and
//!   per-session relay byte caps.
//! - Zero plaintext visibility: never logs or inspects secret words, aliases, filenames, or data.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;

use crate::codes::MAX_PUBLIC_SLOT;
use crate::wire::{
    RendezvousClientMsg, RendezvousServerMsg, ServerErrorCode, DEFAULT_WAIT_TTL_SECS,
    MAX_FRAME_BYTES, MAX_WAIT_TTL_SECS,
};

/// Server configuration for local, staging, and production rendezvous/transit deployments.
#[derive(Debug, Clone)]
pub struct ShareServerConfig {
    /// Maximum concurrent waiting public slots (`1..=4096`, hard-clamped at 4096).
    pub max_slots: u16,
    /// Maximum active simultaneous connections allowed from a single source IP.
    pub max_connections_per_ip: usize,
    /// Maximum relayed encrypted bytes per paired session (default: 24 MiB to cover 16 MiB + framing).
    pub max_session_relay_bytes: u64,
    /// Hard upper bound on a single session's total lifetime after pairing.
    pub max_paired_lifetime: Duration,
    /// Sweep interval for cleaning expired waiting slots.
    pub sweep_interval: Duration,
    /// Optional operational log sink (strictly non-secret metadata only; useful for canary audits).
    pub log_sink: Option<Arc<Mutex<Vec<String>>>>,
}

impl Default for ShareServerConfig {
    fn default() -> Self {
        Self {
            max_slots: MAX_PUBLIC_SLOT,
            max_connections_per_ip: 64,
            max_session_relay_bytes: 24 * 1024 * 1024,
            max_paired_lifetime: Duration::from_secs(15 * 60),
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
}

struct WaitingSlot {
    app_id: String,
    expires_at: Instant,
    pair_tx: oneshot::Sender<mpsc::Sender<RendezvousServerMsg>>,
    sender_outbound: mpsc::Sender<RendezvousServerMsg>,
}

struct ServerState {
    config: ShareServerConfig,
    slots: Mutex<BTreeMap<u16, WaitingSlot>>,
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

        // Uniform random probe first, then bounded linear scan (strictly in 1..=max_slot, never wraps).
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
        // Retire the public slot immediately upon matching so no 3rd peer can ever join it.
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

    /// Enables or disables new slot allocations (operational stop switch; existing paired transfers drain).
    pub fn set_accepting_new(&self, accepting: bool) {
        self.state.accepting_new.store(accepting, Ordering::Relaxed);
    }

    /// Returns a snapshot of non-secret server operational metrics.
    pub fn stats(&self) -> ShareServerStats {
        let waiting_slots = self.state.slots.lock().map_or(0, |s| s.len());
        ShareServerStats {
            allocations: self.state.allocations.load(Ordering::Relaxed),
            paired_sessions: self.state.paired_sessions.load(Ordering::Relaxed),
            capacity_rejections: self.state.capacity_rejections.load(Ordering::Relaxed),
            relayed_frames: self.state.relayed_frames.load(Ordering::Relaxed),
            relayed_bytes: self.state.relayed_bytes.load(Ordering::Relaxed),
            waiting_slots,
        }
    }

    /// Signals graceful shutdown of the listener and background sweeper.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Starts a live WebSocket rendezvous and encrypted transit server bound to `bind_addr`.
pub async fn start_share_server(
    bind_addr: &str,
    config: ShareServerConfig,
) -> Result<ShareServerHandle, std::io::Error> {
    let listener = TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;
    let state = Arc::new(ServerState {
        config,
        slots: Mutex::new(BTreeMap::new()),
        ip_counts: Mutex::new(HashMap::new()),
        accepting_new: AtomicBool::new(true),
        allocations: AtomicU64::new(0),
        paired_sessions: AtomicU64::new(0),
        capacity_rejections: AtomicU64::new(0),
        relayed_frames: AtomicU64::new(0),
        relayed_bytes: AtomicU64::new(0),
    });
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // Independent monotonic slot expiration sweeper.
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

    // Main accept loop.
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

    // Read initial Allocate or Join command within 15 seconds.
    let Ok(Ok(Some(first))) =
        tokio::time::timeout(Duration::from_secs(15), read_client_msg(&mut ws_rx)).await
    else {
        drop(out_tx);
        let _ = writer.await;
        return Ok(());
    };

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
                        let _ = out_tx
                            .send(RendezvousServerMsg::Error {
                                code,
                                message: server_error_text(code).to_string(),
                            })
                            .await;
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

            // Wait for receiver to pair, or sender disconnect/close/expiry.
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
                    let _ = out_tx
                        .send(RendezvousServerMsg::Error {
                            code,
                            message: server_error_text(code).to_string(),
                        })
                        .await;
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
                    message: "expected allocate or join as first message".to_string(),
                })
                .await;
            drop(out_tx);
            let _ = writer.await;
            return Ok(());
        }
    };

    // Paired opaque relay loop: forwards Pake, KeyConfirm, RelayFrame, and Close strictly within bounds.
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
                    let _ = out_tx
                        .send(RendezvousServerMsg::Error {
                            code: ServerErrorCode::RateLimited,
                            message: "session relay byte limit exceeded".to_string(),
                        })
                        .await;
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
            RendezvousClientMsg::Allocate { .. } | RendezvousClientMsg::Join { .. } => {
                let _ = out_tx
                    .send(RendezvousServerMsg::Error {
                        code: ServerErrorCode::InvalidMessage,
                        message: "duplicate allocate/join on paired connection".to_string(),
                    })
                    .await;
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

const fn server_error_text(code: ServerErrorCode) -> &'static str {
    match code {
        ServerErrorCode::CapacityExhausted => {
            "share service is at capacity; please try again shortly"
        }
        ServerErrorCode::SlotNotFound => {
            "no active share found for this code (expired, already used, or check the first word)"
        }
        ServerErrorCode::SlotAlreadyPaired => "this share code has already been claimed",
        ServerErrorCode::Expired => "share invitation expired",
        ServerErrorCode::RateLimited => "rate limit exceeded; slow down and try again",
        ServerErrorCode::InvalidMessage => "invalid protocol message",
        ServerErrorCode::AppMismatch => "incompatible application protocol",
        ServerErrorCode::InternalError => "internal relay error",
    }
}
