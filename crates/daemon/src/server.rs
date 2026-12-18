use std::sync::Arc;
use std::time::Duration;

use ctx_policy::ClientSession;
use ctx_protocol::error::{ErrorCode, ProtocolError};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

use crate::framing::{read_frame, write_frame, RpcRequest, RpcResponse, StreamFrame};
use crate::service::{LocalAuthorityService, ServiceSignal};

#[cfg(windows)]
use crate::ipc_windows::{create_restricted_pipe_server, query_peer_identity};

/// Handle to a running local daemon IPC server supporting graceful shutdown.
#[derive(Debug)]
pub struct DaemonHandle {
    pipe_name: String,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl DaemonHandle {
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Gracefully stops accepting new connections and terminates active loops.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

/// Starts the per-user Windows named pipe daemon (zero network listeners).
#[cfg(windows)]
pub fn start_windows_daemon(
    pipe_name: impl Into<String>,
    service: Arc<LocalAuthorityService>,
) -> Result<DaemonHandle, ProtocolError> {
    let pipe_name = pipe_name.into();
    // Create the first restricted pipe instance synchronously so callers know the pipe is live immediately.
    let first_server = create_restricted_pipe_server(&pipe_name, true)?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let pipe_name_clone = pipe_name.clone();
    let task = tokio::spawn(async move {
        let mut current_server = first_server;
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    break;
                }
                accept_res = current_server.connect() => {
                    if accept_res.is_ok() {
                        let connected = current_server;
                        let peer = query_peer_identity(&connected);
                        let svc = Arc::clone(&service);
                        let conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            handle_connection(connected, svc, peer.pid, conn_shutdown).await;
                        });
                    } else {
                        // Transient pipe disconnect: briefly back off before recreating server instance.
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    if let Ok(next) = create_restricted_pipe_server(&pipe_name_clone, false) {
                        current_server = next;
                    } else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        if let Ok(next) = create_restricted_pipe_server(&pipe_name_clone, false) {
                            current_server = next;
                        } else {
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok(DaemonHandle {
        pipe_name,
        shutdown_tx,
        task,
    })
}

/// Handles framed RPC requests and live `events.subscribe` streams on one connection.
pub async fn handle_connection<S>(
    mut stream: S,
    service: Arc<LocalAuthorityService>,
    peer_pid: Option<u32>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut session_opt: Option<(ClientSession, String)> = None;

    loop {
        let req_opt = tokio::select! {
            _ = shutdown_rx.changed() => break,
            frame_result = read_frame::<S, RpcRequest>(&mut stream) => {
                match frame_result {
                    Ok(Some(req)) => Some(req),
                    Ok(None) => None,
                    Err(err) => {
                        let resp = RpcResponse::err("frame-error".to_string(), err);
                        let _ = write_frame(&mut stream, &resp).await;
                        break;
                    }
                }
            }
        };

        let Some(req) = req_opt else {
            break;
        };

        if req.method == "events.subscribe" {
            run_subscription_stream(
                &mut stream,
                &req,
                &service,
                session_opt.as_ref(),
                &mut shutdown_rx,
            )
            .await;
            break;
        }

        let timeout_ms = req.timeout_ms.unwrap_or(15_000).min(60_000);
        let svc_ref = Arc::clone(&service);
        let req_clone = req.clone();
        let mut moved_session = session_opt.clone();
        let resp = match tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            tokio::task::spawn_blocking(move || {
                let r = svc_ref.handle_rpc(&req_clone, &mut moved_session, peer_pid);
                (r, moved_session)
            }),
        )
        .await
        {
            Ok(Ok((r, updated_session))) => {
                session_opt = updated_session;
                r
            }
            Ok(Err(_)) => RpcResponse::err(
                req.request_id.clone(),
                ProtocolError::new(ErrorCode::InternalError, "RPC worker task panicked"),
            ),
            Err(_) => RpcResponse::err(
                req.request_id.clone(),
                ProtocolError::new(ErrorCode::Timeout, "RPC request timed out"),
            ),
        };

        if write_frame(&mut stream, &resp).await.is_err() {
            break;
        }
    }
}

async fn run_subscription_stream<S>(
    stream: &mut S,
    req: &RpcRequest,
    service: &Arc<LocalAuthorityService>,
    session_opt: Option<&(ClientSession, String)>,
    shutdown_rx: &mut watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let Some((session, raw_token)) = session_opt else {
        let resp = RpcResponse::err(
            req.request_id.clone(),
            ProtocolError::new(ErrorCode::Unauthorized, "authentication required"),
        );
        let _ = write_frame(stream, &resp).await;
        return;
    };
    if let Err(err) = service.ensure_session_active(session, raw_token) {
        let resp = RpcResponse::err(req.request_id.clone(), err);
        let _ = write_frame(stream, &resp).await;
        return;
    }

    let filter_capsule_id = req.params["capsuleId"].as_str().map(ToString::to_string);
    if let Some(cid) = &filter_capsule_id {
        if !service.can_observe_event(session, cid) {
            let resp = RpcResponse::err(
                req.request_id.clone(),
                ProtocolError::new(ErrorCode::NotFound, "capsule not found"),
            );
            let _ = write_frame(stream, &resp).await;
            return;
        }
    }

    let after_cursor = req.params["cursor"].as_i64().unwrap_or(0);
    // Subscribe BEFORE polling outbox so no live events are missed across the boundary.
    let mut rx = service.subscribe_signals();

    // Acknowledge subscription start.
    let ack = RpcResponse::ok(req.request_id.clone(), json!({ "subscribed": true }));
    if write_frame(stream, &ack).await.is_err() {
        return;
    }

    // Replay backlog across pages from outbox or signal resync on gap.
    let mut scan_cursor = after_cursor;
    let mut last_sent_cursor = after_cursor;
    loop {
        match service
            .store()
            .poll_outbox_filtered(scan_cursor, 500, filter_capsule_id.as_deref())
        {
            Ok(poll) if poll.resync_required => {
                let _ = write_frame(
                    stream,
                    &StreamFrame::ResyncRequired {
                        latest_cursor: poll.latest_cursor,
                        reason: "requested cursor precedes retained outbox window".to_string(),
                    },
                )
                .await;
                return;
            }
            Ok(poll) => {
                if poll.events.is_empty() {
                    break;
                }
                for ev in poll.events {
                    scan_cursor = ev.cursor_seq;
                    if service.can_observe_event(session, &ev.capsule_id) {
                        last_sent_cursor = last_sent_cursor.max(ev.cursor_seq);
                        if write_frame(
                            stream,
                            &StreamFrame::Event {
                                cursor: ev.cursor_seq,
                                capsule_id: ev.capsule_id,
                                revision_id: ev.revision_id,
                                event_kind: ev.event_kind,
                            },
                        )
                        .await
                        .is_err()
                        {
                            return;
                        }
                    }
                }
                if scan_cursor >= poll.latest_cursor {
                    break;
                }
            }
            Err(_) => return,
        }
    }

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            sig = rx.recv() => {
                match sig {
                    Ok(ServiceSignal::Outbox(ev)) => {
                        if ev.cursor_seq <= last_sent_cursor {
                            continue;
                        }
                        if let Some(cid) = &filter_capsule_id {
                            if &ev.capsule_id != cid {
                                continue;
                            }
                        }
                        if service.ensure_session_active(session, raw_token).is_err() {
                            let _ = write_frame(stream, &StreamFrame::Revoked {
                                reason: "session revoked".to_string(),
                            }).await;
                            break;
                        }
                        if service.can_observe_event(session, &ev.capsule_id) {
                            last_sent_cursor = ev.cursor_seq;
                            if write_frame(stream, &StreamFrame::Event {
                                cursor: ev.cursor_seq,
                                capsule_id: ev.capsule_id,
                                revision_id: ev.revision_id,
                                event_kind: ev.event_kind,
                            }).await.is_err() {
                                break;
                            }
                        }
                    }
                    Ok(ServiceSignal::ClientRevoked { client_id }) if client_id == session.client_id => {
                        let _ = write_frame(stream, &StreamFrame::Revoked {
                            reason: "client session revoked".to_string(),
                        }).await;
                        break;
                    }
                    Ok(ServiceSignal::GrantRevoked { .. }) => {
                        // OwnerUi does not depend on per-capsule grants; never disconnect OwnerUi!
                        if session.principal == ctx_policy::PrincipalKind::OwnerUi {
                            continue;
                        }
                        let revoked = if let Some(cid) = &filter_capsule_id {
                            !service.can_observe_event(session, cid)
                        } else {
                            service
                                .load_client_grants(&session.client_id)
                                .map(|g| g.is_empty())
                                .unwrap_or(true)
                        };
                        if revoked {
                            let _ = write_frame(stream, &StreamFrame::Revoked {
                                reason: "grant revoked".to_string(),
                            }).await;
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let _ = write_frame(stream, &StreamFrame::ResyncRequired {
                            latest_cursor: last_sent_cursor,
                            reason: "subscriber lagged behind live event buffer".to_string(),
                        }).await;
                        break;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}
