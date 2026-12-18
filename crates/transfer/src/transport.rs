//! Transport-agnostic encrypted channel abstraction (`EncryptedChannel`) with WSS relay and
//! optional direct TCP implementations (ADR-009).
//!
//! Application state machines (`session.rs`) depend ONLY on [`EncryptedChannel`], keeping
//! future transport backends (such as `iroh 1.x` QUIC on Rust 1.91+) cleanly pluggable without
//! modifying codes, PAKE, offers, or durable receipt semantics.

use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ctx_protocol::error::{ErrorCode, ProtocolError};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

use crate::pake::AeadCipherState;
use crate::wire::{
    decode_app_message, encode_app_message, AppMessage, RendezvousClientMsg, RendezvousServerMsg,
    MAX_FRAME_BYTES,
};

/// Underlying encrypted WebSocket stream used for rendezvous and relay transit.
pub type ClientWs = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Actual transport path used to move encrypted application frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportPath {
    Relay,
    DirectTcp,
}

/// Active encrypted channel carrying authenticated [`AppMessage`] frames.
#[derive(Debug)]
pub enum EncryptedChannel {
    Relay(Box<RelayChannel>),
    DirectTcp(DirectTcpChannel),
}

impl EncryptedChannel {
    /// Returns the transport path currently carrying application frames.
    pub const fn transport_path(&self) -> TransportPath {
        match self {
            Self::Relay(_) => TransportPath::Relay,
            Self::DirectTcp(_) => TransportPath::DirectTcp,
        }
    }

    /// Encrypts and sends one [`AppMessage`] frame.
    pub async fn send(&mut self, msg: &AppMessage) -> Result<(), ProtocolError> {
        match self {
            Self::Relay(ch) => ch.send(msg).await,
            Self::DirectTcp(ch) => ch.send(msg).await,
        }
    }

    /// Receives and decrypts the next [`AppMessage`] frame within `timeout`.
    pub async fn recv_timeout(&mut self, timeout: Duration) -> Result<AppMessage, ProtocolError> {
        tokio::time::timeout(timeout, self.recv())
            .await
            .map_err(|_| ProtocolError::new(ErrorCode::Timeout, "timed out waiting for peer"))?
    }

    /// Receives and decrypts the next [`AppMessage`] frame.
    pub async fn recv(&mut self) -> Result<AppMessage, ProtocolError> {
        match self {
            Self::Relay(ch) => ch.recv().await,
            Self::DirectTcp(ch) => ch.recv().await,
        }
    }

    /// Closes the underlying transport cleanly (best-effort).
    pub async fn close(&mut self, reason: &str) {
        match self {
            Self::Relay(ch) => ch.close(reason).await,
            Self::DirectTcp(ch) => ch.close().await,
        }
    }
}

/// Encrypted channel multiplexed over the WebSocket rendezvous/transit relay.
#[derive(Debug)]
pub struct RelayChannel {
    ws: ClientWs,
    cipher: AeadCipherState,
}

impl RelayChannel {
    /// Wraps an already-paired WebSocket stream and authenticated SPAKE2 AEAD cipher state.
    pub const fn new(ws: ClientWs, cipher: AeadCipherState) -> Self {
        Self { ws, cipher }
    }

    /// Splits out the cipher and WebSocket for upgrading to direct TCP while keeping fallback.
    pub fn into_parts(self) -> (ClientWs, AeadCipherState) {
        (self.ws, self.cipher)
    }

    /// Encrypts and transmits one [`AppMessage`] inside a `RelayFrame`.
    pub async fn send(&mut self, msg: &AppMessage) -> Result<(), ProtocolError> {
        let plain =
            encode_app_message(msg).map_err(|e| ProtocolError::new(ErrorCode::LimitExceeded, e))?;
        let ct = self.cipher.seal(&plain)?;
        let frame = RendezvousClientMsg::RelayFrame {
            ciphertext_b64: STANDARD.encode(ct),
        };
        send_rendezvous_msg(&mut self.ws, &frame).await
    }

    /// Receives the next `RelayFrame`, decrypts it, and decodes the [`AppMessage`].
    pub async fn recv(&mut self) -> Result<AppMessage, ProtocolError> {
        match recv_rendezvous_msg(&mut self.ws).await? {
            RendezvousServerMsg::RelayFrame { ciphertext_b64 } => {
                let ct = STANDARD.decode(&ciphertext_b64).map_err(|_| {
                    ProtocolError::new(ErrorCode::IntegrityMismatch, "invalid base64 relay frame")
                })?;
                if ct.len() > MAX_FRAME_BYTES + 64 {
                    return Err(ProtocolError::new(
                        ErrorCode::LimitExceeded,
                        "relay ciphertext frame exceeded maximum allowed length",
                    ));
                }
                let plain = self.cipher.open(&ct)?;
                decode_app_message(&plain)
                    .map_err(|e| ProtocolError::new(ErrorCode::InvalidRequest, e))
            }
            RendezvousServerMsg::PeerClosed { reason } => Err(ProtocolError::new(
                ErrorCode::Cancelled,
                format!("peer disconnected: {reason}"),
            )),
            RendezvousServerMsg::Error { code, message } => Err(map_server_error(code, &message)),
            other => Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("unexpected rendezvous message during transfer: {other:?}"),
            )),
        }
    }

    /// Sends best-effort close notification and terminates the WebSocket.
    pub async fn close(&mut self, reason: &str) {
        let _ = send_rendezvous_msg(
            &mut self.ws,
            &RendezvousClientMsg::Close {
                reason: reason.to_string(),
            },
        )
        .await;
        let _ = self.ws.close(None).await;
    }
}

/// Encrypted channel running directly over a TCP socket with length-prefixed AEAD framing.
#[derive(Debug)]
pub struct DirectTcpChannel {
    stream: TcpStream,
    cipher: AeadCipherState,
}

impl DirectTcpChannel {
    /// Creates a direct TCP encrypted channel from an authenticated socket and cipher state.
    pub const fn new(stream: TcpStream, cipher: AeadCipherState) -> Self {
        Self { stream, cipher }
    }

    /// Encrypts and writes a 4-byte length-prefixed AEAD frame.
    pub async fn send(&mut self, msg: &AppMessage) -> Result<(), ProtocolError> {
        let plain =
            encode_app_message(msg).map_err(|e| ProtocolError::new(ErrorCode::LimitExceeded, e))?;
        let ct = self.cipher.seal(&plain)?;
        let len = u32::try_from(ct.len()).map_err(|_| {
            ProtocolError::new(ErrorCode::LimitExceeded, "direct frame length overflow")
        })?;
        self.stream
            .write_all(&len.to_be_bytes())
            .await
            .map_err(|e| {
                ProtocolError::new(ErrorCode::StorageUnavailable, format!("tcp write: {e}"))
            })?;
        self.stream.write_all(&ct).await.map_err(|e| {
            ProtocolError::new(ErrorCode::StorageUnavailable, format!("tcp write: {e}"))
        })?;
        self.stream.flush().await.map_err(|e| {
            ProtocolError::new(ErrorCode::StorageUnavailable, format!("tcp flush: {e}"))
        })?;
        Ok(())
    }

    /// Reads and authenticates a 4-byte length-prefixed AEAD frame.
    pub async fn recv(&mut self) -> Result<AppMessage, ProtocolError> {
        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf).await.map_err(|e| {
            ProtocolError::new(ErrorCode::Cancelled, format!("peer disconnected: {e}"))
        })?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_FRAME_BYTES + 64 {
            return Err(ProtocolError::new(
                ErrorCode::LimitExceeded,
                "direct frame length outside allowed bounds",
            ));
        }
        let mut ct = vec![0u8; len];
        self.stream.read_exact(&mut ct).await.map_err(|e| {
            ProtocolError::new(ErrorCode::Cancelled, format!("peer disconnected: {e}"))
        })?;
        let plain = self.cipher.open(&ct)?;
        decode_app_message(&plain).map_err(|e| ProtocolError::new(ErrorCode::InvalidRequest, e))
    }

    /// Shuts down the TCP socket cleanly.
    pub async fn close(&mut self) {
        let _ = self.stream.shutdown().await;
    }
}

/// Installs the `ring` crypto provider for `rustls` once so `wss://` TLS connections
/// never panic with a missing process-level provider.
#[allow(deprecated)]
fn ensure_tls_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Connects to a WebSocket rendezvous endpoint with a bounded connection timeout.
pub async fn connect_rendezvous(url: &str, timeout: Duration) -> Result<ClientWs, ProtocolError> {
    ensure_tls_provider();
    let (ws, _) = tokio::time::timeout(timeout, connect_async(url))
        .await
        .map_err(|_| {
            ProtocolError::new(
                ErrorCode::Timeout,
                format!("timed out connecting to share relay '{url}'"),
            )
        })?
        .map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("failed connecting to share relay '{url}': {e}"),
            )
        })?;
    Ok(ws)
}

/// Connectivity diagnostic (`ctx config check`) that verifies TLS + WebSocket reachability without
/// allocating a slot or sending any capsule data.
pub async fn check_endpoint_connectivity(
    url: &str,
    timeout: Duration,
) -> Result<u128, ProtocolError> {
    let started = tokio::time::Instant::now();
    let mut ws = connect_rendezvous(url, timeout).await?;
    let _ = ws.close(None).await;
    Ok(started.elapsed().as_millis())
}

/// Sends one JSON-encoded rendezvous control message over WebSocket.
pub async fn send_rendezvous_msg(
    ws: &mut ClientWs,
    msg: &RendezvousClientMsg,
) -> Result<(), ProtocolError> {
    let json = serde_json::to_string(msg)
        .map_err(|e| ProtocolError::new(ErrorCode::InternalError, format!("encode ws: {e}")))?;
    if json.len() > MAX_FRAME_BYTES * 2 {
        return Err(ProtocolError::new(
            ErrorCode::LimitExceeded,
            "outbound rendezvous message exceeds frame cap",
        ));
    }
    ws.send(Message::Text(json.into())).await.map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("send to relay failed: {e}"),
        )
    })
}

/// Receives the next JSON-encoded rendezvous message from WebSocket (ignoring Ping/Pong).
pub async fn recv_rendezvous_msg(ws: &mut ClientWs) -> Result<RendezvousServerMsg, ProtocolError> {
    loop {
        match ws.next().await {
            Some(Ok(Message::Text(txt))) => {
                if txt.len() > MAX_FRAME_BYTES * 2 {
                    return Err(ProtocolError::new(
                        ErrorCode::LimitExceeded,
                        "incoming relay message exceeded maximum allowed length",
                    ));
                }
                return serde_json::from_str(&txt).map_err(|e| {
                    ProtocolError::new(
                        ErrorCode::InvalidRequest,
                        format!("malformed message from relay: {e}"),
                    )
                });
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            Some(Ok(Message::Close(_))) | None => {
                return Err(ProtocolError::new(
                    ErrorCode::Cancelled,
                    "relay connection closed",
                ));
            }
            Some(Ok(Message::Binary(_) | Message::Frame(_))) => {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    "unexpected binary frame on rendezvous channel",
                ));
            }
            Some(Err(e)) => {
                return Err(ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("relay read error: {e}"),
                ));
            }
        }
    }
}

/// Maps server error codes onto stable local [`ProtocolError`] codes.
pub fn map_server_error(code: crate::wire::ServerErrorCode, message: &str) -> ProtocolError {
    use crate::wire::ServerErrorCode;
    let ec = match code {
        ServerErrorCode::CapacityExhausted | ServerErrorCode::RateLimited => {
            ErrorCode::LimitExceeded
        }
        ServerErrorCode::SlotNotFound => ErrorCode::NotFound,
        ServerErrorCode::SlotAlreadyPaired | ServerErrorCode::Revoked => ErrorCode::Forbidden,
        ServerErrorCode::Unauthorized => ErrorCode::Unauthorized,
        ServerErrorCode::EpochMismatch => ErrorCode::RevisionConflict,
        ServerErrorCode::Expired => ErrorCode::Timeout,
        ServerErrorCode::InvalidMessage | ServerErrorCode::AppMismatch => ErrorCode::InvalidRequest,
        ServerErrorCode::InternalError => ErrorCode::InternalError,
    };
    ProtocolError::new(ec, message)
}

/// Binds an ephemeral local TCP listener for optional direct transit (only when `relay_only == false`).
pub async fn bind_direct_tcp_listener() -> Option<(TcpListener, Vec<String>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await.ok()?;
    let addr = listener.local_addr().ok()?;
    Some((listener, vec![addr.to_string()]))
}

/// Attempts to accept one authenticated direct TCP connection matching `expected_token_hex` within `timeout`.
pub async fn accept_direct_tcp(
    listener: TcpListener,
    expected_token_hex: &str,
    timeout: Duration,
) -> Option<TcpStream> {
    let expected = expected_token_hex.as_bytes();
    tokio::time::timeout(timeout, async move {
        let (mut stream, _) = listener.accept().await.ok()?;
        let _ = stream.set_nodelay(true);
        let mut token_buf = vec![0u8; expected.len()];
        stream.read_exact(&mut token_buf).await.ok()?;
        if token_buf != expected {
            return None;
        }
        stream.write_all(b"CTX_DIRECT_OK").await.ok()?;
        stream.flush().await.ok()?;
        Some(stream)
    })
    .await
    .ok()
    .flatten()
}

/// Attempts to connect to one of the sender's direct TCP hints and authenticate with `token_hex`.
pub async fn dial_direct_tcp(
    addrs: &[String],
    token_hex: &str,
    timeout: Duration,
) -> Option<TcpStream> {
    for addr in addrs {
        let attempt = tokio::time::timeout(timeout, async {
            let mut stream = TcpStream::connect(addr).await.ok()?;
            let _ = stream.set_nodelay(true);
            stream.write_all(token_hex.as_bytes()).await.ok()?;
            stream.flush().await.ok()?;
            let mut ack = [0u8; 13];
            stream.read_exact(&mut ack).await.ok()?;
            if &ack == b"CTX_DIRECT_OK" {
                Some(stream)
            } else {
                None
            }
        })
        .await;
        if let Ok(Some(stream)) = attempt {
            return Some(stream);
        }
    }
    None
}
