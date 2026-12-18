use ctx_protocol::error::{ErrorCode, ErrorEnvelope, ProtocolError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Frame magic bytes (`"CX"`).
pub const FRAME_MAGIC: [u8; 2] = *b"CX";

/// Current wire framing protocol version.
pub const FRAME_VERSION: u8 = 1;

/// Maximum single control message size (4 MiB per `spec/OPERATIONS.md`).
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// RPC request frame sent from client to daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcRequest {
    pub request_id: String,
    pub method: String,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// RPC response frame sent from daemon to client.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcResponse {
    pub request_id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorEnvelope>,
}

impl RpcResponse {
    pub fn ok(request_id: String, result: Value) -> Self {
        Self {
            request_id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(request_id: String, err: ProtocolError) -> Self {
        Self {
            request_id: request_id.clone(),
            ok: false,
            result: None,
            error: Some(err.into_envelope(Some(request_id))),
        }
    }
}

/// Server-pushed frame on an active `events.subscribe` stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum StreamFrame {
    Event {
        cursor: i64,
        capsule_id: String,
        revision_id: String,
        event_kind: String,
    },
    ResyncRequired {
        latest_cursor: i64,
        reason: String,
    },
    Revoked {
        reason: String,
    },
}

/// Writes a length-prefixed versioned JSON frame.
pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), ProtocolError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)
        .map_err(|e| ProtocolError::new(ErrorCode::InternalError, format!("frame encode: {e}")))?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(ProtocolError::new(
            ErrorCode::LimitExceeded,
            "IPC frame exceeds 4 MiB maximum size",
        ));
    }

    let mut header = [0u8; 8];
    header[0..2].copy_from_slice(&FRAME_MAGIC);
    header[2] = FRAME_VERSION;
    header[3] = 0;
    header[4..8].copy_from_slice(&(payload.len() as u32).to_be_bytes());

    writer.write_all(&header).await.map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("ipc write: {e}"))
    })?;
    writer.write_all(&payload).await.map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("ipc write: {e}"))
    })?;
    writer.flush().await.map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("ipc flush: {e}"))
    })?;
    Ok(())
}

/// Reads a length-prefixed versioned JSON frame. Returns `Ok(None)` on clean EOF.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>, ProtocolError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut header = [0u8; 8];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => return Ok(None),
        Err(e) => {
            return Err(ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("ipc read header: {e}"),
            ));
        }
    }

    if header[0..2] != FRAME_MAGIC {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "invalid IPC frame magic",
        ));
    }
    if header[2] != FRAME_VERSION {
        return Err(ProtocolError::new(
            ErrorCode::UnsupportedVersion,
            format!("unsupported IPC frame version {}", header[2]),
        ));
    }

    let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(ProtocolError::new(
            ErrorCode::LimitExceeded,
            format!("IPC frame length {len} outside 1..={MAX_FRAME_BYTES}"),
        ));
    }

    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await.map_err(|e| {
        ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!("truncated IPC frame payload: {e}"),
        )
    })?;

    let decoded = serde_json::from_slice(&buf).map_err(|e| {
        ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!("malformed IPC JSON payload: {e}"),
        )
    })?;
    Ok(Some(decoded))
}
