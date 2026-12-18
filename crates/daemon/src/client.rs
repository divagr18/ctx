use std::time::Duration;

use ctx_protocol::error::{ErrorCode, ProtocolError};
use serde_json::Value;
use uuid::Uuid;

use crate::framing::{read_frame, write_frame, RpcRequest, RpcResponse, StreamFrame};

#[cfg(windows)]
use crate::ipc_windows::connect_pipe_with_retry;
#[cfg(windows)]
use tokio::net::windows::named_pipe::NamedPipeClient;

/// Async Windows named-pipe client for talking to the local `ctx-daemon`.
#[cfg(windows)]
#[derive(Debug)]
pub struct DaemonClient {
    pipe_name: String,
    stream: NamedPipeClient,
}

#[cfg(windows)]
impl DaemonClient {
    pub async fn connect(
        pipe_name: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, ProtocolError> {
        let pipe_name = pipe_name.into();
        let stream = connect_pipe_with_retry(&pipe_name, timeout).await?;
        Ok(Self { pipe_name, stream })
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Reconnects to the daemon pipe (e.g., after daemon restart).
    pub async fn reconnect(&mut self, timeout: Duration) -> Result<(), ProtocolError> {
        self.stream = connect_pipe_with_retry(&self.pipe_name, timeout).await?;
        Ok(())
    }

    /// Sends one RPC request and awaits its response.
    pub async fn call(
        &mut self,
        method: &str,
        params: Value,
    ) -> Result<RpcResponse, ProtocolError> {
        let req = RpcRequest {
            request_id: Uuid::now_v7().hyphenated().to_string(),
            method: method.to_string(),
            params,
            timeout_ms: Some(15_000),
        };
        write_frame(&mut self.stream, &req).await?;
        let resp = read_frame::<NamedPipeClient, RpcResponse>(&mut self.stream)
            .await?
            .ok_or_else(|| {
                ProtocolError::new(ErrorCode::StorageUnavailable, "daemon closed connection")
            })?;
        Ok(resp)
    }

    /// Reads the next server-pushed `StreamFrame` after calling `events.subscribe`.
    pub async fn next_stream_frame(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<StreamFrame>, ProtocolError> {
        match tokio::time::timeout(
            timeout,
            read_frame::<NamedPipeClient, StreamFrame>(&mut self.stream),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => Err(ProtocolError::new(
                ErrorCode::Timeout,
                "timed out waiting for stream event",
            )),
        }
    }
}
