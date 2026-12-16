//! Core 侧的 Helper 客户端。

use std::path::PathBuf;
use std::time::Duration;

use ovonas_common::error::Problem;
use ovonas_common::rpc::{Request, Response, RpcResult};
use tokio::net::UnixStream;

use crate::frame::{FrameError, read_frame, write_frame};
use crate::peer::ensure_peer;

/// 客户端错误。
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("无法连接 Helper socket：{0}")]
    Connect(#[source] std::io::Error),
    #[error("与 Helper 通信失败：{0}")]
    Transport(#[source] FrameError),
    #[error("Helper 返回错误：{0}")]
    Denied(Problem),
    #[error("RPC 响应不合法：{0}")]
    Protocol(String),
    #[error("Helper 响应超时")]
    Timeout,
}

impl From<Problem> for ClientError {
    fn from(value: Problem) -> Self {
        Self::Denied(value)
    }
}

/// Helper 客户端。**只做传输与对端校验，不做任何业务判断。**
#[derive(Debug, Clone)]
pub struct HelperClient {
    socket: PathBuf,
    peer_uid: u32,
    timeout: Duration,
}

impl HelperClient {
    #[must_use]
    pub fn new(socket: impl Into<PathBuf>, peer_uid: u32, timeout: Duration) -> Self {
        Self {
            socket: socket.into(),
            peer_uid,
            timeout,
        }
    }

    #[must_use]
    pub fn socket(&self) -> &std::path::Path {
        &self.socket
    }

    /// 发起一次调用，使用客户端默认超时。
    pub async fn call(&self, request: &Request) -> Result<RpcResult, ClientError> {
        self.call_with_timeout(request, self.timeout).await
    }

    /// 发起一次调用并覆盖本次超时（例如整盘写零需要数小时）。
    pub async fn call_with_timeout(
        &self,
        request: &Request,
        timeout: std::time::Duration,
    ) -> Result<RpcResult, ClientError> {
        let request_id = request.id();
        let expected_peer = self.peer_uid;

        let exchange = async move {
            let mut stream = UnixStream::connect(&self.socket)
                .await
                .map_err(ClientError::Connect)?;

            ensure_peer(&stream, expected_peer, "Core")
                .await
                .map_err(ClientError::Denied)?;

            let payload = serde_json::to_vec(request)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            write_frame(&mut stream, &payload)
                .await
                .map_err(ClientError::Transport)?;

            let frame = read_frame(&mut stream)
                .await
                .map_err(ClientError::Transport)?;

            let response: Response = serde_json::from_slice(&frame)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;

            if response.protocol != ovonas_common::RPC_PROTOCOL_VERSION {
                return Err(ClientError::Protocol(format!(
                    "响应协议版本不匹配：期望 {}，收到 {}",
                    ovonas_common::RPC_PROTOCOL_VERSION,
                    response.protocol
                )));
            }

            if response.id != request_id {
                return Err(ClientError::Protocol(
                    "响应 ID 与请求 ID 不一致（可能串包）".to_owned(),
                ));
            }

            response.into_result().map_err(ClientError::Denied)
        };

        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| ClientError::Timeout)?
    }
}
