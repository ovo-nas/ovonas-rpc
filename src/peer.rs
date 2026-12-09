//! `SO_PEERCRED` 校验。
//!
//! 规则（§2.1）：Helper 只接受 uid == `nas` 的连接；Core 只接受 uid == 0 的 Helper。
//! 校验必须在读取任何帧**之前**完成。

use ovonas_common::error::{Problem, codes};
use tokio::net::UnixStream;

/// 读取对端 uid。
pub async fn peer_uid(stream: &UnixStream) -> std::io::Result<u32> {
    let cred = stream.peer_cred()?;
    Ok(cred.uid())
}

/// 校验对端 uid；不匹配时返回结构化错误。
pub async fn ensure_peer(
    stream: &UnixStream,
    expected_uid: u32,
    role: &'static str,
) -> Result<(), Problem> {
    let uid = peer_uid(stream).await.map_err(|error| {
        Problem::new(codes::RPC_PEER_REJECTED, "无法读取对端凭据").with_detail(error.to_string())
    })?;

    if uid != expected_uid {
        return Err(Problem::new(
            codes::RPC_PEER_REJECTED,
            format!("{role} 拒绝 uid={uid} 的连接（要求 uid={expected_uid}）"),
        ));
    }

    Ok(())
}
