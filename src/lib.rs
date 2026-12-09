//! Core ↔ Root Helper 的传输层。
//!
//! 职责边界（ADR-0009 / ADR-0003）：
//! - Unix domain socket 上的长度前缀 JSON 帧（4 字节大端长度，上限 1 MiB）；
//! - 连接建立后先做 `SO_PEERCRED` 校验，再做任何解析；
//! - 二次认证：Core 转发密码 → Helper 用 PAM 校验 → Helper 自己签发一次性令牌；
//! - 令牌用 HMAC-SHA256 签名，绑定操作类型、目标、操作摘要与有效期。

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod client;
pub mod frame;
pub mod pam;
pub mod peer;
pub mod server;
pub mod ticket;

pub use client::{ClientError, HelperClient};
pub use frame::{MAX_FRAME_BYTES, read_frame, write_frame};
pub use pam::{PasswordVerifier, RejectingVerifier, VerifyError};
pub use peer::ensure_peer;
pub use server::{
    RejectEvent, RejectionHandler, ServerConfig, ServerError, serve,
    serve_on_with_shutdown_observed, serve_with_shutdown_observed,
};
pub use ticket::{TicketError, TicketSigner};
