//! Helper 侧的 socket 服务端。
//!
//! 顺序固定：`accept → SO_PEERCRED → 读帧 → 解码 → 白名单分发 → 写帧`。
//! 任何阶段失败都只影响当前连接，不会拖垮服务。

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

#[cfg(unix)]
use std::os::unix::fs::FileTypeExt as _;

use ovonas_common::error::{Problem, codes};
use ovonas_common::ids::RequestId;
use ovonas_common::rpc::{DecodeError, Request, Response};
use tokio::net::{UnixListener, UnixStream};

use crate::frame::{FrameError, read_frame, write_frame};
use crate::peer::ensure_peer;

/// 一次响应的 boxed future。
pub type BoxFuture = Pin<Box<dyn Future<Output = Response> + Send>>;
/// 白名单分发器。由 Helper 提供，必须对每个方法返回确定性错误或结果。
pub type Handler = Arc<dyn Fn(Request) -> BoxFuture + Send + Sync>;

/// 解码阶段被拒绝的请求（未知方法 / 协议不匹配 / 帧不合法）。
///
/// 这些请求永远不会到达 [`Handler`]，因此需要单独的观察者来写审计。
#[derive(Debug, Clone)]
pub struct RejectEvent {
    /// 能从报文里解析出 `id` 时带上；否则为 `None`。
    pub request_id: Option<RequestId>,
    /// 未知方法时的方法名。
    pub method: Option<String>,
    pub problem: Problem,
}

/// 拒绝事件观察者。由 Helper 注入审计写入；默认实现不做任何事。
pub type RejectionHandler = Arc<dyn Fn(RejectEvent) + Send + Sync>;

/// 服务端参数。
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub socket_path: PathBuf,
    /// 允许连接的 uid（Core 的 `nas` 用户）。
    pub allowed_uid: u32,
    /// socket 权限位，默认 0600。
    pub socket_mode: u32,
}

/// 服务端错误。
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("socket 路径已存在且正在被使用：{0}")]
    AlreadyRunning(PathBuf),
    #[error("socket 操作失败：{0}")]
    Io(#[from] std::io::Error),
}

/// 启动服务端（自行绑定 socket 文件）。
///
/// 生产部署使用 systemd socket activation，此时应由 [`systemd_listener`] 取到
/// 已绑定的 listener 并调用 [`serve_on`]，权限与属主由 systemd 单元保证。
pub async fn serve<H, F>(config: ServerConfig, handler: H) -> Result<(), ServerError>
where
    H: Fn(Request) -> F + Send + Sync + 'static,
    F: Future<Output = Response> + Send + 'static,
{
    prepare_socket_path(&config.socket_path).await?;

    let listener = UnixListener::bind(&config.socket_path)?;
    set_mode(&config.socket_path, config.socket_mode)?;

    tracing::info!(
        socket = %config.socket_path.display(),
        allowed_uid = config.allowed_uid,
        mode = format_args!("{:o}", config.socket_mode),
        "helper RPC 服务已启动（自行绑定）"
    );

    serve_on(listener, config.allowed_uid, handler).await
}

/// 启动服务端并在 `shutdown` 完成时优雅退出（停止 accept，已在处理的连接自行结束）。
pub async fn serve_with_shutdown<H, F, S>(
    config: ServerConfig,
    handler: H,
    shutdown: S,
) -> Result<(), ServerError>
where
    H: Fn(Request) -> F + Send + Sync + 'static,
    F: Future<Output = Response> + Send + 'static,
    S: Future<Output = ()>,
{
    serve_with_shutdown_observed(config, handler, None, shutdown).await
}

/// 与 [`serve_with_shutdown`] 相同，但把解码阶段的拒绝交给 `rejection` 观察者
/// （Helper 用它写审计）。`None` 表示只记 `tracing`。
pub async fn serve_with_shutdown_observed<H, F, S>(
    config: ServerConfig,
    handler: H,
    rejection: Option<RejectionHandler>,
    shutdown: S,
) -> Result<(), ServerError>
where
    H: Fn(Request) -> F + Send + Sync + 'static,
    F: Future<Output = Response> + Send + 'static,
    S: Future<Output = ()>,
{
    prepare_socket_path(&config.socket_path).await?;

    let listener = UnixListener::bind(&config.socket_path)?;
    set_mode(&config.socket_path, config.socket_mode)?;

    tracing::info!(
        socket = %config.socket_path.display(),
        allowed_uid = config.allowed_uid,
        mode = format_args!("{:o}", config.socket_mode),
        "helper RPC 服务已启动（自行绑定）"
    );

    serve_on_with_shutdown_inner(listener, config.allowed_uid, handler, rejection, shutdown).await
}

/// 从 systemd 继承的 fd 中取出监听 socket。
///
/// 返回 `None` 表示当前进程不是由 socket activation 启动的（开发模式），
/// 调用方应回退到 [`serve`]。使用 `listenfd` 而非手写 `from_raw_fd`，避免 `unsafe`。
#[must_use]
pub fn systemd_listener() -> Option<std::io::Result<UnixListener>> {
    let mut listenfds = listenfd::ListenFd::from_env();

    match listenfds.take_unix_listener(0) {
        Ok(Some(std_listener)) => {
            if let Err(error) = std_listener.set_nonblocking(true) {
                return Some(Err(error));
            }
            Some(UnixListener::from_std(std_listener))
        }
        Ok(None) => None,
        Err(error) => Some(Err(error)),
    }
}

/// 在已绑定的 listener 上提供服务。
pub async fn serve_on<H, F>(
    listener: UnixListener,
    allowed_uid: u32,
    handler: H,
) -> Result<(), ServerError>
where
    H: Fn(Request) -> F + Send + Sync + 'static,
    F: Future<Output = Response> + Send + 'static,
{
    serve_on_with_shutdown(listener, allowed_uid, handler, std::future::pending::<()>()).await
}

/// 在已绑定的 listener 上提供服务，并在 `shutdown` 完成时退出 accept 循环。
///
/// 不打断正在处理的请求：已经 spawn 的连接任务会自然结束；进程退出前
/// systemd 的 `TimeoutStopSec` 给它们留出时间。
pub async fn serve_on_with_shutdown<H, F, S>(
    listener: UnixListener,
    allowed_uid: u32,
    handler: H,
    shutdown: S,
) -> Result<(), ServerError>
where
    H: Fn(Request) -> F + Send + Sync + 'static,
    F: Future<Output = Response> + Send + 'static,
    S: Future<Output = ()>,
{
    serve_on_with_shutdown_inner(listener, allowed_uid, handler, None, shutdown).await
}

/// 与 [`serve_on_with_shutdown`] 相同，但注入拒绝事件观察者。
pub async fn serve_on_with_shutdown_observed<H, F, S>(
    listener: UnixListener,
    allowed_uid: u32,
    handler: H,
    rejection: Option<RejectionHandler>,
    shutdown: S,
) -> Result<(), ServerError>
where
    H: Fn(Request) -> F + Send + Sync + 'static,
    F: Future<Output = Response> + Send + 'static,
    S: Future<Output = ()>,
{
    serve_on_with_shutdown_inner(listener, allowed_uid, handler, rejection, shutdown).await
}

async fn serve_on_with_shutdown_inner<H, F, S>(
    listener: UnixListener,
    allowed_uid: u32,
    handler: H,
    rejection: Option<RejectionHandler>,
    shutdown: S,
) -> Result<(), ServerError>
where
    H: Fn(Request) -> F + Send + Sync + 'static,
    F: Future<Output = Response> + Send + 'static,
    S: Future<Output = ()>,
{
    tracing::info!(allowed_uid, "helper RPC 服务已启动");

    let handler: Handler =
        Arc::new(move |request: Request| Box::pin(handler(request)) as BoxFuture);

    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => {
                tracing::info!("收到关闭信号，停止接受新连接");
                return Ok(());
            }
            accepted = listener.accept() => {
                let (stream, _addr) = match accepted {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::warn!(error = %error, "accept 失败");
                        continue;
                    }
                };

                let handler = handler.clone();
                let rejection = rejection.clone();
                tokio::spawn(async move {
                    if let Err(error) =
                        handle_connection(stream, allowed_uid, handler, rejection).await
                    {
                        tracing::warn!(error = %error, "连接处理结束");
                    }
                });
            }
        }
    }
}

async fn prepare_socket_path(path: &Path) -> Result<(), ServerError> {
    match tokio::fs::metadata(path).await {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(ServerError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("{} 已存在且不是 socket", path.display()),
                )));
            }
            // 能连上说明有实例在跑，拒绝启动，避免抢占。
            if UnixStream::connect(path).await.is_ok() {
                return Err(ServerError::AlreadyRunning(path.to_path_buf()));
            }
            tokio::fs::remove_file(path).await?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(ServerError::Io(error)),
    }

    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    let _ = (path, mode);
    Ok(())
}

async fn handle_connection(
    mut stream: UnixStream,
    allowed_uid: u32,
    handler: Handler,
    rejection: Option<RejectionHandler>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if let Err(problem) = ensure_peer(&stream, allowed_uid, "Helper").await {
        tracing::warn!(
            code = %problem.code,
            detail = ?problem.detail,
            "拒绝非 Core 连接"
        );
        return Ok(());
    }

    loop {
        let payload = match read_frame(&mut stream).await {
            Ok(payload) => payload,
            Err(FrameError::UnexpectedEof) => return Ok(()),
            Err(error) => return Err(Box::new(error)),
        };

        let request = match Request::decode(&payload) {
            Ok(request) => request,
            Err(error) => {
                let request_id = peek_request_id(&payload).unwrap_or_default();
                let problem = match &error {
                    DecodeError::UnknownMethod { method } => {
                        tracing::warn!(method = %method, "收到白名单之外的 RPC 方法");
                        Problem::new(
                            codes::RPC_UNKNOWN_METHOD,
                            format!("未授权的 RPC 方法：{method}"),
                        )
                    }
                    other => other.to_problem(),
                };
                let problem = problem.with_trace(request_id.to_string());
                if let Some(rejection) = &rejection {
                    let method = match &error {
                        DecodeError::UnknownMethod { method } => Some(method.clone()),
                        _ => None,
                    };
                    rejection(RejectEvent {
                        request_id: Some(request_id),
                        method,
                        problem: problem.clone(),
                    });
                }
                let response = Response::denied(request_id, problem);
                send(&mut stream, &response).await?;
                continue;
            }
        };

        let response = handler(request).await;
        send(&mut stream, &response).await?;
    }
}

async fn send(
    stream: &mut UnixStream,
    response: &Response,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let payload = serde_json::to_vec(response)?;
    write_frame(stream, &payload).await?;
    Ok(())
}

fn peek_request_id(payload: &[u8]) -> Option<RequestId> {
    let value: serde_json::Value = serde_json::from_slice(payload).ok()?;
    let raw = value.get("id")?.as_str()?;
    raw.parse().ok()
}
