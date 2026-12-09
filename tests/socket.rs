#![allow(clippy::unwrap_used, clippy::expect_used)]

//! socket 层集成测试：SO_PEERCRED 白名单与端到端 RPC 往返。
//!
//! 覆盖 P0 验收项："非 nas 进程连接 socket 被拒绝"。

use std::os::unix::fs::MetadataExt as _;
use std::time::Duration;

use ovonas_common::rpc::{PingParams, Request, Response, RpcRequest, RpcResult};
use ovonas_rpc::server::{ServerConfig, serve};
use ovonas_rpc::{ClientError, HelperClient};

/// 当前进程的 euid（`/proc/self` 的所有者）。
fn euid() -> u32 {
    std::fs::metadata("/proc/self")
        .map(|meta| meta.uid())
        .expect("/proc/self 可读")
}

fn start_server(socket: std::path::PathBuf, allowed_uid: u32) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let config = ServerConfig {
            socket_path: socket,
            allowed_uid,
            socket_mode: 0o600,
        };
        let _ = serve(config, |request: Request| async move {
            match request.body {
                RpcRequest::Ping(params) => Response::ok(
                    request.id,
                    RpcResult::Pong(ovonas_common::rpc::Pong {
                        version: "test".to_owned(),
                        uptime_secs: 0,
                        echo: params.echo,
                    }),
                ),
                _ => Response::denied(
                    request.id,
                    ovonas_common::error::Problem::new("rpc.unknown_method", "test 只实现 ping"),
                ),
            }
        })
        .await;
    })
}

async fn wait_for_socket(path: &std::path::Path) {
    for _ in 0..100 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("socket {} 未在预期时间内创建", path.display());
}

#[tokio::test]
async fn round_trip_over_unix_socket() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("helper.sock");
    let uid = euid();

    let server = start_server(socket.clone(), uid);
    wait_for_socket(&socket).await;

    let client = HelperClient::new(socket.clone(), uid, Duration::from_secs(5));
    let request = Request::new(RpcRequest::Ping(PingParams {
        echo: Some("hello".to_owned()),
    }));

    match client.call(&request).await.expect("调用成功") {
        RpcResult::Pong(pong) => {
            assert_eq!(pong.version, "test");
            assert_eq!(pong.echo.as_deref(), Some("hello"));
        }
        other => panic!("期望 Pong，实际 {other:?}"),
    }

    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[tokio::test]
async fn peer_with_wrong_uid_is_disconnected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("helper-strict.sock");
    let uid = euid();
    let wrong_uid = uid.wrapping_add(1);

    let server = start_server(socket.clone(), uid.wrapping_add(1));
    wait_for_socket(&socket).await;

    let client = HelperClient::new(socket.clone(), wrong_uid, Duration::from_secs(5));
    let request = Request::new(RpcRequest::Ping(PingParams::default()));

    let result = client.call(&request).await;
    assert!(
        matches!(
            result,
            Err(ClientError::Transport(_)) | Err(ClientError::Denied(_))
        ),
        "非白名单 uid 必须被拒绝，实际 {result:?}"
    );

    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[tokio::test]
async fn shutdown_signal_stops_accept_loop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("shutdown.sock");
    let uid = euid();

    let listener = tokio::net::UnixListener::bind(&socket).expect("bind");
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        ovonas_rpc::server::serve_on_with_shutdown(
            listener,
            uid,
            |request: Request| async move {
                Response::ok(
                    request.id,
                    RpcResult::Pong(ovonas_common::rpc::Pong {
                        version: "test".to_owned(),
                        uptime_secs: 0,
                        echo: None,
                    }),
                )
            },
            async move {
                let _ = stop_rx.await;
            },
        )
        .await
    });

    stop_tx.send(()).expect("发送关闭信号");
    let result = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("accept 循环应在关闭信号后退出")
        .expect("join");
    assert!(result.is_ok());
}
