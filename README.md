# ovonas-rpc

ovoNAS Core ↔ Root Helper 传输层与票据/PAM 抽象。

## 内容

- Unix domain socket 客户端/服务端；支持 systemd socket activation（`LISTEN_FDS`）。
- 对端校验：`SO_PEERCRED`，只接受 `helper.core_uid` 的连接（=0 fail-closed）。
- 帧协议：4 字节大端长度 + JSON；最大 1 MiB；未知方法稳定拒绝。
- `TicketSigner` / `VerifyError`：HMAC-SHA256 一次性票据签发、校验、消费（绑定 op/target/digest/nonce/expiry）。
- `PasswordVerifier` trait：生产由 Helper 侧 PAM 实现，测试/开发可注入 dev-auth。
- `HelperClient`：超时、连接失败映射、`call_with_timeout` 长任务支持。

## 安全属性

- Helper socket 权限 `0600`，仅 Core 用户可连接。
- 票据密钥只由 Helper 读取；Core 只能请求 Helper 消费票据。
- 所有帧长度先校验，防止超大分配；错误统一映射到 `Problem`。

## 构建

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## 版本与许可

当前 `0.1.0`（Demo 基线）。AGPL-3.0-or-later，见 [LICENSE](LICENSE)。
