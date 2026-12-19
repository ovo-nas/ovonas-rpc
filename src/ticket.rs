//! 一次性授权令牌（ADR-0002）。
//!
//! 设计要点：
//! - 令牌由 **Helper 自己签发**，Core 无法伪造（Core 即使被攻破也拿不到签名密钥）；
//! - 绑定 `op_type / target_stable_id / operation_digest / nonce / expires_at`；
//! - 一次使用后立即失效（nonce 进入已消费集合，并定期按过期时间清理）；
//! - 密码不进入令牌，也不写日志。

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use ovonas_common::error::{Problem, codes};
use ovonas_common::ids::TicketId;
use ovonas_common::rpc::{OperationKind, Ticket, TicketGrant, TicketToken};

type HmacSha256 = Hmac<Sha256>;

/// 令牌校验失败原因。
#[derive(Debug, thiserror::Error)]
pub enum TicketError {
    #[error("令牌格式错误")]
    Malformed,
    #[error("令牌签名无效")]
    BadSignature,
    #[error("令牌已过期")]
    Expired,
    #[error("令牌已被使用")]
    Consumed,
    #[error("令牌绑定的操作类型不匹配")]
    OperationMismatch,
    #[error("令牌绑定的目标不匹配")]
    TargetMismatch,
    #[error("令牌绑定的操作摘要不匹配")]
    DigestMismatch,
    #[error("令牌消费状态持久化失败：{0}")]
    Storage(String),
}

impl From<TicketError> for Problem {
    fn from(value: TicketError) -> Self {
        let code = match value {
            TicketError::Malformed => codes::RPC_TICKET_INVALID,
            TicketError::BadSignature => codes::RPC_TICKET_INVALID,
            TicketError::Expired => codes::RPC_TICKET_EXPIRED,
            TicketError::Consumed => codes::RPC_TICKET_CONSUMED,
            TicketError::OperationMismatch
            | TicketError::TargetMismatch
            | TicketError::DigestMismatch => codes::RPC_TARGET_MISMATCH,
            TicketError::Storage(_) => codes::INTERNAL,
        };
        Problem::new(code, value.to_string())
    }
}

/// 令牌签发与校验器。只应存在于 Helper 进程内。
#[derive(Debug)]
pub struct TicketSigner {
    key: Vec<u8>,
    ttl: Duration,
    consumed: Mutex<HashMap<TicketId, DateTime<Utc>>>,
    consumed_path: Option<PathBuf>,
}

impl TicketSigner {
    fn hmac(&self) -> HmacSha256 {
        match HmacSha256::new_from_slice(&self.key) {
            Ok(mac) => mac,
            // HMAC-SHA256 接受任意长度密钥，这里不可能失败。
            Err(_) => unreachable!("HMAC-SHA256 接受任意长度密钥"),
        }
    }

    /// 使用给定密钥构造。密钥长度不得少于 32 字节。
    pub fn new(key: Vec<u8>, ttl: Duration) -> Result<Self, Problem> {
        if key.len() < 32 {
            return Err(Problem::new(
                codes::INTERNAL,
                "一次性授权签名密钥长度不足 32 字节",
            ));
        }
        Ok(Self {
            key,
            ttl,
            consumed: Mutex::new(HashMap::new()),
            consumed_path: None,
        })
    }

    /// 从文件加载密钥；文件不存在时生成 32 字节随机密钥并以 0600 写入。
    ///
    /// 安全要求（2026-12-16）：拒绝符号链接/非普通文件、权限过宽的文件，
    /// 并用 `O_NOFOLLOW` 打开，避免被同目录的低权限进程替换。
    pub fn load_or_create(path: impl AsRef<Path>, ttl: Duration) -> std::io::Result<Self> {
        let path = path.as_ref();
        let key = match std::fs::symlink_metadata(path) {
            Ok(metadata) => {
                if !metadata.file_type().is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "ticket key 必须是普通文件（拒绝符号链接/目录）",
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    if metadata.mode() & 0o077 != 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "ticket key 权限必须为 0600/0640（不能允许其它用户读取）",
                        ));
                    }
                }
                read_key_file(path)?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let key = random_key();
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    options.mode(0o600);
                }
                let mut file = options.open(path)?;
                file.write_all(&key)?;
                file.sync_all()?;
                key
            }
            Err(error) => return Err(error),
        };

        let consumed_path = path.with_extension("consumed");
        let consumed = load_consumed_state(&consumed_path, Utc::now())?;
        let mut signer = Self::new(key, ttl).map_err(std::io::Error::other)?;
        signer.consumed = Mutex::new(consumed);
        signer.consumed_path = Some(consumed_path);
        Ok(signer)
    }

    /// 签发令牌。
    pub fn issue(
        &self,
        op: OperationKind,
        target: impl Into<String>,
        operation_digest: impl Into<String>,
    ) -> TicketGrant {
        let now = Utc::now();

        // 签发时顺手清理已过期的 nonce，防止已消费表随长期运行无限增长。
        if let Ok(mut consumed) = self.consumed.lock() {
            consumed.retain(|_, expires_at| *expires_at > now);
        }

        let ticket = Ticket {
            op,
            target: target.into(),
            operation_digest: operation_digest.into(),
            nonce: TicketId::new(),
            issued_at: now,
            expires_at: now + self.ttl,
        };

        let token = self.sign(&ticket);
        TicketGrant {
            token,
            op: ticket.op,
            target: ticket.target.clone(),
            expires_at: ticket.expires_at,
        }
    }

    fn sign(&self, ticket: &Ticket) -> TicketToken {
        let payload = serde_json::to_vec(ticket).unwrap_or_default();
        let mut mac = self.hmac();
        mac.update(&payload);
        let signature = hex(&mac.finalize().into_bytes());
        TicketToken::new(format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&payload),
            signature
        ))
    }

    /// 校验并消费令牌。校验顺序：签名 → 过期 → 绑定关系 → 重放。
    pub fn verify_and_consume(
        &self,
        token: &TicketToken,
        op: OperationKind,
        target: &str,
        operation_digest: &str,
        now: DateTime<Utc>,
    ) -> Result<Ticket, TicketError> {
        let (payload_b64, signature_hex) = token
            .as_str()
            .split_once('.')
            .ok_or(TicketError::Malformed)?;

        let payload = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| TicketError::Malformed)?;
        let signature = unhex(signature_hex).ok_or(TicketError::Malformed)?;

        let mut mac = self.hmac();
        mac.update(&payload);
        mac.verify_slice(&signature)
            .map_err(|_| TicketError::BadSignature)?;

        let ticket: Ticket =
            serde_json::from_slice(&payload).map_err(|_| TicketError::Malformed)?;

        if ticket.is_expired(now) {
            return Err(TicketError::Expired);
        }
        if ticket.op != op {
            return Err(TicketError::OperationMismatch);
        }
        if ticket.target != target {
            return Err(TicketError::TargetMismatch);
        }
        if ticket.operation_digest != operation_digest {
            return Err(TicketError::DigestMismatch);
        }

        {
            // 锁中毒说明有其他线程 panic；票据表本身仍是完整数据，继续使用。
            let mut consumed = match self.consumed.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            consumed.retain(|_, expires_at| *expires_at > now);
            if consumed.contains_key(&ticket.nonce) {
                return Err(TicketError::Consumed);
            }
            if let Some(path) = &self.consumed_path {
                append_consumed(path, ticket.nonce, ticket.expires_at)
                    .map_err(|error| TicketError::Storage(error.to_string()))?;
            }
            consumed.insert(ticket.nonce, ticket.expires_at);
        }

        Ok(ticket)
    }
}

fn check_private_regular(path: &Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "票据消费状态必须是普通文件（拒绝符号链接/目录）",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if metadata.mode() & 0o077 != 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "票据消费状态权限必须为 0600",
                    ));
                }
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn load_consumed_state(
    path: &Path,
    now: DateTime<Utc>,
) -> std::io::Result<HashMap<TicketId, DateTime<Utc>>> {
    if !check_private_regular(path)? {
        return Ok(HashMap::new());
    }
    const O_NOFOLLOW: i32 = 0o400000;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    let mut text = String::new();
    use std::io::Read as _;
    file.read_to_string(&mut text)?;
    let mut consumed = HashMap::new();
    let mut pruned = false;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(nonce_text) = parts.next() else {
            continue;
        };
        let Some(expires_text) = parts.next() else {
            continue;
        };
        let Ok(nonce) = nonce_text.parse::<TicketId>() else {
            continue;
        };
        let Ok(expires_secs) = expires_text.parse::<i64>() else {
            continue;
        };
        let Some(expires_at) = DateTime::<Utc>::from_timestamp(expires_secs, 0) else {
            continue;
        };
        if expires_at > now {
            consumed.insert(nonce, expires_at);
        } else {
            pruned = true;
        }
    }
    if pruned {
        rewrite_consumed_state(path, &consumed)?;
    }
    Ok(consumed)
}

fn rewrite_consumed_state(
    path: &Path,
    consumed: &HashMap<TicketId, DateTime<Utc>>,
) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let temp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4().simple()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    for (nonce, expires_at) in consumed {
        writeln!(file, "{nonce} {}", expires_at.timestamp())?;
    }
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&temp);
    })?;
    let _ = parent;
    Ok(())
}

fn append_consumed(path: &Path, nonce: TicketId, expires_at: DateTime<Utc>) -> std::io::Result<()> {
    let _ = check_private_regular(path)?;
    const O_NOFOLLOW: i32 = 0o400000;
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600).custom_flags(O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    writeln!(file, "{nonce} {}", expires_at.timestamp())?;
    file.sync_data()
}

fn read_key_file(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    // Linux O_NOFOLLOW；rpc crate 不引入 unsafe，也不依赖 libc。
    const O_NOFOLLOW: i32 = 0o400000;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    let mut key = Vec::new();
    file.read_to_end(&mut key)?;
    if key.len() < 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ticket key 长度不足 32 字节",
        ));
    }
    Ok(key)
}

fn random_key() -> Vec<u8> {
    // UUID v4 使用系统 CSPRNG；两个 UUID 提供 256 位随机性。
    let mut key = Vec::with_capacity(32);
    key.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    key.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    key
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    for chunk in text.as_bytes().chunks(2) {
        let high = (chunk[0] as char).to_digit(16)?;
        let low = (chunk[1] as char).to_digit(16)?;
        bytes.push(u8::try_from(high * 16 + low).ok()?);
    }
    Some(bytes)
}

#[cfg(test)]
mod consumed_tests {
    use super::*;

    #[test]
    fn consumed_nonce_survives_signer_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("ticket.key");
        let ttl = Duration::seconds(120);
        let signer = TicketSigner::load_or_create(&key_path, ttl).expect("signer");
        let grant = signer.issue(OperationKind::DiskWipe, "/dev/disk/by-id/ata-x", "digest");
        let now = Utc::now();
        signer
            .verify_and_consume(
                &grant.token,
                OperationKind::DiskWipe,
                "/dev/disk/by-id/ata-x",
                "digest",
                now,
            )
            .expect("首次消费成功");
        drop(signer);

        let reloaded = TicketSigner::load_or_create(&key_path, ttl).expect("reload");
        assert!(matches!(
            reloaded.verify_and_consume(
                &grant.token,
                OperationKind::DiskWipe,
                "/dev/disk/by-id/ata-x",
                "digest",
                now,
            ),
            Err(TicketError::Consumed)
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> TicketSigner {
        TicketSigner::new(vec![7_u8; 32], Duration::seconds(120)).expect("signer")
    }

    #[test]
    fn issue_and_consume() {
        let signer = signer();
        let grant = signer.issue(OperationKind::DiskWipe, "/dev/disk/by-id/ata-x", "digest");
        let ticket = signer
            .verify_and_consume(
                &grant.token,
                OperationKind::DiskWipe,
                "/dev/disk/by-id/ata-x",
                "digest",
                Utc::now(),
            )
            .expect("valid ticket");
        assert_eq!(ticket.op, OperationKind::DiskWipe);
    }

    #[test]
    fn ticket_is_single_use() {
        let signer = signer();
        let grant = signer.issue(OperationKind::DiskWipe, "/dev/disk/by-id/ata-x", "digest");
        let now = Utc::now();
        signer
            .verify_and_consume(
                &grant.token,
                OperationKind::DiskWipe,
                "/dev/disk/by-id/ata-x",
                "digest",
                now,
            )
            .expect("first use");
        assert!(matches!(
            signer.verify_and_consume(
                &grant.token,
                OperationKind::DiskWipe,
                "/dev/disk/by-id/ata-x",
                "digest",
                now
            ),
            Err(TicketError::Consumed)
        ));
    }

    #[test]
    fn target_and_digest_are_bound() {
        let signer = signer();
        let grant = signer.issue(OperationKind::DiskWipe, "/dev/disk/by-id/ata-x", "digest");
        assert!(matches!(
            signer.verify_and_consume(
                &grant.token,
                OperationKind::DiskWipe,
                "/dev/disk/by-id/ata-y",
                "digest",
                Utc::now()
            ),
            Err(TicketError::TargetMismatch)
        ));
        assert!(matches!(
            signer.verify_and_consume(
                &grant.token,
                OperationKind::DiskWipe,
                "/dev/disk/by-id/ata-x",
                "other",
                Utc::now()
            ),
            Err(TicketError::DigestMismatch)
        ));
        assert!(matches!(
            signer.verify_and_consume(
                &grant.token,
                OperationKind::Mount,
                "/dev/disk/by-id/ata-x",
                "digest",
                Utc::now()
            ),
            Err(TicketError::OperationMismatch)
        ));
    }

    #[test]
    fn expired_ticket_is_rejected() {
        let signer = signer();
        let grant = signer.issue(OperationKind::Mount, "/dev/disk/by-id/ata-x", "digest");
        let later = grant.expires_at + Duration::seconds(1);
        assert!(matches!(
            signer.verify_and_consume(
                &grant.token,
                OperationKind::Mount,
                "/dev/disk/by-id/ata-x",
                "digest",
                later
            ),
            Err(TicketError::Expired)
        ));
    }

    #[test]
    fn key_file_permissions_and_symlink_are_rejected() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("ticket.key");
        std::fs::write(&path, vec![1_u8; 32]).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(TicketSigner::load_or_create(&path, Duration::seconds(120)).is_err());

        let target = dir.path().join("real.key");
        std::fs::write(&target, vec![2_u8; 32]).expect("write");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(TicketSigner::load_or_create(&link, Duration::seconds(120)).is_err());
    }

    #[test]
    fn forged_token_is_rejected() {
        let signer = signer();
        let other = TicketSigner::new(vec![9_u8; 32], Duration::seconds(120)).expect("signer");
        let grant = other.issue(OperationKind::Mount, "/dev/disk/by-id/ata-x", "digest");
        assert!(matches!(
            signer.verify_and_consume(
                &grant.token,
                OperationKind::Mount,
                "/dev/disk/by-id/ata-x",
                "digest",
                Utc::now()
            ),
            Err(TicketError::BadSignature)
        ));
    }
}
