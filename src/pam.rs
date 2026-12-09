//! 密码校验抽象。
//!
//! 规格要求用 PAM service `ovonas` 校验 sudo 密码（ADR-0002）。PAM 是 C 库，
//! 绑定实现需要 `unsafe`；本 workspace 默认 `unsafe_code = "forbid"`，
//! 因此这里只定义**契约**，并提供两种实现：
//!
//! - [`RejectingVerifier`]：默认实现，fail-closed，任何二次认证都会被拒绝；
//! - [`StaticVerifier`]（`dev-auth` feature）：仅测试用，绝不可进入发布构建。
//!
//! 生产实现建议放在独立的 `ovonas-pam` crate 中，单独评审 `unsafe` 与 PAM conv 回调。

use ovonas_common::secret::SecretString;

/// 校验失败原因。
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("当前构建未启用 PAM 密码校验（fail-closed）")]
    Unavailable,
    #[error("密码错误")]
    Rejected,
    #[error("账号被锁定或不允许登录")]
    Locked,
    #[error("PAM 内部错误：{0}")]
    Internal(String),
}

/// 密码校验器。
pub trait PasswordVerifier: Send + Sync + std::fmt::Debug {
    /// 校验 `user` 的密码。实现方必须保证密码不被记录、不被缓存。
    fn verify(&self, user: &str, password: &SecretString) -> Result<(), VerifyError>;
}

/// 默认：拒绝一切二次认证（fail-closed）。
#[derive(Debug, Default, Clone, Copy)]
pub struct RejectingVerifier;

impl PasswordVerifier for RejectingVerifier {
    fn verify(&self, _user: &str, _password: &SecretString) -> Result<(), VerifyError> {
        Err(VerifyError::Unavailable)
    }
}

/// 仅供开发/测试：把密码与给定明文比较。
///
/// 该类型只在 `dev-auth` feature 下编译，且必须同时满足"未以 root 运行"或显式环境变量，
/// 避免被误用于生产。见 README 的"开发模式"。
#[cfg(feature = "dev-auth")]
#[derive(Debug, Clone)]
pub struct StaticVerifier {
    user: String,
    password: SecretString,
}

#[cfg(feature = "dev-auth")]
impl StaticVerifier {
    #[must_use]
    pub fn new(user: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            user: user.into(),
            password: SecretString::new(password),
        }
    }
}

#[cfg(feature = "dev-auth")]
impl PasswordVerifier for StaticVerifier {
    fn verify(&self, user: &str, password: &SecretString) -> Result<(), VerifyError> {
        if user != self.user {
            return Err(VerifyError::Rejected);
        }
        // 固定时间比较，避免明显的时序侧信道。
        let expected = self.password.expose().as_bytes();
        let actual = password.expose().as_bytes();
        let mut diff = u8::from(expected.len() != actual.len());
        for (a, b) in expected.iter().zip(actual.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(())
        } else {
            Err(VerifyError::Rejected)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_fail_closed() {
        let verifier = RejectingVerifier;
        let result = verifier.verify("alice", &SecretString::new("whatever"));
        assert!(matches!(result, Err(VerifyError::Unavailable)));
    }

    #[cfg(feature = "dev-auth")]
    #[test]
    fn static_verifier_checks_credentials() {
        let verifier = StaticVerifier::new("alice", "s3cret");
        assert!(
            verifier
                .verify("alice", &SecretString::new("s3cret"))
                .is_ok()
        );
        assert!(
            verifier
                .verify("alice", &SecretString::new("wrong"))
                .is_err()
        );
        assert!(
            verifier
                .verify("bob", &SecretString::new("s3cret"))
                .is_err()
        );
    }
}
