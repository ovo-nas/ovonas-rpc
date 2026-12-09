//! 长度前缀分帧：`u32` 大端长度 + JSON 载荷。
//!
//! 上限 1 MiB（与 [`ovonas_common::rpc::MAX_FRAME_BYTES`] 一致）；
//! 超限时**不读取载荷**直接拒绝，避免被诱导分配大缓冲。

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_FRAME_BYTES: usize = ovonas_common::rpc::MAX_FRAME_BYTES;

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame of {0} bytes exceeds the {MAX_FRAME_BYTES} byte limit")]
    TooLarge(usize),
    #[error("peer closed the connection before sending a complete frame")]
    UnexpectedEof,
}

/// 读取一帧。连接正常关闭返回 [`FrameError::UnexpectedEof`]，调用方据此退出循环。
pub async fn read_frame<R>(reader: &mut R) -> Result<Vec<u8>, FrameError>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0_u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(FrameError::UnexpectedEof);
        }
        Err(error) => return Err(FrameError::Io(error)),
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(len));
    }

    let mut payload = vec![0_u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

/// 写入一帧。
pub async fn write_frame<W>(writer: &mut W, payload: &[u8]) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
{
    if payload.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(payload.len()));
    }

    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge(payload.len()))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn round_trip() {
        let (mut a, mut b) = tokio::io::duplex(8192);
        write_frame(&mut a, b"hello").await.expect("write");
        let frame = read_frame(&mut b).await.expect("read");
        assert_eq!(frame, b"hello");
    }

    #[tokio::test]
    async fn oversized_length_prefix_is_rejected() {
        let (mut a, mut b) = tokio::io::duplex(64);
        let prefix = u32::try_from(MAX_FRAME_BYTES + 1)
            .expect("fits")
            .to_be_bytes();
        tokio::io::AsyncWriteExt::write_all(&mut a, &prefix)
            .await
            .expect("write prefix");
        assert!(matches!(
            read_frame(&mut b).await,
            Err(FrameError::TooLarge(_))
        ));
    }

    #[tokio::test]
    async fn eof_is_distinguishable() {
        let (a, mut b) = tokio::io::duplex(8);
        drop(a);
        assert!(matches!(
            read_frame(&mut b).await,
            Err(FrameError::UnexpectedEof)
        ));
    }
}
