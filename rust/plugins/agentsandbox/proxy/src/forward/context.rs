//! 共享运行上下文（连接级上下文 / 首字节回放 IO / hyper executor）。
//!
//! 零内部模块依赖：被 proto / init 层消费。

use std::net::SocketAddr;

/// 协议上下文（按入口协议区分——不同协议的隧道内容属性不同）。
#[derive(Clone)]
pub enum ProtocolContext {
    /// HTTP/HTTPS 协议上下文。
    Http {
        /// MITM 捕获的 SNI 域名（TLS 路径必有；明文路径为 None）。
        sni: Option<String>,
        /// 是否明文 HTTP 连接。
        plaintext: bool,
    },
    /// SOCKS5 协议上下文（预留——socks5 serve 路径未接入，socks5_enabled
    /// 开关与审计 ProtocolFields::Socks5* 已备）。
    #[allow(dead_code)] // 预留变体——构造点随 socks5 serve 接入补齐。
    Socks5,
}

/// 每连接共享上下文（身份/协议上下文按连接缓存）。
#[derive(Clone)]
pub struct ConnContext {
    /// 策略键（连接级 resolver 解析；未解析占位 "-"——下游查表 miss
    /// fail-closed）。
    pub policy_key: String,
    /// 进程二进制路径（连接级 resolver 解析；None = 未解析——规则含
    /// binary 条件时 binary_not_found fail-closed）。
    pub binary_path: Option<String>,
    /// 发起方对端地址。
    pub peer: SocketAddr,
    /// 本地监听地址。
    pub local: SocketAddr,
    /// 协议上下文（HTTP/HTTPS/SOCKS5 各自的隧道内容属性）。
    pub protocol: ProtocolContext,
}

impl ConnContext {
    /// SNI 域名（仅 Http 协议上下文有效；其余返回 None）。
    pub fn sni(&self) -> Option<&str> {
        match &self.protocol {
            ProtocolContext::Http { sni, .. } => sni.as_deref(),
            ProtocolContext::Socks5 => None,
        }
    }

    /// 是否明文连接（仅 Http 协议上下文有效；其余返回 false）。
    pub fn is_plaintext(&self) -> bool {
        match &self.protocol {
            ProtocolContext::Http { plaintext, .. } => *plaintext,
            ProtocolContext::Socks5 => false,
        }
    }
}

/// hyper executor（tokio 任务的薄包装）。
#[derive(Clone, Copy)]
pub struct TokioExecutor;

impl<F> hyper::rt::Executor<F> for TokioExecutor
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        tokio::spawn(fut);
    }
}

/// 前缀回放 IO（CONNECT 隧道分流包装，2026-10）。
///
/// [`hyper::upgrade::Upgraded`] 无 peek API——分流须读出首字节判定
/// TLS/非 TLS；读出的字节经本包装**回放**给下游消费者（TLS acceptor /
/// relay），保证字节流零丢失。
pub struct PrefixedIo<I> {
    /// 待回放的首字节（消费一次后 None）。
    prefix: Option<u8>,
    inner: I,
}

impl<I> PrefixedIo<I> {
    /// 以首字节与内层 IO 构造回放包装。
    pub fn new(first: u8, inner: I) -> Self {
        Self {
            prefix: Some(first),
            inner,
        }
    }
}

impl<I: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrefixedIo<I> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // 回放首字节（缓冲数据——恒 Ready，不 Pending）。
        if let Some(b) = this.prefix.take() {
            buf.put_slice(&[b]);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<I: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PrefixedIo<I> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::result::Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // PrefixedIo（2026-10 CONNECT-MITM 分流包装）：首字节回放 + 内层读
    // 透传 + 写路径透传——分流读出的字节零丢失。
    #[tokio::test]
    async fn prefixed_io_replays_first_byte() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (mut peer, inner) = tokio::io::duplex(64);
        peer.write_all(b"ello").await.unwrap();
        let mut io = PrefixedIo::new(b'H', inner);

        // 读：先回放 'H'，再透传内层 "ello"。
        let mut buf = [0u8; 5];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"Hello", "首字节回放 + 内层数据连续无丢失");

        // 写：透传到对端。
        io.write_all(b"resp").await.unwrap();
        let mut rb = [0u8; 4];
        peer.read_exact(&mut rb).await.unwrap();
        assert_eq!(&rb, b"resp");
    }
}
