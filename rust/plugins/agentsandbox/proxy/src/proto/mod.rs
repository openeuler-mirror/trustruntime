/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Global Trust Authority is licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
 * PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

//! 协议层公共设施：首字节嗅探分流 + 目标连接流双形态。
//!
//! 协议间依赖（自然嵌套关系，无反向引用）：
//! - `http → websocket`：HTTP 请求中判断 Upgrade 并分派 websocket
//!   （HTTP 承载 WebSocket）；
//! - `http → tls`：http 的 mitm_serve_io 调 tls 的证书/握手设施；
//! - `tls → http`：tls 的 serve_tls 调 http::mitm_serve_io（CONNECT 隧道
//!   内 TLS MITM）——`http↔tls` 双向调用是协议层叠的固有双向性，经本
//!   mod 统一编排消除。

use std::time::Duration;

/// 连接协议判定（首字节嗅探，2026-09-01 方案 B）。
///
/// 与 [`crate::config::streams_handler::Protocol`]（传输层协议，resolver
/// 入参）区分：本枚举为嗅探出的应用层承载形态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffedProtocol {
    /// TLS（首字节 0x16——ClientHello record type，TLS 1.0-1.3 恒定）。
    Tls,
    /// 明文 HTTP（首字节为 ASCII 大写字母——HTTP 方法名首字符）。
    Http,
}

/// 首字节嗅探：peek 1 字节判定协议（**peek 不消费缓冲**——嗅探后流
/// 完整交给对应协议层，对下游透明）。EOF/超时/未知首字节 → None（关闭）。
pub async fn sniff_protocol(
    tcp: &tokio::net::TcpStream,
    timeout: Duration,
) -> Option<SniffedProtocol> {
    let mut probe = [0u8; 1];
    match tokio::time::timeout(timeout, tcp.peek(&mut probe)).await {
        Ok(Ok(1)) => match probe[0] {
            0x16 => Some(SniffedProtocol::Tls),
            b if b.is_ascii_uppercase() => Some(SniffedProtocol::Http),
            _ => None,
        },
        _ => None,
    }
}

/// 目标连接流双形态（协议分流：TLS rustls 流 / 明文 TCP 流）。
///
/// 经 `TokioIo` 桥接为 hyper 的 Read/Write；poll 委派到具体变体。
pub enum TargetStream {
    /// TLS 目标（rustls 客户端流；装箱——变体大小差异收敛）。
    Tls(Box<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
    /// 明文 TCP 目标（同协议透传）。
    Plain(tokio::net::TcpStream),
}

impl tokio::io::AsyncRead for TargetStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            TargetStream::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            TargetStream::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for TargetStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            TargetStream::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            TargetStream::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            TargetStream::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
            TargetStream::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            TargetStream::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            TargetStream::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub mod http;
pub mod tls;
pub mod websocket;

#[cfg(test)]
mod tests {
    use super::*;

    // 嗅探判定：0x16→Tls；HTTP 方法首字符→Http；其他→None。
    #[tokio::test]
    async fn sniff_classifies_protocols() {
        let pairs: [([u8; 3], Option<SniffedProtocol>); 7] = [
            ([0x16, 0x03, 0x01], Some(SniffedProtocol::Tls)), // TLS ClientHello
            ([b'G', b'E', b'T'], Some(SniffedProtocol::Http)), // GET
            ([b'P', b'O', b'S'], Some(SniffedProtocol::Http)), // POST
            ([b'C', b'O', b'N'], Some(SniffedProtocol::Http)), // CONNECT
            ([0x00, 0x01, 0x02], None),                       // 二进制非 TLS
            ([0x80, 0x01, 0x02], None),                       // SSLv2 旧客户端
            ([b'a', b'b', b'c'], None),                       // 小写（非方法）
        ];
        for (payload, expected) in pairs {
            // 真实回环 socket：对端写入首字节后 peek 判定。
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let mut writer = std::net::TcpStream::connect(addr).unwrap();
            use std::io::Write as _;
            writer.write_all(&payload).unwrap();
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_nonblocking(true).unwrap();
            let tcp = tokio::net::TcpStream::from_std(tcp).unwrap();
            let got = sniff_protocol(&tcp, Duration::from_secs(2)).await;
            assert_eq!(got, expected, "payload={payload:?}");
            drop(writer);
        }
    }

    // 嗅探超时：静默对端 → None（fail-closed）。
    #[tokio::test]
    async fn sniff_timeout_returns_none() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _writer = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (tcp, _) = listener.accept().await.unwrap();
        let got = sniff_protocol(&tcp, Duration::from_millis(100)).await;
        assert_eq!(got, None);
    }
}
