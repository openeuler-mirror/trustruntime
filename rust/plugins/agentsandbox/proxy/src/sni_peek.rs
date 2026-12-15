/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Global Trust Authority is licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2.
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
 * PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

//! SNI 被动窥探（2026-12，`decrypt_enabled=false` 降级模式——不终止
//! TLS 提取 ClientHello 中的 SNI 域名，仅用于**建连路由**）。
//!
//! 与 [`crate::mitm`]（终止式 SNI 捕获——rustls resolve 回调）互补：
//! 本模块**不消费、不解密**连接字节：[`peek_sni`] 以 `TcpStream::peek`
//! 窥探（窥探后 ClientHello 仍留在内核缓冲，放行后字节流原样进入
//! 盲隧道）。
//!
//! 解析边界（防御性，fail-closed）：
//! - 仅支持**单 record** ClientHello（TLS record 上限 2^14 + 5 头；
//!   现代客户端含 PQ key share 的 ClientHello ~2KB——单 record 内）；
//!   跨 record 分片 → None（调用方关闭连接）；
//! - 任何截断/畸形/非 0x16 record → None；
//! - SNI 值须为非空 UTF-8（域名语义）。

use std::time::Duration;

use tokio::net::TcpStream;

/// 窥探上限（TLS record 上限 2^14 + 5 字节头）。
const MAX_PEEK: usize = 16 * 1024 + 5;

/// 解析缓冲中的 TLS ClientHello，提取 SNI（纯函数，无 I/O）。
///
/// 输入为自 record 头（`0x16`）起的原始字节；截断/畸形/无 SNI 扩展
/// 一律 `None`（fail-closed——调用方无法获得域名输入即拒绝连接）。
pub(crate) fn parse_sni(buf: &[u8]) -> Option<String> {
    // TLS record 头：type(1)=0x16 + version(2) + length(2)。
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let payload = buf.get(5..5usize.checked_add(rec_len)?)?;
    if payload.is_empty() {
        return None;
    }
    // Handshake 头：type(1)=0x01（ClientHello）+ length(3)。
    if payload.len() < 4 || payload[0] != 0x01 {
        return None;
    }
    let hs_len = be_u24(&payload[1..4])? as usize;
    let hello = payload.get(4..4usize.checked_add(hs_len)?)?;
    // ClientHello 体：version(2) + random(32) + session_id(1+n) +
    // cipher_suites(2+n) + compression(1+n) + extensions(2+n)。
    let mut p = hello;
    p = p.get(34..)?; // version + random。
    let sid_len = *p.first()? as usize;
    p = p.get(1usize.checked_add(sid_len)?..)?;
    let cs_len = u16::from_be_bytes([*p.first()?, *p.get(1)?]) as usize;
    p = p.get(2usize.checked_add(cs_len)?..)?;
    let comp_len = *p.first()? as usize;
    p = p.get(1usize.checked_add(comp_len)?..)?;
    let ext_total = u16::from_be_bytes([*p.first()?, *p.get(1)?]) as usize;
    p = p.get(2..)?;
    let exts = p.get(..ext_total)?;
    // 扩展遍历：type(2) + len(2) + data——找 SNI（0x0000）。
    let mut q = exts;
    while q.len() >= 4 {
        let ext_type = u16::from_be_bytes([q[0], q[1]]);
        let ext_len = u16::from_be_bytes([q[2], q[3]]) as usize;
        let data = q.get(4..4usize.checked_add(ext_len)?)?;
        if ext_type == 0x0000 {
            return parse_sni_extension(data);
        }
        q = q.get(4usize.checked_add(ext_len)?..)?;
    }
    None
}

/// SNI 扩展体解析：list_len(2) + [name_type(1) + name_len(2) + name]*
/// ——取首个 host_name（name_type=0x00）。
fn parse_sni_extension(data: &[u8]) -> Option<String> {
    if data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let list = data.get(2..2usize.checked_add(list_len)?)?;
    if list.len() < 3 || list[0] != 0x00 {
        return None;
    }
    let name_len = u16::from_be_bytes([list[1], list[2]]) as usize;
    let name = list.get(3..3usize.checked_add(name_len)?)?;
    let name = std::str::from_utf8(name).ok()?;
    if name.is_empty() {
        return None;
    }
    Some(name.to_string())
}

/// 24 位大端整数。
fn be_u24(b: &[u8]) -> Option<u32> {
    Some((u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]))
}

/// 透明路径 SNI 窥探（peek 不消费——决策后 ClientHello 原样留在流中）。
///
/// 循环 peek 至解析成功或超时；无新数据轮次插入小睡防自旋（peek 对
/// 已缓冲字节立即返回）。EOF/错误/超时/超限/畸形 → None。
pub(crate) async fn peek_sni(tcp: &TcpStream, timeout: Duration) -> Option<String> {
    let mut buf = vec![0u8; MAX_PEEK];
    let mut seen = 0usize;
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        // 剩余预算（deadline 约束——慢客户端不无限占用连接任务）。
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let n = match tokio::time::timeout_at(deadline, tcp.peek(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(_)) | Err(_) => return None, // EOF / IO 错误 / 超时。
        };
        if n == 0 {
            return None; // 对端关闭。
        }
        if n > seen {
            seen = n;
            if let Some(sni) = parse_sni(&buf[..n]) {
                return Some(sni);
            }
            if n >= MAX_PEEK {
                return None; // 超限（单 record 语义内不可达——防御性）。
            }
        } else {
            // 无新数据（畸形 or 分片未到）——小睡防自旋后重试。
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造单 record ClientHello（可选 SNI + 可选前置无关扩展）。
    fn client_hello(sni: Option<&str>, leading_ext: bool) -> Vec<u8> {
        let mut exts = Vec::new();
        if leading_ext {
            // ALPN 扩展（0x0010）占位——验证遍历至 SNI。
            exts.extend_from_slice(&0x0010u16.to_be_bytes());
            exts.extend_from_slice(&2u16.to_be_bytes());
            exts.extend_from_slice(b"h2");
        }
        if let Some(name) = sni {
            let mut entry = vec![0x00u8];
            entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
            entry.extend_from_slice(name.as_bytes());
            let mut list = (entry.len() as u16).to_be_bytes().to_vec();
            list.extend_from_slice(&entry);
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
            exts.extend_from_slice(&list);
        }
        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]); // client_version。
        hello.extend_from_slice(&[0x42u8; 32]); // random。
        hello.push(0); // session_id_len。
        hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites。
        hello.extend_from_slice(&[0x01, 0x00]); // compression。
        hello.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hello.extend_from_slice(&exts);
        let mut hs = vec![0x01];
        let l = hello.len();
        hs.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        hs.extend_from_slice(&hello);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    // 合法形态：SNI 提取（含前置无关扩展的遍历）。
    #[test]
    fn parse_valid_sni() {
        let buf = client_hello(Some("api.example.com"), false);
        assert_eq!(parse_sni(&buf).as_deref(), Some("api.example.com"));
        // 前置 ALPN 扩展——遍历至 SNI。
        let buf = client_hello(Some("a.b.com"), true);
        assert_eq!(parse_sni(&buf).as_deref(), Some("a.b.com"));
    }

    // 无 SNI 扩展 / 非 0x16 record / 非 ClientHello handshake。
    #[test]
    fn parse_rejects_invalid() {
        // 无 SNI。
        assert_eq!(parse_sni(&client_hello(None, false)), None);
        // 非 TLS record。
        assert_eq!(parse_sni(b"GET / HTTP/1.1\r\n"), None);
        // record type 非 0x16。
        let mut buf = client_hello(Some("a.com"), false);
        buf[0] = 0x17;
        assert_eq!(parse_sni(&buf), None);
        // handshake type 非 0x01。
        let mut buf = client_hello(Some("a.com"), false);
        buf[5] = 0x02;
        assert_eq!(parse_sni(&buf), None);
        // 空 buffer。
        assert_eq!(parse_sni(&[]), None);
        // SNI 空名。
        assert_eq!(parse_sni(&client_hello(Some(""), false)), None);
    }

    // 截断形态：任意前缀（含 record 头不完整）→ None。
    #[test]
    fn parse_rejects_truncated() {
        let buf = client_hello(Some("api.example.com"), true);
        for cut in [0, 1, 4, 5, 6, 9, 40, 44, 48, 52, buf.len() - 1] {
            assert_eq!(parse_sni(&buf[..cut]), None, "cut={cut}");
        }
        // 完整长度解析成功（对照）。
        assert!(parse_sni(&buf).is_some());
    }

    // record 声明长度超缓冲（跨 record 分片/超限语义）→ None。
    #[test]
    fn parse_rejects_length_mismatch() {
        let mut buf = client_hello(Some("a.com"), false);
        // 声明 record 长度远超实际。
        let rec_len = buf.len() - 5;
        buf[3..5].copy_from_slice(&((rec_len + 1024) as u16).to_be_bytes());
        assert_eq!(parse_sni(&buf), None);
        // 声明 record 长度为 0。
        buf[3..5].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(parse_sni(&buf), None);
    }

    // 透明路径 peek：真实回环 TCP——peek 不消费（窥探后流完整）。
    #[tokio::test]
    async fn peek_extracts_sni_without_consuming() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hello = client_hello(Some("peek.example.com"), false);
        let mut writer = tokio::net::TcpStream::connect(addr).await.unwrap();
        use tokio::io::AsyncWriteExt as _;
        writer.write_all(&hello).await.unwrap();
        let (tcp, _) = listener.accept().await.unwrap();
        let sni = peek_sni(&tcp, Duration::from_secs(2)).await;
        assert_eq!(sni.as_deref(), Some("peek.example.com"));
        // 重复窥探仍可解析（字节未被消费——盲隧道可直接 relay）。
        let again = peek_sni(&tcp, Duration::from_secs(2)).await;
        assert_eq!(again.as_deref(), Some("peek.example.com"));
    }

    // 透明路径 peek 超时：静默对端 → None。
    #[tokio::test]
    async fn peek_timeout_returns_none() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _writer = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (tcp, _) = listener.accept().await.unwrap();
        assert_eq!(peek_sni(&tcp, Duration::from_millis(100)).await, None);
    }
}
