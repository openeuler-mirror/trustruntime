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

//! TLS MITM 终止层（说明书 4.2 / D4 / D5）+ SNI 被动窥探（降级模式）。
//!
//! # MITM 终止
//!
//! 职责：以注入 CA 为每个 SNI 域名动态签发证书完成与发起方的 TLS 握手
//!（解密），并**捕获 SNI**——连接目标域名在整个生命周期里唯一以明文
//! 存在的位置（ClientHello 内），是求值 domain 维度、审计 domain 字段与
//! 目标出站 SNI 的共同输入。
//!
//! 机制：rustls 在握手过程中解析完 ClientHello 后回调
//! [`ResolvesServerCert::resolve`]（唯一的 SNI 钩子，时机在证书选择点）——
//! 实现里同时完成「供证」与「捕获」：按 SNI 从 [`CertService`] 取/签域名
//! 证书（缓存命中不重复签发，D4），并把 SNI 写入每连接槽位，握手完成后
//! 由 serve 层读出。
//!
//! 失败语义（4.2.4）：
//! - **CA 未注入**：全量 fail-closed（ca_error）——serve 层握手前前置检查；
//! - **无 SNI**：握手拒绝（config_not_found 语义）——域名输入缺失；
//! - **签发失败**（cert_error）：该连接握手失败关闭，不影响其他连接；
//! - **ALPN**（D5）：`[h2, http/1.1]` 按发起方偏好协商，协商结果经
//!   `TlsStream::get_ref().1.alpn_protocol()` 读取，作为目标出站 ALPN 与
//!   hyper 协议分发的依据。
//!
//! 不变量：握手完成前不得有任何明文 HTTP 数据被处理（4.2.2——rustls
//! accept 之前不解码任何字节，天然满足）。
//!
//! # SNI 被动窥探（2026-12，`decrypt_enabled=false` 降级模式）
//!
//! 不终止 TLS 提取 ClientHello 中的 SNI 域名，仅用于**建连路由**。
//! 与终止式 SNI 捕获（rustls resolve 回调）互补：窥探路径**不消费、
//! 不解密**连接字节——[`peek_sni`] 以 `TcpStream::peek` 窥探（窥探后
//! ClientHello 仍留在内核缓冲，放行后字节流原样进入盲隧道）。
//!
//! 解析边界（防御性，fail-closed）：
//! - 仅支持**单 record** ClientHello（TLS record 上限 2^14 + 5 头；
//!   现代客户端含 PQ key share 的 ClientHello ~2KB——单 record 内）；
//!   跨 record 分片 → None（调用方关闭连接）；
//! - 任何截断/畸形/非 0x16 record → None；
//! - SNI 值须为非空 UTF-8（域名语义）。

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::server::ClientHello;
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use tokio::net::TcpStream;

use crate::config::global_config;
use crate::forward::context::ConnContext;
use crate::forward::{
    connect_plain_tcp, connect_upstream_plain, relay_with_idle_timeout, TargetConnectError,
};
use crate::config::cert::{CertService, IssuedCert};

/// 每连接 TLS 终止结果（握手成功后的上下文）。
pub struct MitmHandshake {
    /// 捕获的 SNI 域名。
    pub sni: String,
    /// MITM 侧协商的 ALPN（原始字节，如 b"h2"/b"http/1.1"；None=未协商）。
    pub alpn: Option<Vec<u8>>,
}

/// SNI 捕获 + 动态供证 resolver。
///
/// 每连接实例化（sni 槽随连接生命周期）：
/// `resolve(ClientHello)` 被 rustls 在 ClientHello 解析后调用——提取 SNI
/// 存入 `captured_sni`，并返回该域名的动态证书链。无 SNI → 返回 None
///（rustls 拒绝握手——config_not_found 语义）。
pub struct SniResolvingCert {
    service: &'static crate::config::cert::CertService,
    captured_sni: Mutex<Option<String>>,
}

impl std::fmt::Debug for SniResolvingCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniResolvingCert")
            .field("captured_sni", &self.captured_sni)
            .finish_non_exhaustive()
    }
}

impl SniResolvingCert {
    /// 构造（service：证书服务——CA 持有 + LRU 缓存 + 签发）。
    pub fn new(service: &'static crate::config::cert::CertService) -> Self {
        Self {
            service,
            captured_sni: Mutex::new(None),
        }
    }

    /// 握手后取捕获的 SNI（未捕获 = 握手未发生或无 SNI 被拒）。
    pub fn captured_sni(&self) -> Option<String> {
        crate::utils::lock::recovered(self.captured_sni.lock(), "sni slot lock").clone()
    }
}

impl ResolvesServerCert for SniResolvingCert {
    fn resolve(&self, client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        // SNI 捕获：无 SNI → None（握手拒绝，config_not_found 语义——
        // 求值缺 domain 输入，4.2.2 关键映射表）。
        let sni = client_hello.server_name()?.to_string();
        // 动态供证：缓存命中复用 / 未命中签发（D4）；签发失败 → None
        //（握手失败，cert_error——该连接隔离，不影响其他连接）。
        let issued = self.service.certificate_for(sni.as_str()).ok()?;
        *crate::utils::lock::recovered(self.captured_sni.lock(), "sni slot lock") = Some(sni);
        build_certified_key(issued)
    }
}

/// IssuedCert → rustls CertifiedKey（链 + 叶子私钥签名器）。
///
/// 每次握手重建（CertifiedKey 未缓存共享：叶子 key 的 SigningKey 构建为
/// 纯内存操作，且 cert_cache 已在 service 层避免重复签发——本层重建的
/// 仅是签名器包装）。
fn build_certified_key(issued: Arc<IssuedCert>) -> Option<Arc<CertifiedKey>> {
    let key = rustls::crypto::ring::sign::any_ecdsa_type(&issued.key.clone_key())
        .map_err(|e| {
            // 叶子私钥由 rcgen P-256 生成——构建失败即程序不变量破坏；
            // 记日志（不含密钥内容）并以 None 拒绝握手（cert_error）。
            crate::log_error!("mitm", "leaf key signing build failed: {e}");
            e
        })
        .ok()?;
    Some(Arc::new(CertifiedKey::new(issued.chain.clone(), key)))
}

/// MITM 握手错误（握手阶段失败——发生在 HTTP 之前，无法返回 HTTP 响应，
/// 连接关闭经日志观测）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MitmError {
    /// CA 未注入（ca_error——全量 fail-closed 前置）。
    #[error("ca_error")]
    CaMissing,
    /// ClientHello 无 SNI（config_not_found 语义——域名输入缺失）。
    #[error("config_not_found")]
    NoSni,
    /// 证书签发失败（cert_error——该连接隔离）。
    #[error("cert_error")]
    CertIssue,
    /// TLS 握手失败（客户端中止/协议不匹配等）。
    #[error("tls_handshake_failed")]
    Handshake,
}

/// 构造 MITM 侧 ServerConfig（每连接一份——resolver 携带 SNI 捕获槽）。
///
/// ALPN `[h2, http/1.1]`（D5：按发起方偏好协商）。
pub fn server_config(resolver: Arc<SniResolvingCert>) -> ServerConfig {
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

/// 握手前置检查（CA 可用性——全量 fail-closed 判定，4.2.2）。
pub fn precheck_ca(service: &CertService) -> Result<(), MitmError> {
    if service.has_ca() {
        Ok(())
    } else {
        Err(MitmError::CaMissing)
    }
}

/// 从握手完成的 TLS 流提取 MITM 上下文（SNI + ALPN）。
///
/// SNI 取 resolver 捕获槽（握手成功则必已写入）；ALPN 取 rustls 协商结果。
pub fn handshake_context(
    resolver: &SniResolvingCert,
    alpn: Option<&[u8]>,
) -> Result<MitmHandshake, MitmError> {
    let sni = resolver.captured_sni().ok_or(MitmError::NoSni)?;
    Ok(MitmHandshake {
        sni,
        alpn: alpn.map(<[u8]>::to_vec),
    })
}

// ===== TLS 连接服务入口 =====

/// TLS 连接服务：CA 前置 → MITM 终止（SNI 捕获/动态证书/ALPN）→ hyper。
pub async fn serve_tls(
    tcp: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    policy_key: String,
    binary_path: Option<String>,
) {
    // 前置：该容器 CA 未设置 → TLS 流量 fail-closed（ca_error——TLS 未
    // 建立，无 HTTP 响应可发，仅日志关连接）。
    if !crate::config::cert::has_ca() {
        crate::log_error!(
            "server",
            "connection rejected: ca_error (policy_key={policy_key})"
        );
        return;
    }
    crate::proto::http::mitm_serve_io(tcp, peer, local, policy_key, binary_path).await;
}

/// TLS 放过路径（`decrypt_enabled=false` 降级模式，2026-12 单开关
/// 合并语义）：窥探 SNI（**仅用于建连路由**）→ 盲隧道直通目标。
///
/// 透明 TLS 为非 CONNECT 流量——按「非 CONNECT 纯盲」原则**不求值、
/// 不审计**（纯放过，仅运行日志）；唯一执法点是 CONNECT 消息
///（明文管道内 host 维度求值）。无 SNI → 关闭（无法路由，
/// fail-closed）。不消费容器 CA / 配置。
pub async fn serve_tls_bypass(
    tcp: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    policy_key: String,
) {
    let timeout = crate::forward::production_connector().timeout();
    let Some(sni) = peek_sni(&tcp, timeout).await else {
        crate::log_debug!(
            "server",
            "bypass tunnel closed: no sni / peek failed (peer={peer})"
        );
        return;
    };
    crate::log_info!(
        "server",
        "bypass tunnel (decrypt disabled): sni={sni} policy_key={policy_key} peer={peer}"
    );
    let conn = ConnContext {
        policy_key,
        binary_path: None,
        protocol: crate::forward::context::ProtocolContext::Http { sni: Some(sni.clone()), plaintext: false },
        peer,
        local,
    };
    match tls_blind_outbound(&conn, &sni, None, timeout).await {
        Ok(target) => {
            // peek 不消费——ClientHello 原样留在流中进盲隧道。
            relay_with_idle_timeout(tcp, target, timeout).await;
        }
        Err(e) => {
            crate::log_warn!(
                "server",
                "bypass tunnel outbound failed: sni={sni} reason={:?}",
                e.reason()
            );
        }
    }
}

/// TLS 盲隧道出站（`decrypt_enabled=false` 降级模式共用，2026-12）：
/// `upstream_https` CONNECT 隧道或直连（目标 = override > SNI 域名；
/// 端口 = override > host_port > 443）。
async fn tls_blind_outbound(
    conn: &ConnContext,
    domain: &str,
    host_port: Option<u16>,
    timeout: Duration,
) -> Result<TcpStream, TargetConnectError> {
    let port = host_port.unwrap_or(if conn.is_plaintext() { 80 } else { 443 });
    let host: String = domain.to_string();
    match crate::config::upstream_env::upstream_https() {
        Some(upstream) => connect_upstream_plain(&upstream, host.as_ref(), port, timeout).await,
        None => connect_plain_tcp(host.as_ref(), port, timeout).await,
    }
}

// ===== SNI 被动窥探（降级模式建连路由）=====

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

    // 无 SNI 的 ClientHello → resolve 返回 None（握手拒绝语义）。
    //（ClientHello 构造不可行——经集成测试以真实无 SNI 客户端覆盖；
    // 此处锁定 resolver 空槽语义。）
    #[test]
    fn captured_sni_initially_none() {
        static SERVICE: std::sync::OnceLock<CertService> = std::sync::OnceLock::new();
        let service = SERVICE.get_or_init(|| CertService::new(8));
        let resolver = SniResolvingCert::new(service);
        assert_eq!(resolver.captured_sni(), None);
    }

    // CA 前置检查：未注入 → CaMissing；注入后 → Ok（4.2.2 全量 fail-closed）。
    #[test]
    fn precheck_ca_semantics() {
        let service = CertService::new(8);
        assert_eq!(precheck_ca(&service), Err(MitmError::CaMissing));
        let (cert_pem, key_pem) = test_ca_pem();
        let ca = crate::config::cert::parse_ca(&cert_pem, &key_pem).unwrap();
        service.set_ca(ca);
        assert_eq!(precheck_ca(&service), Ok(()));
    }

    fn test_ca_pem() -> (Vec<u8>, Vec<u8>) {
        use rcgen::{CertificateParams, KeyPair};
        let key = KeyPair::generate().unwrap();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "MITM Test CA");
        let mut params = CertificateParams::new(vec!["mitm-ca.local".to_string()]).unwrap();
        params.distinguished_name = dn;
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    }

    // ===== SNI 被动窥探（自 sni_peek 迁移）=====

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
