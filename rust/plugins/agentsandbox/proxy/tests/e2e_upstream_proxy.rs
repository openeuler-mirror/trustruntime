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

//! 上游代理转发端到端集成测试（2026-10 上游 CONNECT 隧道）。
//!
//! 覆盖形态：
//! - HTTPS 经上游 CONNECT 隧道转发（隧道内与真实目标 TLS 握手——SNI/
//!   证书校验/MITM 语义保留）；
//! - 明文 HTTP 经上游隧道（origin-form 直传，DNS 由上游解析）；
//! - 上游拒绝 CONNECT / 上游不可达 → 502 + K9 归类审计；
//! - `http_proxy`/`https_proxy` 两变量独立生效。
//!
//! fake 上游为真实 CONNECT 桥（读 CONNECT 头 → 连真实目标 → 200 →
//! 双向字节桥接），fake 目标为本地 TLS/明文 h1 服务。

use agentsandbox_proxy::FlowInfoType;
mod common;

use std::sync::Arc;
use std::time::Duration;

use agentsandbox_proxy::config::global_config::Registry;
use agentsandbox_proxy::config::upstream_env::UpstreamEndpoint;
use agentsandbox_proxy::forward::TargetConnector;
use agentsandbox_proxy::init::serve;
use agentsandbox_proxy::response::{self, LogKind};
use agentsandbox_proxy::utils::cert::ContainerCertServices;
use agentsandbox_proxy::{
    Action, CaCert, FilterConfig, HostRule, HostType, Policy, Reason, RuleAction, RuleSet,
    TargetRule,
};
use common::{refused_target_port, TEST_DOMAIN};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn fc(whitelist_domain: &str) -> FilterConfig {
    FilterConfig {
        default_policy: Policy::Deny,
        rule_list: vec![RuleSet {
            rule_id: Some("e2e-allow-rule".to_string()),
            name: "allow".to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some(whitelist_domain.to_string()),
                prio: 100,
            },
            targetrules: vec![TargetRule {
                method: "*".to_string(),
                path: "*".to_string(),
                action: RuleAction::Allow,
            }],
            binaryrules: vec![],
            port: None,
        }],
    }
}

fn register_test_resolver(registry: &Registry) {
    registry.register_identity_resolver(
        Arc::new(|_src, _dst, _proto, _ctx| {
            Some(agentsandbox_proxy::ResolverOutput {
                key: "c-test".to_string(),
                flow_info: vec![FlowInfoType::BinaryPath("/usr/bin/e2e-bin".to_string())],
            })
        }),
        None,
    );
}

/// 测试 CA 材料（进程内单份——客户端信任锚与服务端供证同一 CA）。
fn test_ca_material() -> (Vec<u8>, Vec<u8>) {
    static CA: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    CA.get_or_init(|| {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "Upstream E2E Test CA");
        let mut params = rcgen::CertificateParams::new(vec!["e2e-ca.local".to_string()]).unwrap();
        params.distinguished_name = dn;
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    })
    .clone()
}

fn client_roots() -> rustls::RootCertStore {
    let (ca_pem, _) = test_ca_material();
    let mut roots = rustls::RootCertStore::empty();
    let cert_der = rustls_pemfile::certs(&mut std::io::Cursor::new(&ca_pem))
        .next()
        .unwrap()
        .unwrap();
    roots.add(cert_der).unwrap();
    roots
}

/// fake TLS 目标 acceptor（测试 CA 为目标域名签发）。
fn target_tls_acceptor(domain: &str) -> tokio_rustls::TlsAcceptor {
    let (ca_pem, key_pem) = test_ca_material();
    let parsed = agentsandbox_proxy::utils::cert::parse_ca(&ca_pem, &key_pem).unwrap();
    let issued = agentsandbox_proxy::utils::cert::CertIssuer::new(parsed)
        .issue(domain)
        .unwrap();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(issued.chain, issued.key)
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

/// 以信任测试 CA 的 rustls 客户端连接 proxy（SNI=TEST_DOMAIN）。
async fn tls_client(port: u16) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(client_roots())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from(TEST_DOMAIN.to_string()).unwrap();
    connector.connect(name, tcp).await.unwrap()
}

/// 发送 h1 请求并读完整响应（Content-Length 判定）。
async fn send_request(
    io: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    path: &str,
) -> (u16, String) {
    let req = format!("GET {path} HTTP/1.1\r\nHost: {TEST_DOMAIN}\r\n\r\n");
    io.write_all(req.as_bytes()).await.unwrap();
    read_h1_response(io).await
}

/// 明文 HTTP 请求（Host 头带域名）。
async fn plain_request(
    io: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    path: &str,
) -> (u16, String) {
    let req = format!("GET {path} HTTP/1.1\r\nHost: {TEST_DOMAIN}\r\n\r\n");
    io.write_all(req.as_bytes()).await.unwrap();
    read_h1_response(io).await
}

async fn read_h1_response(
    io: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
) -> (u16, String) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), io.read(&mut chunk))
            .await
            .expect("response timeout")
            .unwrap();
        buf.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&buf);
        if let Some(head_end) = text.find("\r\n\r\n") {
            let status = text
                .lines()
                .next()
                .unwrap_or_default()
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            let cl = text[..head_end].lines().find_map(|l| {
                let (n, v) = l.split_once(':')?;
                if n.eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            });
            let body_start = head_end + 4;
            if let Some(cl) = cl {
                if buf.len() >= body_start + cl {
                    return (status, text[body_start..body_start + cl].to_string());
                }
            }
        }
    }
}

// ===== fake 上游与 fake 目标 =====

/// fake 上游代理（真实 CONNECT 桥）：读 CONNECT 头 → 连接 authority 指示的
/// 真实目标 → 200 → 双向字节桥接；目标不可达 → 502。
async fn spawn_upstream_bridge() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                // 逐字节读 CONNECT 头（镜像生产读法——零 leftover）。
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    match client.read(&mut byte).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            head.push(byte[0]);
                            if head.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let head_text = String::from_utf8_lossy(&head);
                let Some(authority) = head_text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                else {
                    return;
                };
                let Some((host, port_str)) = authority.rsplit_once(':') else {
                    return;
                };
                let Ok(target_port) = port_str.parse::<u16>() else {
                    return;
                };
                match tokio::net::TcpStream::connect((host, target_port)).await {
                    Ok(mut target) => {
                        let _ = client
                            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                            .await;
                        let (mut cr, mut cw) = client.split();
                        let (mut tr, mut tw) = target.split();
                        let up = tokio::io::copy(&mut cr, &mut tw);
                        let down = tokio::io::copy(&mut tr, &mut cw);
                        let _ = tokio::join!(up, down);
                    }
                    Err(_) => {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    }
                }
            });
        }
    });
    port
}

/// fake 上游代理（拒绝形态）：对任何 CONNECT 回 403。
async fn spawn_upstream_reject() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    match client.read(&mut byte).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            head.push(byte[0]);
                            if head.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
            });
        }
    });
    port
}

/// fake TLS 目标（读请求头 → 200 + body）。
async fn spawn_tls_target(body: &'static str) -> u16 {
    let acceptor = target_tls_acceptor(TEST_DOMAIN);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                continue;
            };
            let Ok(mut tls) = acceptor.clone().accept(tcp).await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tls.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

/// fake 明文目标（读请求头 → 200 + body）。
async fn spawn_plain_target(body: &'static str) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match tcp.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tcp.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

// ===== 用例 =====

/// CONNECT-MITM 装配核心（自定义过滤配置 + CA 开关 + 可选上游两路径）。
/// `with_ca=false` 供 CA 缺失 fail-closed 用例（M3）。
async fn setup_connect_core(
    config: FilterConfig,
    upstream_http: Option<u16>,
    upstream_https: Option<u16>,
    target_port: u16,
    with_ca: bool,
) -> (u16, response::debug::testing::CaptureGuard) {
    let capture = response::debug::testing::install_capture();
    let registry = Arc::new(Registry::new());
    register_test_resolver(&registry);
    registry.set_filter_config("c-test", config).unwrap();
    let cert_services = Arc::new(ContainerCertServices::new());
    if with_ca {
        let (ca_pem, key_pem) = test_ca_material();
        cert_services
            .set_ca(
                "c-test",
                &CaCert {
                    cert_pem: ca_pem,
                    key_pem,
                },
            )
            .unwrap();
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connector = Arc::new(TargetConnector::new(
        Arc::new(client_roots()),
        Duration::from_secs(5),
    ));
    // 全局运行态注入（serve 经 production_* 单例取用）+ 目标/上游覆盖。
    common::inject_runtime(registry, cert_services, connector);
    agentsandbox_proxy::config::global_config::set_target_port_override(Some(target_port));
    agentsandbox_proxy::config::global_config::set_target_host_override(Some(
        "127.0.0.1".to_string(),
    ));
    agentsandbox_proxy::config::upstream_env::set_upstream_http(upstream_http.map(|p| {
        UpstreamEndpoint {
            host: "127.0.0.1".to_string(),
            port: p,
        }
    }));
    agentsandbox_proxy::config::upstream_env::set_upstream_https(upstream_https.map(|p| {
        UpstreamEndpoint {
            host: "127.0.0.1".to_string(),
            port: p,
        }
    }));
    tokio::spawn(serve(listener));
    (port, capture)
}

/// 装配 serve（白名单 + 目标覆盖 + 可选上游两路径）。
async fn setup_upstream(
    whitelist: &str,
    upstream_http: Option<u16>,
    upstream_https: Option<u16>,
    target_port: u16,
) -> (u16, response::debug::testing::CaptureGuard) {
    setup_connect_core(
        fc(whitelist),
        upstream_http,
        upstream_https,
        target_port,
        true,
    )
    .await
}

/// path 级 deny 规则集（`/blocked` 拒、其余放行——CONNECT-MITM 的
/// path 过滤语义用例 M1）。
fn fc_path_deny(domain: &str) -> FilterConfig {
    FilterConfig {
        default_policy: Policy::Deny,
        rule_list: vec![RuleSet {
            rule_id: None,
            name: "path-scoped".to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some(domain.to_string()),
                prio: 100,
            },
            targetrules: vec![
                TargetRule {
                    method: "*".to_string(),
                    path: "/blocked".to_string(),
                    action: RuleAction::Deny,
                },
                TargetRule {
                    method: "*".to_string(),
                    path: "*".to_string(),
                    action: RuleAction::Allow,
                },
            ],
            binaryrules: vec![],
            port: None,
        }],
    }
}

/// 审计条目提取。
fn audits(capture: &response::debug::testing::CaptureGuard) -> Vec<response::LogEvent> {
    capture
        .events()
        .into_iter()
        .filter(|e| e.kind == LogKind::Audit)
        .collect()
}

// U1：HTTPS allow 经上游 CONNECT 隧道转发 → 200 + 真实 status_code
//（隧道内与真实目标 TLS 握手——SNI/证书校验语义保留）。
async fn case_u1_https_via_upstream_forward() {
    let target_port = spawn_tls_target("target-response").await;
    let upstream_port = spawn_upstream_bridge().await;
    let (port, capture) = setup_upstream(TEST_DOMAIN, None, Some(upstream_port), target_port).await;

    let mut io = tls_client(port).await;
    let (status, body) = send_request(&mut io, "/v1/chat").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "target-response");

    let events = audits(&capture);
    assert_eq!(events.len(), 1);
    let entry = events[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Allow);
    assert_eq!(entry.status_code, 200, "真实目标响应码经隧道回传");
    assert_eq!(entry.reason, Reason::WhitelistMatch);
}

// U2：明文 HTTP allow 经上游隧道（origin-form 直传）→ 200。
async fn case_u2_plain_via_upstream_tunnel() {
    let target_port = spawn_plain_target("plain-target-response").await;
    let upstream_port = spawn_upstream_bridge().await;
    let (port, capture) = setup_upstream(TEST_DOMAIN, Some(upstream_port), None, target_port).await;

    let mut io = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (status, body) = plain_request(&mut io, "/v1/chat").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "plain-target-response");

    let events = audits(&capture);
    assert_eq!(events.len(), 1);
    let entry = events[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Allow);
    assert_eq!(entry.status_code, 200);
}

// U3：上游拒绝 CONNECT（403）→ 502 + 审计 deny（TargetTlsError——上游侧
// 失败兜底归类，根因经 warn 日志区分）。
async fn case_u3_upstream_rejects_connect() {
    let target_port = spawn_tls_target("unreached").await;
    let upstream_port = spawn_upstream_reject().await;
    let (port, capture) = setup_upstream(TEST_DOMAIN, None, Some(upstream_port), target_port).await;

    let mut io = tls_client(port).await;
    let (status, _) = send_request(&mut io, "/x").await;
    assert_eq!(status, 502);

    let events = audits(&capture);
    assert_eq!(events.len(), 1);
    let entry = events[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Deny);
    assert_eq!(entry.reason, Reason::TargetTlsError, "CONNECT 拒绝归类");
    assert_eq!(entry.status_code, 0);
}

// U4：上游不可达（TCP 拒绝）→ 502 + ConnectionRefused 精确归类。
async fn case_u4_upstream_refused() {
    let refused_port = refused_target_port();
    let (port, capture) = setup_upstream(TEST_DOMAIN, None, Some(refused_port), refused_port).await;

    let mut io = tls_client(port).await;
    let (status, _) = send_request(&mut io, "/x").await;
    assert_eq!(status, 502);

    let events = audits(&capture);
    assert_eq!(events.len(), 1);
    let entry = events[0].audit.as_ref().unwrap();
    assert_eq!(entry.reason, Reason::ConnectionRefused, "上游 TCP 拒绝归类");
}

// U5：`http_proxy`/`https_proxy` 独立生效——https 上游拒绝而 http 上游
// 正常：TLS 请求 502、明文请求 200（同一 serve 实例）。
async fn case_u5_vars_independent() {
    let target_port = spawn_plain_target("plain-ok").await;
    let https_upstream = spawn_upstream_reject().await;
    let http_upstream = spawn_upstream_bridge().await;
    let (port, capture) = setup_upstream(
        TEST_DOMAIN,
        Some(http_upstream),
        Some(https_upstream),
        target_port,
    )
    .await;

    // TLS 路径：https 上游拒绝 → 502。
    let mut io = tls_client(port).await;
    let (status, _) = send_request(&mut io, "/tls").await;
    assert_eq!(status, 502, "https 上游拒绝 → TLS 路径 502");

    // 明文路径：http 上游隧道 → 200。
    let mut io2 = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (status, body) = plain_request(&mut io2, "/plain").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "plain-ok");

    let events = audits(&capture);
    assert_eq!(events.len(), 2, "TLS deny + 明文 allow 两条审计");
    assert_eq!(events[0].audit.as_ref().unwrap().action, Action::Deny);
    assert_eq!(events[1].audit.as_ref().unwrap().action, Action::Allow);
}

// ===== 显式 CONNECT（正向代理形态，2026-10）=====

/// fake 原始回显目标（CONNECT 隧道字节透传验证——无 HTTP 语义）。
async fn spawn_raw_echo_target() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let (mut r, mut w) = tcp.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

/// fake 明文升级目标（W 系列：读升级请求头 → `101 Switching Protocols`
/// → 纯回显——E2E-14 目标同构）。
async fn spawn_plain_upgrade_target() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                while let Ok(n) = tcp.read(&mut buf).await {
                    if n == 0 || buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = tcp
                    .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                    .await;
                let mut echo = [0u8; 1024];
                while let Ok(n) = tcp.read(&mut echo).await {
                    if n == 0 || tcp.write_all(&echo[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// fake TLS 升级目标（W3：测试 CA 证书 → 读升级请求头 → 101 → 回显
/// ——E2E-9 目标同构，MITM 隧道内 wss 的出站目标）。
async fn spawn_tls_upgrade_target() -> u16 {
    let acceptor = target_tls_acceptor(TEST_DOMAIN);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                continue;
            };
            let Ok(mut tls) = acceptor.clone().accept(tcp).await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                while let Ok(n) = tls.read(&mut buf).await {
                    if n == 0 || buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = tls
                    .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                    .await;
                let mut echo = [0u8; 1024];
                while let Ok(n) = tls.read(&mut echo).await {
                    if n == 0 || tls.write_all(&echo[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// websocket 升级握手（RFC 6455 起手：GET + Upgrade/Connection/
/// Sec-WebSocket-Key）。发送后读响应头，返回状态码（403=deny 先于 101；
/// 101 后流即隧道字节通道）。
async fn send_upgrade_handshake(
    io: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
) -> u16 {
    let req = format!(
        "GET /chat HTTP/1.1\r\nHost: {TEST_DOMAIN}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    io.write_all(req.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), io.read(&mut chunk))
            .await
            .expect("upgrade response timeout")
            .unwrap();
        head.extend_from_slice(&chunk[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8_lossy(&head)
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// 显式 CONNECT 客户端：发送 CONNECT → 读响应头（至 `\r\n\r\n`，200 无
/// body——隧道字节紧随其后）。返回 (流, 状态码)。
async fn connect_tunnel_client(port: u16, authority: &str) -> (tokio::net::TcpStream, u16) {
    let mut io = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    io.write_all(req.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        io.read_exact(&mut byte)
            .await
            .expect("connect response head");
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head);
    let status = text
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (io, status)
}

/// 记录型 fake router（记录收到的完整请求 + 闭包决策——同
/// inference_route_e2e 模式）。
fn recording_router(
    decide: impl Fn(
            &agentsandbox_inference::InferenceRequest,
        ) -> agentsandbox_inference::InferenceRouteResult
        + Send
        + Sync
        + 'static,
) -> (
    Arc<dyn agentsandbox_inference::InferenceRouter>,
    Arc<std::sync::Mutex<Vec<agentsandbox_inference::InferenceRequest>>>,
) {
    use agentsandbox_inference::{InferenceRequest, InferenceRouteResult, InferenceRouter};
    struct R2<F> {
        seen: Arc<std::sync::Mutex<Vec<InferenceRequest>>>,
        decide: F,
    }
    impl<F: Fn(&InferenceRequest) -> InferenceRouteResult + Send + Sync> InferenceRouter for R2<F> {
        fn route(&self, req: InferenceRequest) -> InferenceRouteResult {
            self.seen.lock().unwrap().push(req.clone());
            (self.decide)(&req)
        }
    }
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    (
        Arc::new(R2 {
            seen: seen.clone(),
            decide,
        }),
        seen,
    )
}

/// 装配推理分流 CONNECT serve（宿主命中路径——无需容器配置：AR-005
/// 旁通过滤引擎；CA 注入供 CONNECT-MITM；目标覆盖指向 fake 目标）。
async fn setup_inference_connect(
    routes: Vec<agentsandbox_proxy::InferenceRoute>,
    router: Arc<dyn agentsandbox_inference::InferenceRouter>,
    target_port: u16,
) -> (u16, response::debug::testing::CaptureGuard) {
    let capture = response::debug::testing::install_capture();
    let registry = Arc::new(Registry::new());
    register_test_resolver(&registry);
    let cert_services = Arc::new(ContainerCertServices::new());
    // CA 注入（2026-10 CONNECT-MITM：隧道内 TLS 由 proxy 终止）。
    let (ca_pem, key_pem) = test_ca_material();
    cert_services
        .set_ca(
            "c-test",
            &CaCert {
                cert_pem: ca_pem,
                key_pem,
            },
        )
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connector = Arc::new(TargetConnector::new(
        Arc::new(client_roots()),
        Duration::from_secs(5),
    ));
    // 全局运行态注入（serve 经 production_* 单例取用）+ 目标/推理覆盖。
    common::inject_runtime(registry, cert_services, connector);
    agentsandbox_proxy::config::global_config::set_target_port_override(Some(target_port));
    agentsandbox_proxy::config::global_config::set_target_host_override(Some(
        "127.0.0.1".to_string(),
    ));
    agentsandbox_proxy::config::global_config::set_inference_routes(routes, None);
    agentsandbox_proxy::config::global_config::set_inference_router_override(Some(router));
    tokio::spawn(serve(listener));
    (port, capture)
}

/// 显式 CONNECT + MITM 客户端：CONNECT → 200 → 隧道内与 proxy 完成
/// TLS（信任测试 CA，SNI=TEST_DOMAIN，ALPN h1）——返回 TLS 流可直接
/// 发送内部请求（经 proxy MITM 全维求值后转发）。
async fn connect_mitm_client(
    port: u16,
    authority: &str,
) -> Option<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let (io, status) = connect_tunnel_client(port, authority).await;
    if status != 200 {
        return None;
    }
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(client_roots())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from(TEST_DOMAIN.to_string()).unwrap();
    connector.connect(name, io).await.ok()
}

// C1：CONNECT allow 直连（无上游）→ 200 + 隧道字节透传 + 审计
// allow(200, WhitelistMatch) + method=CONNECT + url_path 归一 "/"。
async fn case_c1_connect_direct_tunnel() {
    let target_port = spawn_raw_echo_target().await;
    let (port, capture) = setup_upstream(TEST_DOMAIN, None, None, target_port).await;

    let (mut io, status) = connect_tunnel_client(port, &format!("{TEST_DOMAIN}:443")).await;
    assert_eq!(status, 200, "CONNECT 应建立隧道");

    // 隧道字节透传（原始回显——无 HTTP 语义）。
    io.write_all(b"tunnel-ping").await.unwrap();
    let mut buf = [0u8; 11];
    io.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"tunnel-ping");

    let events = audits(&capture);
    assert_eq!(events.len(), 1);
    let entry = events[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Allow);
    assert_eq!(entry.status_code, 200);
    assert_eq!(entry.reason, Reason::WhitelistMatch);
    assert_eq!(entry.method, "CONNECT");
    assert_eq!(entry.url_path, "/", "CONNECT path 归一");
}

// C2：CONNECT 经上游（upstream_http）→ 200 + 字节流穿双层隧道。
async fn case_c2_connect_via_upstream() {
    let target_port = spawn_raw_echo_target().await;
    let upstream_port = spawn_upstream_bridge().await;
    let (port, capture) = setup_upstream(TEST_DOMAIN, Some(upstream_port), None, target_port).await;

    let (mut io, status) = connect_tunnel_client(port, &format!("{TEST_DOMAIN}:443")).await;
    assert_eq!(status, 200);

    io.write_all(b"double-tunnel").await.unwrap();
    let mut buf = [0u8; 13];
    io.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"double-tunnel");

    let events = audits(&capture);
    assert_eq!(events.len(), 1);
    let entry = events[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Allow);
    assert_eq!(entry.status_code, 200);
}

// C3：CONNECT 域名不在白名单（default deny）→ 403 + 审计 deny。
async fn case_c3_connect_denied_403() {
    let target_port = spawn_raw_echo_target().await;
    let (port, capture) = setup_upstream("other.example.com", None, None, target_port).await;

    let (_io, status) = connect_tunnel_client(port, &format!("{TEST_DOMAIN}:443")).await;
    assert_eq!(status, 403);

    let events = audits(&capture);
    assert_eq!(events.len(), 1);
    let entry = events[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Deny);
    assert_eq!(entry.reason, Reason::DefaultPolicy);
    assert_eq!(entry.status_code, 0);
    assert_eq!(entry.method, "CONNECT");
}

// C4：CONNECT-MITM 内部请求出站 refused（直连，无上游）→ 隧道门 200
// + 内部请求 502 + ConnectionRefused（CONNECT-MITM 语义：出站按内部
// 请求懒建——失败经内部请求 502 呈现，同透明模式）。
async fn case_c4_connect_outbound_refused() {
    let refused_port = refused_target_port();
    let (port, capture) = setup_upstream(TEST_DOMAIN, None, None, refused_port).await;

    let mut io = connect_mitm_client(port, &format!("{TEST_DOMAIN}:443"))
        .await
        .expect("CONNECT 门 + MITM 握手应成功（出站尚未发生）");
    let (status, _) = send_request(&mut io, "/x").await;
    assert_eq!(status, 502, "内部请求出站失败 → 502");

    let events = audits(&capture);
    assert_eq!(events.len(), 2, "CONNECT allow(200) + 内部请求 deny");
    assert_eq!(events[0].audit.as_ref().unwrap().action, Action::Allow);
    assert_eq!(
        events[1].audit.as_ref().unwrap().reason,
        Reason::ConnectionRefused
    );
}

// C5：CONNECT-MITM 内部请求经上游被拒（upstream_https——MITM 内部请求
// 走 TLS 路径）→ 隧道门 200 + 内部请求 502 + TargetTlsError 归类。
async fn case_c5_connect_upstream_rejects() {
    let target_port = spawn_tls_target("unreached").await;
    let upstream_port = spawn_upstream_reject().await;
    let (port, capture) = setup_upstream(TEST_DOMAIN, None, Some(upstream_port), target_port).await;

    let mut io = connect_mitm_client(port, &format!("{TEST_DOMAIN}:443"))
        .await
        .expect("CONNECT 门 + MITM 握手应成功");
    let (status, _) = send_request(&mut io, "/x").await;
    assert_eq!(status, 502, "上游拒绝经内部请求呈现");

    let events = audits(&capture);
    assert_eq!(events.len(), 2);
    assert_eq!(
        events[1].audit.as_ref().unwrap().reason,
        Reason::TargetTlsError,
        "上游 CONNECT 拒绝归类"
    );
}

// C6：推理宿主命中 CONNECT（url 不参与——宿主匹配语义）+ 库裁决
// Forward → 200 盲隧道 + 字节透传 + 审计 allow(inference_route, 200) +
// 裁决输入 = CONNECT 头 + 空 body。
async fn case_c6_inference_connect_forward_tunnel() {
    use agentsandbox_inference::InferenceResult;

    let target_port = spawn_raw_echo_target().await;
    let (router, seen) = recording_router(|_| inference_plain_result(InferenceResult::Forward));
    let routes = vec![agentsandbox_proxy::InferenceRoute {
        host: TEST_DOMAIN.to_string(),
        // url 带 /v1/chat——CONNECT 宿主匹配语义下仍命中（url 忽略）。
        url: "/v1/chat".to_string(),
    }];
    let (port, capture) = setup_inference_connect(routes, router, target_port).await;

    let (mut io, status) = connect_tunnel_client(port, &format!("{TEST_DOMAIN}:443")).await;
    assert_eq!(status, 200, "推理 Forward → 隧道建立");

    io.write_all(b"inference-tunnel").await.unwrap();
    let mut buf = [0u8; 16];
    io.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"inference-tunnel");

    // 裁决输入：CONNECT 头 + 空 body（库不可见隧道内加密流量）。
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "宿主命中即分流转裁");
        assert_eq!(seen[0].body, "", "CONNECT 无 body");
        assert!(
            seen[0].headers.get("host").is_some(),
            "裁决输入含 CONNECT 头部"
        );
    }

    let events = audits(&capture);
    assert_eq!(events.len(), 1);
    let entry = events[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Allow);
    assert_eq!(entry.reason, Reason::InferenceRoute);
    assert_eq!(entry.status_code, 200);
    assert_eq!(entry.method, "CONNECT");
}

// C7：推理宿主命中 CONNECT + 库裁决 Block → 403 + 审计
// deny(inference_route)。
async fn case_c7_inference_connect_block_403() {
    use agentsandbox_inference::InferenceResult;

    let target_port = spawn_raw_echo_target().await; // 不会被触达。
    let (router, _seen) = recording_router(|_| inference_plain_result(InferenceResult::Block));
    let routes = vec![agentsandbox_proxy::InferenceRoute {
        host: TEST_DOMAIN.to_string(),
        url: "/v1/chat".to_string(),
    }];
    let (port, capture) = setup_inference_connect(routes, router, target_port).await;

    let (_io, status) = connect_tunnel_client(port, &format!("{TEST_DOMAIN}:443")).await;
    assert_eq!(status, 403, "推理 Block → 拒绝隧道");

    let events = audits(&capture);
    assert_eq!(events.len(), 1);
    let entry = events[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Deny);
    assert_eq!(entry.reason, Reason::InferenceRoute);
    assert_eq!(entry.status_code, 0);
}

/// 结果构造辅助（无修改列表）。
fn inference_plain_result(
    result: agentsandbox_inference::InferenceResult,
) -> agentsandbox_inference::InferenceRouteResult {
    agentsandbox_inference::InferenceRouteResult {
        result,
        modifications: Vec::new(),
    }
}

// ===== CONNECT-MITM（2026-10：隧道内 TLS 终止 → 内部请求全维过滤）=====

// M1：CONNECT-MITM + path 级 deny——`/blocked` 隧道内 403、`/ok` 放行
// 转发（**path 维度在显式模式生效**——CONNECT-MITM 核心能力）。
async fn case_m1_connect_mitm_path_deny() {
    let target_port = spawn_tls_target("m1-ok").await;
    let (port, capture) =
        setup_connect_core(fc_path_deny(TEST_DOMAIN), None, None, target_port, true).await;

    // /blocked → 隧道内 403（连接关闭——重新 CONNECT）。
    let mut io = connect_mitm_client(port, &format!("{TEST_DOMAIN}:443"))
        .await
        .expect("MITM 握手");
    let (status, _) = send_request(&mut io, "/blocked").await;
    assert_eq!(status, 403, "path 级 deny 在隧道内生效");

    // /ok → 放行转发（直连 fake TLS 目标）。
    let mut io2 = connect_mitm_client(port, &format!("{TEST_DOMAIN}:443"))
        .await
        .expect("MITM 握手（第二次 CONNECT）");
    let (status, body) = send_request(&mut io2, "/ok").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "m1-ok");

    // 审计双层：两次 CONNECT allow + 内部 deny(403) + 内部 allow(200)。
    let events = audits(&capture);
    assert_eq!(events.len(), 4);
    let e = |i: usize| events[i].audit.as_ref().unwrap();
    assert_eq!(
        (e(0).action, e(0).method.as_str()),
        (Action::Allow, "CONNECT")
    );
    assert_eq!(
        (e(1).action, e(1).method.as_str(), e(1).url_path.as_str()),
        (Action::Deny, "GET", "/blocked")
    );
    assert_eq!(
        (e(2).action, e(2).method.as_str()),
        (Action::Allow, "CONNECT")
    );
    assert_eq!(
        (e(3).action, e(3).method.as_str(), e(3).status_code),
        (Action::Allow, "GET", 200)
    );
}

// M2：CONNECT-MITM + path allow → 直连转发 200（内部请求懒建出站，
// 真实 status 回传——同透明模式语义）。
async fn case_m2_connect_mitm_forward() {
    let target_port = spawn_tls_target("target-response").await;
    let (port, capture) = setup_upstream(TEST_DOMAIN, None, None, target_port).await;

    let mut io = connect_mitm_client(port, &format!("{TEST_DOMAIN}:443"))
        .await
        .expect("MITM 握手");
    let (status, body) = send_request(&mut io, "/v1/chat").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "target-response");

    let events = audits(&capture);
    assert_eq!(events.len(), 2, "CONNECT allow + 内部请求 allow");
    let e = |i: usize| events[i].audit.as_ref().unwrap();
    assert_eq!(e(0).method, "CONNECT");
    assert_eq!(e(1).method, "GET");
    assert_eq!(e(1).url_path, "/v1/chat", "内部请求 path 完整可观测");
    assert_eq!(e(1).status_code, 200);
}

// M2u：CONNECT-MITM 内部请求经上游（upstream_https——MITM 内部走 TLS
// 路径）→ 双层上游隧道转发 200。
async fn case_m2u_connect_mitm_via_upstream() {
    let target_port = spawn_tls_target("mitm-upstream-ok").await;
    let upstream_port = spawn_upstream_bridge().await;
    let (port, capture) = setup_upstream(TEST_DOMAIN, None, Some(upstream_port), target_port).await;

    let mut io = connect_mitm_client(port, &format!("{TEST_DOMAIN}:443"))
        .await
        .expect("MITM 握手");
    let (status, body) = send_request(&mut io, "/v1/chat").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "mitm-upstream-ok");
    assert_eq!(audits(&capture).len(), 2);
}

// M3：容器 CA 缺失 → CONNECT 503 fail-closed + 审计 deny(ca_error)
//（CaError 归 503 类——配置/服务缺失，契约映射；对齐透明 TLS 哲学：
// MITM 需 CA 签发证书）。
async fn case_m3_connect_ca_missing_403() {
    let target_port = spawn_tls_target("unreached").await;
    let (port, capture) = setup_connect_core(fc(TEST_DOMAIN), None, None, target_port, false).await;

    let (_io, status) = connect_tunnel_client(port, &format!("{TEST_DOMAIN}:443")).await;
    assert_eq!(status, 503, "CA 缺失 → fail-closed（CaError → 503 类）");

    let events = audits(&capture);
    assert_eq!(events.len(), 1);
    let entry = events[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Deny);
    assert_eq!(entry.reason, Reason::CaError);
    assert_eq!(entry.method, "CONNECT");
}

// M5：客户端不信任 proxy CA → 隧道门 200，内部 TLS 握手失败（连接
// 关闭——MITM 证书校验不通过）。
async fn case_m5_connect_mitm_untrusted_ca() {
    let target_port = spawn_tls_target("unreached").await;
    let (port, _capture) = setup_upstream(TEST_DOMAIN, None, None, target_port).await;

    let (io, status) = connect_tunnel_client(port, &format!("{TEST_DOMAIN}:443")).await;
    assert_eq!(status, 200, "隧道门仍 200（握手失败在隧道内呈现）");

    // 空 trust store 的 TLS 客户端 → MITM 证书不受信 → 握手失败。
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from(TEST_DOMAIN.to_string()).unwrap();
    assert!(
        connector.connect(name, io).await.is_err(),
        "不信任 CA → 隧道内握手失败"
    );
}

// C8：推理宿主命中 CONNECT + MITM——**内部请求恢复 host+url 完整路径
// 匹配**（AR-005 语义在显式模式完整还原）：CONNECT 门 Forward + 内部
// /v1/chat 命中路由 → 库二次裁决（完整 body 可见）→ 转发 200。
async fn case_c8_inference_connect_mitm_full_path() {
    use agentsandbox_inference::InferenceResult;

    let target_port = spawn_tls_target("inference-mitm-ok").await;
    let (router, seen) = recording_router(|req| {
        // CONNECT 门（空 body）Forward；内部请求（完整 body）亦 Forward。
        let _ = req;
        inference_plain_result(InferenceResult::Forward)
    });
    let routes = vec![agentsandbox_proxy::InferenceRoute {
        host: TEST_DOMAIN.to_string(),
        url: "/v1/chat".to_string(),
    }];
    let (port, capture) = setup_inference_connect(routes, router, target_port).await;

    let mut io = connect_mitm_client(port, &format!("{TEST_DOMAIN}:443"))
        .await
        .expect("MITM 握手");
    let (status, body) = send_request(&mut io, "/v1/chat").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "inference-mitm-ok");

    // 裁决记录：CONNECT 门（空 body）+ 内部请求（完整 path 语义）。
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "CONNECT 门 + 内部请求两层裁决");
        assert_eq!(seen[0].body, "", "CONNECT 门无 body");
        assert_eq!(seen[1].body, "", "GET 无 body（完整 headers 可见）");
        assert!(
            seen[1].headers.get("host").is_some(),
            "内部请求完整头部进入裁决"
        );
    }

    // 审计：CONNECT allow(inference_route) + 内部 allow(inference_route,
    // 真实 status)。
    let events = audits(&capture);
    assert_eq!(events.len(), 2);
    let e = |i: usize| events[i].audit.as_ref().unwrap();
    assert_eq!(
        (e(0).reason, e(0).method.as_str()),
        (Reason::InferenceRoute, "CONNECT")
    );
    assert_eq!(
        (
            e(1).reason,
            e(1).method.as_str(),
            e(1).url_path.as_str(),
            e(1).status_code
        ),
        (Reason::InferenceRoute, "GET", "/v1/chat", 200)
    );
}

// ===== W 系列（2026-10 WebSocket 缺口补齐）=====

// W1：明文 Upgrade（ws://）经上游代理（upstream_http CONNECT 隧道）→
// 101 + 双向帧回显 + 审计 allow(101)——升级×上游组合回归锚点。
async fn case_w1_plain_upgrade_via_upstream() {
    let target_port = spawn_plain_upgrade_target().await;
    let upstream_port = spawn_upstream_bridge().await;
    let (port, capture) = setup_connect_core(
        fc(TEST_DOMAIN),
        Some(upstream_port),
        None,
        target_port,
        true,
    )
    .await;

    let mut io = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let status = send_upgrade_handshake(&mut io).await;
    assert_eq!(status, 101, "经上游隧道的升级握手应成功");

    // 双向帧回显两轮。
    io.write_all(b"ws-frame-01").await.unwrap();
    let mut echoed = vec![0u8; 11];
    io.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"ws-frame-01");
    io.write_all(b"ws-frame-02").await.unwrap();
    let mut echoed2 = vec![0u8; 11];
    io.read_exact(&mut echoed2).await.unwrap();
    assert_eq!(echoed2, b"ws-frame-02");

    let events = audits(&capture);
    assert_eq!(events.len(), 1);
    let entry = events[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Allow);
    assert_eq!(entry.status_code, 101);
    assert_eq!(entry.method.as_str(), "GET");
}

// W2：Upgrade 策略 deny（域名不在白名单 → default deny）→ 403（未发
// 101）+ 审计 deny——升级请求按 GET+path 求值的 fail-closed 锚点。
async fn case_w2_upgrade_denied_403() {
    let target_port = spawn_plain_upgrade_target().await; // 不会被触达。
    let (port, capture) = setup_upstream("other.example.com", None, None, target_port).await;

    let mut io = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let status = send_upgrade_handshake(&mut io).await;
    assert_eq!(status, 403, "deny 时尚未发 101");

    let events = audits(&capture);
    assert_eq!(events.len(), 1);
    let entry = events[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Deny);
    assert_eq!(entry.reason, Reason::DefaultPolicy);
    assert_eq!(entry.status_code, 0);
    assert_eq!(entry.method.as_str(), "GET");
}

// W3：CONNECT-MITM 隧道内 wss（显式模式）——CONNECT 门 200 → MITM →
// 隧道内升级握手 → 101 + 帧回显 + 双层审计（CONNECT allow(200) +
// 升级 allow(101)）。
async fn case_w3_mitm_inner_wss() {
    let target_port = spawn_tls_upgrade_target().await;
    let (port, capture) = setup_upstream(TEST_DOMAIN, None, None, target_port).await;

    let mut io = connect_mitm_client(port, &format!("{TEST_DOMAIN}:443"))
        .await
        .expect("CONNECT 门 + MITM 握手");
    let status = send_upgrade_handshake(&mut io).await;
    assert_eq!(status, 101, "MITM 隧道内升级应成功");

    io.write_all(b"wss-inner-01").await.unwrap();
    let mut echoed = vec![0u8; 12];
    io.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"wss-inner-01");
    io.write_all(b"wss-inner-02").await.unwrap();
    let mut echoed2 = vec![0u8; 12];
    io.read_exact(&mut echoed2).await.unwrap();
    assert_eq!(echoed2, b"wss-inner-02");

    let events = audits(&capture);
    assert_eq!(events.len(), 2, "CONNECT allow(200) + 升级 allow(101)");
    let e = |i: usize| events[i].audit.as_ref().unwrap();
    assert_eq!(
        (e(0).action, e(0).method.as_str(), e(0).status_code),
        (Action::Allow, "CONNECT", 200)
    );
    assert_eq!(
        (e(1).action, e(1).method.as_str(), e(1).status_code),
        (Action::Allow, "GET", 101)
    );
}

// 串联执行（日志捕获缝全局回调——单测试内串行，同 e2e_full_chain 模式）。
#[tokio::test]
async fn e2e_upstream_proxy_all() {
    case_u1_https_via_upstream_forward().await;
    case_u2_plain_via_upstream_tunnel().await;
    case_u3_upstream_rejects_connect().await;
    case_u4_upstream_refused().await;
    case_u5_vars_independent().await;
    case_c1_connect_direct_tunnel().await;
    case_c2_connect_via_upstream().await;
    case_c3_connect_denied_403().await;
    case_c4_connect_outbound_refused().await;
    case_c5_connect_upstream_rejects().await;
    case_c6_inference_connect_forward_tunnel().await;
    case_c7_inference_connect_block_403().await;
    case_m1_connect_mitm_path_deny().await;
    case_m2_connect_mitm_forward().await;
    case_m2u_connect_mitm_via_upstream().await;
    case_m3_connect_ca_missing_403().await;
    case_m5_connect_mitm_untrusted_ca().await;
    case_c8_inference_connect_mitm_full_path().await;
    case_w1_plain_upgrade_via_upstream().await;
    case_w2_upgrade_denied_403().await;
    case_w3_mitm_inner_wss().await;
}
