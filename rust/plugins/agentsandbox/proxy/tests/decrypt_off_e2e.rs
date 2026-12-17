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

//! decrypt_enabled=false 降级模式端到端集成测试（2026-12 单开关合并
//! 语义）。
//!
//! - 不解密：全链无 MITM、不消费容器 CA；
//! - 求值仅 host 维度：规则集 host 命中取归一化后首条规则动作；
//! - http/https 仅处理 CONNECT（唯一执法点）：CONNECT 层 host 维度
//!   求值 + 审计 + ask；
//! - 非 CONNECT 全部放过：明文解析转发不求值不审计、透明 TLS 与
//!   CONNECT 隧道内部纯盲（SNI 仅建连路由）；
//! - 切回 true → MITM + 全维求值 + 审计恢复。

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentsandbox_proxy::ask::{ActionAskHandler, ActionAskRequest, ActionAskResponse, AskAction};
use agentsandbox_proxy::config::global_config::Registry;
use agentsandbox_proxy::init::serve;
use agentsandbox_proxy::response::{self, LogKind};
use agentsandbox_proxy::{
    Action, FeatureConfig, FilterConfig, HostRule, HostType, Policy, Reason, RuleAction, RuleSet,
    SystemConfig, TargetRule,
};
use common::TEST_DOMAIN;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ===== 规则配置 =====

/// host 命中 deny（含 path 专项规则——host 维度求值下取归一化后首条
/// 动作 deny，path 不参与）。
fn host_deny_fc(domain: &str) -> FilterConfig {
    FilterConfig {
        default_policy: Policy::Allow,
        rule_list: vec![RuleSet {
            rule_id: None,
            name: "host-deny".to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some(domain.to_string()),
                prio: 100,
            },
            targetrules: vec![
                TargetRule {
                    method: "*".to_string(),
                    path: "*".to_string(),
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

/// host 命中 allow（CONNECT 放行用）。
fn host_allow_fc(domain: &str) -> FilterConfig {
    FilterConfig {
        default_policy: Policy::Deny,
        rule_list: vec![RuleSet {
            rule_id: Some("rule-deg-001".to_string()),
            name: "host-allow".to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some(domain.to_string()),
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

/// default ask（无规则——全部未命中走 default_policy=ask）。
fn ask_fc() -> FilterConfig {
    FilterConfig {
        default_policy: Policy::Ask,
        rule_list: vec![],
    }
}

// ===== 测试基建 =====

/// 可编程 ask handler（动作 + 请求捕获）。
struct TestAskHandler {
    action: AskAction,
    reason: &'static str,
    seen: Arc<Mutex<Vec<ActionAskRequest>>>,
}

#[async_trait::async_trait]
impl ActionAskHandler for TestAskHandler {
    async fn ask(&self, req: ActionAskRequest) -> ActionAskResponse {
        self.seen.lock().unwrap().push(req);
        ActionAskResponse {
            action: self.action,
            reason: self.reason.to_string(),
        }
    }
}

/// 测试目标 CA（TestPki——真目标证书签发，客户端端到端验证信任锚）。
fn test_target_ca() -> (Vec<u8>, Vec<u8>) {
    static CA: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    CA.get_or_init(|| {
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let key = rcgen::KeyPair::generate().unwrap();
        let ca = params.self_signed(&key).unwrap();
        (ca.pem().into_bytes(), key.serialize_pem().into_bytes())
    })
    .clone()
}

fn target_client_roots() -> rustls::RootCertStore {
    let (ca_pem, _) = test_target_ca();
    let mut roots = rustls::RootCertStore::empty();
    let der = rustls_pemfile::certs(&mut std::io::Cursor::new(&ca_pem))
        .next()
        .unwrap()
        .unwrap();
    roots.add(der).unwrap();
    roots
}

/// 本地 TLS fake 目标（真实证书——端到端直通验证）。
async fn tls_echo_target() -> u16 {
    let (ca_pem, key_pem) = test_target_ca();
    let parsed = agentsandbox_proxy::utils::cert::parse_ca(&ca_pem, &key_pem).unwrap();
    let issued = agentsandbox_proxy::utils::cert::CertIssuer::new(parsed)
        .issue(TEST_DOMAIN)
        .unwrap();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(issued.chain, issued.key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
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
            let mut buf = vec![0u8; 4096];
            while let Ok(n) = tls.read(&mut buf).await {
                if n == 0 || buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    let body = b"target-response";
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.write_all(body).await;
                    if n == 0 {
                        break;
                    }
                    continue;
                }
            }
        }
    });
    port
}

/// 本地明文 fake 目标（h1 200 echo）。
async fn plain_echo_target() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                continue;
            };
            let mut buf = vec![0u8; 4096];
            while let Ok(n) = tcp.read(&mut buf).await {
                if n == 0 || buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    let body = b"plain-target-response";
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                    let _ = tcp.write_all(resp.as_bytes()).await;
                    let _ = tcp.write_all(body).await;
                    if n == 0 {
                        break;
                    }
                    continue;
                }
            }
        }
    });
    port
}

/// 装配 serve（decrypt_enabled=false 降级模式 + 配置 + 可选 handler +
/// 目标覆盖；**不注入容器 CA**——降级模式不消费）。
async fn setup(
    fc: FilterConfig,
    handler: Option<Arc<dyn ActionAskHandler>>,
    target: (String, u16),
) -> (u16, Arc<Registry>, response::debug::testing::CaptureGuard) {
    let capture = response::debug::testing::install_capture();
    let registry = Arc::new(Registry::new());
    registry.register_identity_resolver(
        Arc::new(|_src, _dst, _proto, _ctx| {
            Some(agentsandbox_proxy::ResolverOutput {
                key: "c-test".to_string(),
                flow_info: vec![],
            })
        }),
        None,
    );
    registry.set_filter_config("c-test", fc).unwrap();
    registry.set_system_config(SystemConfig {
        feature_config: FeatureConfig {
            decrypt_enabled: false,
        },
        ask_timeout_ms: 300_000,
    });
    if let Some(h) = handler {
        registry.register_ask_handler(h);
    }
    let cert_services = Arc::new(agentsandbox_proxy::utils::cert::ContainerCertServices::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connector = Arc::new(agentsandbox_proxy::forward::TargetConnector::new(
        Arc::new(target_client_roots()),
        Duration::from_secs(5),
    ));
    // 全局运行态注入（serve 经 production_* 单例取用）。
    common::inject_runtime(registry.clone(), cert_services, connector);
    agentsandbox_proxy::config::global_config::set_target_host_override(Some(target.0));
    agentsandbox_proxy::config::global_config::set_target_port_override(Some(target.1));
    tokio::spawn(serve(listener));
    (port, registry, capture)
}

/// 端到端 TLS 客户端（信任**真目标 CA**——非 MITM CA；握手成功即证明
/// proxy 未做 MITM 终止）。
async fn end_to_end_tls_client(
    port: u16,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(target_client_roots())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from(TEST_DOMAIN.to_string()).unwrap();
    connector.connect(name, tcp).await.unwrap()
}

/// 发送一个 h1 请求并读取完整响应。
async fn send_request(
    io: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    method: &str,
    path: &str,
) -> (u16, String) {
    let req = format!("{method} {path} HTTP/1.1\r\nHost: {TEST_DOMAIN}\r\n\r\n");
    io.write_all(req.as_bytes()).await.unwrap();
    read_h1_response(io).await
}

/// 发送 CONNECT 请求（authority-form）并读取响应状态行。
async fn send_connect(
    io: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    authority: &str,
) -> u16 {
    let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    io.write_all(req.as_bytes()).await.unwrap();
    read_status_line(io).await
}

/// 读取响应头至完整（返回状态码；隧道 200 后转原始流由调用方接管）。
async fn read_status_line(
    io: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
) -> u16 {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), io.read(&mut chunk))
            .await
            .expect("response timeout")
            .unwrap();
        if n == 0 {
            panic!("connection closed before complete response");
        }
        buf.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&buf);
        if text.contains("\r\n\r\n") {
            return text
                .lines()
                .next()
                .unwrap_or_default()
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
        }
    }
}

/// 读取 h1 响应至完整（Content-Length 判定）。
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
        if n == 0 {
            panic!("connection closed before complete response");
        }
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

fn audits(
    capture: &response::debug::testing::CaptureGuard,
) -> Vec<agentsandbox_proxy::AuditLogEntry> {
    capture
        .events()
        .into_iter()
        .filter(|e| e.kind == LogKind::Audit)
        .filter_map(|e| e.audit)
        .collect()
}

// ===== 场景 =====

// D1：透明 TLS 纯盲——deny 配置存在但**不生效**（非 CONNECT 全放过）：
// 端到端真目标 TLS（客户端验真目标证书——非 MITM CA）+ 请求成功 +
// **零审计条目** + 不消费 CA。
async fn case_transparent_tls_blind() {
    let target_port = tls_echo_target().await;
    let (port, _registry, capture) = setup(
        host_deny_fc(TEST_DOMAIN),
        None,
        ("127.0.0.1".into(), target_port),
    )
    .await;

    let mut io = end_to_end_tls_client(port).await;
    let (status, body) = send_request(&mut io, "GET", "/v1/chat").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(
        body, "target-response",
        "deny 规则不生效（非 CONNECT 放过）"
    );

    // 零审计条目（纯放过——不审计）。
    assert!(audits(&capture).is_empty(), "放过流量不得产出审计条目");
}

// D2：明文非 CONNECT 解析转发放过——host deny 规则不生效 + 转发成功 +
// 零审计条目。
async fn case_plaintext_bypass_forwards() {
    let target_port = plain_echo_target().await;
    let (port, _registry, capture) = setup(
        host_deny_fc(TEST_DOMAIN),
        None,
        ("127.0.0.1".into(), target_port),
    )
    .await;

    let mut io = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (status, body) = send_request(&mut io, "POST", "/anywhere").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "plain-target-response");
    assert!(audits(&capture).is_empty(), "放过流量不得产出审计条目");
}

// D3：CONNECT 唯一执法点——host 维度求值（host 命中取归一化后首条
// 动作 deny，path 专项规则不参与）→ 403 + 审计（blacklist_match）。
async fn case_connect_host_deny_403() {
    let target_port = tls_echo_target().await;
    let (port, _registry, capture) = setup(
        host_deny_fc(TEST_DOMAIN),
        None,
        ("127.0.0.1".into(), target_port),
    )
    .await;

    let mut io = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let status = send_connect(&mut io, "api.example.com:443").await;
    assert_eq!(status, 403, "CONNECT 必须照常求值（host 维度）");

    let entries = audits(&capture);
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e.action, Action::Deny);
    assert_eq!(e.reason, Reason::BlacklistMatch);
    assert_eq!(e.method, "CONNECT");
    assert_eq!(e.url_path, "/", "CONNECT 归一化 path");
}

// D4：CONNECT allow → 200 + 隧道内部**纯盲**（非 CONNECT 流量）：
// 端到端真目标 TLS + 审计仅 CONNECT 层一条（200）+ 无 CA 依赖。
async fn case_connect_allow_tunnel_blind_interior() {
    let target_port = tls_echo_target().await;
    let (port, _registry, capture) = setup(
        host_allow_fc(TEST_DOMAIN),
        None,
        ("127.0.0.1".into(), target_port),
    )
    .await;

    // 明文 CONNECT（显式代理形态）→ 200（未注入 CA 仍放行——降级模式
    // 无 CA 依赖）。
    let mut io = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let status = send_connect(&mut io, "api.example.com:443").await;
    assert_eq!(status, 200);

    // 隧道内端到端 TLS（真目标证书——客户端直验）+ 请求成功。
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(target_client_roots())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from(TEST_DOMAIN.to_string()).unwrap();
    let mut tls = connector.connect(name, io).await.unwrap();
    let (status, body) = send_request(&mut tls, "GET", "/v1/chat").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "target-response", "隧道内部非 CONNECT 纯盲直通");

    // 审计：仅 CONNECT 层 allow 一条（200）；内部零审计。
    let entries = audits(&capture);
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e.action, Action::Allow);
    assert_eq!(e.status_code, 200);
    assert_eq!(e.method, "CONNECT");
    assert_eq!(e.rule_id.as_deref(), Some("rule-deg-001"));
}

// D5：CONNECT 触发 ask（default ask）——handler 收到分组字段
// （connection + request）；method=CONNECT、path="/"；allow → 200 +
// 审计 reason=ask。
async fn case_connect_ask() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let handler = Arc::new(TestAskHandler {
        action: AskAction::Allow,
        reason: "connect_approved",
        seen: seen.clone(),
    });
    let target_port = tls_echo_target().await;
    let (port, _registry, capture) =
        setup(ask_fc(), Some(handler), ("127.0.0.1".into(), target_port)).await;

    let mut io = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let status = send_connect(&mut io, "api.example.com:443").await;
    assert_eq!(status, 200);

    let reqs = seen.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1, "CONNECT 触发 ask");
    let r = &reqs[0];
    assert_eq!(r.request.method, "CONNECT");
    assert_eq!(r.request.url_path, "/", "CONNECT 归一化 path");
    assert_eq!(r.request.domain, TEST_DOMAIN);
    assert_eq!(r.policy_key, "c-test");
    assert_eq!(r.connection.protocol, agentsandbox_proxy::Protocol::Tcp);
    assert_ne!(r.connection.source, r.connection.target, "分组字段区分");

    let entries = audits(&capture);
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e.action, Action::Allow);
    assert_eq!(e.reason, Reason::Ask);
    assert_eq!(e.status_code, 200);
}

// D6：切回 decrypt_enabled=true → MITM 恢复（注入容器 CA 后动态证书
// 签发；客户端验 MITM CA；审计恢复真实 method/path）。
async fn case_toggle_back_to_mitm() {
    let target_port = tls_echo_target().await;
    // 装配带 CA 的 MITM 形态（初始降级模式，热更新切回）。
    let capture = response::debug::testing::install_capture();
    let registry = Arc::new(Registry::new());
    registry.register_identity_resolver(
        Arc::new(|_src, _dst, _proto, _ctx| {
            Some(agentsandbox_proxy::ResolverOutput {
                key: "c-test".to_string(),
                flow_info: vec![],
            })
        }),
        None,
    );
    registry
        .set_filter_config("c-test", host_allow_fc(TEST_DOMAIN))
        .unwrap();
    // 初始降级模式。
    registry.set_system_config(SystemConfig {
        feature_config: FeatureConfig {
            decrypt_enabled: false,
        },
        ask_timeout_ms: 300_000,
    });
    let cert_services = Arc::new(agentsandbox_proxy::utils::cert::ContainerCertServices::new());
    // MITM CA（供切回后动态证书签发）——客户端信任同一 CA。
    let (ca_pem, key_pem) = mitm_ca_material();
    cert_services
        .set_ca(
            "c-test",
            &agentsandbox_proxy::CaCert {
                cert_pem: ca_pem.clone(),
                key_pem,
            },
        )
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connector = Arc::new(agentsandbox_proxy::forward::TargetConnector::new(
        Arc::new(target_client_roots()),
        Duration::from_secs(5),
    ));
    // 全局运行态注入（serve 经 production_* 单例取用）。
    common::inject_runtime(registry.clone(), cert_services, connector);
    agentsandbox_proxy::config::global_config::set_target_host_override(Some(
        "127.0.0.1".to_string(),
    ));
    agentsandbox_proxy::config::global_config::set_target_port_override(Some(target_port));
    tokio::spawn(serve(listener));

    // 降级阶段：透明 TLS 纯盲直通（真目标证书）+ 零审计。
    {
        let mut io = end_to_end_tls_client(port).await;
        let (status, _) = send_request(&mut io, "GET", "/v1/chat").await;
        assert_eq!(status, 200);
        assert!(audits(&capture).is_empty(), "降级阶段透明 TLS 零审计");
    }

    // 切回 true（热更新）→ MITM：真目标信任锚的客户端握手应失败
    //（证书由容器 CA 签发——证明 MITM 恢复）。
    registry.set_system_config(SystemConfig {
        feature_config: FeatureConfig {
            decrypt_enabled: true,
        },
        ask_timeout_ms: 300_000,
    });
    {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let mut config = rustls::ClientConfig::builder()
            .with_root_certificates(target_client_roots())
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let name = rustls::pki_types::ServerName::try_from(TEST_DOMAIN.to_string()).unwrap();
        assert!(
            connector.connect(name, tcp).await.is_err(),
            "MITM 恢复后证书由容器 CA 签发——真目标信任锚应失败"
        );
    }
    // MITM CA 信任的客户端 → 握手成功 + 审计恢复真实 method/path +
    // 全维求值恢复（path 维度参与：非 allow 路径被 deny 规则外的
    // default 拒绝——本用例规则为 allow 全放）。
    {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let mut config = rustls::ClientConfig::builder()
            .with_root_certificates(mitm_client_roots())
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let name = rustls::pki_types::ServerName::try_from(TEST_DOMAIN.to_string()).unwrap();
        let mut io = connector.connect(name, tcp).await.unwrap();
        let (status, body) = send_request(&mut io, "GET", "/v1/chat").await;
        assert_eq!(status, 200, "body = {body}");
        let entries = audits(&capture);
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(e.method, "GET", "MITM 审计恢复真实 method");
        assert_eq!(e.url_path, "/v1/chat", "MITM 审计恢复真实 path");
        assert_eq!(e.reason, Reason::WhitelistMatch, "全维求值恢复");
    }
}

/// MITM CA 材料（toggle 用例）。
fn mitm_ca_material() -> (Vec<u8>, Vec<u8>) {
    static CA: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    CA.get_or_init(|| {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "Decrypt Off Toggle MITM CA");
        let mut params =
            rcgen::CertificateParams::new(vec!["toggle-ca.local".to_string()]).unwrap();
        params.distinguished_name = dn;
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    })
    .clone()
}

fn mitm_client_roots() -> rustls::RootCertStore {
    let (ca_pem, _) = mitm_ca_material();
    let mut roots = rustls::RootCertStore::empty();
    let der = rustls_pemfile::certs(&mut std::io::Cursor::new(&ca_pem))
        .next()
        .unwrap()
        .unwrap();
    roots.add(der).unwrap();
    roots
}

// 主入口：顺序执行全部场景（全局日志回调槽互斥——单测试内串联）。
#[tokio::test]
async fn decrypt_off_e2e_all() {
    case_transparent_tls_blind().await;
    case_plaintext_bypass_forwards().await;
    case_connect_host_deny_403().await;
    case_connect_allow_tunnel_blind_interior().await;
    case_connect_ask().await;
    case_toggle_back_to_mitm().await;
}
