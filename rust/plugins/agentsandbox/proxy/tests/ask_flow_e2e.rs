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

//! ask 决议通道端到端集成测试（2026-12，`default_policy=ask`）。
//!
//! MITM 全链（真实 TLS）：handler 放行/拒绝/未注册/超时四路径 +
//! 等待期 TCP 连接保活 + ask 请求契约字段 + 明文路径 ask + 规则命中
//! 不触发 ask。

use agentsandbox_proxy::FlowInfoType;
mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentsandbox_proxy::ask::{ActionAskHandler, ActionAskRequest, ActionAskResponse, AskAction};
use agentsandbox_proxy::config::global_config::Registry;
use agentsandbox_proxy::init::serve;
use agentsandbox_proxy::response::{self, LogKind};
use agentsandbox_proxy::utils::cert::ContainerCertServices;
use agentsandbox_proxy::{
    Action, AuditEntryType, CaCert, FilterConfig, HostRule, HostType, Policy, Reason, RuleAction,
    RuleSet, SystemConfig, TargetRule, SCENARIO_LIB,
};
use common::TEST_DOMAIN;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ===== 测试基建（同 e2e_full_chain 形态）=====

/// default_policy=ask 配置（规则集不匹配请求域名——全部走 default ask）。
fn ask_fc() -> FilterConfig {
    FilterConfig {
        default_policy: Policy::Ask,
        rule_list: vec![RuleSet {
            rule_id: None,
            name: "irrelevant".to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some("unmatched.example.com".to_string()),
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

/// 规则命中配置（host 命中 + deny——ask 不触发）。
fn rule_hit_fc(domain: &str, action: RuleAction) -> FilterConfig {
    FilterConfig {
        default_policy: Policy::Ask,
        rule_list: vec![RuleSet {
            rule_id: Some("rule-ask-001".to_string()),
            name: "hit".to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some(domain.to_string()),
                prio: 100,
            },
            targetrules: vec![TargetRule {
                method: "*".to_string(),
                path: "*".to_string(),
                action,
            }],
            binaryrules: vec![],
            port: None,
        }],
    }
}

/// 可编程 ask handler（动作/延迟/等待标志 + 请求捕获）。
struct TestAskHandler {
    action: AskAction,
    reason: &'static str,
    delay: Option<Duration>,
    /// 等待标志（keepalive 用例：置 true 前 handler 挂起）。
    wait_flag: Option<Arc<AtomicBool>>,
    seen: Arc<Mutex<Vec<ActionAskRequest>>>,
}

#[async_trait::async_trait]
impl ActionAskHandler for TestAskHandler {
    async fn ask(&self, req: ActionAskRequest) -> ActionAskResponse {
        self.seen.lock().unwrap().push(req);
        if let Some(flag) = &self.wait_flag {
            while !flag.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        if let Some(d) = self.delay {
            tokio::time::sleep(d).await;
        }
        ActionAskResponse {
            action: self.action,
            reason: self.reason.to_string(),
        }
    }
}

/// 测试 CA 材料（进程内单份——客户端信任锚与服务端供证同一 CA）。
fn test_ca_material() -> (Vec<u8>, Vec<u8>) {
    static CA: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    CA.get_or_init(|| {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "Ask E2E Test CA");
        let mut params = rcgen::CertificateParams::new(vec!["ask-ca.local".to_string()]).unwrap();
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

/// 以信任测试 CA 的 rustls 客户端连接 proxy（SNI=TEST_DOMAIN）。
async fn tls_client(
    port: u16,
    roots: &rustls::RootCertStore,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from(TEST_DOMAIN.to_string()).unwrap();
    connector.connect(name, tcp).await.unwrap()
}

/// e2e CA 为目标域名签发证书的 TLS acceptor。
fn e2e_ca_target_acceptor(domain: &str) -> tokio_rustls::TlsAcceptor {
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

/// 本地 TLS fake 目标（h1 200 echo）。
async fn tls_echo_target() -> u16 {
    let acceptor = e2e_ca_target_acceptor(TEST_DOMAIN);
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

/// 装配 serve（ask 配置 + 可选 handler + 可选 ask 超时覆盖 + 目标覆盖）。
async fn setup(
    fc: FilterConfig,
    handler: Option<Arc<dyn ActionAskHandler>>,
    ask_timeout_ms: Option<u64>,
    target: Option<(String, u16)>, // (host_override, port_override)
) -> (u16, Arc<Registry>, response::debug::testing::CaptureGuard) {
    let capture = response::debug::testing::install_capture();
    let registry = Arc::new(Registry::new());
    registry.register_identity_resolver(
        Arc::new(|_src, _dst, _proto, _ctx| {
            Some(agentsandbox_proxy::ResolverOutput {
                key: "c-test".to_string(),
                flow_info: vec![FlowInfoType::BinaryPath("/usr/bin/ask-e2e".to_string())],
            })
        }),
        None,
    );
    registry.set_filter_config("c-test", fc).unwrap();
    if let Some(h) = handler {
        registry.register_ask_handler(h);
    }
    if let Some(ms) = ask_timeout_ms {
        registry.set_system_config(SystemConfig {
            feature_config: Default::default(),
            ask_timeout_ms: ms,
        });
    }
    let cert_services = Arc::new(ContainerCertServices::new());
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
    let connector = Arc::new(agentsandbox_proxy::forward::TargetConnector::new(
        Arc::new(client_roots()),
        Duration::from_secs(5),
    ));
    // 全局运行态注入（serve 经 production_* 单例取用）。
    common::inject_runtime(registry.clone(), cert_services, connector);
    if let Some((host, tport)) = target {
        agentsandbox_proxy::config::global_config::set_target_host_override(Some(host));
        agentsandbox_proxy::config::global_config::set_target_port_override(Some(tport));
    }
    tokio::spawn(serve(listener));
    (port, registry, capture)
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

// A1：handler 放行 → 200 转发 + 审计（allow, reason=ask, 真实 status）；
// ask 请求契约字段（source/target/protocol/domain/method/url_path/policy_key）。
async fn case_ask_allowed_forwards() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let handler = Arc::new(TestAskHandler {
        action: AskAction::Allow,
        reason: "user_approved",
        delay: None,
        wait_flag: None,
        seen: seen.clone(),
    });
    let target_port = tls_echo_target().await;
    let (port, _registry, capture) = setup(
        ask_fc(),
        Some(handler),
        None,
        Some(("127.0.0.1".into(), target_port)),
    )
    .await;

    let roots = client_roots();
    let mut io = tls_client(port, &roots).await;
    let (status, body) = send_request(&mut io, "GET", "/v1/chat").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "target-response");

    // ask 请求契约字段（分组形态：connection + request + policy_key）。
    let reqs = seen.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1, "每请求一次 ask");
    let r = &reqs[0];
    assert_eq!(r.request.domain, TEST_DOMAIN);
    assert_eq!(r.request.method, "GET");
    assert_eq!(r.request.url_path, "/v1/chat");
    assert_eq!(r.policy_key, "c-test");
    assert_eq!(r.connection.protocol, agentsandbox_proxy::Protocol::Tcp);
    assert!(r.connection.source.ip().is_loopback(), "source=发起方对端");
    assert!(
        r.connection.target.ip().is_loopback(),
        "target=本地监听地址"
    );
    assert_ne!(
        r.connection.source, r.connection.target,
        "source/target 区分"
    );

    // 审计：allow + reason=ask + 真实 status_code。
    let entries = audits(&capture);
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e.action, Action::Allow);
    assert_eq!(e.reason, Reason::Ask);
    assert_eq!(e.status_code, 200);
    assert_eq!(e.domain, TEST_DOMAIN);
    assert_eq!(e.url_path, "/v1/chat");
    assert_eq!(e.method, "GET");
    assert_eq!(e.entry_type, AuditEntryType::Audit);
    assert_eq!(e.scenario, SCENARIO_LIB);
}

// A2：handler 拒绝 → 403 + 审计（deny, reason=ask）。
async fn case_ask_denied_403() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let handler = Arc::new(TestAskHandler {
        action: AskAction::Deny,
        reason: "user_rejected",
        delay: None,
        wait_flag: None,
        seen,
    });
    let target_port = tls_echo_target().await;
    let (port, _registry, capture) = setup(
        ask_fc(),
        Some(handler),
        None,
        Some(("127.0.0.1".into(), target_port)),
    )
    .await;

    let roots = client_roots();
    let mut io = tls_client(port, &roots).await;
    let (status, body) = send_request(&mut io, "POST", "/v1/chat").await;
    assert_eq!(status, 403, "body = {body}");

    let entries = audits(&capture);
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e.action, Action::Deny);
    assert_eq!(e.reason, Reason::Ask);
    assert_eq!(e.status_code, 0);
    assert_eq!(e.method, "POST");
}

// A3：未注册 handler → fail-closed 403 + 审计 reason=ask_handler_missing。
async fn case_ask_no_handler_fail_closed() {
    let target_port = tls_echo_target().await;
    let (port, _registry, capture) = setup(
        ask_fc(),
        None,
        None,
        Some(("127.0.0.1".into(), target_port)),
    )
    .await;

    let roots = client_roots();
    let mut io = tls_client(port, &roots).await;
    let (status, _body) = send_request(&mut io, "GET", "/x").await;
    assert_eq!(status, 403);

    let entries = audits(&capture);
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e.action, Action::Deny);
    assert_eq!(e.reason, Reason::AskHandlerMissing);
    assert_eq!(e.status_code, 0);
}

// A4：ask 超时（ask_timeout_ms=150，handler 延迟 10s）→ 403 +
// 审计 reason=ask_timeout。
async fn case_ask_timeout_fail_closed() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let handler = Arc::new(TestAskHandler {
        action: AskAction::Allow,
        reason: "slow",
        delay: Some(Duration::from_secs(10)),
        wait_flag: None,
        seen,
    });
    let target_port = tls_echo_target().await;
    let (port, _registry, capture) = setup(
        ask_fc(),
        Some(handler),
        Some(150),
        Some(("127.0.0.1".into(), target_port)),
    )
    .await;

    let roots = client_roots();
    let mut io = tls_client(port, &roots).await;
    let (status, _body) = send_request(&mut io, "GET", "/x").await;
    assert_eq!(status, 403);

    let entries = audits(&capture);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].action, Action::Deny);
    assert_eq!(entries[0].reason, Reason::AskTimeout);
}

// A5：等待期连接保活——handler 挂起期间客户端连接不关闭（无 EOF），
// 放行后响应到达。
async fn case_ask_pending_keeps_connection_alive() {
    let flag = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let handler = Arc::new(TestAskHandler {
        action: AskAction::Allow,
        reason: "user_approved_late",
        delay: None,
        wait_flag: Some(flag.clone()),
        seen: seen.clone(),
    });
    let target_port = tls_echo_target().await;
    let (port, _registry, _capture) = setup(
        ask_fc(),
        Some(handler),
        None,
        Some(("127.0.0.1".into(), target_port)),
    )
    .await;

    let roots = client_roots();
    let mut io = tls_client(port, &roots).await;
    // 发送请求（handler 挂起——连接等待）。
    let req =
        "GET /slow HTTP/1.1\r\nHost: {TEST_DOMAIN}\r\n\r\n".replace("{TEST_DOMAIN}", TEST_DOMAIN);
    io.write_all(req.as_bytes()).await.unwrap();

    // 等待期（500ms）：连接保持——read 挂起（超时）而非 EOF/错误。
    let mut chunk = [0u8; 128];
    let r = tokio::time::timeout(Duration::from_millis(500), io.read(&mut chunk)).await;
    assert!(
        matches!(&r, Err(_elapsed)),
        "等待期连接必须保持（读到 EOF 即连接被关闭）"
    );
    // ask 已挂起（handler 已收到询问）。
    assert_eq!(seen.lock().unwrap().len(), 1, "ask 已发出且未决");

    // 放行 → 响应到达（连接全程未关闭）。
    flag.store(true, Ordering::SeqCst);
    let (status, body) = read_h1_response(&mut io).await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "target-response");
}

// A6：规则命中不触发 ask（deny 规则 → 403 blacklist；handler 零调用）。
async fn case_rule_hit_no_ask() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let handler = Arc::new(TestAskHandler {
        action: AskAction::Allow,
        reason: "should-not-be-called",
        delay: None,
        wait_flag: None,
        seen: seen.clone(),
    });
    let target_port = tls_echo_target().await;
    let (port, _registry, capture) = setup(
        rule_hit_fc(TEST_DOMAIN, RuleAction::Deny),
        Some(handler),
        None,
        Some(("127.0.0.1".into(), target_port)),
    )
    .await;

    let roots = client_roots();
    let mut io = tls_client(port, &roots).await;
    let (status, _body) = send_request(&mut io, "GET", "/x").await;
    assert_eq!(status, 403);
    assert!(seen.lock().unwrap().is_empty(), "规则命中不触发 ask");

    let entries = audits(&capture);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].reason, Reason::BlacklistMatch);
    assert_eq!(entries[0].rule_id.as_deref(), Some("rule-ask-001"));
}

// A7：明文 HTTP 路径 ask（真实 method/path 传递）→ allow 转发 200。
async fn case_plaintext_ask_forwards() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let handler = Arc::new(TestAskHandler {
        action: AskAction::Allow,
        reason: "plain_approved",
        delay: None,
        wait_flag: None,
        seen: seen.clone(),
    });
    let target_port = plain_echo_target().await;
    let (port, _registry, capture) = setup(
        ask_fc(),
        Some(handler),
        None,
        Some(("127.0.0.1".into(), target_port)),
    )
    .await;

    let mut io = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (status, body) = send_request(&mut io, "GET", "/plain/ask").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "plain-target-response");

    let reqs = seen.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].request.method, "GET");
    assert_eq!(reqs[0].request.url_path, "/plain/ask");
    assert_eq!(reqs[0].request.domain, TEST_DOMAIN, "明文 domain=Host 头");

    let entries = audits(&capture);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].reason, Reason::Ask);
    assert_eq!(entries[0].action, Action::Allow);
    assert_eq!(entries[0].status_code, 200);
}

// 主入口：顺序执行全部场景（全局日志回调槽互斥——单测试内串联）。
#[tokio::test]
async fn ask_flow_e2e_all() {
    case_ask_allowed_forwards().await;
    case_ask_denied_403().await;
    case_ask_no_handler_fail_closed().await;
    case_ask_timeout_fail_closed().await;
    case_ask_pending_keeps_connection_alive().await;
    case_rule_hit_no_ask().await;
    case_plaintext_ask_forwards().await;
}
