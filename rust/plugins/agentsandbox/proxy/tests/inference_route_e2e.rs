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

//! 推理路由端到端集成测试（AR-005：命中即旁通过滤引擎，交外部库裁决）。
//!
//! 全链真实 TLS：客户端信任测试 CA（proxy MITM 动态供证同源），目标侧
//! 为本地 TLS echo 服务（回显收到的 method/path/x-test 头/body——验证
//! 转发到目标的最终形态）。fake router 经运行态覆盖注入（记录收到的
//! 完整请求 + 可配置三态决策）。

use agentsandbox_proxy::FlowInfoType;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentsandbox_inference::{
    InferenceModification, InferenceRequest, InferenceResult, InferenceRouteResult,
    InferenceRouter, ModifyAction, ModifyTarget,
};
use agentsandbox_proxy::config::global_config::Registry;
use agentsandbox_proxy::init::serve;
use agentsandbox_proxy::response::{self, LogKind};
use agentsandbox_proxy::utils::cert::ContainerCertServices;
use agentsandbox_proxy::{
    Action, CaCert, FilterConfig, HostRule, HostType, InferenceRoute, Policy, Reason, RuleAction,
    RuleSet, TargetRule,
};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TEST_DOMAIN: &str = "api.example.com";

fn route(host: &str, url: &str) -> InferenceRoute {
    InferenceRoute {
        host: host.to_string(),
        url: url.to_string(),
    }
}

/// 记录型 fake router（记录收到的完整请求 + 闭包决策）。
fn recording_router(
    decide: impl Fn(&InferenceRequest) -> InferenceRouteResult + Send + Sync + 'static,
) -> (Arc<dyn InferenceRouter>, Arc<Mutex<Vec<InferenceRequest>>>) {
    struct R2<F> {
        seen: Arc<Mutex<Vec<InferenceRequest>>>,
        decide: F,
    }
    impl<F: Fn(&InferenceRequest) -> InferenceRouteResult + Send + Sync> InferenceRouter for R2<F> {
        fn route(&self, req: InferenceRequest) -> InferenceRouteResult {
            self.seen.lock().unwrap().push(req.clone());
            (self.decide)(&req)
        }
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    (
        Arc::new(R2 {
            seen: seen.clone(),
            decide,
        }),
        seen,
    )
}

/// 结果构造辅助（无修改列表）。
fn plain_result(result: InferenceResult) -> InferenceRouteResult {
    InferenceRouteResult {
        result,
        modifications: Vec::new(),
    }
}

/// 测试 CA 材料（进程内单份——客户端信任锚、proxy 供证、目标证书签发
/// 三方同源）。
fn test_ca_material() -> (Vec<u8>, Vec<u8>) {
    static CA: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    CA.get_or_init(|| {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "Inference Route E2E Test CA");
        let mut params =
            rcgen::CertificateParams::new(vec!["inference-ca.local".to_string()]).unwrap();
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

/// 以测试 CA 为目标域名签发证书的 TLS acceptor（目标信任锚一致性）。
fn target_acceptor(domain: &str) -> tokio_rustls::TlsAcceptor {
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

/// echo 目标：读完整 h1 请求（头 + Content-Length body）→ 回显
/// `method|path|x-test|body`；返回 (端口, 收到的请求计数)。
async fn spawn_echo_target() -> (u16, Arc<Mutex<u32>>) {
    let acceptor = target_acceptor(TEST_DOMAIN);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(Mutex::new(0u32));
    let counter = count.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                continue;
            };
            let Ok(mut tls) = acceptor.clone().accept(tcp).await else {
                continue;
            };
            if let Some((method, path, xtest, body)) = read_one_request(&mut tls).await {
                *counter.lock().unwrap() += 1;
                let echo = format!("{method}|{path}|{xtest}|{body}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    echo.len(),
                    echo
                );
                let _ = tls.write_all(resp.as_bytes()).await;
            }
        }
    });
    (port, count)
}

/// 读单个 h1 请求（头 + CL body）→ (method, path, x-test, body)。
async fn read_one_request(
    tls: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) -> Option<(String, String, String, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let cl = head
                .lines()
                .find_map(|l| {
                    let (n, v) = l.split_once(':')?;
                    if n.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let body_start = head_end + 4;
            while buf.len() < body_start + cl {
                let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut chunk))
                    .await
                    .ok()?
                    .ok()?;
                if n == 0 {
                    return None;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            let body = String::from_utf8_lossy(&buf[body_start..body_start + cl]).to_string();
            let mut lines = head.lines();
            let request_line = lines.next()?;
            let mut parts = request_line.split_whitespace();
            let method = parts.next()?.to_string();
            let path = parts.next()?.to_string();
            let xtest = lines
                .find_map(|l| {
                    let (n, v) = l.split_once(':')?;
                    if n.eq_ignore_ascii_case("x-test") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| "-".to_string());
            return Some((method, path, xtest, body));
        }
    }
}

/// 装配推理路由 serve（CA 注入 + 路由列表 + 可选 router/filter 配置），
/// 返回 (proxy 端口, 日志捕获)。
async fn spawn_proxy(
    routes: Vec<InferenceRoute>,
    router: Option<Arc<dyn InferenceRouter>>,
    filter: Option<FilterConfig>,
    target_port: u16,
) -> (u16, response::debug::testing::CaptureGuard) {
    let capture = response::debug::testing::install_capture();
    let registry = Arc::new(Registry::new());
    // 连接级身份解析测试缝（生产为集成方回调——resolver 未注册时全部
    // 连接身份未解析 fail-closed）。
    registry.register_identity_resolver(
        Arc::new(|_src, _dst, _proto, _ctx| {
            Some(agentsandbox_proxy::ResolverOutput {
                key: "c-test".to_string(),
                flow_info: vec![FlowInfoType::BinaryPath("/usr/bin/infer-bin".to_string())],
            })
        }),
        None,
    );
    if let Some(fc) = filter {
        registry.set_filter_config("c-test", fc).unwrap();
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
    agentsandbox_proxy::config::global_config::set_components_override(Some((
        registry,
        cert_services,
    )));
    agentsandbox_proxy::forward::set_connector_override(Some(connector));
    agentsandbox_proxy::config::global_config::set_target_port_override(None);
    agentsandbox_proxy::config::global_config::set_target_host_override(None);
    agentsandbox_proxy::config::global_config::set_inference_routes(routes, None);
    agentsandbox_proxy::config::global_config::set_inference_router_override(router);
    agentsandbox_proxy::config::global_config::set_target_port_override(Some(target_port));
    agentsandbox_proxy::config::global_config::set_target_host_override(Some(
        "127.0.0.1".to_string(),
    ));
    tokio::spawn(serve(listener));
    (port, capture)
}

/// 以信任测试 CA 的 rustls 客户端连接 proxy（SNI=TEST_DOMAIN，h1）。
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

/// 发送带 body 与 x-test 头的 h1 请求并读取响应（状态码 + body）。
async fn send_h1(
    io: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    method: &str,
    path: &str,
    x_test: &str,
    body: &str,
) -> (u16, String) {
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {TEST_DOMAIN}\r\nX-Test: {x_test}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    io.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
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

fn deny_all_fc() -> FilterConfig {
    FilterConfig {
        default_policy: Policy::Deny,
        rule_list: vec![],
    }
}

fn allow_domain_fc(domain: &str) -> FilterConfig {
    FilterConfig {
        default_policy: Policy::Deny,
        rule_list: vec![RuleSet {
            rule_id: None,
            name: "allow".to_string(),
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

/// 审计事件过滤辅助。
fn audit_events(capture: &response::debug::testing::CaptureGuard) -> Vec<response::LogEvent> {
    capture
        .events()
        .into_iter()
        .filter(|e| e.kind == LogKind::Audit)
        .collect()
}

// INF-1：命中 + Forward → 原样转发（目标收到原文 method/path/header/body）
// + 外部库收到全量缓冲请求 + 审计 allow/inference_route/真实 status。
// （filter 配置为 deny-all——若未旁通必 403，构成旁通证明。）
async fn case_inf1_matched_forward_forwards_original() {
    let (target_port, target_count) = spawn_echo_target().await;
    let (router, seen) = recording_router(|_| plain_result(InferenceResult::Forward));
    let (port, capture) = spawn_proxy(
        vec![route(TEST_DOMAIN, "/v1/infer")],
        Some(router),
        Some(deny_all_fc()),
        target_port,
    )
    .await;

    let mut io = tls_client(port).await;
    let (status, body) = send_h1(&mut io, "POST", "/v1/infer", "orig", "orig-body").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "POST|/v1/infer|orig|orig-body");

    // 外部库收到全量缓冲请求（headers + body——method/uri 不在裁决面）。
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].body, "orig-body");
    assert_eq!(seen[0].headers.get("x-test").unwrap(), "orig");

    // 审计：allow + inference_route + 真实 status。
    let audits = audit_events(&capture);
    assert_eq!(audits.len(), 1);
    let entry = audits[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Allow);
    assert_eq!(entry.reason, Reason::InferenceRoute);
    assert_eq!(entry.status_code, 200);
    assert_eq!(*target_count.lock().unwrap(), 1);
}

// INF-2：命中 + Block → 403 + 审计 deny/inference_route/status 0；目标
// 零接收。
async fn case_inf2_matched_block_returns_403() {
    let (target_port, target_count) = spawn_echo_target().await;
    let (router, _seen) = recording_router(|_| plain_result(InferenceResult::Block));
    let (port, capture) = spawn_proxy(
        vec![route(TEST_DOMAIN, "/v1/infer")],
        Some(router),
        Some(deny_all_fc()),
        target_port,
    )
    .await;

    let mut io = tls_client(port).await;
    let (status, body) = send_h1(&mut io, "POST", "/v1/infer", "orig", "orig-body").await;
    assert_eq!(status, 403, "body = {body}");
    let audits = audit_events(&capture);
    assert_eq!(audits.len(), 1);
    let entry = audits[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Deny);
    assert_eq!(entry.reason, Reason::InferenceRoute);
    assert_eq!(entry.status_code, 0);
    assert_eq!(*target_count.lock().unwrap(), 0, "阻断不得触达目标");
}

// INF-3：命中 + Modified + 修改列表 → proxy 应用修改后目标收到改写
// header/body（修改既有头 + 添加新头 + body 整体替换；Content-Length
// 随新 body 长度正确覆写——echo 按 CL 精确读取构成验证）。
async fn case_inf3_matched_modified_forwards_rewritten() {
    let (target_port, _count) = spawn_echo_target().await;
    let (router, _seen) = recording_router(|_| InferenceRouteResult {
        result: InferenceResult::Modified,
        modifications: vec![
            // 修改既有头（upsert）。
            InferenceModification {
                action: ModifyAction::Modify,
                target: ModifyTarget::Header,
                key: "x-test".to_string(),
                value: "injected".to_string(),
            },
            // 添加新头。
            InferenceModification {
                action: ModifyAction::Add,
                target: ModifyTarget::Header,
                key: "x-extra".to_string(),
                value: "added".to_string(),
            },
            // body 整体替换（key 忽略）。
            InferenceModification {
                action: ModifyAction::Modify,
                target: ModifyTarget::Body,
                key: String::new(),
                value: "modified-body-longer".to_string(),
            },
        ],
    });
    let (port, capture) = spawn_proxy(
        vec![route(TEST_DOMAIN, "/v1/infer")],
        Some(router),
        Some(deny_all_fc()),
        target_port,
    )
    .await;

    let mut io = tls_client(port).await;
    let (status, body) = send_h1(&mut io, "POST", "/v1/infer", "orig", "orig").await;
    assert_eq!(status, 200, "body = {body}");
    // echo 回显 method|path|x-test|body——x-test 被修改、body 被替换。
    assert_eq!(body, "POST|/v1/infer|injected|modified-body-longer");
    let audits = audit_events(&capture);
    assert_eq!(audits.len(), 1);
    assert_eq!(
        audits[0].audit.as_ref().unwrap().reason,
        Reason::InferenceRoute
    );
}

// INF-4：命中 + 默认 mock router + 容器无 FilterConfig → 仍推理路由
// （旁通 config_not_found 503 + mock 空实现原样转发的端到端验证）。
async fn case_inf4_matched_no_config_default_mock() {
    let (target_port, _count) = spawn_echo_target().await;
    let (port, capture) = spawn_proxy(
        vec![route(TEST_DOMAIN, "/v1/infer")],
        None, // 默认 MockInferenceRouter。
        None, // 不注册 FilterConfig。
        target_port,
    )
    .await;

    let mut io = tls_client(port).await;
    let (status, body) = send_h1(&mut io, "POST", "/v1/infer", "orig", "mock-body").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "POST|/v1/infer|orig|mock-body");
    let audits = audit_events(&capture);
    assert_eq!(audits.len(), 1);
    let entry = audits[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Allow);
    assert_eq!(entry.reason, Reason::InferenceRoute);
    assert_eq!(entry.status_code, 200);
}

// INF-5：同 proxy 上路径二分——命中路径走推理路由（inference_route），
// 未命中路径走过滤引擎（whitelist_match）；host 大小写不敏感命中
//（配置大写 host，请求 SNI 小写）。
async fn case_inf5_unmatched_goes_filter_engine() {
    let (target_port, _count) = spawn_echo_target().await;
    let (router, seen) = recording_router(|_| plain_result(InferenceResult::Forward));
    let (port, capture) = spawn_proxy(
        vec![route("API.EXAMPLE.COM", "/v1/infer")],
        Some(router),
        Some(allow_domain_fc(TEST_DOMAIN)),
        target_port,
    )
    .await;

    // 未命中路径：走过滤引擎 → 白名单命中 allow。
    let mut io = tls_client(port).await;
    let (status, body) = send_h1(&mut io, "POST", "/v1/normal", "n", "normal-body").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "POST|/v1/normal|n|normal-body");

    // 命中路径（host 大小写不敏感）：走推理路由。
    let mut io = tls_client(port).await;
    let (status, body) = send_h1(&mut io, "POST", "/v1/infer", "i", "infer-body").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "POST|/v1/infer|i|infer-body");

    // 路由器只被命中路径调用一次。
    assert_eq!(seen.lock().unwrap().len(), 1);
    // 审计两条：whitelist_match（引擎）+ inference_route（路由）。
    let audits = audit_events(&capture);
    assert_eq!(audits.len(), 2);
    assert_eq!(
        audits[0].audit.as_ref().unwrap().reason,
        Reason::WhitelistMatch
    );
    assert_eq!(
        audits[1].audit.as_ref().unwrap().reason,
        Reason::InferenceRoute
    );
}

// 主入口：顺序执行全部场景（全局日志回调槽互斥——并行测试会交叉污染，
// 故单测试内串联）。
#[tokio::test]
async fn inference_route_e2e_all() {
    case_inf1_matched_forward_forwards_original().await;
    case_inf2_matched_block_returns_403().await;
    case_inf3_matched_modified_forwards_rewritten().await;
    case_inf4_matched_no_config_default_mock().await;
    case_inf5_unmatched_goes_filter_engine().await;
}
