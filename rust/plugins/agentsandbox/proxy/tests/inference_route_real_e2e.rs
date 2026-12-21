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

//! 推理路由真实库端到端测试（AR-005：BeDemo 移植库经 proxy 默认装配
//! 全链路验证）。
//!
//! 与 `inference_route_e2e.rs`（fake router 注入）互补：本文件**不注入
//! router**——production 单例的默认装配在 crate `init` 后应取
//! AgentRouter（真实裁决）。全链真实 TLS + 本地 echo 目标回显
//! method/path/authorization/body，验证 proxy 应用修改后的最终形态。
//! filter 配置为 deny-all——命中推理路由即旁通过滤引擎（旁通证明）。
//!
//! 全局状态 + 环境变量进程级——单测试函数内顺序执行。

use agentsandbox_proxy::FlowInfoType;
use std::sync::Arc;
use std::time::Duration;

use agentsandbox_inference::{init, ApiKeyAction, ApiKeyItem, ApiKeyRequest};
use agentsandbox_proxy::config::global_config::Registry;
use agentsandbox_proxy::init::serve;
use agentsandbox_proxy::response::{self, LogKind};
use agentsandbox_proxy::config::cert::ContainerCertServices;
use agentsandbox_proxy::{Action, CaCert, FilterConfig, InferenceRoute, Policy, Reason};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TEST_DOMAIN: &str = "api.example.com";
const ENCRYPTION_KEY: &str = "X43uDpE8Q/tC0NGIUY81vCS7CalCk405XxxQ/3hR/NQ=";

fn route(host: &str, url: &str) -> InferenceRoute {
    InferenceRoute {
        host: host.to_string(),
        url: url.to_string(),
    }
}

/// 真实库配置（与 inference crate e2e 同构：三条策略 + 两条脱敏模式）。
fn setup_config(dir: &std::path::Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::env::set_var("CONFIG_ENCRYPTION_KEY", ENCRYPTION_KEY);
    std::fs::write(
        dir.join("routing_policy.json"),
        r#"{"version":"1.0.0","strategies":[
            {"strategy_id":"s_cloud_sanitize","name":"cloud sanitize","enabled":true,"priority":10,
             "action":{"target":"cloud_with_sanitization","model_id":"qwen36-35b-vl","sanitize":true}},
            {"strategy_id":"s_cloud_direct","name":"cloud direct","enabled":true,"priority":20,
             "action":{"target":"cloud","model_id":"claude-3","sanitize":false}},
            {"strategy_id":"s_local","name":"local","enabled":true,"priority":30,
             "action":{"target":"local","model_id":"llama-8b","sanitize":false}}]}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("model_config.json"),
        r#"{"models":[
            {"model_id":"qwen36-35b-vl","name":"Qwen","type":"cloud","provider":"openai",
             "endpoint":"http://mlops.huawei.com/p","timeout_ms":30000,"max_retries":3},
            {"model_id":"claude-3","name":"Claude","type":"cloud","provider":"anthropic",
             "endpoint":"https://api.anthropic.com/v1/messages","timeout_ms":60000,"max_retries":3},
            {"model_id":"llama-8b","name":"Llama","type":"local","provider":"custom",
             "endpoint":"http://localhost:8080","timeout_ms":120000,"max_retries":1}]}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("sensitive_patterns.json"),
        r#"{"version":"1.0.0","patterns":[
            {"pattern_id":"id_card","name":"ID","type":"id_card",
             "regex":"[1-9]\\d{5}(?:19|20)\\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\\d|3[01])\\d{3}[0-9Xx]",
             "keywords":["身份证"],"keyDist":20},
            {"pattern_id":"mobile_phone","name":"P","type":"mobile_phone",
             "regex":"1[3-9]\\d{9}","keywords":["手机"],"keyDist":20}]}"#,
    )
    .unwrap();
    std::fs::write(dir.join("api_keys.json"), r#"{"api_keys":{}}"#).unwrap();
}

fn test_ca_material() -> (Vec<u8>, Vec<u8>) {
    static CA: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    CA.get_or_init(|| {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "Real Router E2E Test CA");
        let mut params =
            rcgen::CertificateParams::new(vec!["real-router-ca.local".to_string()]).unwrap();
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

fn target_acceptor(domain: &str) -> tokio_rustls::TlsAcceptor {
    let (ca_pem, key_pem) = test_ca_material();
    let parsed = agentsandbox_proxy::config::cert::parse_ca(&ca_pem, &key_pem).unwrap();
    let issued = agentsandbox_proxy::config::cert::CertIssuer::new(parsed)
        .issue(domain)
        .unwrap();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(issued.chain, issued.key)
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

/// echo 目标：回显 `method|path|authorization|body`。
async fn spawn_echo_target() -> u16 {
    let acceptor = target_acceptor(TEST_DOMAIN);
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
            if let Some((method, path, auth, body)) = read_one_request(&mut tls).await {
                let echo = format!("{method}|{path}|{auth}|{body}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    echo.len(),
                    echo
                );
                let _ = tls.write_all(resp.as_bytes()).await;
            }
        }
    });
    port
}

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
            let auth = lines
                .find_map(|l| {
                    let (n, v) = l.split_once(':')?;
                    if n.eq_ignore_ascii_case("authorization") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| "-".to_string());
            return Some((method, path, auth, body));
        }
    }
}

/// 装配推理路由 serve（真实默认 router——不注入；deny-all filter 证明旁通）。
async fn spawn_proxy(routes: Vec<InferenceRoute>, target_port: u16) -> u16 {
    let registry = Arc::new(Registry::new());
    registry.register_identity_resolver(
        Arc::new(|_src, _dst, _proto, _ctx| {
            Some(agentsandbox_proxy::ResolverOutput {
                key: "c-test".to_string(),
                flow_info: vec![FlowInfoType::BinaryPath("/usr/bin/infer-bin".to_string())],
            })
        }),
        None,
    );
    registry
        .set_filter_config(
            "c-test",
            FilterConfig {
                default_policy: Policy::Deny,
                rule_list: vec![],
            },
        )
        .unwrap();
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
    agentsandbox_proxy::config::inference::set_inference_routes(routes, None);
    agentsandbox_proxy::forward::inference_uds::set_inference_router_override(None);
    agentsandbox_proxy::config::global_config::set_target_port_override(Some(target_port));
    agentsandbox_proxy::config::global_config::set_target_host_override(Some(
        "127.0.0.1".to_string(),
    ));
    tokio::spawn(serve(listener));
    port
}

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

async fn send_h1(
    io: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    method: &str,
    path: &str,
    body: &str,
) -> (u16, String) {
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {TEST_DOMAIN}\r\nContent-Length: {}\r\n\r\n{body}",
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

/// echo 字符串拆解：`method|path|authorization|body`。
fn split_echo(echo: &str) -> (String, String, String, String) {
    let mut parts = echo.splitn(4, '|');
    (
        parts.next().unwrap_or_default().to_string(),
        parts.next().unwrap_or_default().to_string(),
        parts.next().unwrap_or_default().to_string(),
        parts.next().unwrap_or_default().to_string(),
    )
}

#[tokio::test]
async fn inference_route_real_e2e_all() {
    // 单测试函数二进制（无并行同进程用例）——env 与日志捕获无竞争，
    // 不持 serial guard（避免跨 await 持锁）。
    let capture = response::debug::testing::install_capture();
    let tmp = tempfile::tempdir().unwrap();
    setup_config(&tmp.path().join("config"));
    init(tmp.path().join("config").to_str().unwrap()).unwrap();

    // API-Key 经 facade 本地分支下发（真实库加密 + 持久化）。
    agentsandbox_proxy::set_api_key(ApiKeyRequest {
        action: ApiKeyAction::Set,
        items: vec![ApiKeyItem {
            model_id: "qwen36-35b-vl".to_string(),
            api_key: "sk-e2e-real".to_string(),
        }],
    })
    .unwrap();

    let target_port = spawn_echo_target().await;
    let port = spawn_proxy(vec![route(TEST_DOMAIN, "/v1/infer")], target_port).await;

    // ---- REAL-1：含敏感信息 → 200 + 鉴权注入 + 脱敏回写 ----
    let mut io = tls_client(port).await;
    let (status, echo) = send_h1(
        &mut io,
        "POST",
        "/v1/infer",
        r#"{"messages":[{"role":"user","content":"我的身份证号是110101199003071234"}]}"#,
    )
    .await;
    assert_eq!(status, 200, "echo = {echo}");
    let (method, path, auth, body) = split_echo(&echo);
    assert_eq!((method.as_str(), path.as_str()), ("POST", "/v1/infer"));
    assert_eq!(auth, "Bearer sk-e2e-real");
    let rewritten: serde_json::Value = serde_json::from_str(&body).expect("echo body 应为 JSON");
    assert_eq!(rewritten["model"], "qwen36-35b-vl");
    assert_eq!(
        rewritten["messages"][0]["content"],
        "我的身份证号是[PII_id_card]"
    );

    // ---- REAL-1 附：handle_inference 调试日志链（input/output/applied）----
    // 调试日志 message 为 JSON {"message":"<文本>"}，解析后提取文本。
    let debug_events: Vec<String> = capture
        .events()
        .into_iter()
        .filter(|e| e.kind == LogKind::Debug && e.level == response::LogLevel::Debug)
        .map(|e| {
            serde_json::from_str::<serde_json::Value>(&e.message)
                .ok()
                .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(str::to_string))
                .unwrap_or_default()
        })
        .collect();
    let input = debug_events
        .iter()
        .find(|m| m.starts_with("inference route input:"))
        .expect("应存在输入调试日志");
    assert!(input.contains("host: api.example.com"), "got: {input}");
    assert!(
        input.contains("我的身份证号是110101199003071234"),
        "输入 body 应为脱敏前原文，got: {input}"
    );
    let output = debug_events
        .iter()
        .find(|m| m.starts_with("inference route output:"))
        .expect("应存在输出调试日志");
    assert!(output.contains("result=Modified"), "got: {output}");
    assert!(output.contains("key=authorization"), "got: {output}");
    let applied_log = debug_events
        .iter()
        .find(|m| m.starts_with("inference request after modifications:"))
        .expect("应存在应用后调试日志");
    assert!(
        applied_log.contains("authorization: Bearer sk-e2e-real"),
        "got: {applied_log}"
    );
    assert!(
        applied_log.contains("[PII_id_card]"),
        "应用后 body 应为脱敏回写文本，got: {applied_log}"
    );

    // ---- REAL-2：无敏感信息 → 200 + 鉴权 + model 注入（原文保留）----
    let mut io = tls_client(port).await;
    let (status, echo) = send_h1(
        &mut io,
        "POST",
        "/v1/infer",
        r#"{"messages":[{"role":"user","content":"你好"}]}"#,
    )
    .await;
    assert_eq!(status, 200, "echo = {echo}");
    let (_, _, auth, body) = split_echo(&echo);
    assert_eq!(auth, "Bearer sk-e2e-real");
    let rewritten: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rewritten["model"], "qwen36-35b-vl");
    assert_eq!(rewritten["messages"][0]["content"], "你好");

    // ---- REAL-3：非法 body → 403（fail-closed）+ 审计 deny/inference_route ----
    let mut io = tls_client(port).await;
    let (status, echo) = send_h1(&mut io, "POST", "/v1/infer", "not a json").await;
    assert_eq!(status, 403, "echo = {echo}");
    let deny = capture
        .events()
        .into_iter()
        .filter(|e| e.kind == LogKind::Audit)
        .filter_map(|e| serde_json::from_str::<response::audit::AuditLogEntry>(&e.message).ok())
        .find(|a| a.action == Action::Deny && a.reason == Reason::InferenceRoute);
    assert!(deny.is_some(), "应存在 inference_route deny 审计");

    // ---- REAL-4：未命中路由列表的路径 → 不经推理路由（deny-all → 403）----
    let mut io = tls_client(port).await;
    let (status, _echo) = send_h1(&mut io, "POST", "/v1/other", "x").await;
    assert_eq!(status, 403);
}
