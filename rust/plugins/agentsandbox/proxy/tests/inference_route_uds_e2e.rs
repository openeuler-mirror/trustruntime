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

//! 推理路由 UDS 双模式端到端集成测试（AR-005，2026-09-09）。
//!
//! 全链：客户端 TLS → proxy（默认 `UdsRouteDispatcher`——env
//! `HISEC_ROUT_PORT` 分发）→ UDS 远程裁决服务（本地 UnixListener 线程，
//! 记录收到的请求帧 + 可配置响应帧）→ echo 目标（验证最终转发形态）。
//!
//! env 为进程全局变量——单测试入口内串行执行全部场景。

use agentsandbox_proxy::FlowInfoType;
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentsandbox_proxy::config::global_config::Registry;
use agentsandbox_proxy::init::serve;
use agentsandbox_proxy::response::{self, LogKind};
use agentsandbox_proxy::utils::cert::ContainerCertServices;
use agentsandbox_proxy::utils::inference_uds::{
    UdsEnvelope, UdsModification, UdsRequest, UdsResponse, ROUTE_ENV_VAR,
};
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

// ===== 测试 CA / TLS / echo 目标基建（与 inference_route_e2e 同构）=====

fn test_ca_material() -> (Vec<u8>, Vec<u8>) {
    static CA: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    CA.get_or_init(|| {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "UDS Route E2E Test CA");
        let mut params = rcgen::CertificateParams::new(vec!["uds-ca.local".to_string()]).unwrap();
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

/// echo 目标：读完整 h1 请求 → 回显 `method|path|x-test|body`。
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
            let mut buf = Vec::new();
            let mut chunk = [0u8; 2048];
            // 读头 + CL body（一连接一请求测试形态）。
            let head_end = loop {
                let n = tls.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break p + 4;
                }
            };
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
            while buf.len() < head_end + cl {
                let n = tls.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            let body = String::from_utf8_lossy(&buf[head_end..head_end + cl]).to_string();
            let mut lines = head.lines();
            let mut parts = lines.next().unwrap_or_default().split_whitespace();
            let method = parts.next().unwrap_or("-").to_string();
            let path = parts.next().unwrap_or("-").to_string();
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
            let echo = format!("{method}|{path}|{xtest}|{body}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                echo.len(),
                echo
            );
            let _ = tls.write_all(resp.as_bytes()).await;
        }
    });
    port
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

/// 发送带 x-test 头与 body 的 h1 请求并读取响应。
async fn send_h1(
    io: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    path: &str,
    body: &str,
) -> (u16, String) {
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {TEST_DOMAIN}\r\nX-Test: orig\r\nContent-Length: {}\r\n\r\n{body}",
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

// ===== UDS 裁决服务（信封协议——记录请求 + 可配置 route 响应）=====

/// UDS 服务句柄：socket 路径 + 收到的请求记录 + route 响应配置槽。
struct UdsServer {
    path: String,
    /// 收到的 route 请求载荷（msg_type=10 body 解析；每连接一条）。
    recorded: Arc<Mutex<Vec<UdsRequest>>>,
    /// 收到的 api key 请求载荷（msg_type=1 body 解析；每连接一条）。
    recorded_keys: Arc<Mutex<Vec<agentsandbox_proxy::ApiKeyRequest>>>,
    /// 当前 route 响应配置（msg_type=10 body）。
    responder: Arc<Mutex<UdsResponse>>,
    /// socket 目录（存活保 socket 文件）。
    _dir: tempfile::TempDir,
}

fn spawn_uds_server() -> UdsServer {
    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("route.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_keys = Arc::new(Mutex::new(Vec::new()));
    let responder = Arc::new(Mutex::new(UdsResponse {
        result: 0,
        modifications: Vec::new(),
    }));
    let rec = recorded.clone();
    let rec_keys = recorded_keys.clone();
    let resp_slot = responder.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let req = rec.clone();
            let keys = rec_keys.clone();
            // 每连接一请求：读信封行 → 按 msg_type 记录/回响应（对称信封）。
            let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = conn.set_write_timeout(Some(Duration::from_secs(5)));
            let mut reader = std::io::BufReader::new(&mut conn);
            let mut line = String::new();
            if std::io::BufRead::read_line(&mut reader, &mut line).is_ok() {
                if let Ok(env) = serde_json::from_str::<UdsEnvelope>(line.trim_end()) {
                    match env.msg_type {
                        agentsandbox_proxy::MSG_TYPE_ROUTE => {
                            if let Ok(parsed) = serde_json::from_str::<UdsRequest>(&env.body) {
                                req.lock().unwrap().push(parsed);
                            }
                            let resp = resp_slot.lock().unwrap().clone();
                            let body = serde_json::to_string(&resp).unwrap();
                            let out = serde_json::to_string(&UdsEnvelope {
                                msg_type: agentsandbox_proxy::MSG_TYPE_ROUTE,
                                body,
                            })
                            .unwrap()
                                + "\n";
                            let _ = std::io::Write::write_all(&mut conn, out.as_bytes());
                        }
                        agentsandbox_proxy::MSG_TYPE_API_KEY => {
                            if let Ok(parsed) =
                                serde_json::from_str::<agentsandbox_proxy::ApiKeyRequest>(&env.body)
                            {
                                keys.lock().unwrap().push(parsed);
                            }
                            // api key 响应：status=0（成功）。
                            let out = serde_json::to_string(&UdsEnvelope {
                                msg_type: agentsandbox_proxy::MSG_TYPE_API_KEY,
                                body: r#"{"status":0}"#.to_string(),
                            })
                            .unwrap()
                                + "\n";
                            let _ = std::io::Write::write_all(&mut conn, out.as_bytes());
                        }
                        _ => { /* 未知消息类型：不回（客户端超时定位） */ }
                    }
                }
            }
        }
    });
    UdsServer {
        path: sock_path.to_string_lossy().into_owned(),
        recorded,
        recorded_keys,
        responder,
        _dir: dir,
    }
}

// ===== proxy 装配（默认 UdsRouteDispatcher——env 分发）=====

async fn spawn_proxy(target_port: u16) -> (u16, response::debug::testing::CaptureGuard) {
    let capture = response::debug::testing::install_capture();
    let registry = Arc::new(Registry::new());
    registry.register_identity_resolver(
        Arc::new(|_src, _dst, _proto, _ctx| {
            Some(agentsandbox_proxy::ResolverOutput {
                key: "c-test".to_string(),
                flow_info: vec![FlowInfoType::BinaryPath("/usr/bin/uds-bin".to_string())],
            })
        }),
        None,
    );
    // 命中路由列表的请求走推理裁决（deny-all 配置——非推理路径必 403，
    // 构成「确经推理路由」的旁通证明）。
    registry
        .set_filter_config(
            "c-test",
            FilterConfig {
                default_policy: Policy::Deny,
                rule_list: vec![RuleSet {
                    rule_id: None,
                    name: "never".to_string(),
                    host: HostRule {
                        host_type: HostType::Host,
                        addr: None,
                        context: Some("never.example.com".to_string()),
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
    // 全局运行态注入（router 覆盖不设——默认 UdsRouteDispatcher：env 分发）。
    agentsandbox_proxy::config::global_config::set_components_override(Some((
        registry,
        cert_services,
    )));
    agentsandbox_proxy::forward::set_connector_override(Some(connector));
    agentsandbox_proxy::config::global_config::set_inference_routes(
        vec![route(TEST_DOMAIN, "/v1/infer")],
        None,
    );
    agentsandbox_proxy::config::global_config::set_inference_router_override(None);
    agentsandbox_proxy::config::global_config::set_target_port_override(Some(target_port));
    agentsandbox_proxy::config::global_config::set_target_host_override(Some(
        "127.0.0.1".to_string(),
    ));
    tokio::spawn(serve(listener));
    (port, capture)
}

fn audit_events(capture: &response::debug::testing::CaptureGuard) -> Vec<response::LogEvent> {
    capture
        .events()
        .into_iter()
        .filter(|e| e.kind == LogKind::Audit)
        .collect()
}

/// UDS 服务请求帧断言辅助：最近一帧的 headers/body。
fn last_recorded(server: &UdsServer) -> UdsRequest {
    server
        .recorded
        .lock()
        .unwrap()
        .last()
        .expect("UDS 服务必须收到请求帧")
        .clone()
}

// 场景 0：env 未设 → 默认 dispatcher → 本地 mock → Forward 原样
//（UDS 服务零新增——本地路径未触达远程）。
async fn case_env_absent_local_mock(server: &UdsServer, target_port: u16) {
    std::env::remove_var(ROUTE_ENV_VAR);
    let before = server.recorded.lock().unwrap().len();
    let (port, capture) = spawn_proxy(target_port).await;
    let mut io = tls_client(port).await;
    let (status, body) = send_h1(&mut io, "/v1/infer", "local-body").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "POST|/v1/infer|orig|local-body");
    let audits = audit_events(&capture);
    assert_eq!(audits.len(), 1);
    assert_eq!(
        audits[0].audit.as_ref().unwrap().reason,
        Reason::InferenceRoute
    );
    assert_eq!(
        server.recorded.lock().unwrap().len(),
        before,
        "env 未设不得触达 UDS 服务"
    );
}

// 场景 1：env 设 + 服务 Forward → 原样转发 + 请求帧字段正确
//（多值头保序由单测覆盖；此处验证 x-test/host/content-length/body）。
async fn case_env_set_uds_forward(server: &UdsServer, target_port: u16) {
    *server.responder.lock().unwrap() = UdsResponse {
        result: 0,
        modifications: Vec::new(),
    };
    let (port, capture) = spawn_proxy(target_port).await;
    let mut io = tls_client(port).await;
    let (status, body) = send_h1(&mut io, "/v1/infer", "uds-body").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "POST|/v1/infer|orig|uds-body");

    // UDS 服务收到的请求帧：headers + body 与原请求一致。
    let frame = last_recorded(server);
    assert_eq!(frame.body, "uds-body");
    let get = |k: &str| -> String {
        frame
            .headers
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    assert_eq!(get("x-test"), "orig");
    assert_eq!(get("host"), TEST_DOMAIN);
    let audits = audit_events(&capture);
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].audit.as_ref().unwrap().action, Action::Allow);
    assert_eq!(
        audits[0].audit.as_ref().unwrap().reason,
        Reason::InferenceRoute
    );
}

// 场景 2：env 设 + 服务 Modified（改既有头 + 整体替换 body）→ echo 目标
// 收到修改后形态（Content-Length 随新 body 覆写——echo 按 CL 精读验证）。
async fn case_env_set_uds_modified(server: &UdsServer, target_port: u16) {
    *server.responder.lock().unwrap() = UdsResponse {
        result: 1,
        modifications: vec![
            UdsModification {
                action: 2,
                target: 1,
                key: "x-test".to_string(),
                value: "rewritten".to_string(),
            },
            UdsModification {
                action: 1,
                target: 2,
                key: String::new(),
                value: "uds-rewritten-body".to_string(),
            },
        ],
    };
    let (port, capture) = spawn_proxy(target_port).await;
    let mut io = tls_client(port).await;
    let (status, body) = send_h1(&mut io, "/v1/infer", "orig").await;
    assert_eq!(status, 200, "body = {body}");
    assert_eq!(body, "POST|/v1/infer|rewritten|uds-rewritten-body");
    let audits = audit_events(&capture);
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].audit.as_ref().unwrap().action, Action::Allow);
}

// 场景 3：env 设 + 服务 Block → 403 + 审计 deny + 目标零触达。
async fn case_env_set_uds_block(server: &UdsServer, target_port: u16) {
    *server.responder.lock().unwrap() = UdsResponse {
        result: 2,
        modifications: Vec::new(),
    };
    let (port, capture) = spawn_proxy(target_port).await;
    let mut io = tls_client(port).await;
    let (status, body) = send_h1(&mut io, "/v1/infer", "blocked").await;
    assert_eq!(status, 403, "body = {body}");
    let audits = audit_events(&capture);
    assert_eq!(audits.len(), 1);
    let entry = audits[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Deny);
    assert_eq!(entry.reason, Reason::InferenceRoute);
    assert_eq!(entry.status_code, 0);
}

// 场景 4：env 设但 socket 不可达 → fail-closed Block（403）。
async fn case_env_set_dead_path_fail_closed(target_port: u16) {
    let dir = tempfile::tempdir().unwrap();
    let dead = dir.path().join("dead.sock");
    std::env::set_var(ROUTE_ENV_VAR, &dead);
    let (port, capture) = spawn_proxy(target_port).await;
    let mut io = tls_client(port).await;
    let (status, body) = send_h1(&mut io, "/v1/infer", "any").await;
    assert_eq!(status, 403, "body = {body}");
    let audits = audit_events(&capture);
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].audit.as_ref().unwrap().action, Action::Deny);
}

// 场景 4：env 已设 + msg_type=1（set_api_key UDS 通道，2026-09-17）：
// facade set_api_key 经信封送达远程服务（set → 服务端收到载荷）→
// 本地模式（env 未设）下真实库路径（未 init NotInitialized / init 后
// 加密存储可查可删——2026-09-17 真实库落地，打桩语义废弃）。
async fn case_api_key_uds_and_local(server: &UdsServer) {
    use agentsandbox_proxy::{set_api_key, ApiKeyAction, ApiKeyError, ApiKeyItem, ApiKeyRequest};

    // env 显式指向 UDS 服务（前置场景可能已改写/清除 env）。
    std::env::set_var(ROUTE_ENV_VAR, &server.path);
    let req = ApiKeyRequest {
        action: ApiKeyAction::Set,
        items: vec![ApiKeyItem {
            model_id: "GLM_53".to_string(),
            api_key: "sk-112".to_string(),
        }],
    };
    set_api_key(req.clone()).expect("uds api key set");
    {
        let keys = server.recorded_keys.lock().unwrap();
        assert_eq!(keys.len(), 1, "UDS 服务应收到 1 条 api key 载荷");
        assert_eq!(keys[0], req);
    }

    // env 未设：本地真实库路径。
    std::env::remove_var(ROUTE_ENV_VAR);

    // 未初始化 → NotInitialized（fail-closed 管理面语义）。
    assert_eq!(
        set_api_key(ApiKeyRequest {
            action: ApiKeyAction::Set,
            items: vec![ApiKeyItem {
                model_id: "M1".to_string(),
                api_key: "k1".to_string(),
            }],
        }),
        Err(ApiKeyError::NotInitialized)
    );

    // 初始化真实库（tempdir 配置，含模型 M1）。
    std::env::set_var(
        "CONFIG_ENCRYPTION_KEY",
        "X43uDpE8Q/tC0NGIUY81vCS7CalCk405XxxQ/3hR/NQ=",
    );
    let cfg = tempfile::tempdir().unwrap();
    setup_real_config(cfg.path());
    agentsandbox_inference::init(cfg.path().to_str().unwrap()).unwrap();

    set_api_key(ApiKeyRequest {
        action: ApiKeyAction::Set,
        items: vec![ApiKeyItem {
            model_id: "M1".to_string(),
            api_key: "k1".to_string(),
        }],
    })
    .expect("local api key set");
    assert_eq!(
        agentsandbox_proxy::utils::inference_uds::stub_api_key_for("M1").as_deref(),
        Some("k1"),
        "本地真实存储应可查（解密后明文）"
    );
    set_api_key(ApiKeyRequest {
        action: ApiKeyAction::Delete,
        items: vec![ApiKeyItem {
            model_id: "M1".to_string(),
            api_key: String::new(), // delete 忽略 api_key。
        }],
    })
    .expect("local api key delete");
    assert_eq!(
        agentsandbox_proxy::utils::inference_uds::stub_api_key_for("M1"),
        None,
        "删除后本地存储应为空"
    );

    // 参数校验（本地模式即可）：set 空 api_key / delete 空 model_id → Invalid。
    assert_eq!(
        set_api_key(ApiKeyRequest {
            action: ApiKeyAction::Set,
            items: vec![ApiKeyItem {
                model_id: "M2".to_string(),
                api_key: String::new(),
            }],
        }),
        Err(ApiKeyError::Invalid)
    );
    assert_eq!(
        set_api_key(ApiKeyRequest {
            action: ApiKeyAction::Delete,
            items: vec![ApiKeyItem {
                model_id: String::new(),
                api_key: String::new(),
            }],
        }),
        Err(ApiKeyError::Invalid)
    );

    // 恢复 env（后续用例）。
    std::env::set_var(ROUTE_ENV_VAR, &server.path);
}

// 真实库本地路径的最小配置（模型 M1 + 单策略；校验通过即可）。
fn setup_real_config(dir: &std::path::Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("routing_policy.json"),
        r#"{"version":"1.0.0","strategies":[
            {"strategy_id":"s1","name":"m1","enabled":true,"priority":10,
             "action":{"target":"local","model_id":"M1","sanitize":false}}]}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("model_config.json"),
        r#"{"models":[{"model_id":"M1","name":"M","type":"local","provider":"custom",
            "endpoint":"http://localhost:8080","timeout_ms":1000,"max_retries":1}]}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("sensitive_patterns.json"),
        r#"{"version":"1.0.0","patterns":[
            {"pattern_id":"p1","name":"P","type":"p1","regex":"[0-9]{6}","keywords":["号"],"keyDist":10}]}"#,
    )
    .unwrap();
    std::fs::write(dir.join("api_keys.json"), r#"{"api_keys":{}}"#).unwrap();
}

// 主入口：顺序执行（env 进程全局变量——场景间串行；结束清理）。
// 场景 0（本地 mock）必须先于 case_api_key 的真实库 init——init 后
// 本地裁决器切换为 AgentRouter，mock 语义不再成立。
#[tokio::test]
async fn inference_route_uds_e2e_all() {
    let target_port = spawn_echo_target().await;
    let server = spawn_uds_server();
    std::env::set_var(ROUTE_ENV_VAR, &server.path);

    case_env_set_uds_forward(&server, target_port).await;
    case_env_set_uds_modified(&server, target_port).await;
    case_env_set_uds_block(&server, target_port).await;
    case_env_set_dead_path_fail_closed(target_port).await;
    case_env_absent_local_mock(&server, target_port).await;
    case_api_key_uds_and_local(&server).await;

    std::env::remove_var(ROUTE_ENV_VAR);
}
