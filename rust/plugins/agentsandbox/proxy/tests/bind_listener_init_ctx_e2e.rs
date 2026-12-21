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

//! bind_listener stored-ctx 交接端到端测试（2026-12 职责拆分）。
//!
//! **独立测试二进制**（与 bind_listener_multiport_e2e.rs 分离的原因）：
//! `proxy_init` 为进程级一次性调用，其装配的 ServeContext（含上游代理）
//! 永久落入全局存储——若与依赖默认上下文的用例同二进制，执行顺序会
//! 决定各用例拿到哪份上下文（且本用例的 fake 上游桥随本测试的 runtime
//! 销毁，残留全局 ctx 将指向已死上游）。进程隔离消除顺序耦合。
//!
//! 钉住语义：**绑定时刻取定上下文**——`proxy_init`（解析 env
//! `http_proxy`）装配的上下文被 `bind_listener` 派生的 serve 采用：
//! 明文转发经 fake 上游 CONNECT 桥到达目标。对照：默认上下文无上游
//! （直连），桥收不到 CONNECT——桥收到恰好一次 CONNECT 即交接生效的
//! 直接证据（proxy_proc 生产流程 = proxy_init → bind_listener 同构）。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use agentsandbox_proxy::response::{LogHandler, LogHandlerError};
use agentsandbox_proxy::{bind_listener, proxy_init};
use agentsandbox_proxy::{
    FilterConfig, FlowInfoType, ListenSpec, Policy, Protocol, ResolverOutput,
};

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// 预留临时空闲端口（bind :0 → 取端口 → 释放）。
fn free_port() -> u16 {
    std::net::TcpListener::bind(localhost(0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// 全放行过滤配置（空规则集——默认策略即决策）。
fn fc_allow_all() -> FilterConfig {
    FilterConfig {
        default_policy: Policy::Allow,
        rule_list: vec![],
    }
}

/// fake 明文目标（读请求头 → 200 "ok"，Connection: close）。
async fn spawn_plain_echo_target() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut io, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    let Ok(n) = io.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = io.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

/// fake 上游代理（真实 CONNECT 桥）：读 CONNECT 头 → 记录 authority →
/// 连接真实目标 → 200 → 双向字节桥接。
async fn spawn_upstream_bridge(authorities: Arc<Mutex<Vec<String>>>) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                continue;
            };
            let authorities = authorities.clone();
            tokio::spawn(async move {
                // 逐字节读 CONNECT 头（零 leftover）。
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
                authorities
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(authority.to_string());
                let Some((host, port_str)) = authority.rsplit_once(':') else {
                    return;
                };
                let Ok(target_port) = port_str.parse::<u16>() else {
                    return;
                };
                if let Ok(mut target) = tokio::net::TcpStream::connect((host, target_port)).await {
                    let _ = client
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await;
                    let (mut cr, mut cw) = client.split();
                    let (mut tr, mut tw) = target.split();
                    let up = tokio::io::copy(&mut cr, &mut tw);
                    let down = tokio::io::copy(&mut tr, &mut cw);
                    let _ = tokio::join!(up, down);
                }
            });
        }
    });
    port
}

/// 明文 HTTP 请求（Connection: close → EOF 终止读取），返回 (状态码, body)。
async fn plain_http_request(port: u16, host_header: &str) -> (u16, String) {
    let mut io = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .expect("connect timeout")
    .unwrap();
    let req = format!("GET /probe HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n");
    io.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(15), io.read(&mut chunk)).await {
            Err(_) | Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

/// 丢弃型日志回调（保持回调已注册——无回调审计 fail-closed 关连接）。
fn nop_sink() -> LogHandler {
    Arc::new(|_: &agentsandbox_proxy::response::LogEvent| -> Result<(), LogHandlerError> { Ok(()) })
}

// proxy_init 装配（含上游代理 env）的上下文被 bind_listener 派生的
// serve 采用——明文转发经上游 CONNECT 桥到达目标。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stored_ctx_from_proxy_init_used_by_binding() {
    // env 隔离：清上游代理与 UDS 分发变量（防御测试环境污染）。
    for k in ["http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"] {
        std::env::remove_var(k);
    }
    std::env::remove_var(agentsandbox_proxy::forward::inference_uds::ROUTE_ENV_VAR);

    let authorities: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let upstream_port = spawn_upstream_bridge(authorities.clone()).await;
    let target_port = spawn_plain_echo_target().await;
    std::env::set_var("http_proxy", format!("http://127.0.0.1:{upstream_port}"));

    let port = free_port();
    agentsandbox_proxy::set_filter_config("c-ctx", fc_allow_all()).unwrap();
    agentsandbox_proxy::register_identity_resolver(
        Arc::new(
            |_src: SocketAddr,
             _target: SocketAddr,
             _proto: Protocol,
             _ctx: Option<&(dyn std::any::Any + Send + Sync)>| {
                Some(ResolverOutput {
                    key: "c-ctx".to_string(),
                    flow_info: vec![FlowInfoType::BinaryPath("/usr/bin/e2e-bin".to_string())],
                })
            },
        ),
        None,
    );
    // 丢弃型回调（本用例无捕获断言需求——审计 fail-closed 前提）。
    agentsandbox_proxy::register_log_handler(nop_sink());

    // 启动契约（对齐参考）：bind_listener 先行绑定存储，proxy_init 无参
    // 拉起 serve（上游 env 在此解析落全局运行态）。
    let bound = bind_listener(ListenSpec::Fixed(vec![localhost(port)])).unwrap();
    assert_eq!(bound, vec![localhost(port)]);
    proxy_init().unwrap();

    // 明文转发经上游 CONNECT 桥到达目标（默认上下文无上游——直连，
    // 桥收不到 CONNECT；收到即 stored-ctx 生效证据）。
    let (status, body) = plain_http_request(port, &format!("127.0.0.1:{target_port}")).await;
    assert_eq!((status, body.as_str()), (200, "ok"));
    let seen = authorities
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert_eq!(seen.len(), 1, "上游桥须收到恰好一次 CONNECT");
    assert!(
        seen[0].contains(&format!("127.0.0.1:{target_port}")),
        "CONNECT 目标须为 fake 目标，实际 {seen:?}"
    );

    std::env::remove_var("http_proxy");
}
