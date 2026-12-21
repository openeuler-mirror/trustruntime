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

//! bind_listener 多端口数据面端到端测试（2026-12：绑定职能抽取后的
//! 数据处理闭环——补齐契约测试未覆盖的全链路分支）。
//!
//! 与 bind_listener_contract.rs（绑定语义）互补，本文件钉**多端口数据
//! 处理**——真实请求经 `bind_listener` 绑定的多个端口进入完整服务
//! 管道（accept → 身份解析 → 过滤求值 → 转发/阻断 → 审计）：
//!
//! - **A1 双端口身份分流**：resolver 按 `target.port()` 返回不同
//!   policy_key，两端口各自查独立过滤配置——allow 端口 200、deny 端口
//!   403，审计条目按端口归属各自 policy_key（port→policy_key 映射的
//!   数据面语义）；
//! - **A2 多端口集重绑**：多端口绑定服务 → 重绑后仅新集服务、旧集
//!   端口停止 accept。
//!
//! 走公共 API（facade 配置注入 + bind_listener），不经测试注入缝直接
//! 构造 ServeContext——与既有 e2e（直接 spawn serve）互补，锁定
//! bind_listener → 服务管道的装配路径。
//!
//! **stored-ctx 交接用例在独立二进制**（bind_listener_init_ctx_e2e.rs）：
//! proxy_init 为进程级一次性调用且其上下文永久落全局存储，与本文件
//! （依赖默认上下文）同进程会产生执行顺序耦合。
//!
//! BINDING/LISTENERS/生产组件单例为进程级全局态——SERIAL 锁全量
//! 串行；日志回调必须安装（无回调审计 fail-closed 关连接——见
//! response::audit）。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use agentsandbox_proxy::bind_listener;
use agentsandbox_proxy::response::debug::testing::install_capture;
use agentsandbox_proxy::response::LogKind;
use agentsandbox_proxy::{
    proxy_init, Action, FilterConfig, FlowInfoType, ListenSpec, Policy, Protocol, ResolverOutput,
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

/// 全放行/全拒绝过滤配置（空规则集——默认策略即决策）。
fn fc_all(policy: Policy) -> FilterConfig {
    FilterConfig {
        default_policy: policy,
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

/// 连接被拒绝（listener 已关闭；重试吸收 abort 生效前的微窗口）。
fn connect_refused(port: u16) -> bool {
    for _ in 0..50 {
        match std::net::TcpStream::connect_timeout(&localhost(port), Duration::from_millis(200)) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return true,
            Ok(_) => {}
            Err(_) => {}
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

// A1：双端口身份分流——port→policy_key 映射的数据面闭环。
//（SERIAL 锁跨 await 有意为之：串行化触碰进程级全局态（BINDING/
// 生产组件单例/捕获槽）的完整异步测试体；block_on 驱动不迁移线程，
// 无跨线程 Send 需求。）
async fn multiport_routes_each_port_to_its_policy_key() {
    let capture = install_capture();
    let (pa, pb) = (free_port(), free_port());
    let target_port = spawn_plain_echo_target().await;

    // 双容器形态：c-allow 全放行 / c-deny 全拒绝；身份按 target 端口区分。
    agentsandbox_proxy::set_filter_config("c-allow", fc_all(Policy::Allow)).unwrap();
    agentsandbox_proxy::set_filter_config("c-deny", fc_all(Policy::Deny)).unwrap();
    agentsandbox_proxy::register_identity_resolver(
        Arc::new(
            move |_src: SocketAddr,
                  target: SocketAddr,
                  _proto: Protocol,
                  _ctx: Option<&(dyn std::any::Any + Send + Sync)>| {
                let key = match target.port() {
                    p if p == pa => "c-allow",
                    p if p == pb => "c-deny",
                    _ => return None,
                };
                Some(ResolverOutput {
                    key: key.to_string(),
                    flow_info: vec![FlowInfoType::BinaryPath("/usr/bin/e2e-bin".to_string())],
                })
            },
        ),
        None,
    );

    // 乱序输入 → 升序返回（期望 = 集合按端口排序——free_port 随机）。
    let bound = bind_listener(ListenSpec::Fixed(vec![localhost(pb), localhost(pa)])).unwrap();
    let mut expected = vec![localhost(pa), localhost(pb)];
    expected.sort_by_key(|a| a.port());
    assert_eq!(bound, expected);

    // 启动契约（对齐参考）：bind_listener 先行存储监听集，proxy_init
    // 拉起 serve（本二进制一次性——A2 重绑走 post-init「绑定即 serve」路径）。
    proxy_init().unwrap();

    // allow 端口：转发到 fake 目标 → 200 "ok"。
    let host = format!("127.0.0.1:{target_port}");
    let (status, body) = plain_http_request(pa, &host).await;
    assert_eq!((status, body.as_str()), (200, "ok"), "allow 端口须转发");
    // deny 端口：全拒绝配置 → 403。
    let (status, _) = plain_http_request(pb, &host).await;
    assert_eq!(status, 403, "deny 端口须阻断");

    // 审计分流：两端口请求各归各 policy_key（审计条目策略键）。
    let audits: Vec<_> = capture
        .events()
        .into_iter()
        .filter(|e| e.kind == LogKind::Audit)
        .filter_map(|e| serde_json::from_str::<response::audit::AuditLogEntry>(&e.message).ok())
        .collect();
    assert_eq!(audits.len(), 2, "每端口一条审计");
    let entry_of = |key: &str| {
        audits
            .iter()
            .find(|a| a.policy_key == key)
            .cloned()
            .unwrap_or_else(|| panic!("缺 {key} 审计条目"))
    };
    let allow_entry = entry_of("c-allow");
    let deny_entry = entry_of("c-deny");
    assert_eq!(allow_entry.action, Action::Allow);
    assert_eq!(allow_entry.status_code(), 200, "审计携带真实目标状态码");
    assert_eq!(deny_entry.action, Action::Deny);
}

// A2：多端口集重绑——新集服务、旧集端口停止 accept。
async fn multiport_set_rebind_serves_new_ports_only() {
    let capture = install_capture();
    let (px, py, pz) = (free_port(), free_port(), free_port());
    let target_port = spawn_plain_echo_target().await;

    agentsandbox_proxy::set_filter_config("c-x", fc_all(Policy::Allow)).unwrap();
    agentsandbox_proxy::set_filter_config("c-y", fc_all(Policy::Deny)).unwrap();
    let reg_resolver = |ports: &[(u16, &'static str)]| {
        let mapping = ports.to_vec();
        agentsandbox_proxy::register_identity_resolver(
            Arc::new(
                move |_src: SocketAddr,
                      target: SocketAddr,
                      _proto: Protocol,
                      _ctx: Option<&(dyn std::any::Any + Send + Sync)>| {
                    let key = mapping
                        .iter()
                        .find(|(p, _)| *p == target.port())
                        .map(|(_, k)| *k)?;
                    Some(ResolverOutput {
                        key: key.to_string(),
                        flow_info: vec![FlowInfoType::BinaryPath("/usr/bin/e2e-bin".to_string())],
                    })
                },
            ),
            None,
        );
    };
    reg_resolver(&[(px, "c-x"), (py, "c-y")]);

    // 旧集：px 放行 / py 阻断——proxy_init 已完成，重绑走「绑定即 serve」
    // 路径（每端口 spawn serve）。
    let host = format!("127.0.0.1:{target_port}");
    bind_listener(ListenSpec::Fixed(vec![localhost(px), localhost(py)])).unwrap();
    let (status, body) = plain_http_request(px, &host).await;
    assert_eq!((status, body.as_str()), (200, "ok"));
    let (status, _) = plain_http_request(py, &host).await;
    assert_eq!(status, 403);

    // 重绑新集（pz）——旧集端口整体关闭（停止 accept），新集服务。
    reg_resolver(&[(pz, "c-x")]);
    let bound = bind_listener(ListenSpec::Fixed(vec![localhost(pz)])).unwrap();
    assert_eq!(bound, vec![localhost(pz)]);
    let (status, body) = plain_http_request(pz, &host).await;
    assert_eq!((status, body.as_str()), (200, "ok"), "新集端口服务");
    assert!(connect_refused(px), "旧集 px 停止 accept");
    assert!(connect_refused(py), "旧集 py 停止 accept");

    // 审计在位（旧集两条 + 新集一条）——数据面持续处理证据。
    let audits: Vec<_> = capture
        .events()
        .into_iter()
        .filter(|e| e.kind == LogKind::Audit)
        .collect();
    assert_eq!(audits.len(), 3);
}

// 主入口：顺序执行全部场景（proxy_init 进程级一次性——A1/A2 的启动
// 顺序为本二进制的语义前提，不可并行）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multiport_data_plane_all() {
    multiport_routes_each_port_to_its_policy_key().await;
    multiport_set_rebind_serves_new_ports_only().await;
}
