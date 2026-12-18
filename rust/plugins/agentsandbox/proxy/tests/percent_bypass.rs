/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Global Trust Authority is licensed under the Mulan PSL v2.
 * You may use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A
 * PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

//! 百分号编码绕过防护端到端集成测试（2026-11）。
//!
//! 防护语义（两形式匹配）：规则 path 条件命中 = 命中原始 wire 路径
//! **或**百分号全解码路径任一——封堵源站按 RFC 3986 解码 `%6F` 等
//! 编码后路由到被禁资源的旁路形态。判定与转发解耦：上游转发保留
//! 客户端原始字节（P4 断言目标收到的路径原文）。
//!
//! 覆盖矩阵（镜像手工验证 C1-C7）：
//! - P1 基线：明文路径命中 deny → 403；
//! - P2 字母编码（%62='b'）→ 解码形式命中 → 403（核心防绕过锚点）；
//! - P3 斜杠编码（%2F='/'）→ 解码形式命中前缀模式 → 403；
//! - P4 双重编码（%25 62 → 解一层得字面 %62）→ 两形式均不命中 →
//!   放行 + 目标收到**原始 wire 路径**（无改写断言）；
//! - P5 非法 % 序列 / 非 UTF-8 解码 → 403 malformed_path（fail-closed）；
//! - P6 query 后缀 → 截断后仍命中（回归锚点）；
//! - P7 UTF-8 多字节编码（中文路径）→ 解码形式命中 → 403。
//!
//! 全明文 HTTP 路径（无 TLS/CA 依赖）；审计断言 reason/url_path
//!（url_path 记原始 wire 串——取证视图）。

use agentsandbox_proxy::FlowInfoType;
mod common;

use std::sync::Arc;
use std::time::Duration;

use agentsandbox_proxy::config::global_config::Registry;
use agentsandbox_proxy::forward::TargetConnector;
use agentsandbox_proxy::init::serve;
use agentsandbox_proxy::response::{self, LogKind};
use agentsandbox_proxy::utils::cert::ContainerCertServices;
use agentsandbox_proxy::{
    Action, FilterConfig, HostRule, HostType, Policy, Reason, RuleAction, RuleSet, TargetRule,
};
use common::TEST_DOMAIN;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// 路径级 deny 配置：`/blocked`、`/v1/secret` 前缀、`/中文` 均 deny，
/// 其余 allow（deny 条目在前——registry 归一化后形态）。
fn fc_path_deny() -> FilterConfig {
    FilterConfig {
        default_policy: Policy::Deny,
        rule_list: vec![RuleSet {
            rule_id: Some("pct-deny".to_string()),
            name: "path-scoped".to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some(TEST_DOMAIN.to_string()),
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
                    path: "/v1/*".to_string(),
                    action: RuleAction::Deny,
                },
                TargetRule {
                    method: "*".to_string(),
                    path: "/中文".to_string(),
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

/// fake 明文目标：读请求头后将**请求行中的路径原文**作为响应体回传
///（P4 无改写断言依据——目标收到的是客户端原始 wire 路径）。
async fn spawn_path_echo_target() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                // 逐字节读请求头（镜像生产读法——零 leftover）。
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
                let text = String::from_utf8_lossy(&head);
                let path = text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("?")
                    .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    path.len(),
                    path
                );
                let _ = client.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

/// 装配 serve（路径级 deny 配置 + 路径回显目标 + 出站覆盖到本地）。
async fn setup(target_port: u16) -> (u16, response::debug::testing::CaptureGuard) {
    let capture = response::debug::testing::install_capture();
    let registry = Arc::new(Registry::new());
    registry.register_identity_resolver(
        Arc::new(|_src, _dst, _proto, _ctx| {
            Some(agentsandbox_proxy::ResolverOutput {
                key: "c-test".to_string(),
                flow_info: vec![FlowInfoType::BinaryPath("/usr/bin/pct-e2e".to_string())],
            })
        }),
        None,
    );
    registry
        .set_filter_config("c-test", fc_path_deny())
        .unwrap();
    let cert_services = Arc::new(ContainerCertServices::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connector = Arc::new(TargetConnector::new(
        Arc::new(rustls::RootCertStore::empty()),
        Duration::from_secs(5),
    ));
    // 全局运行态注入（serve 经 production_* 单例取用）+ 出站覆盖到本地目标。
    common::inject_runtime(registry, cert_services, connector);
    agentsandbox_proxy::config::global_config::set_target_port_override(Some(target_port));
    agentsandbox_proxy::config::global_config::set_target_host_override(Some(
        "127.0.0.1".to_string(),
    ));
    tokio::spawn(serve(listener));
    (port, capture)
}

/// 发送明文 GET 并读完整响应（Content-Length 判定），返回 (status, body)。
async fn get(port: u16, path: &str) -> (u16, String) {
    let mut io = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {TEST_DOMAIN}\r\nConnection: close\r\n\r\n");
    io.write_all(req.as_bytes()).await.unwrap();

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

/// 审计条目提取。
fn audits(capture: &response::debug::testing::CaptureGuard) -> Vec<response::LogEvent> {
    capture
        .events()
        .into_iter()
        .filter(|e| e.kind == LogKind::Audit)
        .collect()
}

// P1 基线：明文路径命中 deny → 403 + 审计 deny（BlacklistMatch）。
async fn case_p1_baseline_blocked() {
    let target_port = spawn_path_echo_target().await;
    let (port, capture) = setup(target_port).await;
    let (status, _) = get(port, "/blocked").await;
    assert_eq!(status, 403);

    let events = audits(&capture);
    assert_eq!(events.len(), 1);
    let entry = events[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Deny);
    assert_eq!(entry.reason, Reason::BlacklistMatch);
    assert_eq!(entry.url_path, "/blocked");
}

// P2 字母编码（%62='b'）→ 解码形式命中 deny → 403——**核心防绕过
// 锚点**；审计 url_path 记原始 wire 串（取证视图）。
async fn case_p2_letter_encoding_blocked() {
    let target_port = spawn_path_echo_target().await;
    let (port, capture) = setup(target_port).await;
    let (status, _) = get(port, "/%62locked").await;
    assert_eq!(status, 403, "字母编码不得绕过 deny 规则");

    let events = audits(&capture);
    assert_eq!(events.len(), 1);
    let entry = events[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Deny);
    assert_eq!(entry.reason, Reason::BlacklistMatch);
    // 审计记录原始 wire 串（客户端实际发送形态）。
    assert_eq!(entry.url_path, "/%62locked");
}

// P3 斜杠编码（%2F='/'）→ 解码形式命中前缀模式 /v1/* → 403。
async fn case_p3_slash_encoding_blocked() {
    let target_port = spawn_path_echo_target().await;
    let (port, _capture) = setup(target_port).await;
    let (status, _) = get(port, "/v1%2Fsecret").await;
    assert_eq!(status, 403, "斜杠编码不得绕过前缀模式");

    let (status, _) = get(port, "/%76%31/secret").await;
    assert_eq!(status, 403, "多字符编码混合不得绕过");
}

// P4 双重编码（%25 62 → 解一层得字面 %62）→ 两形式均不命中（源站
// 单层解码后路由到字面路径，非被禁资源——语义一致）→ 放行；目标
// 收到**原始 wire 路径**（转发不改写断言）。
async fn case_p4_double_encoding_forwarded_raw() {
    let target_port = spawn_path_echo_target().await;
    let (port, capture) = setup(target_port).await;
    let (status, body) = get(port, "/%2562locked").await;
    assert_eq!(status, 200, "双重编码非被禁资源语义，应放行");

    // 无改写断言：目标收到的请求行路径与客户端原始 wire 形式一致。
    assert_eq!(body, "/%2562locked", "转发必须保留原始 wire 路径");

    let events = audits(&capture);
    assert_eq!(events.len(), 1);
    let entry = events[0].audit.as_ref().unwrap();
    assert_eq!(entry.action, Action::Allow);
    assert_eq!(entry.reason, Reason::WhitelistMatch);
    assert_eq!(entry.url_path, "/%2562locked");
}

// P5 非法 % 序列 / 非 UTF-8 解码 → 403 malformed_path（fail-closed）。
async fn case_p5_malformed_rejected() {
    let target_port = spawn_path_echo_target().await;
    let (port, capture) = setup(target_port).await;

    let (status, _) = get(port, "/%zz").await;
    assert_eq!(status, 403, "非法 hex 序列 fail-closed");

    let (status, _) = get(port, "/path%").await;
    assert_eq!(status, 403, "尾部孤立 % fail-closed");

    let (status, _) = get(port, "/%E4%B8").await;
    assert_eq!(status, 403, "截断 UTF-8 序列 fail-closed");

    let events = audits(&capture);
    assert_eq!(events.len(), 3, "三例均产出审计");
    for e in &events {
        let entry = e.audit.as_ref().unwrap();
        assert_eq!(entry.action, Action::Deny);
        assert_eq!(entry.reason, Reason::MalformedPath);
    }
    // 审计 url_path 记原始串（malformed 证据）。
    let paths: Vec<&str> = events
        .iter()
        .map(|e| e.audit.as_ref().unwrap().url_path.as_str())
        .collect();
    assert_eq!(paths, vec!["/%zz", "/path%", "/%E4%B8"]);
}

// P6 query 后缀：uri 匹配器截 query 后仍命中 deny（回归锚点——
// query 技巧不构成绕过）。
async fn case_p6_query_suffix_still_blocked() {
    let target_port = spawn_path_echo_target().await;
    let (port, _capture) = setup(target_port).await;
    let (status, _) = get(port, "/blocked?x=1").await;
    assert_eq!(status, 403, "query 后缀不得绕过");
}

// P7 UTF-8 多字节编码（中文路径）→ 解码形式命中 → 403。
async fn case_p7_utf8_path_blocked() {
    let target_port = spawn_path_echo_target().await;
    let (port, _capture) = setup(target_port).await;
    let (status, _) = get(port, "/%E4%B8%AD%E6%96%87").await;
    assert_eq!(status, 403, "UTF-8 编码路径不得绕过中文模式");
}

// 串联执行（日志捕获缝全局回调——单测试内串行，同 e2e_full_chain 模式）。
#[tokio::test]
async fn percent_bypass_all() {
    case_p1_baseline_blocked().await;
    case_p2_letter_encoding_blocked().await;
    case_p3_slash_encoding_blocked().await;
    case_p4_double_encoding_forwarded_raw().await;
    case_p5_malformed_rejected().await;
    case_p6_query_suffix_still_blocked().await;
    case_p7_utf8_path_blocked().await;
}
