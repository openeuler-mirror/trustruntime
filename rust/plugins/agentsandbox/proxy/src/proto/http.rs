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

//! HTTP 全流程（hyper 服务模型 + 每请求管道，说明书 4.1-4.3）。
//!
//! 统一服务路径（双场景合并：端口监听 + 全局运行态单例）：
//!
//! ```text
//! MITM TLS 终止后 hyper auto server（或明文 TCP 直连 hyper）→ 每请求/每流：
//!   域名解析（TLS=SNI / 明文=Host 头）
//!     ├─ 系统级开关快照（decrypt_enabled=false 非 CONNECT → 放过路径）
//!     ├─ 命中推理路由列表（host+url 精确匹配，AR-005）→ 旁通过滤引擎：
//!     │    body 全量缓冲 → 外部库裁决 → Block:403 / Forward(Modified):
//!     │    重建缓冲请求 → 转发 + 审计（reason=inference_route）
//!     │    （Upgrade 请求不参与——修改语义与隧道不兼容，走原管道）
//!     ├─ 未命中 → 配置快照（热更新天然生效）
//!     │    ├─ 配置缺失 → 503 + 审计 config_not_found
//!     │    ├─ [规则含 binary 条件] binary_path 未解析 → 403 binary_not_found
//!     │    ├─ 路径百分号解码失败（非法 % 序列/非 UTF-8）→ 403 malformed_path
//!     │    ├─ evaluate()（黑>白>默认，四维 AND 短路；uri 维度两形式
//!     │    │    匹配——wire 原始 + 百分号全解码，2026-11 编码防绕过）
//!     │    │    └─ deny → 403/503 阻断响应 + 审计
//!     │    ├─ allow → 懒建目标连接（按协商 ALPN，D5）→ hyper client 转发
//!     │    │    → 流式回传响应 → 审计（真实 status_code——Q6 修复）
//!     │    ├─ Upgrade(h1) → on_upgrade 双向流 → relay_with_idle_timeout 隧道
//!     │    └─ CONNECT(显式正向代理形态，2026-10) → 出站原始流（上游
//!     │         隧道/直连）→ 200 + 隧道内 MITM / 盲隧道
//! ```
//!
//! **推理路由匹配双形态**（2026-10）：普通请求 host+url 精确匹配（原
//! AR-005）；**CONNECT 按宿主匹配**（authority-form 无路径语义，url
//! 忽略）——命中后 CONNECT 层由库裁决隧道放行（Block:403 / 其余放行）。
//!
//! **显式 CONNECT 语义**（2026-10，CONNECT-MITM）：客户端可以
//! `http_proxy`/`https_proxy` 指向本 proxy（curl 等标准工具显式代理
//! 形态）。CONNECT 经域名级求值（推理宿主命中则库裁决隧道门）→ CA
//! 前置（缺失 403 fail-closed）→ 200 → **隧道内 MITM**：proxy 以容器
//! CA 与客户端完成 TLS（客户端须信任该 CA——生产容器已注入，手工测试
//! 需 `--cacert`），内部请求走完整标准管道（过滤引擎域名+method+path
//! 全维求值 / 推理路由 host+url 完整匹配）——**显式模式获得与透明
//! eBPF 模式同等的过滤能力**；出站按内部请求懒建（upstream_https/
//! 直连）。非 TLS 隧道内容（首字节非 0x16）→ 盲隧道回退（不过滤）。
//! URI 归一化：authority-form 空 path → "/"（求值/审计/匹配的 path
//! 语义与 origin-form 一致）。
//!
//! 身份解析失败（未注册回调/None/policy_key 空）：policy_key 占位
//! "-"——下游查表 miss fail-closed（配置 503 / TLS CA 拒握手）；规则含
//! binary 条件且 binary_path 未解析 → binary_not_found。
//!
//! 关键语义：
//! - **逐请求/逐流求值**（Q3 闭环）：hyper service 每请求/每流回调一次；
//! - **真实 status_code**（Q6 修复）：目标响应状态码可观测；审计先于响应
//!   回传发起方（fail-closed 排序保留：审计 Err 时无流量通过）；
//! - **阻断响应**：403（策略）/502（目标失败）/503（配置缺失），
//!   `Connection: close`；
//! - **连接级超时**：初始请求头读取、目标出站（单一 deadline）与隧道
//!   空闲均受 connection_timeout 约束（D3）。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use agentsandbox_inference::{
    InferenceModification, InferenceRequest, InferenceResult, InferenceRouteResult, ModifyAction,
    ModifyTarget,
};
use http::{Method, Request, Response, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;

use crate::config::global_config::{self, SystemConfig};
use crate::config::policy::matcher::{evaluate, evaluate_host_only};
use crate::forward::context::{ConnContext, PrefixedIo, TokioExecutor};
use crate::forward::{
    connect_plain_tcp, connect_upstream_plain, relay_with_idle_timeout, TargetConnectError,
};
use crate::proto::tls::{self, SniResolvingCert};
use crate::proto::websocket::{self};
use crate::response::audit::{audit, build_entry, ProtocolFields};
use crate::response::{Action, Decision, Reason};

// ===== HTTP 响应构造（从 response 模块移入——HTTP 专属）=====

/// HTTP 响应体类型（服务层统一 body 形态）。
pub type B = http_body_util::combinators::BoxBody<bytes::Bytes, std::io::Error>;

/// 转发请求体类型。
pub type ReqBody = http_body_util::combinators::BoxBody<bytes::Bytes, std::io::Error>;

/// Full body → 统一 body 形态装箱。
pub fn box_body(resp: http::Response<http_body_util::Full<bytes::Bytes>>) -> http::Response<B> {
    resp.map(|b| b.map_err(|never| match never {}).boxed())
}

/// reason → 阻断响应状态码（403/502/503）。
pub fn block_status(reason: Reason) -> http::StatusCode {
    if is_policy_rejection(reason) {
        http::StatusCode::FORBIDDEN
    } else if is_target_failure(reason) {
        http::StatusCode::BAD_GATEWAY
    } else {
        http::StatusCode::SERVICE_UNAVAILABLE
    }
}

fn is_policy_rejection(reason: Reason) -> bool {
    matches!(
        reason,
        Reason::WhitelistMatch
            | Reason::BlacklistMatch
            | Reason::DefaultPolicy
            | Reason::BinaryNotFound
            | Reason::InferenceRoute
            | Reason::MalformedPath
            | Reason::Ask
            | Reason::AskHandlerMissing
            | Reason::AskTimeout
    )
}

fn is_target_failure(reason: Reason) -> bool {
    matches!(
        reason,
        Reason::TargetTlsError | Reason::ConnectionRefused | Reason::ConnectionTimeout
    ) || reason == Reason::DnsResolveError
}

fn block_body(status: http::StatusCode) -> &'static str {
    match status {
        http::StatusCode::FORBIDDEN => "forbidden by policy",
        http::StatusCode::BAD_GATEWAY => "upstream target unavailable",
        _ => "service unavailable",
    }
}

/// 构造阻断响应（`Connection: close` + 最短文本体）。
pub fn block_response(reason: Reason) -> http::Response<http_body_util::Full<bytes::Bytes>> {
    let status = block_status(reason);
    let mut response = http::Response::new(http_body_util::Full::new(bytes::Bytes::from_static(
        block_body(status).as_bytes(),
    )));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::HeaderName::from_static("connection"),
        http::HeaderValue::from_static("close"),
    );
    response
}

/// 目标响应流式回传。
pub fn passthrough_response(response: http::Response<hyper::body::Incoming>) -> http::Response<B> {
    let status = response.status();
    let mut outbound = http::Response::builder().status(status);
    for (name, value) in response.headers().iter() {
        outbound = outbound.header(name, value);
    }
    match outbound.body(http_body_util::combinators::BoxBody::new(
        response.into_body().map_err(|e| {
            crate::log_warn!("server", "target body error: {e}");
            std::io::Error::new(std::io::ErrorKind::Other, "target body error")
        }),
    )) {
        Ok(resp) => resp,
        Err(e) => {
            crate::log_error!("server", "response build failed: {e}");
            box_body(block_response(Reason::TargetTlsError))
        }
    }
}

/// CONNECT 成功响应。
pub fn connect_established_response() -> http::Response<B> {
    match http::Response::builder()
        .status(200)
        .body(http_body_util::Full::new(bytes::Bytes::new()))
    {
        Ok(resp) => box_body(resp),
        Err(_) => box_body(block_response(Reason::TargetTlsError)),
    }
}

// ===== HTTP 审计条目组装辅助 =====

/// HTTP 审计条目组装入参（deny/allow 共享的公共维度——K3 审计视图）。
struct HttpEntryCtx<'a> {
    policy_key: &'a str,
    domain: &'a str,
    method: &'a str,
    url_path: &'a str,
    rule_id: Option<&'a str>,
    target_ips: Option<&'a str>,
    is_tls: bool,
}

fn http_deny_entry(
    ctx: &HttpEntryCtx<'_>,
    reason: Reason,
) -> crate::response::audit::AuditLogEntry {
    build_entry(
        ctx.policy_key,
        Action::Deny,
        reason,
        None,
        ctx.target_ips,
        ctx.rule_id,
        ProtocolFields::Http {
            domain: ctx.domain.to_string(),
            method: ctx.method.to_string(),
            url_path: ctx.url_path.to_string(),
            status_code: 0,
            is_tls: ctx.is_tls,
        },
    )
}

fn http_allow_entry(
    ctx: &HttpEntryCtx<'_>,
    reason: Reason,
    status: u16,
    alert: bool,
    source_ip: &str,
) -> crate::response::audit::AuditLogEntry {
    build_entry(
        ctx.policy_key,
        if alert { Action::Alert } else { Action::Allow },
        reason,
        Some(source_ip),
        ctx.target_ips,
        ctx.rule_id,
        ProtocolFields::Http {
            domain: ctx.domain.to_string(),
            method: ctx.method.to_string(),
            url_path: ctx.url_path.to_string(),
            status_code: status,
            is_tls: ctx.is_tls,
        },
    )
}

fn audit_deny(entry: &crate::response::audit::AuditLogEntry, reason: Reason) -> http::Response<B> {
    if let Err(e) = audit(entry) {
        crate::log_error!("server", "audit delivery failed: {e}");
    }
    box_body(block_response(reason))
}

fn audit_allow(entry: &crate::response::audit::AuditLogEntry) -> Option<http::Response<B>> {
    match audit(entry) {
        Ok(()) => None,
        Err(e) => {
            crate::log_error!("server", "audit delivery failed: {e}");
            Some(box_body(block_response(Reason::LogWriteError)))
        }
    }
}

fn config_missing_response(
    policy_key: &str,
    domain: &str,
    method: &str,
    url_path: &str,
    source_ip: &str,
    is_tls: bool,
) -> http::Response<B> {
    let entry = build_entry(
        policy_key,
        Action::Deny,
        Reason::ConfigNotFound,
        Some(source_ip),
        None,
        None,
        ProtocolFields::Http {
            domain: domain.to_string(),
            method: method.to_string(),
            url_path: url_path.to_string(),
            status_code: 0,
            is_tls,
        },
    );
    audit_deny(&entry, Reason::ConfigNotFound)
}

/// 路径解码失败（malformed——服务层映射 `Reason::MalformedPath`）。
///
/// 单变体错误（无错误详情：失败即拒绝，无需细分根因——审计 reason
/// 统一 `malformed_path`，与 `CaError` 单变体先例一致）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathNormError;

/// 背景：过滤引擎若仅按原始 wire 路径匹配，Agent 可用百分号编码
///（如 `/%6Fpeneuler`，%6F='o'）逃过 `*openeuler/*` 类规则——符合
/// RFC 3986 的源站解码后路由到同一被禁资源。防护语义（**两形式
/// 匹配**）：规则 path 条件命中 = 命中原始 wire 路径**或**全解码
/// 路径任一。
///
/// 本函数只做**解码判定视图**，不改写转发字节：上游转发保留客户端
/// 对原始 wire 路径做百分号全解码（两形式匹配的规范化视图）。
///   hyper 请求行解析已保证，此处兜底）；
/// - 无 `%` 快路径：原样返回（绝大多数请求不含编码，零分配开销）。
pub fn normalize_path(raw: &str) -> Result<String, PathNormError> {
    let bytes = raw.as_bytes();
    // 快路径：既无编码也无控制字符 → 原样返回（零分配；单趟扫描）。
    if !bytes.iter().any(|&b| b == b'%' || b < 0x20 || b == 0x7F) {
        return Ok(raw.to_string());
    }

    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            // 需要后随两位 hex（i+1、i+2 有效 → i+3 <= len）。
            if i + 3 > bytes.len() {
                return Err(PathNormError);
            }
            let high = hex_val(bytes[i + 1]).ok_or(PathNormError)?;
            let low = hex_val(bytes[i + 2]).ok_or(PathNormError)?;
            out.push((high << 4) | low);
            i += 3;
        } else {
            if b < 0x20 || b == 0x7F {
                return Err(PathNormError);
            }
            out.push(b);
            i += 1;
        }
    }
    // 解码字节集须构成合法 UTF-8（多字节序列被拆散/孤立续字节 → 拒绝）。
    String::from_utf8(out).map_err(|_| PathNormError)
}

/// 单个 hex 字符 → 数值（大小写不敏感；非法字符 None）。
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ===== hyper 服务装配 =====

/// 明文 HTTP 连接服务：TCP 流直接交 hyper auto（h1；h2c 不支持——
/// 解析失败即关闭）+ 复用统一 service 闭包（求值/审计/阻断/转发全链）。
pub async fn serve_plaintext(
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    policy_key: String,
    binary_path: Option<String>,
) {
    crate::log_info!(
        "server",
        "plaintext http connection: policy_key={policy_key}"
    );
    let conn_ctx = Arc::new(ConnContext {
        policy_key,
        binary_path,
        protocol: crate::forward::context::ProtocolContext::Http {
            sni: None,
            plaintext: true,
        },
        peer,
        local,
    });
    serve_hyper(TokioIo::new(tcp), conn_ctx).await;
}

/// hyper 服务装配（TLS/明文共用）：service 闭包 + auto Builder
///（按 ALPN 协商 h2/h1；明文无 ALPN → h1）。
async fn serve_hyper<I>(io: TokioIo<I>, conn_ctx: Arc<ConnContext>)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let conn_ctx_ref = conn_ctx.clone();
    let service = service_fn(move |req: Request<Incoming>| {
        let conn = conn_ctx_ref.clone();
        async move { handle_request(req, conn).await }
    });

    // hyper auto：按 ALPN 协商协议（h2/h1）分发达层；with_upgrades 启用
    // h1 升级流交付（Upgrade 隧道必需——否则 on_upgrade 报
    // "upgrade expected but low level API in use"）。
    let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor);
    let serve_result = builder.serve_connection_with_upgrades(io, service).await;
    match serve_result {
        Ok(()) => {}
        Err(e) => {
            // 常见：客户端在 Upgrade 前中断/非 HTTP 字节——debug 级观测。
            crate::log_debug!("server", "connection closed: {e}");
        }
    }
}

// ===== 每请求管道 =====

/// 单请求处理（每请求/每流回调——Q3 逐请求求值闭环）。
///
/// 返回 `Err` 仅用于 hyper 内部错误（连接层）；业务阻断统一为 `Ok(响应)`。
///
/// 系统级开关（2026-12 单开关 `decrypt_enabled`）：
/// - `false` → http/https **仅处理 CONNECT**——非 CONNECT 消息全部
///   放过（解析转发，不求值不审计——见 [`handle_bypass`]）；CONNECT
///   为唯一执法点，求值**仅 host 维度**（[`evaluate_host_only`]）；
/// - `default_policy=ask` 决策 → [`resolve_ask`] 异步决议（等待期连接
///   保持）。
async fn handle_request(
    req: Request<Incoming>,
    conn: Arc<ConnContext>,
) -> Result<Response<B>, std::convert::Infallible> {
    // 0. 域名与端口解析（TLS=SNI 连接级、端口恒 443；明文=Host 头请求级
    //    ——缺失即 503，与无 SNI 对齐 fail-closed；Host 头可带端口——
    //    2026-09-09 目标端口维度输入与明文转发端口依据）。
    let Some((domain, host_port)) = resolve_host(&conn, &req) else {
        return Ok(config_missing_response(
            &conn.policy_key,
            "-",
            req.method().as_str(),
            req.uri().path(),
            &conn.peer.ip().to_string(),
            conn.is_plaintext(),
        ));
    };
    // 0.1 CONNECT 归一化（2026-10 显式代理形态）：authority-form URI 的
    //     path 为空串（http crate 语义）——归一为 "/"，使求值
    //     targetrules、审计 url_path 与推理匹配的 path 语义与 origin-form
    //     一致（"*/"规则均可按惯例匹配）。归一失败维持原样（防御性）。
    let req = normalize_connect_uri(req);
    // 0.2 系统级开关快照（2026-12 单开关，每请求读——热更新即时生效）：
    //     decrypt_enabled=false → http/https 仅处理 CONNECT——其余消息
    //     不求值不审计直接放过（推理分流同旁路）；CONNECT 求值仅 host
    //     维度。
    let registry = global_config::production_components();
    let syscfg = registry.system_config();
    if !syscfg.feature.decrypt_enabled && req.method() != Method::CONNECT {
        return handle_bypass(req, conn, domain, host_port).await;
    }
    // 降级模式下 CONNECT 的求值粒度：host 维度（binary/path 维度不参与）。
    let host_only = !syscfg.feature.decrypt_enabled;

    // 0.5 推理路由分流（AR-005）：命中路由列表即完全旁通过滤引擎（不查
    //     容器配置/binary/求值——容器未配置也可路由），交推理路由外部库
    //     裁决；Upgrade 请求不参与（修改语义与隧道不兼容——走原管道）。
    //     CONNECT 按宿主匹配（2026-10：authority 无路径语义，忽略 url——
    //     推理域名的显式代理流量不落在过滤引擎，交库裁决隧道放行）。
    if !websocket::is_upgrade_request(&req) && inference_route_hit(&domain, &req) {
        return handle_inference(req, conn, domain, host_port).await;
    }

    // 1. 策略配置快照（连接解析 policy_key；热更新天然生效：
    //    每请求实时查表；未注册 key → 503 拒绝——fail-closed）。
    let policy_key = conn.policy_key.clone();
    let Some(fc) = crate::config::policy::config_for(&policy_key) else {
        return Ok(config_missing_response(
            &conn.policy_key,
            &domain,
            req.method().as_str(),
            req.uri().path(),
            &conn.peer.ip().to_string(),
            conn.is_plaintext(),
        ));
    };

    // binary 维度 + 路径规范化（host-only 模式跳过——维度不参与匹配；
    //    CONNECT 于本函数上游归一化，二进制条件仅全维模式消费）。
    let raw_path = req.uri().path();
    let norm_path = if host_only {
        String::new()
    } else {
        // 2. binary 维度（连接级已解析——resolver 一次解析全连接复用；
        //    规则含 binary 条件且未解析 → binary_not_found fail-closed）。
        if fc.has_binary_condition() && conn.binary_path.is_none() {
            let entry = http_deny_entry(
                &HttpEntryCtx {
                    policy_key: &policy_key,
                    domain: &domain,
                    method: req.method().as_str(),
                    url_path: req.uri().path(),
                    rule_id: None,
                    target_ips: None,
                    is_tls: conn.is_plaintext(),
                },
                Reason::BinaryNotFound,
            );
            return Ok(audit_deny(&entry, Reason::BinaryNotFound));
        }

        // 2.2 路径规范化（2026-11 百分号编码防绕过）：原始 wire 路径与
        //     全解码路径两形式参与 uri 维度匹配（源站按 RFC 3986 解码
        //     `%6F` 等编码后路由到与明文形式相同的资源——仅按 wire 串
        //     匹配将放行被禁资源）。上游转发不改写原始字节（判定与转发
        //     解耦）。非法 % 序列/非 UTF-8 解码 → fail-closed 403
        //     （malformed_path——审计 url_path 记原始串留证）。
        match normalize_path(raw_path) {
            Ok(n) => n,
            Err(_) => {
                crate::log_info!("server", "deny: malformed path policy_key={policy_key}");
                let entry = http_deny_entry(
                    &HttpEntryCtx {
                        policy_key: &policy_key,
                        domain: &domain,
                        method: req.method().as_str(),
                        url_path: req.uri().path(),
                        rule_id: None,
                        target_ips: None,
                        is_tls: conn.is_plaintext(),
                    },
                    Reason::MalformedPath,
                );
                return Ok(audit_deny(&entry, Reason::MalformedPath));
            }
        }
    };

    // 2.5 目标 IP 预解析（2026-09-09：条件性激活——仅含 IP 条件的配置
    //     触发 DNS 解析，带缓存；失败 → dns_resolve_error fail-closed；
    //     host-only 模式同查——ip 型 host 条件参与 host 匹配）。
    let target_ips: Arc<Vec<std::net::IpAddr>> = if fc.has_ip_condition() {
        match resolve_target_ips(&domain, crate::forward::production_connector().timeout()).await {
            Some(ips) => ips,
            None => {
                crate::log_warn!("server", "dns resolve failed; blocked (fail-closed)");
                let entry = http_deny_entry(
                    &HttpEntryCtx {
                        policy_key: &policy_key,
                        domain: &domain,
                        method: req.method().as_str(),
                        url_path: req.uri().path(),
                        rule_id: None,
                        target_ips: None,
                        is_tls: conn.is_plaintext(),
                    },
                    Reason::DnsResolveError,
                );
                return Ok(audit_deny(&entry, Reason::DnsResolveError));
            }
        }
    } else {
        Arc::new(Vec::new())
    };
    let target_ip_str = if target_ips.is_empty() {
        None
    } else {
        // 审计 target_ip 字段（现状恒 None——2026-09-09 起填充解析集，
        // 逗号连接多 IP 完整记录）。
        Some(
            target_ips
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(","),
        )
    };

    // 3. 求值（K3，2026-09-16 Decision 返回：ruleset 链式——prio 降序
    //    host 匹配 → binaryrules（deny/alert 即决策）→ targetrules
    //    （首中即决策）→ default_policy；alert 标记随 Decision 携带；
    //    2026-11 uri 维度两形式匹配——wire 原始 + 百分号全解码。
    //    2026-12 host-only 模式：evaluate_host_only（host 命中取规则集
    //    归一化后首条规则动作）。
    let mut decision = if host_only {
        evaluate_host_only(&domain, &target_ips, &fc)
    } else {
        evaluate(
            &policy_key,
            &domain,
            req.method().as_str(),
            raw_path,
            &norm_path,
            conn.binary_path.as_deref(),
            &target_ips,
            &fc,
        )
    };

    // 3.5 ask 决议（2026-12，default_policy=ask）：Action::Ask → 调用
    //     集成方注册的 ask handler 异步决议（handler 缺失/panic/超时
    //     fail-closed deny；等待期间 TCP 连接保持不关闭）。
    if decision.action == Action::Ask {
        match resolve_ask(&conn, &syscfg, &policy_key, &domain, req.method().as_str()).await {
            AskOutcome::Allowed => {
                decision = Decision {
                    action: Action::Allow,
                    reason: Reason::Ask,
                    alert: false,
                    rule_id: None,
                };
            }
            AskOutcome::Alerted => {
                decision = Decision {
                    action: Action::Alert,
                    reason: Reason::Ask,
                    alert: true,
                    rule_id: None,
                };
            }
            AskOutcome::Denied(reason) => {
                decision = Decision {
                    action: Action::Deny,
                    reason,
                    alert: false,
                    rule_id: None,
                };
            }
        }
    }

    let (action, reason, alert) = (decision.action, decision.reason, decision.alert);
    // 命中规则集标识（规则命中决策携带——随审计/告警条目输出）。
    let rule_id = decision.rule_id.as_deref();
    if action == Action::Deny {
        // 策略拒绝观测（info 级——release 可见；debug→info 升级，
        // 2026-09-15）。
        crate::log_info!(
            "server",
            "deny: host={} method={} path={} reason={:?} policy_key={}",
            domain,
            req.method(),
            req.uri().path(),
            reason,
            policy_key
        );
        let entry = http_deny_entry(
            &HttpEntryCtx {
                policy_key: &policy_key,
                domain: &domain,
                method: req.method().as_str(),
                url_path: req.uri().path(),
                rule_id,
                target_ips: target_ip_str.as_deref(),
                is_tls: conn.is_plaintext(),
            },
            reason,
        );
        return Ok(audit_deny(&entry, reason));
    }

    // 4. CONNECT（显式正向代理形态，2026-10）：allow → 200 + 盲隧道
    //    （proxy 不做 MITM/不做 TLS——客户端经隧道端到端 TLS；推理路由
    //    命中的 CONNECT 已在 0.5 旁通，此处为过滤引擎语义路径）。
    if req.method() == Method::CONNECT {
        return handle_connect(
            req,
            conn,
            domain,
            policy_key,
            reason,
            alert,
            rule_id,
            host_port,
            target_ip_str,
        )
        .await;
    }

    // 5. Upgrade（h1）：101 升级后转纯隧道（本函数在 upgrade 前返回
    //    101 响应骨架——隧道由 on_upgrade 任务承接）。
    if websocket::is_upgrade_request(&req) {
        return websocket::handle_upgrade(
            req,
            conn,
            domain,
            policy_key,
            reason,
            alert,
            rule_id,
            host_port,
            target_ip_str,
            true,
        )
        .await;
    }

    // 5. allow：目标连接 + 转发 + 流式回传 + 审计（真实 status_code——Q6 修复）。
    //    body 装箱为统一出站形态（流式透传——零缓冲；与推理路由缓冲
    //    body 共用转发路径）。
    let req = req.map(|b| {
        b.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
            .boxed()
    });
    forward_request(
        req,
        conn,
        domain,
        policy_key,
        reason,
        alert,
        rule_id,
        host_port,
        target_ip_str,
        true,
    )
    .await
}

/// `decrypt_enabled=false` 的非 CONNECT 放过（2026-12 降级模式）：
/// 解析转发——hyper 已解析请求/Host，跳过求值/ask/推理分流，直接转发
/// （**不产出审计条目**——纯放过，仅运行日志）。
async fn handle_bypass(
    req: Request<Incoming>,
    conn: Arc<ConnContext>,
    domain: String,
    host_port: Option<u16>,
) -> Result<Response<B>, std::convert::Infallible> {
    let policy_key = conn.policy_key.clone();
    crate::log_info!(
        "server",
        "bypass forward (decrypt disabled): host={} method={} path={} policy_key={}",
        domain,
        req.method(),
        req.uri().path(),
        policy_key
    );
    // Upgrade：隧道照建（不求值不审计）。
    if websocket::is_upgrade_request(&req) {
        return websocket::handle_upgrade(
            req,
            conn,
            domain,
            policy_key,
            Reason::DefaultPolicy,
            false,
            None,
            host_port,
            None,
            false,
        )
        .await;
    }
    let req = req.map(|b| {
        b.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
            .boxed()
    });
    forward_request(
        req,
        conn,
        domain,
        policy_key,
        Reason::DefaultPolicy,
        false,
        None,
        host_port,
        None,
        false,
    )
    .await
}

// ===== ask 决议（2026-12）=====

/// ask 决议结果（2026-12）。
enum AskOutcome {
    /// handler 放行——转发继续（审计 reason=ask）。
    Allowed,
    /// handler 告警——放行 + 审计标记 alert（reason=ask）。
    Alerted,
    /// fail-closed 拒绝（reason：ask=handler 拒绝 / ask_handler_missing=
    /// handler 未注册或任务失败 / ask_timeout=等待超时）。
    Denied(Reason),
}

/// ask 异步决议（2026-12，`default_policy=ask` 决策通道）。
///
/// 调用集成方经 [`crate::config::global_config::register_ask_handler`]
/// 注册的 [`crate::config::streams_handler::ActionAskHandler`]：handler 缺失 → fail-closed
/// deny（`ask_handler_missing`）；handler 任务失败（panic）→ deny
///（`ask_handler_missing`）；等待超过 `ask_timeout_ms` → deny
///（`ask_timeout`；0 = 不超时）；决议放行 → 审计 reason=ask，handler
/// 返回的自由文本 reason 仅进运行日志。等待期间连接保持（调用方处于
/// hyper 请求处理——无处理侧超时）。
#[allow(clippy::too_many_arguments)] // ask 契约平铺入参。
async fn resolve_ask(
    conn: &ConnContext,
    syscfg: &SystemConfig,
    policy_key: &str,
    domain: &str,
    method: &str,
) -> AskOutcome {
    let Some(handler) = crate::config::streams_handler::ask_handler() else {
        crate::log_warn!(
            "server",
            "ask decision but no handler registered; fail-closed deny (policy_key={policy_key})"
        );
        return AskOutcome::Denied(Reason::AskHandlerMissing);
    };
    let req = crate::config::streams_handler::ActionAskRequest {
        connection: crate::config::streams_handler::ConnectionInfo {
            source: conn.peer,
            target: conn.local,
            protocol: crate::config::streams_handler::Protocol::Tcp,
        },
        policy_key: policy_key.to_string(),
        matched_dimensions: vec![crate::config::streams_handler::MatchedDimension::Host(
            domain.to_string(),
        )],
    };
    crate::log_info!(
        "server",
        "ask pending: domain={} method={} policy_key={}",
        domain,
        method,
        policy_key
    );
    // spawn 隔离 handler panic（JoinErr → fail-closed）。
    let task = tokio::spawn(async move { handler.ask(req).await });
    let joined = if syscfg.connection.ask_timeout == 0 {
        task.await
    } else {
        match tokio::time::timeout(Duration::from_millis(syscfg.connection.ask_timeout), task).await
        {
            Ok(r) => r,
            Err(_) => {
                crate::log_warn!(
                    "server",
                    "ask decision timeout; fail-closed deny (policy_key={policy_key})"
                );
                return AskOutcome::Denied(Reason::AskTimeout);
            }
        }
    };
    match joined {
        Ok(resp) => {
            crate::log_info!(
                "server",
                "ask resolved: action={:?} reason={} policy_key={}",
                resp.action,
                resp.reason,
                policy_key
            );
            match resp.action {
                crate::config::streams_handler::AskAction::Allow => AskOutcome::Allowed,
                crate::config::streams_handler::AskAction::Alert => AskOutcome::Alerted,
                crate::config::streams_handler::AskAction::Deny => AskOutcome::Denied(Reason::Ask),
            }
        }
        Err(_) => {
            crate::log_warn!(
                "server",
                "ask handler task failed; fail-closed deny (policy_key={policy_key})"
            );
            AskOutcome::Denied(Reason::AskHandlerMissing)
        }
    }
}

// ===== CONNECT 归一化与推理路由分流 =====

/// CONNECT 请求 URI 归一化（2026-10 显式代理形态）。
///
/// hyper 解析 `CONNECT host:port` 得 authority-form URI——`path()` 为
/// **空串**（http crate 语义）。归一为 origin-form `"/"`，使求值
/// targetrules、审计 url_path 与推理匹配的 path 语义与 origin-form 请求
/// 一致（"*" 与 "/" 规则均按惯例可命中）。
///
/// 不保留 authority：带 authority + path 而无 scheme 的组合被
/// `Uri::from_parts` 拒绝（`SchemeMissing`）；且 authority 无下游消费者
/// ——域名/端口已由 [`resolve_host`] 提取，审计只用 path。非 CONNECT /
/// path 非空原样返回。
fn normalize_connect_uri<B>(req: Request<B>) -> Request<B> {
    if req.method() != Method::CONNECT || !req.uri().path().is_empty() {
        return req;
    }
    let (mut parts, body) = req.into_parts();
    parts.uri = Uri::from_static("/");
    Request::from_parts(parts, body)
}

/// 推理路由命中判别（含 CONNECT 宿主匹配形态，2026-10）。
///
/// - **CONNECT → 宿主精确匹配**（authority-form 无路径语义——url 忽略：
///   推理域名的显式代理流量不落在过滤引擎，交库裁决隧道放行）；
/// - 其余请求 → 宿主 + url 精确匹配（原 AR-005 语义，见
///   [`inference_route_matched`]）。
fn inference_route_hit(domain: &str, req: &Request<Incoming>) -> bool {
    if req.method() == Method::CONNECT {
        crate::config::inference::production_inference_routes()
            .iter()
            .any(|r| r.host.eq_ignore_ascii_case(domain))
    } else {
        inference_route_matched(domain, req.uri().path())
    }
}

// ===== 推理路由（AR-005：命中即旁通过滤引擎，交外部库裁决）=====

/// 推理路由条目匹配：host 精确（大小写不敏感——DNS 语义）AND url 精确
///（区分大小写，不含 query string）；任一条目命中即分流。
fn inference_route_matched(domain: &str, path: &str) -> bool {
    crate::config::inference::production_inference_routes()
        .iter()
        .any(|r| r.host.eq_ignore_ascii_case(domain) && r.url == path)
}

/// 推理路由请求处理：缓冲 body → 交外部库裁决 → 决策分发。
///
/// 裁决三态（[`InferenceResult`]）：
/// - Block → 403 + 审计 deny（status=0，reason=inference_route）；
/// - Forward → 原样重建缓冲请求（修改列表忽略）→ 统一转发；
/// - Modified → 应用修改列表（header 添加/修改 + body 整体替换，见
///   [`apply_inference_modifications`]）→ 重建 → 统一转发
///   （Content-Length 按最终 body 覆写，审计 allow + 真实 status）。
///
/// body 缓冲失败/超时：运行日志 warn + 503 关闭，不产出审计（无流量
/// 通过——与 TLS 层失败仅日志的先例一致）。
async fn handle_inference(
    req: Request<Incoming>,
    conn: Arc<ConnContext>,
    domain: String,
    host_port: Option<u16>,
) -> Result<Response<B>, std::convert::Infallible> {
    // CONNECT 分流（2026-10 显式代理形态）：盲隧道语义——裁决仅
    // Block/放行（修改列表对 CONNECT 无意义：无 body、隧道内容加密
    // 不可改——防御性忽略）。
    if req.method() == Method::CONNECT {
        return handle_inference_connect(req, conn, domain, host_port).await;
    }
    let timeout = crate::forward::production_connector().timeout();
    let policy_key = conn.policy_key.clone();
    let method = req.method().clone();
    let uri = req.uri().clone();
    let (parts, incoming) = req.into_parts();

    // 1. body 全量缓冲（deadline 约束——慢客户端不得无限占用连接任务）。
    let body = match tokio::time::timeout(timeout, incoming.collect()).await {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(_)) | Err(_) => {
            crate::log_warn!(
                "server",
                "inference route: request body collect failed/timeout"
            );
            // ConfigNotFound 仅取其 503 映射（不审计——无流量通过）。
            return Ok(box_body(block_response(Reason::ConfigNotFound)));
        }
    };

    // 2. 外部库裁决——spawn_blocking 承载（本地实现可能重计算；UDS
    //    模式为阻塞 I/O——均不得占用 async worker 线程）。
    //    外部库不构造请求——返回决策码 + 修改列表，proxy 统一应用。
    //    入参 body 为 lossy UTF-8 文本（仅库可见性；Forward 路径转发
    //    原始 Bytes 保真，二进制 body 不被 U+FFFD 破坏）。
    let route_req = InferenceRequest {
        headers: parts.headers.clone(),
        body: String::from_utf8_lossy(&body).into_owned(),
    };
    // 调试观测（debug 级——release 构建过滤）：推理路由输入全量
    //（headers + body；body 为库可见的 lossy 文本）。
    crate::log_debug!(
        "server",
        "inference route input: headers={} body={}",
        format_headers_for_log(&route_req.headers),
        route_req.body
    );
    let router = crate::forward::inference_uds::production_inference_router();
    let decision = tokio::task::spawn_blocking(move || router.route(route_req))
        .await
        .unwrap_or_else(|_| {
            crate::log_warn!("server", "inference route task panicked; blocked");
            InferenceRouteResult {
                result: InferenceResult::Block,
                modifications: Vec::new(),
            }
        });

    // 调试观测（debug 级）：裁决返回全量——决策码 + 逐条修改项
    //（action/target/key/value；鉴权头含凭据明文，仅限 debug 构建）。
    crate::log_debug!(
        "server",
        "inference route output: result={:?} modifications={}",
        decision.result,
        decision
            .modifications
            .iter()
            .map(|m| {
                format!(
                    "[action={:?} target={:?} key={} value={}]",
                    m.action, m.target, m.key, m.value
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    );

    // 裁决结果观测（2026-09-15 info 级——release 可见；辅助定位推理
    // 路由分流：决策码 + 修改条数（Forward 忽略列表/Block 阻断/Modified
    // 应用——经 forward_request 的 reason=inference_route 完成日志闭环）。
    crate::log_info!(
        "server",
        "inference decision: result={} modifications={} policy_key={} host={}",
        match decision.result {
            InferenceResult::Forward => "forward",
            InferenceResult::Modified => "modified",
            InferenceResult::Block => "block",
        },
        decision.modifications.len(),
        policy_key,
        domain
    );

    // 3. 决策分发：Block → 403 + 审计 deny；Forward → 原样；Modified →
    //    应用修改列表（method/uri 不可改——新契约收敛为仅 header/body）。
    let (headers, body) = match decision.result {
        InferenceResult::Block => {
            let entry = http_deny_entry(
                &HttpEntryCtx {
                    policy_key: &policy_key,
                    domain: &domain,
                    method: method.as_str(),
                    url_path: uri.path(),
                    rule_id: None,
                    target_ips: None,
                    is_tls: conn.is_plaintext(),
                },
                Reason::InferenceRoute,
            );
            return Ok(audit_deny(&entry, Reason::InferenceRoute));
        }
        // Forward：修改列表忽略（防御性——外部库应为空列表）。
        InferenceResult::Forward => (parts.headers, body),
        InferenceResult::Modified => {
            let applied =
                apply_inference_modifications(parts.headers, body, &decision.modifications);
            // 调试观测（debug 级）：应用修改后的最终请求形态（headers +
            // body——转发到目标的实际内容）。
            crate::log_debug!(
                "server",
                "inference request after modifications: headers={} body={}",
                format_headers_for_log(&applied.0),
                String::from_utf8_lossy(&applied.1)
            );
            // 修改应用观测（2026-09-15）：应用后 body 长度（info 级不打印
            // 内容——日志安全；全量内容观测见上方 debug 级）。
            crate::log_info!(
                "server",
                "inference modifications applied: entries={} body_len={} policy_key={}",
                decision.modifications.len(),
                applied.1.len(),
                policy_key
            );
            applied
        }
    };
    let body_len = body.len();
    let mut fwd_req = match build_buffered_request(parts.method, parts.uri, headers, body) {
        Ok(r) => r,
        // 程序不变量破坏（已解析类型 + Full body 理论不可失败）——防御性 502。
        Err(_) => return Ok(box_body(block_response(Reason::TargetTlsError))),
    };
    normalize_buffered_request(&mut fwd_req, body_len);

    // 4. 统一转发路径（目标连接 + 转发 + 审计 allow + 真实 status +
    //    流式回传；reason=inference_route；host_port 透传——与非推理
    //    路径端口语义一致，2026-09-15 日志观测暴露的传递缺失修复）。
    forward_request(
        fwd_req,
        conn,
        domain,
        policy_key,
        Reason::InferenceRoute,
        false,
        None,
        host_port,
        None,
        true,
    )
    .await
}

/// 推理路由 CONNECT 处理（2026-10 显式代理形态，宿主命中分流至此）。
///
/// 语义：**双层裁决**（2026-10 CONNECT-MITM 起）——
/// - CONNECT 层（隧道门）：库只见 CONNECT 头部 + 空 body（CONNECT 无
///   body）——Block → 403 拒绝隧道；Forward/Modified → 放行（修改列表
///   对 CONNECT 无意义，防御性忽略）；
/// - **MITM 层**（200 后）：隧道内 TLS 由本 proxy 终止（容器 CA 签发
///   证书），内部请求走完整标准管道——推理路由恢复 **host+url 完整
///   路径匹配**（AR-005 语义在显式模式下完整还原），库可见完整
///   path/body 并可改写。
async fn handle_inference_connect(
    req: Request<Incoming>,
    conn: Arc<ConnContext>,
    domain: String,
    host_port: Option<u16>,
) -> Result<Response<B>, std::convert::Infallible> {
    let policy_key = conn.policy_key.clone();
    // 元数据先行提取（on_upgrade 消耗请求——receiver 在其 extensions 中，
    // 重建实例无效；headers 克隆供裁决输入）。
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();
    let client_upgrade = hyper::upgrade::on(req);

    // 裁决输入：headers + 空 body（CONNECT 无 body）。spawn_blocking
    // 承载（UDS 模式阻塞 I/O 不占 async worker——同主路径）。
    let route_req = InferenceRequest {
        headers,
        body: String::new(),
    };
    let router = crate::forward::inference_uds::production_inference_router();
    let decision = tokio::task::spawn_blocking(move || router.route(route_req))
        .await
        .unwrap_or_else(|_| {
            crate::log_warn!("server", "inference route task panicked; blocked");
            InferenceRouteResult {
                result: InferenceResult::Block,
                modifications: Vec::new(),
            }
        });
    // 裁决结果观测（info 级——release 可见；同主路径形态）。
    crate::log_info!(
        "server",
        "inference decision (connect): result={} policy_key={} host={}",
        match decision.result {
            InferenceResult::Forward => "forward",
            InferenceResult::Modified => "modified",
            InferenceResult::Block => "block",
        },
        policy_key,
        domain
    );

    if decision.result == InferenceResult::Block {
        let entry = http_deny_entry(
            &HttpEntryCtx {
                policy_key: &policy_key,
                domain: &domain,
                method: method.as_str(),
                url_path: uri.path(),
                rule_id: None,
                target_ips: None,
                is_tls: conn.is_plaintext(),
            },
            Reason::InferenceRoute,
        );
        return Ok(audit_deny(&entry, Reason::InferenceRoute));
    }
    // Forward/Modified → 盲隧道（修改列表忽略——隧道内容加密不可改）。
    establish_connect_tunnel(
        client_upgrade,
        method,
        uri,
        conn,
        domain,
        policy_key,
        Reason::InferenceRoute,
        false,
        None,
        host_port,
        None,
    )
    .await
}

/// CONNECT 处理（过滤引擎语义路径——求值已在 handle_request 上游完成）。
///
/// allow 后交 [`establish_connect_tunnel`]：出站原始流 + 审计 + 盲隧道
/// + 200 回传（reason/alert/rule_id 随过滤决策语义）。
#[allow(clippy::too_many_arguments)] // 隧道管道上下文（同 handle_upgrade）。
async fn handle_connect(
    req: Request<Incoming>,
    conn: Arc<ConnContext>,
    domain: String,
    policy_key: String,
    reason: Reason,
    alert: bool,
    rule_id: Option<&str>,
    host_port: Option<u16>,
    target_ip_str: Option<String>,
) -> Result<Response<B>, std::convert::Infallible> {
    // 元数据先行提取（on_upgrade 消耗请求）。
    let method = req.method().clone();
    let uri = req.uri().clone();
    let client_upgrade = hyper::upgrade::on(req);
    establish_connect_tunnel(
        client_upgrade,
        method,
        uri,
        conn,
        domain,
        policy_key,
        reason,
        alert,
        rule_id,
        host_port,
        target_ip_str,
    )
    .await
}

/// CONNECT 隧道建立（过滤引擎与推理路由两路径共用核心，2026-10
/// CONNECT-MITM）。
///
/// 流程：
/// 1. **CA 前置检查（先于 200）**：容器 CA 缺失 → 403 + 审计
///    deny(ca_error)——fail-closed 对齐透明 TLS 语义（MITM 需以容器 CA
///    为客户端签发目标域名证书；生产容器已注入，手工客户端需信任）；
/// 2. 审计 allow（status=200，先于响应回传——fail-closed 排序）；
/// 3. 回传 `200 Connection Established`（hyper 对 CONNECT 的 2xx 响应
///    自动转交原始 IO）；spawn [`spawn_connect_tunnel`]：首字节分流——
///    - `0x16`（TLS ClientHello）→ [`mitm_serve_io`]：MITM 终止后内部
///      请求走**完整标准管道**（过滤引擎域名+method+path 全维求值 /
///      推理路由 host+url 完整匹配——显式模式获得与透明模式同等过滤
///      能力；出站按内部请求懒建：upstream_https / 直连）；
///    - 非 TLS → 盲隧道回退（[`connect_raw_outbound`] + relay——非 TLS
///      隧道内容不过滤；出站懒建于 200 之后，失败仅关连接 + warn——
///      200 后无法回 502，已知边界）。
#[allow(clippy::too_many_arguments)] // 隧道管道上下文（同 handle_upgrade）。
async fn establish_connect_tunnel(
    client_upgrade: hyper::upgrade::OnUpgrade,
    method: Method,
    uri: Uri,
    conn: Arc<ConnContext>,
    domain: String,
    policy_key: String,
    reason: Reason,
    alert: bool,
    rule_id: Option<&str>,
    host_port: Option<u16>,
    target_ip_str: Option<String>,
) -> Result<Response<B>, std::convert::Infallible> {
    let timeout = crate::forward::production_connector().timeout();

    // 1. CA 前置（先于 200——缺失可回 403 + 审计）。2026-12 起仅当
    //    隧道内将做 MITM 时（decrypt_enabled=true）——降级模式下隧道
    //    内为纯盲隧道，CA 不再是前置依赖。
    let registry = global_config::production_components();
    if registry.system_config().feature.decrypt_enabled && !crate::config::cert::has_ca() {
        crate::log_error!(
            "server",
            "connect rejected: ca_error (policy_key={policy_key})"
        );
        let entry = http_deny_entry(
            &HttpEntryCtx {
                policy_key: &policy_key,
                domain: &domain,
                method: method.as_str(),
                url_path: uri.path(),
                rule_id,
                target_ips: target_ip_str.as_deref(),
                is_tls: conn.is_plaintext(),
            },
            Reason::CaError,
        );
        return Ok(audit_deny(&entry, Reason::CaError));
    }

    // 2. 审计 allow（status=200；先于 200 回传——fail-closed 排序）。
    let allow = http_allow_entry(
        &HttpEntryCtx {
            policy_key: &policy_key,
            domain: &domain,
            method: method.as_str(),
            url_path: uri.path(),
            rule_id,
            target_ips: target_ip_str.as_deref(),
            is_tls: conn.is_plaintext(),
        },
        reason,
        200,
        alert,
        &conn.peer.ip().to_string(),
    );
    if let Some(blocked) = audit_allow(&allow) {
        return Ok(blocked);
    }

    // 3. 200 回传 + 隧道任务（首字节分流——MITM / 盲回退）。
    spawn_connect_tunnel(client_upgrade, conn, domain, host_port, timeout);

    Ok(connect_established_response())
}

/// CONNECT 隧道任务（200 后运行）：读首字节分流——TLS → 系统级开关
/// 两态（2026-12 单开关合并语义）：
/// - `decrypt_enabled=false` → **纯盲隧道**到 CONNECT authority 目标
///   （目标已知——无 SNI 窥探/求值/审计；PrefixedIo 回放首字节）——
///   CONNECT 层已求值（唯一执法点），内部非 CONNECT 流量纯盲；
/// - 默认 → [`mitm_serve_io`]（内部请求走完整标准管道）。
///
/// 非 TLS → 盲隧道回退（原始流出站 + relay——现状行为）。
fn spawn_connect_tunnel(
    client_upgrade: hyper::upgrade::OnUpgrade,
    conn: Arc<ConnContext>,
    domain: String,
    host_port: Option<u16>,
    timeout: Duration,
) {
    use tokio::io::AsyncReadExt as _;
    tokio::spawn(async move {
        let Ok(upgraded) = client_upgrade.await else {
            return;
        };
        let io = TokioIo::new(upgraded);
        // 首字节读取（deadline 约束——慢客户端不无限占用任务）。
        let mut first = [0u8; 1];
        let mut io = io;
        match tokio::time::timeout(timeout, io.read(&mut first)).await {
            Ok(Ok(1)) => {}
            _ => return, // EOF / 错误 / 超时——无隧道数据，关闭。
        }
        let prefixed = PrefixedIo::new(first[0], io);
        if first[0] == 0x16 {
            let syscfg = global_config::production_components().system_config();
            if !syscfg.feature.decrypt_enabled {
                // 纯盲隧道（降级模式——CONNECT 层已求值，内部非 CONNECT
                // 流量纯盲）。
                crate::log_info!(
                    "server",
                    "connect tunnel blind (decrypt disabled): host={domain}"
                );
                match connect_raw_outbound(&conn, &domain, host_port, timeout).await {
                    Ok(target) => {
                        relay_with_idle_timeout(prefixed, target, timeout).await;
                    }
                    Err(e) => {
                        let port = host_port.unwrap_or(443);
                        crate::log_warn!(
                            "server",
                            "connect blind outbound failed: host={} port={} reason={:?}",
                            domain,
                            port,
                            e.reason()
                        );
                    }
                }
            } else {
                // TLS ClientHello → MITM（内部请求走完整标准管道）。
                crate::log_debug!("server", "connect tunnel mitm: host={domain}");
                mitm_serve_io(
                    prefixed,
                    conn.peer,
                    conn.local,
                    conn.policy_key.clone(),
                    conn.binary_path.clone(),
                )
                .await;
            }
        } else {
            // 非 TLS → 盲隧道回退（不过滤；出站懒建——失败仅关连接 + warn）。
            crate::log_info!(
                "server",
                "connect tunnel blind fallback (non-tls): host={domain}"
            );
            match connect_raw_outbound(&conn, &domain, host_port, timeout).await {
                Ok(target) => {
                    relay_with_idle_timeout(prefixed, target, timeout).await;
                }
                Err(e) => {
                    let port = host_port.unwrap_or(443);
                    crate::log_warn!(
                        "server",
                        "connect fallback outbound failed: host={} port={} reason={:?}",
                        domain,
                        port,
                        e.reason()
                    );
                }
            }
        }
    });
}

/// CONNECT 出站原始流（盲隧道形态——无 TLS / 无 MITM）。
///
/// 上游配置（`upstream_http`——CONNECT 为明文形态入口，恒用明文上游
/// 变量）→ [`connect_upstream_plain`]（CONNECT 隧道）；未配置 →
/// [`connect_plain_tcp`]（直连目标，DNS 本地解析）。
async fn connect_raw_outbound(
    conn: &ConnContext,
    domain: &str,
    host_port: Option<u16>,
    timeout: Duration,
) -> Result<tokio::net::TcpStream, TargetConnectError> {
    let port = host_port.unwrap_or(if conn.is_plaintext() { 80 } else { 443 });
    let host: String = domain.to_string();
    match crate::config::upstream_env::upstream_http() {
        Some(upstream) => connect_upstream_plain(&upstream, host.as_ref(), port, timeout).await,
        None => connect_plain_tcp(host.as_ref(), port, timeout).await,
    }
}

// ===== 推理修改应用与缓冲请求重建 =====

/// 调试日志用请求头格式化：`[name: value; ...]`（多值头逐值展开；
/// 非 UTF-8 头值以 `<binary>` 占位）。
fn format_headers_for_log(headers: &http::HeaderMap) -> String {
    let pairs: Vec<String> = headers
        .iter()
        .map(|(name, value)| {
            format!(
                "{}: {}",
                name.as_str(),
                value.to_str().unwrap_or("<binary>")
            )
        })
        .collect();
    format!("[{}]", pairs.join("; "))
}

/// 应用外部库修改列表（仅 result=Modified 路径调用）。
///
/// 语义（2026-09-05 契约）：
/// - **Header + Add(1)**：key 已存在 → **跳过**（只加新头）；
/// - **Header + Modify(2)**：key 不存在 → **补写**（upsert）；存在 → 替换；
/// - **Header 非法项**（头名/头值构造失败，如值含 `\n`）：防御性跳过
///   + warn 日志（单条失败不阻断整体——其余条目继续应用）；
/// - **Body（任意 action）**：**整体替换**（key 忽略；多条按列表序覆盖，
///   最后一条生效）。
fn apply_inference_modifications(
    mut headers: http::HeaderMap,
    mut body: bytes::Bytes,
    modifications: &[InferenceModification],
) -> (http::HeaderMap, bytes::Bytes) {
    for m in modifications {
        match m.target {
            ModifyTarget::Header => {
                let (Ok(name), Ok(value)) = (
                    http::HeaderName::from_bytes(m.key.as_bytes()),
                    http::HeaderValue::from_str(&m.value),
                ) else {
                    // 非法头名/头值（外部库产出缺陷）——跳过该条并告警
                    //（不含 key/value 内容——日志安全）。
                    crate::log_warn!(
                        "server",
                        "inference route: invalid header modification skipped"
                    );
                    continue;
                };
                match m.action {
                    // Add：已存在跳过（只加新头）。
                    ModifyAction::Add => {
                        if !headers.contains_key(&name) {
                            headers.insert(name, value);
                        }
                    }
                    // Modify：upsert（不存在补写）。
                    ModifyAction::Modify => {
                        headers.insert(name, value);
                    }
                }
            }
            ModifyTarget::Body => {
                // key 与 action 均忽略——整体替换，最后一条生效。
                body = bytes::Bytes::from(m.value.clone());
            }
        }
    }
    (headers, body)
}

/// 缓冲请求重建（method/uri/headers/body → 统一出站 body 形态请求）。
///
/// Err 仅在程序不变量破坏时出现（入参均为已解析类型 + Full body）。
fn build_buffered_request(
    method: Method,
    uri: Uri,
    headers: http::HeaderMap,
    body: bytes::Bytes,
) -> Result<Request<ReqBody>, ()> {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .body(Full::new(body).map_err(|never| match never {}).boxed())
        .map_err(|_| ())?;
    *req.headers_mut() = headers;
    Ok(req)
}

/// 缓冲请求规范化：剥 Transfer-Encoding、覆写 Content-Length（body 已
/// 全量缓冲定长——原文 chunked/过期长度不得残留）。
fn normalize_buffered_request(req: &mut Request<ReqBody>, body_len: usize) {
    let headers = req.headers_mut();
    headers.remove(http::header::TRANSFER_ENCODING);
    if let Ok(v) = http::HeaderValue::from_str(&body_len.to_string()) {
        headers.insert(http::header::CONTENT_LENGTH, v);
    }
}

// ===== 目标转发 =====

/// 目标连接/转发：懒建 h1 目标连接（按 MITM ALPN——h2 目标连接暂以 h1
/// 承载出站，见 doc 尾注）→ 转发请求 → 流式回传响应 → 审计。
///
/// 请求体为统一出站形态 [`ReqBody`]（普通路径流式 Incoming 包装零缓冲；
/// 推理路由路径缓冲 Full 装箱——库可能改写 body）。
///
/// `alert`：default_policy=alert 的放行——审计条目标记告警（type=1）。
/// `audit`（2026-12）：false = `decrypt_enabled=false` 降级模式的放过
/// 转发——跳过全部审计门（不产出审计条目；目标失败仅回映射状态码）。
#[allow(clippy::too_many_arguments)] // 转发管道上下文（请求/连接/决策/维度产物传递）。
async fn forward_request(
    req: Request<ReqBody>,
    conn: Arc<ConnContext>,
    domain: String,
    policy_key: String,
    reason: Reason,
    alert: bool,
    rule_id: Option<&str>,
    host_port: Option<u16>,
    target_ip_str: Option<String>,
    audit: bool,
) -> Result<Response<B>, std::convert::Infallible> {
    let timeout = crate::forward::production_connector().timeout();
    let (method, uri) = (req.method().clone(), req.uri().clone());
    // 转发观测辅助（2026-09-15）：host/port 与连接逻辑同源
    //（resolved_target_port——测试 override > 请求级端口 > 协议默认）。
    let fwd_port = host_port.unwrap_or(if conn.is_plaintext() { 80 } else { 443 });
    let fwd_host = &domain.to_string();

    // 懒建目标连接（单一 deadline；K9 三类错误 → 502；放过模式不审计
    //——仅映射状态码）。
    let (sender, conn_handle) = match connect_target(&conn, &domain, host_port, timeout).await {
        Ok(x) => x,
        Err(e) => {
            crate::log_warn!(
                "server",
                "target connect failed: host={} port={} reason={:?} policy_key={}",
                fwd_host,
                fwd_port,
                e.reason(),
                policy_key
            );
            if audit {
                let entry = http_deny_entry(
                    &HttpEntryCtx {
                        policy_key: &policy_key,
                        domain: &domain,
                        method: method.as_str(),
                        url_path: uri.path(),
                        rule_id,
                        target_ips: target_ip_str.as_deref(),
                        is_tls: conn.is_plaintext(),
                    },
                    e.reason(),
                );
                return Ok(audit_deny(&entry, e.reason()));
            }
            return Ok(box_body(block_response(e.reason())));
        }
    };

    // 转发请求（重建 URI 为 absolute-form 或 authority 形态——目标侧
    // hyper client 要求；重写 Host 保持原语义）。
    let mut sender = sender;
    let response = match send_forwarded(&mut sender, req, timeout).await {
        Ok(resp) => resp,
        Err(_) => {
            conn_handle.abort();
            crate::log_warn!(
                "server",
                "target send failed: host={} port={} policy_key={}",
                fwd_host,
                fwd_port,
                policy_key
            );
            return Ok(box_body(block_response(Reason::TargetTlsError)));
        }
    };
    let status = response.status();

    // 审计（真实 status_code——Q6 修复；先于响应回传发起方：审计 Err
    // 时不回传，无未审计流量；放过模式跳过——无审计条目）。
    if audit {
        let allow = http_allow_entry(
            &HttpEntryCtx {
                policy_key: &policy_key,
                domain: &domain,
                method: method.as_str(),
                url_path: uri.path(),
                rule_id,
                target_ips: target_ip_str.as_deref(),
                is_tls: conn.is_plaintext(),
            },
            reason,
            status.as_u16(),
            alert,
            &conn.peer.ip().to_string(),
        );
        if let Some(blocked) = audit_allow(&allow) {
            conn_handle.abort();
            return Ok(blocked);
        }
    }
    // 转发完成观测（info 级——release 构建可见；辅助定位主链路：
    // host/port/响应码/决策原因/容器。debug→info 升级 + 字段扩展，
    // 2026-09-15。放过模式以 bypass 前缀区分——2026-12）。
    if audit {
        crate::log_info!(
            "server",
            "forward: host={} port={} method={} path={} status={} reason={:?} policy_key={}",
            fwd_host,
            fwd_port,
            method,
            uri.path(),
            status.as_u16(),
            reason,
            policy_key
        );
    } else {
        crate::log_info!(
            "server",
            "bypass forward: host={} port={} method={} path={} status={} policy_key={}",
            fwd_host,
            fwd_port,
            method,
            uri.path(),
            status.as_u16(),
            policy_key
        );
    }

    // 流式回传（body 透传——不缓冲不解析，审计不含响应体）。
    Ok(passthrough_response(response))
}

/// 重建并发送转发请求：头部逐条复制 + body 透传 → 目标 → 接收响应
/// （deadline 约束；Err 统一 TargetTlsError 语义由调用方映射 502）。
async fn send_forwarded(
    sender: &mut hyper::client::conn::http1::SendRequest<ReqBody>,
    req: Request<ReqBody>,
    timeout: Duration,
) -> Result<Response<Incoming>, ()> {
    let mut fwd = Request::builder()
        .method(req.method().clone())
        .uri(req.uri().to_string());
    for (name, value) in req.headers().iter() {
        fwd = fwd.header(name, value);
    }
    let fwd = fwd.body(req.into_body()).map_err(|_| ())?;
    tokio::time::timeout(timeout, sender.send_request(fwd))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

/// 建立目标连接（h1；按连接协议分流——TLS 走 MITM 协商 ALPN 与 :443，
/// 明文走纯 TCP :80 同协议透传，2026-09-01 决策 1；配置上游代理时经
/// CONNECT 隧道——语义详见 `config::upstream_env`）。
async fn connect_target(
    conn: &ConnContext,
    domain: &str,
    host_port: Option<u16>,
    timeout: Duration,
) -> Result<
    (
        hyper::client::conn::http1::SendRequest<ReqBody>,
        tokio::task::JoinHandle<()>,
    ),
    TargetConnectError,
> {
    let stream = if conn.is_plaintext() {
        // 明文：直连纯 TCP 或上游 CONNECT 隧道（端口优先级见
        // resolved_target_port；原始错误观测见 connect_plain_tcp /
        // forward::connect_upstream_plain）。
        let port = host_port.unwrap_or(if conn.is_plaintext() { 80 } else { 443 });
        let host: String = domain.to_string();
        let tcp = match crate::config::upstream_env::upstream_http() {
            Some(upstream) => {
                connect_upstream_plain(&upstream, host.as_ref(), port, timeout).await?
            }
            None => connect_plain_tcp(host.as_ref(), port, timeout).await?,
        };
        crate::proto::TargetStream::Plain(tcp)
    } else {
        // TLS：直连（TargetConnector——K9 三类错误映射 + 单一 deadline；
        // ALPN 与 MITM 协商一致，D5）或上游 CONNECT 隧道内握手（SNI/ALPN
        // 语义一致）。端口优先级见 resolved_target_port。
        let port = host_port.unwrap_or(if conn.is_plaintext() { 80 } else { 443 });
        let alpn = vec!["http/1.1".to_string()];
        let host: String = domain.to_string();
        let connector = crate::forward::production_connector();
        let tls = match crate::config::upstream_env::upstream_https() {
            Some(upstream) => {
                connector
                    .connect_via(&upstream, host.as_ref(), port, domain, &alpn)
                    .await?
            }
            None => {
                connector
                    .connect(host.as_ref(), port, domain, &alpn)
                    .await?
            }
        };
        crate::proto::TargetStream::Tls(Box::new(tls))
    };
    hyper_handshake(TokioIo::new(stream), timeout).await
}

/// 目标流 → hyper h1 client 连接（handshake + 连接任务持有）。
async fn hyper_handshake(
    io: TokioIo<crate::proto::TargetStream>,
    timeout: Duration,
) -> Result<
    (
        hyper::client::conn::http1::SendRequest<ReqBody>,
        tokio::task::JoinHandle<()>,
    ),
    TargetConnectError,
> {
    let (sender, connection) = match tokio::time::timeout(
        timeout,
        hyper::client::conn::http1::handshake::<TokioIo<crate::proto::TargetStream>, ReqBody>(io),
    )
    .await
    {
        Ok(Ok(x)) => x,
        Ok(Err(_)) | Err(_) => {
            return Err(TargetConnectError::TargetTls);
        }
    };
    let conn_handle = tokio::spawn(async move {
        if let Err(e) = connection.await {
            crate::log_debug!("server", "target connection ended: {e}");
        }
    });
    Ok((sender, conn_handle))
}

/// MITM TLS 服务核心（泛型 IO——透明路径 TcpStream 与显式 CONNECT 隧道
/// Upgraded 流共用，2026-10 CONNECT-MITM）。
///
/// 流程：CA 查表（防御性复检——CONNECT 路径已在 200 响应前前置检查）
/// → `SniResolvingCert` 动态证书 acceptor → 握手（deadline 约束）→
/// SNI/ALPN 捕获 → 连接级上下文（plaintext=false）→ [`serve_hyper`]
///（内部请求走完整标准管道：过滤引擎 / 推理路由全维求值）。
pub async fn mitm_serve_io<I>(
    io: I,
    peer: SocketAddr,
    local: SocketAddr,
    policy_key: String,
    binary_path: Option<String>,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let timeout = crate::forward::production_connector().timeout();
    // CA 查表（防御性——透明入口已查，CONNECT 入口已前置）。
    let cert_service = crate::config::cert::service();
    if !cert_service.has_ca() {
        crate::log_error!(
            "server",
            "mitm io rejected: ca_error (policy_key={policy_key})"
        );
        return;
    }
    // MITM TLS 终止（含 deadline：慢握手客户端不得无限占用连接任务）。
    let resolver = Arc::new(SniResolvingCert::new(cert_service));
    let tls_config = tls::server_config(resolver.clone());
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));
    let tls = match tokio::time::timeout(timeout, acceptor.accept(io)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(_)) => {
            // 握手失败：无 SNI（config_not_found 语义）/ 签发失败（cert_error）
            // / 客户端中止（如不信任 CA）——无法返回 HTTP（TLS 未建立），仅日志。
            crate::log_debug!(
                "server",
                "mitm handshake rejected (no sni / cert_error / aborted)"
            );
            return;
        }
        Err(_) => {
            crate::log_debug!("server", "mitm handshake timeout");
            return;
        }
    };
    // SNI + ALPN（协商协议分发依据，D5）。
    let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    let Ok(handshake) = tls::handshake_context(&resolver) else {
        return;
    };
    let sni = handshake.sni;
    crate::log_info!(
        "server",
        "mitm established: sni={sni} alpn={:?}",
        alpn.as_deref()
    );

    // 连接级上下文（每请求共享：SNI/对端/本地地址/身份缓存）。
    let conn_ctx = Arc::new(ConnContext {
        policy_key,
        binary_path,
        protocol: crate::forward::context::ProtocolContext::Http {
            sni: Some(sni.clone()),
            plaintext: false,
        },
        peer,
        local,
    });

    serve_hyper(TokioIo::new(tls), conn_ctx).await;
}

// ===== 域名与端口解析、DNS 预解析 =====

/// 求值/审计域名解析（每请求一次——明文路径 Host 可变，不缓存于连接级）。
///
/// 返回 `(域名, 显式端口)`：
/// - **TLS** = (SNI 域名, 请求级端口)——域名取 SNI（连接级权威）；
///   端口取解密后 HTTP 层（2026-09-12）：h1 的 `Host: host:port` 头显式
///   端口 ∪ h2 的 `:authority` 归一化结果（`req.uri().port_u16()`——
///   h2 无 Host 头、h1 无 authority，互补覆盖）。RFC 9110 §7.2：非默认
///   端口客户端 MUST 在 host/:authority 携带——默认端口省略（调用方
///   兜底 443），规范客户端下覆盖完备；
///
/// - **明文** = (Host 域名, 显式端口)——`Host: api.example.com:8443` 的
///   端口提取为求值目标端口维度输入与明文转发端口依据（缺省由调用方
///   补 80）。
///
/// 域名缺失/空 → None（调用方按 config_not_found 语义 503 拒绝——
/// 2026-09-01 决策 2，与无 SNI 对齐）。
fn resolve_host<T>(conn: &ConnContext, req: &Request<T>) -> Option<(String, Option<u16>)> {
    if let Some(sni) = conn.sni() {
        // TLS：域名取 SNI；端口取解密后请求层（h1 Host 头 / h2 authority
        // ——二者至多其一存在，均无则 None）。
        let port = tls_request_port(req);
        return Some((sni.to_string(), port));
    }
    let host = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())?
        .trim();
    if host.is_empty() {
        return None;
    }
    // 剥端口：IPv6 [::1]:80 形态保留括号内地址；域名/IPv4 host:port 剥
    // 后缀（端口非数字时不视为端口——域名含非数字冒号仅 IPv6 形态）。
    if host.starts_with('[') {
        // [::1]:8080 → ([::1], 8080)；[::1] → ([::1], None)。
        let (bare, port) = match host.split_once(']') {
            Some((bare, rest)) => {
                let port = rest.strip_prefix(':').and_then(|p| p.parse().ok());
                (format!("{bare}]"), port)
            }
            None => (host.to_string(), None),
        };
        Some((bare, port))
    } else {
        match host.rsplit_once(':') {
            Some((h, p)) => match p.parse::<u16>() {
                Ok(port) => Some((h.to_string(), Some(port))),
                // 端口段非数字（如裸 IPv6 无括号——畸形 Host）：整串为
                // 域名处理。
                Err(_) => Some((host.to_string(), None)),
            },
            None => Some((host.to_string(), None)),
        }
    }
}

/// TLS 路径请求级端口提取（h1 Host 头 ∪ h2 URI authority 互补）。
///
/// h2 经 hyper 归一化：`:authority: host:port` → `req.uri()` 的 authority
/// 部分（Host 头为空）——从 `port_u16()` 取；h1 无 authority，从 Host 头
/// 剥端口。二者至多其一存在；均无（默认端口省略）→ None。
fn tls_request_port<T>(req: &Request<T>) -> Option<u16> {
    // h2（或显式 absolute-form URI）：authority 携带端口。
    if let Some(port) = req.uri().port_u16() {
        return Some(port);
    }
    let host = req.headers().get(http::header::HOST)?.to_str().ok()?.trim();
    if host.starts_with('[') {
        // IPv6 [::1]:8443 → 闭括号后端口段直接解析（已是纯端口串）。
        let rest = host.strip_prefix('[')?;
        let (_, tail) = rest.split_once(']')?;
        return tail.strip_prefix(':').and_then(|p| p.parse().ok());
    }
    // 域名/IPv4 `host:port` 剥后缀。
    host.rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
}

/// DNS 预解析（2026-09-09：目标 IP 维度条件性激活）。
///
/// 仅当配置含 IP 条件（[`FilterConfig::has_ip_condition`]）时调用——
/// 无 IP 条件的配置零解析开销。带域名→IP 集缓存（容量 1024，满时整体
/// 清空——容器内域名变更低频，避免 LRU 复杂度）；deadline 约束。
/// 失败（超时/无记录/空结果）→ None → 调用方 fail-closed
///（`Reason::DnsResolveError`）。
async fn resolve_target_ips(domain: &str, timeout: Duration) -> Option<Arc<Vec<std::net::IpAddr>>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, Arc<Vec<std::net::IpAddr>>>>,
    > = std::sync::OnceLock::new();
    const CACHE_CAP: usize = 1024;

    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let cached = {
        let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
        guard.get(domain).cloned()
    };
    if let Some(hit) = cached {
        return Some(hit);
    }
    // 解析（deadline 约束；lookup_host 需要端口形式——用 0 端口仅取 IP；
    // 失败路径 warn 级原始错误观测——fail-closed 前保留根因）。
    let lookup = tokio::time::timeout(timeout, tokio::net::lookup_host((domain, 0))).await;
    let ips: Vec<std::net::IpAddr> = match lookup {
        Err(_) => {
            crate::log_warn!("server", "dns resolve deadline exceeded: host={domain}");
            return None;
        }
        Ok(Err(e)) => {
            crate::log_warn!("server", "dns resolve failed: host={domain} err={e}");
            return None;
        }
        Ok(Ok(addrs)) => addrs.map(|addr| addr.ip()).collect(),
    };
    if ips.is_empty() {
        crate::log_warn!("server", "dns resolve empty: host={domain}");
        return None;
    }
    crate::log_debug!(
        "server",
        "dns resolved: host={domain} ips={}",
        ips.iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    let ips = Arc::new(ips);
    let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
    if guard.len() >= CACHE_CAP {
        guard.clear(); // 容量上限整体清空（简单策略）。
    }
    guard.insert(domain.to_string(), ips.clone());
    Some(ips)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::inference::InferenceRoute;

    // 推理路由条目匹配：host 精确（大小写不敏感）/ url 精确（区分
    // 大小写）/ 空列表不命中。（全局路由注入缝——测试间重置。）
    #[test]
    fn inference_route_matching_semantics() {
        let routes = |v: &[(&str, &str)]| {
            v.iter()
                .map(|(host, url)| InferenceRoute {
                    host: host.to_string(),
                    url: url.to_string(),
                })
                .collect::<Vec<_>>()
        };
        crate::config::inference::set_inference_routes(
            routes(&[("api.example.com", "/v1/chat")]),
            None,
        );
        // 精确命中。
        assert!(inference_route_matched("api.example.com", "/v1/chat"));
        // host 大小写不敏感（DNS 语义）。
        assert!(inference_route_matched("API.Example.COM", "/v1/chat"));
        // path 不匹配（精确——非前缀）。
        assert!(!inference_route_matched(
            "api.example.com",
            "/v1/chat/extra"
        ));
        assert!(!inference_route_matched("api.example.com", "/v1"));
        // path 区分大小写。
        assert!(!inference_route_matched("api.example.com", "/V1/CHAT"));
        // host 不匹配。
        assert!(!inference_route_matched("other.example.com", "/v1/chat"));
        // 多条目任一命中。
        crate::config::inference::set_inference_routes(
            routes(&[("a.com", "/x"), ("b.com", "/y")]),
            None,
        );
        assert!(inference_route_matched("b.com", "/y"));
        // 空列表永不命中。
        crate::config::inference::set_inference_routes(vec![], None);
        assert!(!inference_route_matched("api.example.com", "/v1/chat"));
    }

    // 缓冲请求规范化：剥 Transfer-Encoding、覆写 Content-Length。
    #[test]
    fn normalize_buffered_request_headers() {
        let req = build_buffered_request(
            Method::POST,
            "/v1/chat".parse().unwrap(),
            {
                let mut h = http::HeaderMap::new();
                h.insert(
                    http::header::TRANSFER_ENCODING,
                    http::HeaderValue::from_static("chunked"),
                );
                h
            },
            bytes::Bytes::from_static(b"hello"),
        )
        .unwrap();
        let mut req = req;
        normalize_buffered_request(&mut req, 5);
        assert!(req.headers().get(http::header::TRANSFER_ENCODING).is_none());
        assert_eq!(
            req.headers().get(http::header::CONTENT_LENGTH).unwrap(),
            "5"
        );
    }

    // 修改列表应用语义（2026-09-05 契约）：header add 跳过/modify 补写、
    // 非法头跳过、body 整体替换最后一条生效。
    //（串行锁：非法条目分支发出全局日志——与日志计数测试互斥。）
    #[test]
    fn inference_modifications_application() {
        let _serial = crate::response::debug::testing::serial_guard();

        let header_mod = |action: ModifyAction, key: &str, value: &str| InferenceModification {
            action,
            target: ModifyTarget::Header,
            key: key.to_string(),
            value: value.to_string(),
        };
        let body_mod = |value: &str| InferenceModification {
            action: ModifyAction::Modify, // action 对 body 无区分。
            target: ModifyTarget::Body,
            key: String::new(),
            value: value.to_string(),
        };

        // 基础 headers：x-test 已存在。
        let mut headers = http::HeaderMap::new();
        headers.insert("x-test", http::HeaderValue::from_static("orig"));
        let body = bytes::Bytes::from_static(b"orig-body");

        // Add 已存在 → 跳过；Add 新头 → 写入。
        let (h, _) = apply_inference_modifications(
            headers.clone(),
            body.clone(),
            &[
                header_mod(ModifyAction::Add, "x-test", "must-skip"),
                header_mod(ModifyAction::Add, "x-trace", "t1"),
            ],
        );
        assert_eq!(h.get("x-test").unwrap(), "orig");
        assert_eq!(h.get("x-trace").unwrap(), "t1");

        // Modify 不存在 → 补写；存在 → 替换。
        let (h, _) = apply_inference_modifications(
            headers.clone(),
            body.clone(),
            &[
                header_mod(ModifyAction::Modify, "x-test", "replaced"),
                header_mod(ModifyAction::Modify, "x-new", "upserted"),
            ],
        );
        assert_eq!(h.get("x-test").unwrap(), "replaced");
        assert_eq!(h.get("x-new").unwrap(), "upserted");

        // 非法头值（含 \n）→ 跳过该条，其余条目继续应用。
        let (h, _) = apply_inference_modifications(
            headers.clone(),
            body.clone(),
            &[
                header_mod(ModifyAction::Add, "x-bad", "bad\nvalue"),
                header_mod(ModifyAction::Add, "x-good", "ok"),
            ],
        );
        assert!(h.get("x-bad").is_none());
        assert_eq!(h.get("x-good").unwrap(), "ok");

        // Body 整体替换：多条按序覆盖，最后一条生效；key 忽略。
        let (_, b) = apply_inference_modifications(
            headers.clone(),
            body.clone(),
            &[body_mod("first"), body_mod("second")],
        );
        assert_eq!(b, bytes::Bytes::from_static(b"second"));

        // 空修改列表：headers/body 原样。
        let (h, b) = apply_inference_modifications(headers, body.clone(), &[]);
        assert_eq!(h.get("x-test").unwrap(), "orig");
        assert_eq!(b, body);
    }

    // CONNECT URI 归一化（2026-10 显式代理形态）：authority-form 空
    // path → "/"（求值/审计/匹配语义统一）；非 CONNECT 原样。
    #[test]
    fn connect_uri_normalization() {
        // CONNECT + authority-form → 归一 "/"。
        let req = http::Request::builder()
            .method(Method::CONNECT)
            .uri("api.example.com:443")
            .body(())
            .unwrap();
        assert_eq!(req.uri().path(), "", "authority-form path 为空串");
        let normalized = normalize_connect_uri(req);
        assert_eq!(normalized.uri().path(), "/");

        // 非 CONNECT：origin-form 原样。
        let req = http::Request::builder().uri("/x").body(()).unwrap();
        assert_eq!(normalize_connect_uri(req).uri().path(), "/x");

        // CONNECT + 已有 path：原样（不重复归一）。
        let req = http::Request::builder()
            .method(Method::CONNECT)
            .uri("/")
            .body(())
            .unwrap();
        assert_eq!(normalize_connect_uri(req).uri().path(), "/");
    }

    // Host 解析：纯域名/带端口/IPv6 带端口/缺失/空值（域名 + 端口——
    // 2026-09-09 端口保留）。
    #[test]
    fn resolve_host_from_host_header() {
        let conn_tls = |sni: &str| ConnContext {
            policy_key: "c-test".to_string(),
            binary_path: None,
            protocol: crate::forward::context::ProtocolContext::Http {
                sni: Some(sni.to_string()),
                plaintext: false,
            },
            peer: "127.0.0.1:9000".parse().unwrap(),
            local: "127.0.0.1:19443".parse().unwrap(),
        };
        let conn_plain = || ConnContext {
            policy_key: "c-test".to_string(),
            binary_path: None,
            protocol: crate::forward::context::ProtocolContext::Http {
                sni: None,
                plaintext: true,
            },
            peer: "127.0.0.1:9000".parse().unwrap(),
            local: "127.0.0.1:19443".parse().unwrap(),
        };

        // TLS：SNI 域名（连接级权威）+ h1 Host 头显式端口（2026-09-12
        // ——TLS 端口从解密后请求层提取；Host 域名不参与）。
        let req = http::Request::builder()
            .header("host", "other.com:8080")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_tls("sni.com"), &req),
            Some(("sni.com".to_string(), Some(8080)))
        );

        // TLS：h2 authority 端口（URI absolute-form——hyper 将
        // :authority 归一化到 uri；Host 头缺省）。
        let req = http::Request::builder()
            .uri("https://sni.com:8443/v1/chat")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_tls("sni.com"), &req),
            Some(("sni.com".to_string(), Some(8443)))
        );

        // TLS：URI authority 与 Host 头并存时 URI 优先（h2 形态归一）。
        let req = http::Request::builder()
            .uri("https://sni.com:9000/x")
            .header("host", "other.com:7000")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_tls("sni.com"), &req),
            Some(("sni.com".to_string(), Some(9000)))
        );

        // TLS：默认端口省略（无 Host 端口、无 authority 端口）→ None
        //（调用方兜底 443——RFC 9110 §7.2 规范客户端覆盖完备）。
        let req = http::Request::builder()
            .uri("/v1/chat")
            .header("host", "sni.com")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_tls("sni.com"), &req),
            Some(("sni.com".to_string(), None))
        );

        // TLS：Host 头 IPv6 带端口形态。
        let req = http::Request::builder()
            .header("host", "[::1]:8443")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_tls("sni.com"), &req),
            Some(("sni.com".to_string(), Some(8443)))
        );

        // 明文：Host 带端口（域名 + 端口提取——端口维度输入）。
        let req = http::Request::builder()
            .header("host", "api.example.com:8080")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_plain(), &req),
            Some(("api.example.com".to_string(), Some(8080)))
        );

        // 明文：纯域名（无端口 → None）。
        let req = http::Request::builder()
            .header("host", "api.example.com")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_plain(), &req),
            Some(("api.example.com".to_string(), None))
        );

        // 明文：IPv6 [::1]:8080 形态（保留地址 + 端口）。
        let req = http::Request::builder()
            .header("host", "[::1]:8080")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_plain(), &req),
            Some(("[::1]".to_string(), Some(8080)))
        );

        // 明文：IPv6 裸地址（无端口）。
        let req = http::Request::builder()
            .header("host", "[::1]")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_plain(), &req),
            Some(("[::1]".to_string(), None))
        );

        // 明文：Host 缺失 → None（503 路径，决策 2）。
        let req = http::Request::builder().body(()).unwrap();
        assert_eq!(resolve_host(&conn_plain(), &req), None);

        // 明文：Host 空值 → None。
        let req = http::Request::builder()
            .header("host", "  ")
            .body(())
            .unwrap();
        assert_eq!(resolve_host(&conn_plain(), &req), None);
    }

    // ===== 路径百分号解码（自 filter/normalize 迁移）=====

    // 解码矩阵：非保留字符编码（绕过主变体——%6F='o'/%62='b'）。
    #[test]
    fn decodes_unreserved_escapes() {
        assert_eq!(normalize_path("/%6Fpeneuler/x").unwrap(), "/openeuler/x");
        assert_eq!(normalize_path("/%62locked").unwrap(), "/blocked");
        // 小写 hex 等价。
        assert_eq!(normalize_path("/%6fpeneuler").unwrap(), "/openeuler");
        // 多处编码混合。
        assert_eq!(normalize_path("/%6Fpen%65uler").unwrap(), "/openeuler");
        // 数字与符号（unreserved 集）。
        assert_eq!(normalize_path("/v%31/%2D%2E%5F%7E").unwrap(), "/v1/-._~");
    }

    // 解码矩阵：保留字符编码（%2F='/'、%25='%'、空格）——全解码语义
    //（两形式匹配收敛，见 matcher 单测）。
    #[test]
    fn decodes_reserved_escapes() {
        assert_eq!(
            normalize_path("/openeuler%2Ftrustruntime").unwrap(),
            "/openeuler/trustruntime"
        );
        assert_eq!(normalize_path("/100%25").unwrap(), "/100%");
        assert_eq!(normalize_path("/my%20file").unwrap(), "/my file");
        // 解码产生的 '?' 是路径字面内容（非 query 分隔——消费方不再切分）。
        assert_eq!(normalize_path("/a%3Fb").unwrap(), "/a?b");
    }

    // 解码矩阵：非 ASCII（UTF-8 多字节）合法解码。
    #[test]
    fn decodes_utf8_multibyte() {
        assert_eq!(normalize_path("/%E4%B8%AD%E6%96%87").unwrap(), "/中文");
        assert_eq!(normalize_path("/%e4%b8%ad").unwrap(), "/中");
    }

    // 双重编码：解一层得字面 `%HH` 文本（与源站单层解码一致——
    // 源站路由到字面路径而非二次解码目标，不构成绕过）。
    #[test]
    fn double_encoding_decodes_single_layer() {
        assert_eq!(normalize_path("/%256Fpeneuler").unwrap(), "/%6Fpeneuler");
        assert_eq!(normalize_path("/%252F").unwrap(), "/%2F");
    }

    // 快路径与边界：无 '%' 原样（含空串）；'%' 为字面内容时不可能
    //（合法请求中 '%' 必为转义引导，非法即拒绝）。
    #[test]
    fn passthrough_without_escapes() {
        assert_eq!(normalize_path("/v1/chat/sub").unwrap(), "/v1/chat/sub");
        assert_eq!(normalize_path("").unwrap(), "");
        assert_eq!(normalize_path("/a?query=1").unwrap(), "/a?query=1");
    }

    // 拒绝矩阵：非法 % 序列。
    #[test]
    fn rejects_malformed_escapes() {
        assert_eq!(normalize_path("/%zz"), Err(PathNormError));
        assert_eq!(normalize_path("/%6"), Err(PathNormError)); // 截断
        assert_eq!(normalize_path("/blocked%"), Err(PathNormError)); // 尾部孤立
        assert_eq!(normalize_path("/%G1"), Err(PathNormError));
        assert_eq!(normalize_path("%"), Err(PathNormError));
    }

    // 拒绝矩阵：解码结果非合法 UTF-8（孤立续字节/截断多字节）。
    #[test]
    fn rejects_invalid_utf8_decodes() {
        assert_eq!(normalize_path("/%FF"), Err(PathNormError)); // 孤立续字节
        assert_eq!(normalize_path("/%E4%B8"), Err(PathNormError)); // 三字节序列截断
        assert_eq!(normalize_path("/%C3%28"), Err(PathNormError)); // 非法两字节序列
    }

    // 拒绝矩阵：原始控制字符（防御性——hyper 已保证，此处兜底）。
    #[test]
    fn rejects_raw_control_chars() {
        assert_eq!(normalize_path("/a\u{01}b"), Err(PathNormError));
        assert_eq!(normalize_path("/a\u{7f}b"), Err(PathNormError));
    }

    // 混合矩阵：合法与非法转义共存（首个非法即整体拒绝）。
    #[test]
    fn mixed_valid_and_invalid() {
        assert_eq!(normalize_path("/ok/%62path"), Ok("/ok/bpath".to_string()));
        assert_eq!(normalize_path("/ok/%62path/%zz"), Err(PathNormError));
    }
}
