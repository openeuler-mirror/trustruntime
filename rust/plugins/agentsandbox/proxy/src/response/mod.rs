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

//! 响应构造与日志公共类型（决策类型 / HTTP 响应形状 / 统一日志回调）。
//!
//! # 日志设计模型
//!
//! crate 内全部日志输出（审计条目、运行日志）单点经本模块分发到集成方
//! 经 [`crate::config::global_config::register_log_sink`] 注册的统一回调
//! （[`LogHandler`]）：全部日志以 [`LogEvent`]（含类别 [`LogKind`]、级别
//! [`LogLevel`] 与审计结构化条目）转发，由集成方自行处理（落盘/转发）。
//!
//! # 失败语义（fail-closed）
//!
//! - **审计**：回调未注册 / handler 返回 [`Err`](LogHandlerError) →
//!   [`audit`](self::audit::audit) 返回 `Err` 向上传播——转发管道据此
//!   关闭连接（无未审计流量通过）。**`register_log_sink` 为必需 API**
//!   （未注册时全部转发流量 503）。
//! - **运行日志**：fire-and-forget——回调未注册直接丢弃；handler 失败
//!   同样丢弃（不影响业务流）。

// 子模块先行声明（debug 的 `#[macro_export]` 宏 crate 根可达性依赖
// 编译顺序——本模块须在 lib.rs 中先行声明，debug 须先于本文件宏使用
// 点与其余模块）。
pub mod audit;
pub mod debug;

pub use audit::{AuditEntryType, AuditLogEntry, LogEvent, LogLevel, SCENARIO_LIB};

use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use http_body_util::BodyExt as _;

/// 求值决策动作（K3 契约常量："allow" / "deny" / "ask"）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// 允许（转发）。
    Allow,
    /// 拒绝（关闭）。
    Deny,
    /// 询问（**决策中间态**，2026-12）：`default_policy=ask` 且全部规则
    /// 未命中时 evaluate 返回——由服务层调用 ask handler 决议后收敛为
    /// allow/deny；**审计条目永不携带该值**（决议先于条目组装）。
    Ask,
}

/// 决策原因枚举（K3 契约常量，说明书 4.1.3；serde 值与审计 JSON 一致）。
///
/// 覆盖求值命中（whitelist/blacklist/default）、配置关联失败（config/group_id
/// not_found）、证书（ca/cert_error）、审计（log_write_error）、目标出站三类
///（target_tls_error/connection_refused/connection_timeout）、binary 身份缺失
///（binary_not_found）、推理路由命中（inference_route——旁通过滤引擎的三态
/// 决策均以此 reason 记审计）、目标 IP 预解析失败（dns_resolve_error——
/// fail-closed，2026-09-09）与请求路径规范化失败（malformed_path——
/// 百分号编码防绕过的 fail-closed 拒绝，2026-11）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    WhitelistMatch,
    BlacklistMatch,
    DefaultPolicy,
    ConfigNotFound,
    GroupIdNotFound,
    CaError,
    CertError,
    LogWriteError,
    TargetTlsError,
    ConnectionRefused,
    ConnectionTimeout,
    BinaryNotFound,
    InferenceRoute,
    DnsResolveError,
    MalformedPath,
    /// 询问决议完成（2026-12）：ask handler 返回的最终动作（allow/deny）
    /// 均以本 reason 记审计——handler 返回的自由文本 reason 仅进运行日志。
    Ask,
    /// ask handler 未注册（或 handler 任务失败）——fail-closed deny。
    AskHandlerMissing,
    /// ask 等待超过 `SystemConfig.ask_timeout_ms`——fail-closed deny。
    AskTimeout,
}

/// 求值决策（K3 契约返回——2026-09-16 起 evaluate 返回此结构）。
///
/// `alert`：告警标记（alert 规则命中或 default_policy=alert）——审计
/// 条目 type=1（放行 + 告警）；action 恒为真实流量动作（allow/deny）；
/// `rule_id`：命中规则集的语义标识（规则命中决策携带——随审计/告警
/// 条目输出；默认策略决策为 None）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// 流量动作（allow=转发 / deny=阻断）。
    pub action: Action,
    /// 决策原因（审计 reason）。
    pub reason: Reason,
    /// 告警标记（审计条目 type=1）。
    pub alert: bool,
    /// 命中规则集的 rule_id（规则命中决策；默认策略为 None）。
    pub rule_id: Option<String>,
}

// ===== 统一日志公共类型与回调状态 =====

/// 日志类别（统一回调的事件分类维度：审计 / 运行日志）。
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    /// 审计条目（结构化 [`AuditLogEntry`]，JSON 行渲染）。
    Audit,
    /// 运行日志（级别见 [`LogEvent::level`]）。
    Run,
}

/// 统一日志回调错误（K13：handler 返回 Err 表示集成方侧处理失败；
/// 审计路径触发调用方 fail-closed）。
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LogHandlerError {
    /// 回调处理失败（集成方侧错误，语义不透明）。
    #[error("log_sink_error")]
    Sink,
}

/// 统一日志回调类型（lib 集成经 `register_log_sink` 注册，重复注册覆盖）。
pub type LogHandler =
    Arc<dyn Fn(&self::audit::LogEvent) -> Result<(), LogHandlerError> + Send + Sync>;

/// 已安装的统一回调（None = 未注册——审计 fail-closed / 运行日志丢弃）。
static CALLBACK: RwLock<Option<LogHandler>> = RwLock::new(None);

/// 安装统一回调（lib 集成激活回调路径；重复调用覆盖）。
///
/// 生产入口为 [`crate::config::global_config::register_log_sink`]（运行态
/// API 委托）。
pub fn install_callback(sink: LogHandler) {
    *crate::utils::lock::recovered(CALLBACK.write(), "logging callback") = Some(sink);
}

/// 当前回调快照（无回调 = None）。
fn callback() -> Option<LogHandler> {
    crate::utils::lock::recovered(CALLBACK.read(), "logging callback").clone()
}

/// 运行日志是否会有接收方（回调已注册）——宏的惰性格式化前置检查。
pub fn run_enabled() -> bool {
    callback().is_some()
}

/// 统一分发（单回调路径）：回调未注册 → 审计 `Err`（fail-closed）/
/// 运行日志丢弃；回调已注册 → 事件转发，审计 Err 原样传播（fail-closed），
/// 运行日志 Err 丢弃（fire-and-forget）。
fn emit(
    kind: LogKind,
    level: self::audit::LogLevel,
    subsystem: &str,
    message: String,
    audit: Option<AuditLogEntry>,
) -> Result<(), LogHandlerError> {
    let Some(sink) = callback() else {
        return match kind {
            // 审计无接收方：Err 传播——调用方 fail-closed（无未审计流量）。
            LogKind::Audit => Err(LogHandlerError::Sink),
            // 运行日志无接收方：丢弃。
            LogKind::Run => Ok(()),
        };
    };
    let event = self::audit::LogEvent {
        kind,
        level,
        subsystem: subsystem.to_string(),
        message,
        audit,
    };
    match sink(&event) {
        // 运行日志 Err 丢弃（fire-and-forget）；审计 Err 原样传播。
        Ok(()) => Ok(()),
        Err(e) if kind == LogKind::Audit => Err(e),
        Err(_) => Ok(()),
    }
}

// ===== HTTP 响应构造辅助 =====

/// 阻断响应体类型（服务层统一 body 形态：Full 或目标流式 body 装箱）。
pub type B = http_body_util::combinators::BoxBody<bytes::Bytes, std::io::Error>;

/// 转发请求体类型（出站统一 body 形态：流式 Incoming 包装或缓冲 Full
/// 装箱——推理路由缓冲 body 与普通流式 body 共用转发路径）。
pub type ReqBody = http_body_util::combinators::BoxBody<bytes::Bytes, std::io::Error>;

/// Full body → 服务层统一 body 形态装箱。
pub fn box_body(resp: http::Response<http_body_util::Full<bytes::Bytes>>) -> http::Response<B> {
    resp.map(|b| b.map_err(|never| match never {}).boxed())
}

/// 请求元数据摘要（审计条目组装的通用入参形态）。
pub struct ReqMeta<'a> {
    /// 策略键（求值/审计主体）。
    pub policy_key: &'a str,
    /// 求值/审计域名（TLS=SNI；明文=Host 头——见
    /// [`crate::proto::http::resolve_host`]）。
    pub domain: &'a str,
    pub method: &'a http::Method,
    pub uri: &'a http::Uri,
    /// 目标 IP 审计串（解析集逗号连接；未解析 None——2026-09-09 起
    /// 填充，此前恒 None）。
    pub target_ips: &'a Option<String>,
}

// ===== 阻断响应构造（reason → HTTP 状态码映射，用户 2026-08-31 决策）=====

/// 策略拒绝类 reason → 403。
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

/// 目标出站失败类 reason → 502。
fn is_target_failure(reason: Reason) -> bool {
    matches!(
        reason,
        Reason::TargetTlsError | Reason::ConnectionRefused | Reason::ConnectionTimeout
    ) || reason == Reason::DnsResolveError
}

/// reason → 阻断响应状态码（403/502/503 三类映射）。
///
/// 阻断不再静默关闭连接，而是向发起方返回 HTTP 错误响应（可观测、可区分
/// 失败类别），随后 `Connection: close` 关闭（fail-closed 不维持会话）：
///
/// | 类别 | reason | 状态码 |
/// |---|---|---|
/// | 策略拒绝 | whitelist/blacklist/default_policy/binary_not_found/inference_route/malformed_path | **403 Forbidden** |
/// | 目标出站失败 | target_tls_error/connection_refused/connection_timeout | **502 Bad Gateway** |
/// | 配置/服务缺失 | config_not_found/group_id_not_found/log_write_error | **503 Service Unavailable** |
///
/// TLS 层失败（无 SNI、CA 缺失、证书签发失败、MITM 握手失败）发生在 HTTP
/// 之前——无法返回 HTTP 响应，维持连接关闭（经日志观测）。
/// ca_error/cert_error 属证书链路：若握手已成功（不可能出现这两类阻断）
/// 防御性归 503。
pub fn block_status(reason: Reason) -> http::StatusCode {
    if is_policy_rejection(reason) {
        http::StatusCode::FORBIDDEN
    } else if is_target_failure(reason) {
        http::StatusCode::BAD_GATEWAY
    } else {
        // 配置缺失/审计失败/证书类防御性归 503。
        http::StatusCode::SERVICE_UNAVAILABLE
    }
}

/// 构造最小错误响应体（不含敏感信息；状态行语义文本）。
fn block_body(status: http::StatusCode) -> &'static str {
    match status {
        http::StatusCode::FORBIDDEN => "forbidden by policy",
        http::StatusCode::BAD_GATEWAY => "upstream target unavailable",
        _ => "service unavailable",
    }
}

/// 构造阻断响应（`Connection: close` + 最短文本体）。
///
/// 供 hyper 服务层直接返回（body 为完整 body 类型）。
pub fn block_response(reason: Reason) -> http::Response<http_body_util::Full<bytes::Bytes>> {
    let status = block_status(reason);
    let mut response = http::Response::new(http_body_util::Full::new(bytes::Bytes::from_static(
        block_body(status).as_bytes(),
    )));
    *response.status_mut() = status;
    // fail-closed：阻断后不维持会话（h1 显式关连接；h2 流结束 + GOAWAY 语义
    // 由 hyper 承接）。
    response.headers_mut().insert(
        http::HeaderName::from_static("connection"),
        http::HeaderValue::from_static("close"),
    );
    response
}

/// 目标响应流式回传（状态码+头部逐条复制；body 装箱透传——零缓冲零解析）。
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
        // 已解析头部复制回 builder 理论不可失败；失败（程序不变量破坏）
        // 时降级 502——拒绝优先于崩溃。
        Ok(resp) => resp,
        Err(e) => {
            crate::log_error!("server", "response build failed: {e}");
            box_body(block_response(Reason::TargetTlsError))
        }
    }
}

/// CONNECT 成功响应（`200 Connection Established`，空 body——hyper 2xx
/// → 连接转隧道）。
pub fn connect_established_response() -> http::Response<B> {
    match http::Response::builder()
        .status(200)
        .body(http_body_util::Full::new(bytes::Bytes::new()))
    {
        Ok(resp) => box_body(resp),
        // 程序不变量破坏（合法 status + 空 body 理论不可失败）——防御性
        // 502（拒绝优先于崩溃）。
        Err(_) => box_body(block_response(Reason::TargetTlsError)),
    }
}

/// 配置缺失路径的占位 group_id（审计 group_id 字段非空约束）。
pub fn group_id_stub() -> String {
    "-".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response::audit::{audit, LogEvent, LogLevel};

    fn sample_entry() -> AuditLogEntry {
        AuditLogEntry {
            rule_id: None,
            timestamp: 1_787_708_579_123,
            policy_key: "c-test".to_string(),
            scenario: "lib".to_string(),
            domain: "api.example.com".to_string(),
            url_path: "/v1/chat".to_string(),
            method: "POST".to_string(),
            status_code: 0,
            action: Action::Deny,
            reason: Reason::BlacklistMatch,
            source_ip: None,
            target_ip: None,
            entry_type: super::audit::AuditEntryType::Audit,
        }
    }

    /// 全局日志测试串行（跨模块共享——凡触碰全局回调槽或发出日志事件者
    /// 必须持有，防并行交叉污染计数/事件断言）。
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        crate::response::debug::testing::serial_guard()
    }

    // reason→状态码映射表（403/502/503 全覆盖）。
    #[test]
    fn reason_to_status_mapping() {
        // 403：策略拒绝类。
        for reason in [
            Reason::WhitelistMatch,
            Reason::BlacklistMatch,
            Reason::DefaultPolicy,
            Reason::BinaryNotFound,
            Reason::InferenceRoute,
            // ask 三值（2026-12）：决议 deny / handler 缺失 / 超时均 403。
            Reason::Ask,
            Reason::AskHandlerMissing,
            Reason::AskTimeout,
        ] {
            assert_eq!(
                block_status(reason),
                http::StatusCode::FORBIDDEN,
                "{reason:?}"
            );
        }
        // 502：目标出站失败类。
        for reason in [
            Reason::TargetTlsError,
            Reason::ConnectionRefused,
            Reason::ConnectionTimeout,
        ] {
            assert_eq!(
                block_status(reason),
                http::StatusCode::BAD_GATEWAY,
                "{reason:?}"
            );
        }
        // 503：配置/服务缺失类。
        for reason in [Reason::ConfigNotFound, Reason::GroupIdNotFound] {
            assert_eq!(
                block_status(reason),
                http::StatusCode::SERVICE_UNAVAILABLE,
                "{reason:?}"
            );
        }
    }

    // 阻断响应构造：状态码 + Connection: close + 非空最小体。
    #[tokio::test]
    async fn block_response_shape() {
        let resp = block_response(Reason::BlacklistMatch);
        assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers()
                .get("connection")
                .and_then(|v| v.to_str().ok()),
            Some("close")
        );
        let (parts, body) = resp.into_parts();
        let _ = parts;
        // Full body 聚合（BodyExt——http-body-util；无需 http-body 直接依赖）。
        use http_body_util::BodyExt as _;
        let bytes = body.collect().await.unwrap().to_bytes();
        assert!(!bytes.is_empty());
    }

    // K3 契约序列化：Action/Reason 值与审计 JSON 常量一致。
    #[test]
    fn action_reason_serde_values() {
        assert_eq!(serde_json::to_string(&Action::Allow).unwrap(), "\"allow\"");
        assert_eq!(serde_json::to_string(&Action::Deny).unwrap(), "\"deny\"");
        assert_eq!(
            serde_json::to_string(&Reason::WhitelistMatch).unwrap(),
            "\"whitelist_match\""
        );
        assert_eq!(
            serde_json::to_string(&Reason::TargetTlsError).unwrap(),
            "\"target_tls_error\""
        );
        assert_eq!(
            serde_json::to_string(&Reason::BinaryNotFound).unwrap(),
            "\"binary_not_found\""
        );
        assert_eq!(
            serde_json::to_string(&Reason::ConnectionTimeout).unwrap(),
            "\"connection_timeout\""
        );
    }

    // 2026-12 新值序列化：Action::Ask（决策中间态）与 ask 三 reason
    //（ask / ask_handler_missing / ask_timeout）。
    #[test]
    fn ask_variant_serde_values() {
        assert_eq!(serde_json::to_string(&Action::Ask).unwrap(), "\"ask\"");
        assert_eq!(serde_json::to_string(&Reason::Ask).unwrap(), "\"ask\"");
        assert_eq!(
            serde_json::to_string(&Reason::AskHandlerMissing).unwrap(),
            "\"ask_handler_missing\""
        );
        assert_eq!(
            serde_json::to_string(&Reason::AskTimeout).unwrap(),
            "\"ask_timeout\""
        );
    }

    // 无回调（未注册 sink）：运行日志丢弃不 panic；审计返回 Err
    //（fail-closed——无未审计流量通过，register_log_sink 为必需 API）。
    #[test]
    fn no_callback_run_dropped_audit_fails() {
        let _serial = serial();
        // 确保无回调状态（前序用例可能残留）。
        *CALLBACK.write().expect("logging callback lock poisoned") = None;
        assert!(!run_enabled());
        crate::response::debug::warn("test", "warn message".to_string());
        crate::response::debug::debug("test", "debug message".to_string());
        crate::response::debug::info("test", "info message".to_string());
        crate::response::debug::error("test", "error message".to_string());
        assert_eq!(
            audit(&sample_entry()),
            Err(LogHandlerError::Sink),
            "审计无回调必须 Err（fail-closed）"
        );
    }

    // 回调路径：运行日志事件转发（kind/level/subsystem/message 字段正确）。
    #[test]
    fn callback_receives_run_events() {
        let _serial = serial();
        let capture = crate::response::debug::testing::install_capture();
        crate::response::debug::warn("listener", "bind failed".to_string());
        crate::response::debug::debug("forward", "decision made".to_string());
        crate::response::debug::info("server", "serve started".to_string());
        crate::response::debug::error("registry", "invariant broken".to_string());
        let events = capture.events();
        assert_eq!(events.len(), 4);
        for e in &events {
            assert_eq!(e.kind, LogKind::Run);
            assert!(e.audit.is_none());
        }
        assert_eq!(events[0].level, LogLevel::Warn);
        assert_eq!(events[0].subsystem, "listener");
        assert_eq!(events[0].message, "bind failed");
        assert_eq!(events[1].level, LogLevel::Debug);
        assert_eq!(events[2].level, LogLevel::Info);
        assert_eq!(events[3].level, LogLevel::Error);
    }

    // 回调路径：审计事件含结构化条目 + JSON 行消息（可解析回等值条目）。
    #[test]
    fn callback_receives_structured_audit_event() {
        let _serial = serial();
        let capture = crate::response::debug::testing::install_capture();
        let entry = sample_entry();
        audit(&entry).unwrap();
        let events = capture.events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, LogKind::Audit);
        assert_eq!(events[0].level, LogLevel::Info, "审计事件级别约定 Info");
        assert_eq!(events[0].subsystem, "audit");
        let parsed: AuditLogEntry = serde_json::from_str(&events[0].message).unwrap();
        assert_eq!(parsed, entry);
        assert_eq!(events[0].audit.as_ref().unwrap(), &entry);
    }

    // fail-closed 语义：审计回调 Err 向上传播；运行日志 Err 丢弃
    //（fire-and-forget——不 panic、不返回错误）。
    #[test]
    fn audit_error_propagates_run_error_does_not() {
        let _serial = serial();
        use std::sync::atomic::{AtomicU32, Ordering};
        let calls = Arc::new(AtomicU32::new(0));
        let c = calls.clone();
        let sink: LogHandler = Arc::new(move |_event: &LogEvent| {
            c.fetch_add(1, Ordering::SeqCst);
            Err(LogHandlerError::Sink)
        });
        install_callback(sink);
        assert_eq!(
            audit(&sample_entry()),
            Err(LogHandlerError::Sink),
            "审计回调 Err 必须传播（fail-closed）"
        );
        crate::response::debug::warn("test", "swallowed".to_string()); // 不 panic、不返回错误
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // 清理：恢复无回调状态。
        *CALLBACK.write().expect("logging callback lock poisoned") = None;
    }

    // 捕获 guard Drop 恢复：丢弃后回到先前状态（新装回调接管）。
    #[test]
    fn capture_guard_restores_previous() {
        let _serial = serial();
        {
            let _capture = crate::response::debug::testing::install_capture();
            crate::response::debug::warn("test", "captured".to_string());
        }
        use std::sync::atomic::{AtomicU32, Ordering};
        let seen = Arc::new(AtomicU32::new(0));
        let s = seen.clone();
        install_callback(Arc::new(move |_e: &LogEvent| {
            s.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));
        crate::response::debug::warn("test", "after restore".to_string());
        assert_eq!(seen.load(Ordering::SeqCst), 1);
        *CALLBACK.write().expect("logging callback lock poisoned") = None;
    }

    // enabled 检查：回调已装时启用（宏格式化不跳过）；未注册时禁用。
    #[test]
    fn enabled_reflects_callback_presence() {
        let _serial = serial();
        assert!(!run_enabled(), "未注册回调时禁用");
        let _capture = crate::response::debug::testing::install_capture();
        assert!(run_enabled());
    }
}
