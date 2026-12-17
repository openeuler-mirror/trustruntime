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

//! 审计条目类型、审计投递与审计条目组装（K4 契约）。
//!
//! 契约来源：AR-003 AR-clarify §2.3.1（audit_log_entry 字段）；AR-001
//! 组装、K4 传递。deny/allow 分支的共性收敛（纯提取，行为不变）。

use serde::{Deserialize, Serialize};

use super::{block_response, box_body, group_id_stub, Action, LogKind, Reason, ReqMeta, B};
use crate::context::ConnContext;

/// 运行日志级别（四级，对齐 log 生态；2026-09-01 概念修订）。
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    /// 高频细节（请求级决策/连接收尾等）。
    Debug,
    /// 关键运行事件（启动完成/连接建立等）。
    Info,
    /// 可继续的运行异常（目标不可达/校验缺失等）。
    Warn,
    /// 不变量破坏/审计交付失败/启动失败（需立即关注）。
    Error,
}

/// 统一日志事件（lib 回调入参：单回调承载全部类别，集成方按 `kind`
/// 与 `level` 分流；审计事件 level 约定为 [`LogLevel::Info`]——对齐文件
/// 后端审计 logger 恒 Info 的路由形态）。
#[derive(Debug, Clone)]
pub struct LogEvent {
    /// 日志类别。
    pub kind: LogKind,
    /// 运行日志级别（Audit 事件为 Info）。
    pub level: LogLevel,
    /// 来源子系统（如 "forward"/"listener"/"registry"）。
    pub subsystem: String,
    /// 渲染消息（审计类别为 JSON 行；运行日志为文本）。
    pub message: String,
    /// 审计结构化条目（仅 `kind == Audit` 时存在）。
    pub audit: Option<AuditLogEntry>,
}

/// 审计条目类型（协议字段 `type`：0=审计 / 1=告警；serde 数值映射）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(into = "u8", try_from = "u8")]
pub enum AuditEntryType {
    /// 0：审计条目（常规）。
    #[default]
    Audit = 0,
    /// 1：告警条目——default_policy=alert 且黑白名单均未命中时放行的
    /// 流量（2026-09-09）。
    Alert = 1,
}

impl From<AuditEntryType> for u8 {
    fn from(t: AuditEntryType) -> Self {
        t as u8
    }
}

impl TryFrom<u8> for AuditEntryType {
    type Error = &'static str;

    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0 => Ok(Self::Audit),
            1 => Ok(Self::Alert),
            _ => Err("audit entry type out of range (0/1)"),
        }
    }
}

/// 审计日志条目（AR-003 AR-clarify §2.3.1；AR-001 组装、K4 传递；
/// 2026-09-09 扩展 type 字段；2026-09-18 扩展 rule_id——13 字段）。
///
/// `status_code`：目标响应码，拒绝路径为 0；`source_ip`（场景一容器源 IP）与
/// `target_ip` 可空（`None` 序列化为 null，不省略字段）；`entry_type`：
/// 0=审计 / 1=告警（旧条目无该字段时反序列化为 Audit——向后兼容）；
/// `rule_id`：命中规则集的语义标识（仅规则命中决策输出——未配置或
/// 默认策略/旁路类决策省略该字段，条目形状向后兼容）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    /// Unix 毫秒时间戳（数值直接输出——不做格式化）。
    pub timestamp: u64,
    /// 策略键（连接级 resolver 解析；配置/CA 查表键）。
    pub policy_key: String,
    /// 审计场景标识："kata" / "lib"。
    pub scenario: String,
    /// SNI 域名。
    pub domain: String,
    /// 请求路径（不含 query string）。
    pub url_path: String,
    /// HTTP 方法。
    pub method: String,
    /// 目标响应码；拒绝路径为 0。
    pub status_code: u16,
    /// 决策动作。
    pub action: Action,
    /// 决策原因。
    pub reason: Reason,
    /// 场景一容器源 IP；场景二可空。
    pub source_ip: Option<String>,
    /// 目标 IP；连接未建立（拒绝）时可空。
    pub target_ip: Option<String>,
    /// 条目类型（协议字段 type：0=审计 / 1=告警）。
    #[serde(rename = "type", default)]
    pub entry_type: AuditEntryType,
    /// 命中规则集的语义标识（仅规则命中决策输出；默认策略/旁路类省略）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
}

/// 审计场景标识常量（K4："kata" 场景一 / "lib" 场景二）。
///
/// 消费方（管道 binary 门控、审计 entry 组装）统一引用常量，防裸字符串
/// typo 静默旁路场景语义（如 binary fail-closed）。lib 集成交付形态下
/// 审计条目恒用 [`SCENARIO_LIB`]。
pub const SCENARIO_KATA: &str = "kata";
/// 场景二（lib 集成）场景标识。
pub const SCENARIO_LIB: &str = "lib";

/// 当前 Unix 毫秒时间戳（无格式化——审计条目直接输出数值；时钟早于
/// 纪元时返回 0——防御性收敛，与既有语义一致）。
pub fn utc_now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 输出审计条目（fail-closed：回调未注册 / handler 返回 Err → `Err`
/// 向上传播，调用方据此阻断流量——无未审计流量通过）。
pub fn audit(entry: &AuditLogEntry) -> Result<(), super::LogHandlerError> {
    // 序列化失败回退占位 JSON（当前类型集合 serde 不会失败；防御性兜底）。
    let message = serde_json::to_string(entry).unwrap_or_else(|_| "{}".to_string());
    super::emit(
        LogKind::Audit,
        LogLevel::Info,
        "audit",
        message,
        Some(entry.clone()),
    )
}

// ===== 审计条目组装（deny/allow 分支的共性收敛；纯提取，行为不变）=====

/// 审计条目组装（完整字段；entry_type 见 [`AuditEntryType`]）。
///
/// `scenario`：审计条目场景标签（K4 契约字段——lib 集成形态恒
/// [`SCENARIO_LIB`]，见模块文档）。
#[allow(clippy::too_many_arguments)]
fn build_entry(
    policy_key: &str,
    domain: &str,
    method: &http::Method,
    uri: &http::Uri,
    action: Action,
    reason: Reason,
    status_code: u16,
    source_ip: Option<&str>,
    target_ip: Option<&str>,
    entry_type: AuditEntryType,
    rule_id: Option<&str>,
) -> AuditLogEntry {
    AuditLogEntry {
        timestamp: utc_now_millis(),
        policy_key: policy_key.to_string(),
        scenario: SCENARIO_LIB.to_string(),
        domain: domain.to_string(),
        url_path: uri.path().to_string(),
        method: method.as_str().to_string(),
        status_code,
        action,
        reason,
        source_ip: source_ip.map(str::to_string),
        target_ip: target_ip.map(str::to_string),
        entry_type,
        rule_id: rule_id.map(str::to_string),
    }
}

/// deny 路径审计条目（status=0、source_ip=None、type=Audit——
/// 求值拒绝/binary 缺失/目标连接失败的统一字段形态）。
pub fn deny_entry(
    conn: &ConnContext,
    meta: &ReqMeta<'_>,
    reason: Reason,
    rule_id: Option<&str>,
) -> AuditLogEntry {
    let _ = conn;
    build_entry(
        meta.policy_key,
        meta.domain,
        meta.method,
        meta.uri,
        Action::Deny,
        reason,
        0,
        None,
        meta.target_ips.as_deref(),
        AuditEntryType::Audit,
        rule_id,
    )
}

/// allow 路径审计条目（source_ip=发起方对端 IP；status 为目标响应码——
/// 普通转发为真实 status_code，Upgrade 为 101）。
///
/// `alert`：default_policy=alert 且黑白未命中的放行——条目标记告警
///（type=1，2026-09-09）；其余常规审计（type=0）。`rule_id`：命中
/// 规则集的语义标识（规则命中决策携带；默认策略/旁路类 None）。
pub fn allow_entry(
    conn: &ConnContext,
    meta: &ReqMeta<'_>,
    reason: Reason,
    status: u16,
    alert: bool,
    rule_id: Option<&str>,
) -> AuditLogEntry {
    build_entry(
        meta.policy_key,
        meta.domain,
        meta.method,
        meta.uri,
        Action::Allow,
        reason,
        status,
        Some(&conn.peer.ip().to_string()),
        meta.target_ips.as_deref(),
        if alert {
            AuditEntryType::Alert
        } else {
            AuditEntryType::Audit
        },
        rule_id,
    )
}

/// deny 出口：尽力审计（Err 仅告警——deny 语义本即关闭，审计失败不改变
/// 行为）+ 阻断响应（403/502/503 按 reason 映射）。
pub fn audit_deny(entry: &AuditLogEntry, reason: Reason) -> http::Response<B> {
    if let Err(e) = audit(entry) {
        crate::log_error!("server", "audit delivery failed: {e}");
    }
    box_body(block_response(reason))
}

/// allow 出口（fail-closed）：审计 Err 时返回 Some(503 阻断响应)——
/// 调用方直接 return（无未审计流量通过，SR TC-005）。
pub fn audit_allow(entry: &AuditLogEntry) -> Option<http::Response<B>> {
    match audit(entry) {
        Ok(()) => None,
        Err(e) => {
            crate::log_error!("server", "audit delivery failed: {e}");
            Some(box_body(block_response(Reason::LogWriteError)))
        }
    }
}

/// 配置缺失/域名缺失/容器未注册分支整体（503 + 审计 config_not_found；
/// source_ip=Some(peer)——该路径原字段形态，与其余 deny 的 None 差异保留）。
///
/// `domain`：配置缺失时（明文路径可能尚未解析 Host）取 SNI 或占位 "-"；
/// 明文 Host 缺失复用本分支（与无 SNI 对齐拒绝）。
pub fn config_missing_response(
    conn: &ConnContext,
    req: &http::Request<hyper::body::Incoming>,
    domain: &str,
) -> http::Response<B> {
    let entry = build_entry(
        &group_id_stub(),
        domain,
        req.method(),
        req.uri(),
        Action::Deny,
        Reason::ConfigNotFound,
        0,
        Some(&conn.peer.ip().to_string()),
        None,
        AuditEntryType::Audit,
        None,
    );
    audit_deny(&entry, Reason::ConfigNotFound)
}

#[cfg(test)]
mod tests {
    use super::*;

    // K4 契约序列化：audit_log_entry 12+1 字段（可空字段为 null 不省略；
    // type 数值映射 0/1；rule_id 仅命中时输出）。
    #[test]
    fn audit_entry_serde_fields() {
        let e = AuditLogEntry {
            rule_id: None,
            timestamp: 1_787_708_579_123,
            policy_key: "c-test".to_string(),
            scenario: "kata".to_string(),
            domain: "api.example.com".to_string(),
            url_path: "/v1/chat".to_string(),
            method: "POST".to_string(),
            status_code: 0,
            action: Action::Deny,
            reason: Reason::BlacklistMatch,
            source_ip: Some("10.0.0.5".to_string()),
            target_ip: None,
            entry_type: AuditEntryType::Audit,
        };
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("\"timestamp\":1787708579123"));
        assert!(json.contains("\"status_code\":0"));
        assert!(json.contains("\"target_ip\":null"));
        assert!(json.contains("\"type\":0"));
        // rule_id 未命中 → 字段省略（非命中条目形状向后兼容）。
        assert!(!json.contains("rule_id"));
        let back: AuditLogEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(back, e);

        // 规则命中条目：rule_id 输出 + 往返。
        let hit = AuditLogEntry {
            rule_id: Some("rule-a-001".to_string()),
            ..e.clone()
        };
        let json = serde_json::to_string(&hit).unwrap();
        assert!(json.contains("\"rule_id\":\"rule-a-001\""));
        assert_eq!(serde_json::from_str::<AuditLogEntry>(&json).unwrap(), hit);

        // 告警条目：type=1（rule_id 同构携带——告警与审计共用条目）。
        let alert = AuditLogEntry {
            action: Action::Allow,
            reason: Reason::DefaultPolicy,
            entry_type: AuditEntryType::Alert,
            ..e
        };
        let json = serde_json::to_string(&alert).unwrap();
        assert!(json.contains("\"type\":1"));
        assert_eq!(serde_json::from_str::<AuditLogEntry>(&json).unwrap(), alert);
    }

    // 向后兼容：旧条目（无 type 字段）反序列化为 Audit；非法值拒绝。
    #[test]
    fn audit_entry_type_compatibility() {
        let legacy = r#"{
            "timestamp":1787708579123,"policy_key":"c","scenario":"lib",
            "domain":"a.com","url_path":"/","method":"GET","status_code":200,
            "action":"allow","reason":"default_policy","source_ip":null,"target_ip":null
        }"#;
        let back: AuditLogEntry = serde_json::from_str(legacy).unwrap();
        assert_eq!(back.entry_type, AuditEntryType::Audit);

        assert!(serde_json::from_str::<AuditEntryType>("2").is_err());
        assert_eq!(serde_json::to_string(&AuditEntryType::Alert).unwrap(), "1");
        assert_eq!(
            AuditEntryType::try_from(0u8).unwrap(),
            AuditEntryType::Audit
        );
        assert!(AuditEntryType::try_from(3u8).is_err());
    }

    // 时间戳形态：Unix 毫秒数值（无格式化）——纪元下界 + 量级断言。
    #[test]
    fn utc_now_millis_shape() {
        let ts = utc_now_millis();
        // 纪元下界：不早于 2020-01-01（测试环境时钟健全性粗校验）。
        assert!(ts >= 1_577_836_800_000, "ts = {ts}");
        // 毫秒量级：13 位数值（2286 年前不会达到 10^14）。
        assert!(ts < 10_000_000_000_000, "ts = {ts}");
        // 数值输出（serde 数值形态由 audit_entry_serde_fields 锁定）。
        let now = utc_now_millis();
        assert!(now >= ts, "单调性粗校验（同进程内不回退）");
    }
}
