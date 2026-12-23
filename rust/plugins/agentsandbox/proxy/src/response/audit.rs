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

//! 审计条目类型、审计投递（K4 契约）。
//!
//! 公共字段由 `build_entry` 填充，协议专属字段由各协议模块通过
//! [`ProtocolFields`] 枚举自行填充。response 模块不依赖任何具体协议类型。

use serde::{Deserialize, Serialize};

use super::{Action, LogKind, LogLevel, Reason};

/// 协议专属字段（各协议自行填充，response 模块仅持有不解析）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolFields {
    /// HTTP/HTTPS 专属字段。
    Http {
        domain: String,
        method: String,
        url_path: String,
        status_code: u16,
        /// 是否 HTTPS（MITM 解密路径）——影响 protocol 映射。
        is_tls: bool,
    },
    /// SOCKS5 CONNECT（TCP 隧道）。
    Socks5Tcp { domain: String },
    /// SOCKS5 UDP ASSOCIATE。
    Socks5Udp { domain: String },
    /// 系统异常（无协议字段）。
    System,
}

impl ProtocolFields {
    /// 映射为 protocol 字符串。
    pub fn protocol(&self) -> &'static str {
        match self {
            Self::Http { is_tls: true, .. } => "https",
            Self::Http { is_tls: false, .. } => "http",
            Self::Socks5Tcp { .. } => "socks5_tcp",
            Self::Socks5Udp { .. } => "socks5_udp",
            Self::System => "system",
        }
    }

    /// 提取目标域名（System 变体返回空串）。
    pub fn domain(&self) -> &str {
        match self {
            Self::Http { domain, .. } => domain,
            Self::Socks5Tcp { domain } => domain,
            Self::Socks5Udp { domain } => domain,
            Self::System => "",
        }
    }

    /// 提取 HTTP status_code（非 HTTP 变体返回 0）。
    pub fn status_code(&self) -> u16 {
        match self {
            Self::Http { status_code, .. } => *status_code,
            _ => 0,
        }
    }

    /// 提取 HTTP url_path（非 HTTP 变体返回空串）。
    pub fn url_path(&self) -> &str {
        match self {
            Self::Http { url_path, .. } => url_path,
            _ => "",
        }
    }

    /// 提取 HTTP method（非 HTTP 变体返回空串）。
    pub fn method(&self) -> &str {
        match self {
            Self::Http { method, .. } => method,
            _ => "",
        }
    }
}

/// 按 action+reason 映射 LogLevel。
fn map_audit_level(action: Action, reason: Reason) -> LogLevel {
    match (action, reason) {
        (
            _,
            Reason::CaError
            | Reason::CertError
            | Reason::LogWriteError
            | Reason::TargetTlsError
            | Reason::System,
        ) => LogLevel::Critical,
        (
            Action::Deny,
            Reason::WhitelistMatch
            | Reason::BlacklistMatch
            | Reason::DefaultPolicy
            | Reason::ConfigNotFound
            | Reason::GroupIdNotFound
            | Reason::BinaryNotFound
            | Reason::InferenceRoute
            | Reason::DnsResolveError
            | Reason::MalformedPath
            | Reason::ConnectionRefused
            | Reason::ConnectionTimeout
            | Reason::AskTimeout
            | Reason::AskHandlerMissing
            | Reason::Socks5Disabled
            | Reason::Ask,
        ) => LogLevel::Error,
        (Action::Allow, Reason::Ask) => LogLevel::Info,
        (Action::Alert, _) | (Action::Allow, Reason::DefaultPolicy) => LogLevel::Warn,
        (Action::Allow, _) => LogLevel::Info,
        (Action::Ask, _) => LogLevel::Info,
    }
}

/// 审计日志条目（公共字段 + 协议专属字段）。
///
/// 字段顺序按逻辑关系：时间 → 协议类别 → 策略标识 → 决策 → 网络端点 → 协议详情。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    /// Unix 毫秒时间戳。
    pub timestamp: u64,
    /// 协议类别（由 protocol_fields 映射：http/https/socks5_tcp/socks5_udp/system）。
    pub protocol: String,
    /// 策略键（连接级 resolver 解析；配置/CA 查表键）。
    pub policy_key: String,
    /// 决策动作（allow/deny/ask/alert）。
    pub action: Action,
    /// 决策原因。
    pub reason: Reason,
    /// 命中规则集的语义标识（仅规则命中决策输出；默认策略/旁路类省略）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// 场景一容器源 IP；场景二可空。
    pub source_ip: Option<String>,
    /// 目标 IP；连接未建立（拒绝）时可空。
    pub target_ip: Option<String>,
    /// 协议专属字段（由 protocol 字段标识协议类型）。
    pub protocol_fields: ProtocolFields,
}

impl AuditLogEntry {
    /// 提取目标域名（委托 protocol_fields，System 返回空串）。
    pub fn domain(&self) -> &str {
        self.protocol_fields.domain()
    }

    /// 提取 HTTP status_code（非 HTTP 返回 0）。
    pub fn status_code(&self) -> u16 {
        self.protocol_fields.status_code()
    }

    /// 提取 HTTP url_path（非 HTTP 返回空串）。
    pub fn url_path(&self) -> &str {
        self.protocol_fields.url_path()
    }

    /// 提取 HTTP method（非 HTTP 返回空串）。
    pub fn method(&self) -> &str {
        self.protocol_fields.method()
    }
}

pub(crate) fn utc_now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 输出审计条目（fail-closed）。
///
/// `AuditLogEntry` 序列化为 JSON 字符串作为 `message`，`level` 由
/// `map_audit_level(action, reason)` 映射——集成方回调直接输出为 JSON 行。
pub fn audit(entry: &AuditLogEntry) -> Result<(), super::LogHandlerError> {
    let message = serde_json::to_string(entry).unwrap_or_else(|_| "{}".to_string());
    let level = map_audit_level(entry.action, entry.reason);
    super::emit(LogKind::Audit, level, "audit", message)
}

/// 审计条目组装（公共字段——协议无关）。
#[allow(clippy::too_many_arguments)]
pub fn build_entry(
    policy_key: &str,
    action: Action,
    reason: Reason,
    source_ip: Option<&str>,
    target_ip: Option<&str>,
    rule_id: Option<&str>,
    protocol_fields: ProtocolFields,
) -> AuditLogEntry {
    let protocol = protocol_fields.protocol().to_string();
    AuditLogEntry {
        timestamp: utc_now_millis(),
        protocol,
        policy_key: policy_key.to_string(),
        action,
        reason,
        rule_id: rule_id.map(str::to_string),
        source_ip: source_ip.map(str::to_string),
        target_ip: target_ip.map(str::to_string),
        protocol_fields,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry() -> AuditLogEntry {
        AuditLogEntry {
            timestamp: 1_787_708_579_123,
            protocol: "http".to_string(),
            policy_key: "c-test".to_string(),
            action: Action::Deny,
            reason: Reason::BlacklistMatch,
            rule_id: None,
            source_ip: Some("10.0.0.5".to_string()),
            target_ip: None,
            protocol_fields: ProtocolFields::Http {
                domain: "api.example.com".to_string(),
                method: "POST".to_string(),
                url_path: "/v1/chat".to_string(),
                status_code: 0,
                is_tls: false,
            },
        }
    }

    #[test]
    fn audit_entry_serde_fields() {
        let e = sample_entry();
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("\"timestamp\":1787708579123"));
        assert!(json.contains("\"target_ip\":null"));
        assert!(!json.contains("audit_level"));
        assert!(json.contains("\"method\":\"POST\""));
        assert!(json.contains("\"url_path\":\"/v1/chat\""));
        assert!(json.contains("\"status_code\":0"));
        assert!(!json.contains("rule_id"));
        let back: AuditLogEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(back, e);
    }

    #[test]
    fn audit_entry_rule_id() {
        let e = AuditLogEntry {
            rule_id: Some("rule-a-001".to_string()),
            ..sample_entry()
        };
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("\"rule_id\":\"rule-a-001\""));
        assert_eq!(serde_json::from_str::<AuditLogEntry>(&json).unwrap(), e);
    }

    #[test]
    fn audit_entry_alert_via_action() {
        let e = AuditLogEntry {
            action: Action::Alert,
            reason: Reason::DefaultPolicy,
            ..sample_entry()
        };
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("\"action\":\"alert\""));
        assert!(!json.contains("audit_level"));
        assert_eq!(serde_json::from_str::<AuditLogEntry>(&json).unwrap(), e);
    }

    #[test]
    fn protocol_fields_category() {
        assert_eq!(
            ProtocolFields::Http {
                domain: "x".into(),
                method: "GET".into(),
                url_path: "/".into(),
                status_code: 200,
                is_tls: false
            }
            .protocol(),
            "http"
        );
        assert_eq!(
            ProtocolFields::Http {
                domain: "x".into(),
                method: "GET".into(),
                url_path: "/".into(),
                status_code: 200,
                is_tls: true
            }
            .protocol(),
            "https"
        );
        assert_eq!(
            ProtocolFields::Socks5Tcp { domain: "x".into() }.protocol(),
            "socks5_tcp"
        );
        assert_eq!(
            ProtocolFields::Socks5Udp { domain: "x".into() }.protocol(),
            "socks5_udp"
        );
        assert_eq!(ProtocolFields::System.protocol(), "system");
    }

    #[test]
    fn audit_level_mapping() {
        assert_eq!(
            map_audit_level(Action::Allow, Reason::WhitelistMatch),
            LogLevel::Info
        );
        assert_eq!(
            map_audit_level(Action::Deny, Reason::BlacklistMatch),
            LogLevel::Error
        );
        assert_eq!(
            map_audit_level(Action::Allow, Reason::DefaultPolicy),
            LogLevel::Warn
        );
        assert_eq!(
            map_audit_level(Action::Deny, Reason::CaError),
            LogLevel::Critical
        );
    }

    #[test]
    fn utc_now_millis_shape() {
        let ts = utc_now_millis();
        assert!(ts >= 1_577_836_800_000, "ts = {ts}");
        assert!(ts < 10_000_000_000_000, "ts = {ts}");
    }
}
