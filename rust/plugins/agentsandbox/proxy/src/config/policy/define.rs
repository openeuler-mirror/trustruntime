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

//! 过滤策略数据结构与结构校验（filter_config v1.2、K3 决策）。
//!
//! 契约来源：SR-design §3.2.2 / 模块详细设计说明书 4.1.3（K5 入参类型、
//! Action/Reason 常量）。proxy 只接收已解析结构，不解析 TOML（config 库在
//! HC/集成方进程）。

use serde::{Deserialize, Serialize};

// ===== 错误类型 =====

/// 过滤策略注入错误（K5）。
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// filter_config 结构非法（含三维通配模式不合法——空值/多星），保持
    /// 旧策略（fail-closed）。
    #[error("config_format_error")]
    Format,
    /// 无生效配置（remove 幂等语义，调用方可忽略）。
    #[error("config_not_found")]
    NotFound,
}

// ===== 数据结构 =====

/// 默认策略：无规则匹配时的决策。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    /// 允许。
    Allow,
    /// 拒绝。
    Deny,
    /// 告警（2026-09-09）：黑白名单均未命中时——流量**放行** +
    /// 审计条目标记告警（`Action::Alert`）。
    Alert,
    /// 询问（2026-12）：全部规则集未命中时——proxy 不立即决策，转而
    /// 调用集成方经 [`crate::config::global_config::register_ask_handler`]
    /// 注册的 `ActionAskHandler` 异步询问接口；等待期间保持连接，最终
    /// 动作以 handler 返回为准（未注册 handler / 超时 → fail-closed deny）。
    Ask,
}

/// 规则动作（2026-09-16 结构重设计）：deny=黑名单阻断 / alert=黑名单
/// 告警（放行 + 审计标记 type=1）/ allow=白名单放行。
///
/// `deny` 接受别名 `"block"`（HC 侧安全模块术语——TOML 形态兼容）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    /// 黑名单阻断（403 + 审计 deny）。
    #[serde(alias = "block")]
    Deny,
    /// 黑名单告警（放行 + 审计 type=1——不阻断）。
    Alert,
    /// 白名单放行。
    Allow,
}

/// 规则集主机匹配类型：ip（目标 IP/CIDR）/ host（域名通配）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostType {
    /// 按 DNS 预解析的目标 IP 匹配 `addr`（精确或 CIDR；任一命中即命中）。
    Ip,
    /// 按请求域名（SNI/Host 头）匹配 `context`（单星 glob，大小写不敏感）。
    Host,
}

/// 规则集主机匹配条件（`{type, addr?, context?, prio}`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRule {
    /// 匹配类型（TOML 字段名 `type`）。
    #[serde(rename = "type")]
    pub host_type: HostType,
    /// type=ip：目标 IP 或 CIDR（如 `169.254.169.254` / `10.0.0.0/8`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    /// type=host：域名通配（如 `*.trusted.com`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    /// 优先级（**越大越优先**——rule_list 按 prio 降序求值）。
    pub prio: u32,
}

/// 目标规则（method + path → action）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetRule {
    /// HTTP 方法（单星 glob，大小写敏感：`GET` / `*` / `G*T`）。
    pub method: String,
    /// 请求路径（单星 glob，不含 query：`/v1/*` / `*`）。
    pub path: String,
    /// 命中动作。
    pub action: RuleAction,
}

/// binary 规则（进程路径 → action）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryRule {
    /// 进程二进制路径（单星 glob：`/usr/bin/curl` / `*`）。
    pub path: String,
    /// 命中动作（allow = 透传——继续匹配 targetrules）。
    pub action: RuleAction,
}

/// 规则集（rule_list 元素——2026-09-16 结构重设计，替代原
/// whitelist/blacklist 平铺条目）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSet {
    /// 规则集名（非空——观测/审计定位）。
    pub name: String,
    /// 规则集标识（可选——配置方语义 ID；命中该规则集的决策在审计/
    /// 告警条目中原样携带；未配置则审计不输出该字段）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// 主机匹配条件（含 prio 优先级）。
    pub host: HostRule,
    /// 目标规则（method+path → action）。
    #[serde(default)]
    pub targetrules: Vec<TargetRule>,
    /// binary 规则（进程路径 → action；allow 透传）。
    #[serde(default)]
    pub binaryrules: Vec<BinaryRule>,
    /// 目标端口约束（Some 时仅匹配该端口；None 任意端口）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// 过滤策略配置（单份结构，交付通道区分两场景）。
///
/// 求值顺序（2026-09-16）：rule_list 按 `host.prio` **降序**链式遍历——
/// 首个主机匹配的规则集内先 binaryrules 后 targetrules（各按
/// deny>alert>allow 排序），**首个规则命中即决策**；规则集内未命中则
/// 继续下一规则集；全部未命中走 `default_policy`。排序由
/// [`crate::config::global_config::Registry::set_container_config`]
/// 存储时归一化。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterConfig {
    /// 无规则命中时默认策略。
    pub default_policy: Policy,
    /// 规则集列表（按 host.prio 降序求值）。
    ///
    /// 反序列化兼容键名 `ruleset`（2026-10 交付链修复：controller 侧
    /// config crate 的 TOML 字段名经 JSON 下发——此前该键被静默忽略，
    /// proxy 收到空规则列表）。
    #[serde(default, alias = "ruleset")]
    pub rule_list: Vec<RuleSet>,
}

impl FilterConfig {
    /// 是否存在 binary 维度条件（任一规则集声明 binaryrules）。
    ///
    /// 服务管道的条件性判定点：无 binary 条件不触发 binary_not_found
    /// fail-closed；有 binaryrules 且 binary_path 未解析 → 拒绝。
    pub fn has_binary_condition(&self) -> bool {
        self.rule_list.iter().any(|rs| !rs.binaryrules.is_empty())
    }

    /// 是否存在目标 IP 维度条件（任一规则集 host.type=ip）。
    ///
    /// 服务管道的条件性判定点（与 binary 维度同模式）：仅含 IP 条件的
    /// 配置才触发 DNS 预解析（无 IP 条件零解析开销）；解析失败
    /// fail-closed（`Reason::DnsResolveError`）。
    pub fn has_ip_condition(&self) -> bool {
        self.rule_list
            .iter()
            .any(|rs| rs.host.host_type == HostType::Ip)
    }
}

// ===== K10 结构校验 =====

/// K10 filter_config 结构校验（AR-002 说明书 4.3.2 规则——权威实现
/// 归 AR-002 T3，落地前由本层承接；crate 内部面，公共契约不含此项）。
///
/// 规则（2026-09-16 结构重设计）：每个规则集——name 非空；host 按类型
/// 校验（ip → addr 为合法 IP/CIDR；host → context 为合法 glob）；
/// targetrules 的 method/path 与 binaryrules 的 path 均为合法 glob
///（非空且星号数 ≤ 1）；port 预留（不校验）；action 取值由类型系统
/// 保证；default_policy 取值由类型系统保证。
pub fn validate_filter_config(
    fc: &FilterConfig,
) -> Result<(), ConfigError> {
    for rs in &fc.rule_list {
        validate_ruleset(rs)?;
    }
    Ok(())
}

/// 单规则集校验（K10 规则逐条）。
fn validate_ruleset(rs: &RuleSet) -> Result<(), ConfigError> {
    if rs.name.is_empty() {
        return Err(ConfigError::Format);
    }
    // host 按类型校验（字段存在性 + 模式合法性）。
    let host_ok = match rs.host.host_type {
        HostType::Ip => rs.host.addr.as_deref().is_some_and(is_valid_ip_pattern),
        HostType::Host => rs
            .host
            .context
            .as_deref()
            .is_some_and(is_valid_glob_pattern),
    };
    if !host_ok {
        return Err(ConfigError::Format);
    }
    // targetrules：method + path 均为合法 glob。
    if rs
        .targetrules
        .iter()
        .any(|t| !is_valid_glob_pattern(&t.method) || !is_valid_glob_pattern(&t.path))
    {
        return Err(ConfigError::Format);
    }
    // binaryrules：path 为合法 glob。
    if rs
        .binaryrules
        .iter()
        .any(|b| !is_valid_glob_pattern(&b.path))
    {
        return Err(ConfigError::Format);
    }
    Ok(())
}

/// 通配模式合法性（K10：非空且星号数 ≤ 1——host context / targetrule
/// method·path / binaryrule path 统一规则；多星语义应拆分表达，
/// 配置面拒绝防歧义）。
fn is_valid_glob_pattern(pattern: &str) -> bool {
    !pattern.is_empty() && pattern.matches('*').count() <= 1
}

/// IP 模式合法性（K10，host.type=ip 的 addr）：精确 IP（IPv4/IPv6）
/// 或 CIDR（`a.b.c.d/n` / `x::y/n`，前缀 ≤ 族上限）。
fn is_valid_ip_pattern(pattern: &str) -> bool {
    let (addr_str, prefix_str) = match pattern.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (pattern, None),
    };
    let Ok(ip) = addr_str.parse::<std::net::IpAddr>() else {
        return false;
    };
    match prefix_str {
        None => true, // 精确 IP（/32 或 /128）。
        Some(p) => match p.parse::<u8>() {
            Ok(prefix) => match ip {
                std::net::IpAddr::V4(_) => prefix <= 32,
                std::net::IpAddr::V6(_) => prefix <= 128,
            },
            Err(_) => false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(binaryrules: u32) -> FilterConfig {
        let mk_ruleset = |binaryrules: u32| RuleSet {
            rule_id: None,
            name: "rs".to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some("a.com".to_string()),
                prio: 100,
            },
            targetrules: vec![TargetRule {
                method: "*".to_string(),
                path: "*".to_string(),
                action: RuleAction::Allow,
            }],
            binaryrules: (0..binaryrules)
                .map(|_| BinaryRule {
                    path: "*".to_string(),
                    action: RuleAction::Deny,
                })
                .collect(),
            port: None,
        };
        FilterConfig {
            default_policy: Policy::Deny,
            rule_list: vec![mk_ruleset(binaryrules)],
        }
    }

    // has_binary_condition 判定面（条件性触发的生产判定点——2026-09-16
    // 新语义：任一规则集声明 binaryrules）。
    #[test]
    fn has_binary_condition_rulesets() {
        assert!(!entry(0).has_binary_condition());
        assert!(entry(1).has_binary_condition());
        assert!(entry(3).has_binary_condition());
        // 空列表。
        assert!(!FilterConfig {
            default_policy: Policy::Deny,
            rule_list: vec![],
        }
        .has_binary_condition());
    }

    // controller→proxy 交付链 round-trip（2026-10 链路修复锚点）：config
    // crate FilterConfig 序列化 JSON（键名 `ruleset`——TOML 字段名经
    // management.rs json! 宏下发）→ proxy 模型反序列化 rule_list 完整
    // 保留。历史事故：proxy 侧仅认 `rule_list`，"ruleset" 键被静默忽略
    // → 空规则列表 → 所有请求走 default_policy。
    #[test]
    fn controller_json_deserializes_into_proxy_model() {
        let cfg_fc = agentsandbox_config::FilterConfig {
            default_policy: "deny".to_string(),
            audit_enabled: true,
            policy_change_strategy: "drain".to_string(),
            rule_list: vec![agentsandbox_config::RuleSetConfig {
                name: "allow-trusted".to_string(),
                host: agentsandbox_config::HostRuleConfig {
                    host_type: "host".to_string(),
                    addr: None,
                    context: Some("*.trusted.com".to_string()),
                    prio: 100,
                },
                targetrules: vec![agentsandbox_config::TargetRuleConfig {
                    method: "*".to_string(),
                    path: "/v1/*".to_string(),
                    action: "allow".to_string(),
                }],
                binaryrules: vec![],
                port: None,
            }],
        };
        // controller 侧序列化形态（send_filter_config_to_proxy）。
        let json = serde_json::to_value(&cfg_fc).unwrap();
        assert!(
            json.get("ruleset").is_some(),
            "config crate 序列化键应为 ruleset（锁定交付形态）"
        );
        // proxy 侧反序列化（proxy_proc refresh_policy 路径）。
        let proxy_fc: FilterConfig = serde_json::from_value(json).unwrap();
        assert_eq!(proxy_fc.default_policy, Policy::Deny);
        assert_eq!(proxy_fc.rule_list.len(), 1, "ruleset 不得被静默丢弃");
        assert_eq!(proxy_fc.rule_list[0].name, "allow-trusted");
        assert_eq!(
            proxy_fc.rule_list[0].host.context.as_deref(),
            Some("*.trusted.com")
        );
        assert_eq!(
            proxy_fc.rule_list[0].targetrules[0].action,
            RuleAction::Allow
        );
        // proxy 侧自身序列化仍用规范键 rule_list（registry 内容日志形态）。
        let proxy_json = serde_json::to_value(&proxy_fc).unwrap();
        assert!(proxy_json.get("rule_list").is_some());
        assert!(proxy_json.get("ruleset").is_none());
    }

    // has_ip_condition 判定面（新语义：任一规则集 host.type=ip → 触发
    // DNS 预解析）。
    #[test]
    fn has_ip_condition_host_type() {
        let mk = |host_type: HostType| FilterConfig {
            default_policy: Policy::Deny,
            rule_list: vec![RuleSet {
                rule_id: None,
                name: "rs".to_string(),
                host: HostRule {
                    host_type,
                    addr: Some("10.0.0.1".to_string()),
                    context: Some("a.com".to_string()),
                    prio: 100,
                },
                targetrules: vec![],
                binaryrules: vec![],
                port: None,
            }],
        };
        assert!(mk(HostType::Ip).has_ip_condition());
        assert!(!mk(HostType::Host).has_ip_condition());
        // 空列表。
        assert!(!FilterConfig {
            default_policy: Policy::Deny,
            rule_list: vec![],
        }
        .has_ip_condition());
    }

    // 规则结构 serde：JSON（UDS refresh_policy 通道）往返 + block 别名 +
    // port/rule_id 预留字段透传。
    #[test]
    fn ruleset_serde_roundtrip() {
        let fc = FilterConfig {
            default_policy: Policy::Deny,
            rule_list: vec![RuleSet {
                rule_id: Some("rule-md-001".to_string()),
                name: "block-metadata-service".to_string(),
                host: HostRule {
                    host_type: HostType::Ip,
                    addr: Some("169.254.169.254".to_string()),
                    context: None,
                    prio: 50,
                },
                targetrules: vec![TargetRule {
                    method: "*".to_string(),
                    path: "*".to_string(),
                    action: RuleAction::Deny,
                }],
                binaryrules: vec![BinaryRule {
                    path: "*".to_string(),
                    action: RuleAction::Deny,
                }],
                port: Some(8843),
            }],
        };
        let json = serde_json::to_string(&fc).unwrap();
        let back: FilterConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, fc);
        assert!(json.contains("\"type\":\"ip\""));
        assert!(json.contains("\"prio\":50"));
        assert!(json.contains("\"port\":8843"));
        assert!(json.contains("\"rule_id\":\"rule-md-001\""));

        // rule_id 未配置 → 序列化省略（线形状兼容）。
        let mut fc_no_id = fc.clone();
        fc_no_id.rule_list[0].rule_id = None;
        let json_no_id = serde_json::to_string(&fc_no_id).unwrap();
        assert!(!json_no_id.contains("rule_id"));
        let back_no_id: FilterConfig = serde_json::from_str(&json_no_id).unwrap();
        assert_eq!(back_no_id, fc_no_id);

        // block 别名（HC 侧 TOML 术语）→ Deny。
        let from_alias: RuleAction = serde_json::from_str("\"block\"").unwrap();
        assert_eq!(from_alias, RuleAction::Deny);
        // 标准值。
        assert_eq!(
            serde_json::to_string(&RuleAction::Alert).unwrap(),
            "\"alert\""
        );
    }

    // 2026-12 新值序列化：Policy::Ask（配置交付链形态）+ 老值往返兼容。
    #[test]
    fn policy_ask_variant_serde() {
        assert_eq!(serde_json::to_string(&Policy::Ask).unwrap(), "\"ask\"");
        assert_eq!(
            serde_json::from_str::<Policy>("\"ask\"").unwrap(),
            Policy::Ask
        );
        // 老值往返不受影响（兼容锚点）。
        assert_eq!(
            serde_json::from_str::<Policy>("\"alert\"").unwrap(),
            Policy::Alert
        );
    }

    // K10 IP 模式判定（host.type=ip 的 addr）：精确/CIDR 合法；非 IP、
    // 前缀越界/非数字非法。
    #[test]
    fn ip_pattern_validity() {
        assert!(is_valid_ip_pattern("1.2.3.4"));
        assert!(is_valid_ip_pattern("10.0.0.0/8"));
        assert!(is_valid_ip_pattern("2001:db8::/32"));
        assert!(is_valid_ip_pattern("::1/128"));
        assert!(!is_valid_ip_pattern("not-an-ip"));
        assert!(!is_valid_ip_pattern("10.0.0.0/33"));
        assert!(!is_valid_ip_pattern("2001:db8::/129"));
        assert!(!is_valid_ip_pattern("10.0.0.0/abc"));
        assert!(!is_valid_ip_pattern(""));
    }

    // K10 通配模式判定（非空 + 星号数 ≤ 1——host context / targetrule
    // method·path / binaryrule path 统一规则）。
    #[test]
    fn glob_pattern_validity() {
        assert!(is_valid_glob_pattern("/v1/chat"));
        assert!(is_valid_glob_pattern("/v1/*"));
        assert!(is_valid_glob_pattern("*.js"));
        assert!(is_valid_glob_pattern("/one/box/*/v1"));
        assert!(is_valid_glob_pattern("*"));
        assert!(is_valid_glob_pattern("api.*.example.com"));
        // 多星 / 空——非法。
        assert!(!is_valid_glob_pattern("*v1*"));
        assert!(!is_valid_glob_pattern("a*b*c"));
        assert!(!is_valid_glob_pattern("**"));
        assert!(!is_valid_glob_pattern(""));
    }

    /// 构造规则集（host 型 + 单 targetrule + 可选 binaryrules）。
    fn rs_host(name: &str, context: &str, method: &str, path: &str) -> RuleSet {
        RuleSet {
            rule_id: None,
            name: name.to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some(context.to_string()),
                prio: 100,
            },
            targetrules: vec![TargetRule {
                method: method.to_string(),
                path: path.to_string(),
                action: RuleAction::Allow,
            }],
            binaryrules: vec![],
            port: None,
        }
    }

    // K10 规则集校验：name 空 / host 字段缺失或非法 / 规则 glob 多星
    // → Format；合法结构通过；port 预留不校验。
    #[test]
    fn ruleset_validation_rules() {
        // 合法：host 型完整结构（含 port 预留字段）。
        let ok = RuleSet {
            port: Some(8843),
            ..rs_host("allow-trusted", "*.trusted.com", "*", "*")
        };
        assert!(validate_ruleset(&ok).is_ok());

        // name 空。
        let bad_name = rs_host("", "*.trusted.com", "*", "*");
        assert_eq!(validate_ruleset(&bad_name), Err(ConfigError::Format));

        // host 型缺 context。
        let mut missing_ctx = rs_host("rs", "*.trusted.com", "*", "*");
        missing_ctx.host.context = None;
        assert_eq!(validate_ruleset(&missing_ctx), Err(ConfigError::Format));

        // host context 多星。
        let bad_ctx = rs_host("rs", "*a**b.com", "*", "*");
        assert_eq!(validate_ruleset(&bad_ctx), Err(ConfigError::Format));

        // ip 型缺 addr。
        let mut ip_missing = rs_host("rs", "a.com", "*", "*");
        ip_missing.host.host_type = HostType::Ip;
        assert_eq!(validate_ruleset(&ip_missing), Err(ConfigError::Format));

        // ip 型 addr 非法 CIDR。
        let mut ip_bad = rs_host("rs", "a.com", "*", "*");
        ip_bad.host.host_type = HostType::Ip;
        ip_bad.host.addr = Some("10.0.0.0/33".to_string());
        assert_eq!(validate_ruleset(&ip_bad), Err(ConfigError::Format));

        // targetrule method 多星。
        let bad_method = rs_host("rs", "a.com", "G*T*", "*");
        assert_eq!(validate_ruleset(&bad_method), Err(ConfigError::Format));

        // targetrule path 空。
        let bad_path = rs_host("rs", "a.com", "*", "");
        assert_eq!(validate_ruleset(&bad_path), Err(ConfigError::Format));

        // binaryrule path 多星。
        let mut bad_bin = rs_host("rs", "a.com", "*", "*");
        bad_bin.binaryrules = vec![BinaryRule {
            path: "/a/*/b/*".to_string(),
            action: RuleAction::Deny,
        }];
        assert_eq!(validate_ruleset(&bad_bin), Err(ConfigError::Format));
    }
}
