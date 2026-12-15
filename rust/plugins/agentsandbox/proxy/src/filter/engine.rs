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

//! 规则求值引擎（2026-09-16 结构重设计：ruleset 链式求值）。
//!
//! 纯函数决策，无状态、无 I/O、不缓存。**前置条件**：`rule_list` 已按
//! `host.prio` **降序**、各规则集内 targetrules/binaryrules 已按 action
//! rank（deny>alert>allow）排序——由 [`crate::registry::Registry::
//! set_container_config`] 存储时归一化（单一保证点）。
//!
//! 求值算法（链式——首个**规则**命中即决策）：
//! ```text
//! for rs in rule_list（prio 降序）:
//!     host 不匹配 → continue 下一规则集
//!     for br in rs.binaryrules:            // deny/alert 即决策；allow 透传
//!         deny  → (Deny,  blacklist_match)
//!         alert → (Allow, blacklist_match, alert=true)
//!     for tr in rs.targetrules:            // 首中即决策
//!         deny  → (Deny,  blacklist_match)
//!         alert → (Allow, blacklist_match, alert=true)
//!         allow → (Allow, whitelist_match)
//!     （规则集内无命中 → 继续下一规则集）
//! 全部未命中 → default_policy（Alert → 放行 + alert=true）
//! ```
//!
//! host 匹配：`type=ip` → addr（精确/CIDR）对 DNS 预解析 target_ips
//! **任一命中**（deny 保守）；`type=host` → context 单星 glob 对请求域名
//!（大小写不敏感）。`port` 为**预留字段**（不参与匹配）。
//!
//! binary 匹配：path 单星 glob 对 resolver 的 binary_path；`None`（未
//! 解析）不命中——含 binaryrules 的配置由服务层前置收敛
//! binary_not_found（`has_binary_condition`），不以 None 进入求值。

use crate::filter::matcher::{
    star_glob_match, DimensionMatcher, DomainMatcher, IpMatcher, MethodMatcher, RequestMeta,
    UriMatcher,
};
use crate::model::{
    Action, Decision, FilterConfig, HostType, Policy, Reason, RuleAction, RuleSet,
};

/// 静态匹配器组（无状态 unit struct，进程内共享）。
static DOMAIN: DomainMatcher = DomainMatcher;
static METHOD: MethodMatcher = MethodMatcher;
static URI: UriMatcher = UriMatcher;
static TARGET_IP: IpMatcher = IpMatcher;

/// 规则求值（K3，2026-09-16 起 [`Decision`] 返回）。
///
/// `group_id` 不参与匹配（契约锚点）；`url_path` 可含 query（uri 匹配器
/// 内部剥离）；`url_path_norm` 为 `url_path` 的百分号全解码形式
///（[`crate::filter::normalize`]，2026-11 百分号编码防绕过——uri 维度
/// 两形式匹配；无编码请求两形式相同）；`target_ips` 为 DNS 预解析结果
///（仅 host.type=ip 规则集消费）；`target_port` 当前不参与匹配
///（port 预留）。
#[allow(clippy::too_many_arguments)] // K3 契约平铺签名（维度演进追加）。
pub fn evaluate(
    group_id: &str,
    domain: &str,
    method: &str,
    url_path: &str,
    url_path_norm: &str,
    binary_path: Option<&str>,
    target_ips: &[std::net::IpAddr],
    target_port: u16,
    fc: &FilterConfig,
) -> Decision {
    // group_id 不参与匹配（契约锚点；防未使用告警的显式标记）。
    let _ = group_id;
    let _ = target_port; // port 预留——不参与匹配。
    let req = RequestMeta {
        domain,
        method,
        url_path,
        url_path_norm,
        binary_path,
        target_ips,
        target_port,
    };

    for rs in &fc.rule_list {
        if !ruleset_matches(&req, rs) {
            crate::log_debug!("filter", "ruleset skipped: name={} prio={}", rs.name, rs.host.prio);
            continue;
        }
        // 命中规则集的语义标识（决策与审计/告警条目携带；未配置为 None）。
        let rule_id = rs.rule_id.clone();
        let rule_id_dbg = rs.rule_id.as_deref().unwrap_or("-");
        // binaryrules：deny/alert 命中即决策；allow 透传（无决策——排序
        // 保证 allow 段最后，透传后落入 targetrules）。
        for br in &rs.binaryrules {
            if !binary_rule_matches(br, req.binary_path) {
                continue;
            }
            match br.action {
                RuleAction::Deny => {
                    crate::log_debug!(
                        "filter",
                        "rule matched: ruleset={} rule_id={} prio={} kind=binary action=deny",
                        rs.name,
                        rule_id_dbg,
                        rs.host.prio
                    );
                    return Decision {
                        action: Action::Deny,
                        reason: Reason::BlacklistMatch,
                        alert: false,
                        rule_id,
                    };
                }
                RuleAction::Alert => {
                    crate::log_debug!(
                        "filter",
                        "rule matched: ruleset={} rule_id={} prio={} kind=binary action=alert",
                        rs.name,
                        rule_id_dbg,
                        rs.host.prio
                    );
                    return Decision {
                        action: Action::Allow,
                        reason: Reason::BlacklistMatch,
                        alert: true,
                        rule_id,
                    };
                }
                RuleAction::Allow => {} // 透传。
            }
        }
        // targetrules：首个命中即决策。
        for tr in &rs.targetrules {
            if !METHOD.matches(&req, Some(&tr.method)) || !URI.matches(&req, Some(&tr.path)) {
                continue;
            }
            match tr.action {
                RuleAction::Deny => {
                    crate::log_debug!(
                        "filter",
                        "rule matched: ruleset={} rule_id={} prio={} kind=target action=deny",
                        rs.name,
                        rule_id_dbg,
                        rs.host.prio
                    );
                    return Decision {
                        action: Action::Deny,
                        reason: Reason::BlacklistMatch,
                        alert: false,
                        rule_id,
                    };
                }
                RuleAction::Alert => {
                    crate::log_debug!(
                        "filter",
                        "rule matched: ruleset={} rule_id={} prio={} kind=target action=alert",
                        rs.name,
                        rule_id_dbg,
                        rs.host.prio
                    );
                    return Decision {
                        action: Action::Allow,
                        reason: Reason::BlacklistMatch,
                        alert: true,
                        rule_id,
                    };
                }
                RuleAction::Allow => {
                    crate::log_debug!(
                        "filter",
                        "rule matched: ruleset={} rule_id={} prio={} kind=target action=allow",
                        rs.name,
                        rule_id_dbg,
                        rs.host.prio
                    );
                    return Decision {
                        action: Action::Allow,
                        reason: Reason::WhitelistMatch,
                        alert: false,
                        rule_id,
                    };
                }
            }
        }
        // 本规则集无命中 → 链式继续下一规则集（首个规则命中才决策）。
        crate::log_debug!("filter", "ruleset no rule hit: name={} prio={}", rs.name, rs.host.prio);
    }

    // 默认策略（全部规则集未命中——无规则集上下文，rule_id 为 None）。
    crate::log_debug!("filter", "no ruleset hit; default policy applies");
    match fc.default_policy {
        Policy::Allow => Decision {
            action: Action::Allow,
            reason: Reason::DefaultPolicy,
            alert: false,
            rule_id: None,
        },
        Policy::Deny => Decision {
            action: Action::Deny,
            reason: Reason::DefaultPolicy,
            alert: false,
            rule_id: None,
        },
        Policy::Alert => Decision {
            action: Action::Allow,
            reason: Reason::DefaultPolicy,
            alert: true,
            rule_id: None,
        },
        // ask（2026-12）：不立即决策——服务层调用 ask handler 异步决议
        //（见 server 的 resolve_ask）；审计 reason 由决议结果收敛。
        Policy::Ask => Decision {
            action: Action::Ask,
            reason: Reason::DefaultPolicy,
            alert: false,
            rule_id: None,
        },
    }
}

/// host 维度求值（2026-12，`decrypt_enabled=false` 专用——TLS 内容
/// 不可见时的降级求值形态）。
///
/// 语义（用户决策 2026-12-12）：规则集按 host 匹配（type=host glob /
/// type=ip CIDR——与全维求值同匹配器）后，**取该规则集归一化后的首条
/// 规则动作**（binaryrules 先于 targetrules；排序保证 deny>alert>allow
/// ——即该规则集内最优先动作）；method/path/binary 维度**不参与匹配**。
/// host 命中但规则集无任何规则的 → 链式继续下一规则集；全部未命中走
/// `default_policy`（含 Ask——服务层交 ask handler 决议）。
pub fn evaluate_host_only(domain: &str, target_ips: &[std::net::IpAddr], fc: &FilterConfig) -> Decision {
    for rs in &fc.rule_list {
        // host 匹配（method/path/binary 维度不参与——占位入参）。
        let req = RequestMeta {
            domain,
            method: "",
            url_path: "",
            url_path_norm: "",
            binary_path: None,
            target_ips,
            target_port: 0, // port 预留不参与。
        };
        if !ruleset_matches(&req, rs) {
            crate::log_debug!(
                "filter",
                "host-only: ruleset skipped: name={} prio={}",
                rs.name,
                rs.host.prio
            );
            continue;
        }
        // 首条规则（归一化序：binaryrules 先于 targetrules，deny>alert>allow）。
        let first_action = rs
            .binaryrules
            .first()
            .map(|b| b.action)
            .or_else(|| rs.targetrules.first().map(|t| t.action));
        let Some(action) = first_action else {
            // host 命中但无规则 → 链式继续（与全维求值同语义）。
            crate::log_debug!(
                "filter",
                "host-only: ruleset no rule: name={} prio={}",
                rs.name,
                rs.host.prio
            );
            continue;
        };
        let rule_id = rs.rule_id.clone();
        crate::log_debug!(
            "filter",
            "host-only: ruleset hit: name={} prio={} action={:?}",
            rs.name,
            rs.host.prio,
            action
        );
        return match action {
            RuleAction::Deny => Decision {
                action: Action::Deny,
                reason: Reason::BlacklistMatch,
                alert: false,
                rule_id,
            },
            RuleAction::Alert => Decision {
                action: Action::Allow,
                reason: Reason::BlacklistMatch,
                alert: true,
                rule_id,
            },
            RuleAction::Allow => Decision {
                action: Action::Allow,
                reason: Reason::WhitelistMatch,
                alert: false,
                rule_id,
            },
        };
    }

    // 默认策略（无规则集命中）。
    crate::log_debug!("filter", "host-only: no ruleset hit; default policy applies");
    match fc.default_policy {
        Policy::Allow => Decision {
            action: Action::Allow,
            reason: Reason::DefaultPolicy,
            alert: false,
            rule_id: None,
        },
        Policy::Deny => Decision {
            action: Action::Deny,
            reason: Reason::DefaultPolicy,
            alert: false,
            rule_id: None,
        },
        Policy::Alert => Decision {
            action: Action::Allow,
            reason: Reason::DefaultPolicy,
            alert: true,
            rule_id: None,
        },
        Policy::Ask => Decision {
            action: Action::Ask,
            reason: Reason::DefaultPolicy,
            alert: false,
            rule_id: None,
        },
    }
}

/// 规则集命中判定（host 条件——port 预留不参与）。
fn ruleset_matches(req: &RequestMeta<'_>, rs: &RuleSet) -> bool {
    match rs.host.host_type {
        HostType::Ip => rs
            .host
            .addr
            .as_deref()
            .map(|addr| TARGET_IP.matches(req, Some(addr)))
            .unwrap_or(false),
        HostType::Host => rs
            .host
            .context
            .as_deref()
            .map(|ctx| DOMAIN.matches(req, Some(ctx)))
            .unwrap_or(false),
    }
}

/// binary 规则命中判定（path 单星 glob；未解析 None 不命中——服务层
/// 前置 binary_not_found 收敛）。
fn binary_rule_matches(br: &crate::model::BinaryRule, binary_path: Option<&str>) -> bool {
    binary_path.is_some_and(|bp| star_glob_match(&br.path, bp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{BinaryRule, HostRule, RuleSet, TargetRule};

    fn mk_host_ruleset(context: &str, prio: u32, targets: Vec<TargetRule>) -> RuleSet {
        RuleSet {
            rule_id: None,
            name: format!("rs-{context}"),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some(context.to_string()),
                prio,
            },
            targetrules: targets,
            binaryrules: vec![],
            port: None,
        }
    }

    fn mk_ip_ruleset(addr: &str, prio: u32, targets: Vec<TargetRule>) -> RuleSet {
        RuleSet {
            rule_id: None,
            name: format!("rs-{addr}"),
            host: HostRule {
                host_type: HostType::Ip,
                addr: Some(addr.to_string()),
                context: None,
                prio,
            },
            targetrules: targets,
            binaryrules: vec![],
            port: None,
        }
    }

    fn t(method: &str, path: &str, action: RuleAction) -> TargetRule {
        TargetRule {
            method: method.to_string(),
            path: path.to_string(),
            action,
        }
    }

    fn fc(default: Policy, rule_list: Vec<RuleSet>) -> FilterConfig {
        FilterConfig {
            default_policy: default,
            rule_list,
        }
    }

    fn eval(domain: &str, method: &str, path: &str, fc: &FilterConfig) -> Decision {
        evaluate("g", domain, method, path, path, None, &[], 443, fc)
    }

    // TC1：prio 降序链式——高优先级规则集先决策；未命中回退低优先级。
    #[test]
    fn tc1_prio_order_chain() {
        let _serial = crate::logging::testing::serial_guard();
        let conf = fc(
            Policy::Deny,
            vec![
                mk_host_ruleset(
                    "dual.com",
                    300,
                    vec![t("*", "/admin/*", RuleAction::Deny)],
                ),
                mk_host_ruleset("dual.com", 100, vec![t("*", "*", RuleAction::Allow)]),
            ],
        );
        // 高 prio 规则集命中 deny。
        assert_eq!(
            eval("dual.com", "GET", "/admin/x", &conf),
            Decision {
                rule_id: None,
                action: Action::Deny,
                reason: Reason::BlacklistMatch,
                alert: false
            }
        );
        // 高 prio 规则集无命中 → 链式回退低 prio allow。
        assert_eq!(
            eval("dual.com", "GET", "/v1/x", &conf),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::WhitelistMatch,
                alert: false
            }
        );
    }

    // TC2：host 匹配——type=host glob 命中/不命中。
    #[test]
    fn tc2_host_glob_matching() {
        let _serial = crate::logging::testing::serial_guard();
        let conf = fc(
            Policy::Deny,
            vec![mk_host_ruleset("*.example.com", 100, vec![t("*", "*", RuleAction::Allow)])],
        );
        assert_eq!(
            eval("a.example.com", "GET", "/", &conf).action,
            Action::Allow
        );
        // 裸域不命中（glob 字面 `.` 分隔）。
        assert_eq!(eval("example.com", "GET", "/", &conf).reason, Reason::DefaultPolicy);
        // 无关域名。
        assert_eq!(eval("other.org", "GET", "/", &conf).action, Action::Deny);
    }

    // TC3：host 匹配——type=ip（DNS 预解析 IP 任一命中；CIDR 网段）。
    #[test]
    fn tc3_host_ip_matching() {
        let _serial = crate::logging::testing::serial_guard();
        let conf = fc(
            Policy::Deny,
            vec![mk_ip_ruleset("10.0.0.0/8", 100, vec![t("*", "*", RuleAction::Deny)])],
        );
        let hit = ["10.1.2.3".parse().unwrap()];
        let miss = ["192.168.1.1".parse().unwrap()];
        assert_eq!(
            evaluate("g", "cdn.com", "GET", "/", "/", None, &hit, 443, &conf).reason,
            Reason::BlacklistMatch
        );
        assert_eq!(
            evaluate("g", "cdn.com", "GET", "/", "/", None, &miss, 443, &conf).reason,
            Reason::DefaultPolicy
        );
        // 空 IP 集（未解析）：ip 规则集不命中。
        assert_eq!(
            evaluate("g", "cdn.com", "GET", "/", "/", None, &[], 443, &conf).reason,
            Reason::DefaultPolicy
        );
    }

    // TC4：targetrules 维度——method + path AND 匹配。
    #[test]
    fn tc4_targetrule_method_path() {
        let _serial = crate::logging::testing::serial_guard();
        let conf = fc(
            Policy::Deny,
            vec![mk_host_ruleset(
                "a.com",
                100,
                vec![t("GET", "/v1/*", RuleAction::Allow)],
            )],
        );
        assert_eq!(eval("a.com", "GET", "/v1/x", &conf).action, Action::Allow);
        assert_eq!(eval("a.com", "GET", "/", &conf).reason, Reason::DefaultPolicy);
        assert_eq!(
            eval("a.com", "POST", "/v1/x", &conf).reason,
            Reason::DefaultPolicy
        );
        // query 剥离。
        assert_eq!(
            eval("a.com", "GET", "/v1/x?q=1", &conf).action,
            Action::Allow
        );
    }

    // TC5：action 三态——deny/alert/allow 的 Decision 形态。
    #[test]
    fn tc5_action_three_states() {
        let _serial = crate::logging::testing::serial_guard();
        let mk = |action: RuleAction| {
            fc(
                Policy::Deny,
                vec![mk_host_ruleset("a.com", 100, vec![t("*", "*", action)])],
            )
        };
        assert_eq!(
            eval("a.com", "GET", "/", &mk(RuleAction::Deny)),
            Decision {
                rule_id: None,
                action: Action::Deny,
                reason: Reason::BlacklistMatch,
                alert: false
            }
        );
        assert_eq!(
            eval("a.com", "GET", "/", &mk(RuleAction::Alert)),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::BlacklistMatch,
                alert: true
            }
        );
        assert_eq!(
            eval("a.com", "GET", "/", &mk(RuleAction::Allow)),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::WhitelistMatch,
                alert: false
            }
        );
    }

    // TC6：action 排序优先级——同规则集内 deny 条目先于 alert 先于 allow
    //（registry 归一化后形态；deny 命中优先）。
    #[test]
    fn tc6_action_precedence_within_ruleset() {
        let _serial = crate::logging::testing::serial_guard();
        // 手工构造已排序形态（deny → alert → allow——存储归一化结果）。
        let conf = fc(
            Policy::Deny,
            vec![mk_host_ruleset(
                "a.com",
                100,
                vec![
                    t("GET", "/x", RuleAction::Deny),
                    t("*", "/x", RuleAction::Alert),
                    t("*", "*", RuleAction::Allow),
                ],
            )],
        );
        // deny 段命中优先于 alert 段。
        assert_eq!(
            eval("a.com", "GET", "/x", &conf),
            Decision {
                rule_id: None,
                action: Action::Deny,
                reason: Reason::BlacklistMatch,
                alert: false
            }
        );
        // deny 段 method 不符 → alert 段命中（放行 + 告警）。
        assert_eq!(
            eval("a.com", "POST", "/x", &conf),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::BlacklistMatch,
                alert: true
            }
        );
        // 前段均不命中 → allow 段。
        assert_eq!(
            eval("a.com", "GET", "/y", &conf),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::WhitelistMatch,
                alert: false
            }
        );
    }

    // TC7：binaryrules——deny/alert 即决策；allow 透传至 targetrules；
    // glob 匹配 binary_path。
    #[test]
    fn tc7_binaryrules() {
        let _serial = crate::logging::testing::serial_guard();
        let mut rs = mk_host_ruleset("a.com", 100, vec![t("*", "*", RuleAction::Allow)]);
        rs.binaryrules = vec![
            BinaryRule {
                path: "/usr/bin/wget".to_string(),
                action: RuleAction::Deny,
            },
            BinaryRule {
                path: "/usr/bin/curl".to_string(),
                action: RuleAction::Alert,
            },
            BinaryRule {
                path: "*".to_string(),
                action: RuleAction::Allow,
            },
        ];
        let conf = fc(Policy::Deny, vec![rs]);
        // binary deny 命中（优先于 target allow）。
        assert_eq!(
            evaluate("g", "a.com", "GET", "/", "/", Some("/usr/bin/wget"), &[], 443, &conf),
            Decision {
                rule_id: None,
                action: Action::Deny,
                reason: Reason::BlacklistMatch,
                alert: false
            }
        );
        // binary alert 命中（放行 + 告警）。
        assert_eq!(
            evaluate("g", "a.com", "GET", "/", "/", Some("/usr/bin/curl"), &[], 443, &conf),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::BlacklistMatch,
                alert: true
            }
        );
        // binary allow（透传）→ target allow 决策。
        assert_eq!(
            evaluate("g", "a.com", "GET", "/", "/", Some("/usr/bin/python3"), &[], 443, &conf),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::WhitelistMatch,
                alert: false
            }
        );
        // binary 未解析（None）：不命中任何 binaryrule → target allow。
        assert_eq!(
            eval("a.com", "GET", "/", &conf).action,
            Action::Allow
        );
    }

    // TC8：默认策略三态（无规则集命中）。
    #[test]
    fn tc8_default_policy_states() {
        let _serial = crate::logging::testing::serial_guard();
        let empty = |p: Policy| fc(p, vec![]);
        assert_eq!(
            eval("x.com", "GET", "/", &empty(Policy::Deny)),
            Decision {
                rule_id: None,
                action: Action::Deny,
                reason: Reason::DefaultPolicy,
                alert: false
            }
        );
        assert_eq!(
            eval("x.com", "GET", "/", &empty(Policy::Allow)),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::DefaultPolicy,
                alert: false
            }
        );
        assert_eq!(
            eval("x.com", "GET", "/", &empty(Policy::Alert)),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::DefaultPolicy,
                alert: true
            }
        );
    }

    // TC9：port 预留——规则集带 port 字段不影响匹配（任意端口均命中）。
    #[test]
    fn tc9_port_reserved_ignored() {
        let _serial = crate::logging::testing::serial_guard();
        let mut rs = mk_host_ruleset("a.com", 100, vec![t("*", "*", RuleAction::Allow)]);
        rs.port = Some(8843);
        let conf = fc(Policy::Deny, vec![rs]);
        for port in [443u16, 80, 8843] {
            assert_eq!(
                evaluate("g", "a.com", "GET", "/", "/", None, &[], port, &conf).action,
                Action::Allow,
                "port={port} 应命中（预留不参与匹配）"
            );
        }
    }

    // TC10：rule_id 传播——规则命中决策携带命中规则集的 rule_id；
    // 默认策略决策为 None（无规则集上下文）。
    #[test]
    fn tc10_rule_id_propagation() {
        let _serial = crate::logging::testing::serial_guard();
        let mut hit = mk_host_ruleset("a.com", 100, vec![t("GET", "/v1/*", RuleAction::Allow)]);
        hit.rule_id = Some("rule-a-001".to_string());
        let other = mk_host_ruleset("b.com", 90, vec![t("*", "*", RuleAction::Deny)]);
        let conf = fc(Policy::Deny, vec![hit, other.clone()]);

        // 规则命中（target allow）→ 携带命中规则集的 rule_id。
        let d = eval("a.com", "GET", "/v1/x", &conf);
        assert_eq!(d.action, Action::Allow);
        assert_eq!(d.rule_id.as_deref(), Some("rule-a-001"));

        // 主机不匹配的规则集不参与 → 默认策略 → rule_id 为 None。
        let d = eval("c.org", "GET", "/v1/x", &conf);
        assert_eq!(d.action, Action::Deny);
        assert_eq!(d.reason, Reason::DefaultPolicy);
        assert_eq!(d.rule_id, None);

        // 未配置 rule_id 的规则集命中 → 决策携带 None。
        let conf2 = fc(Policy::Deny, vec![other]);
        let d = eval("b.com", "GET", "/x", &conf2);
        assert_eq!(d.action, Action::Deny);
        assert_eq!(d.reason, Reason::BlacklistMatch);
        assert_eq!(d.rule_id, None);
    }

    // TC12（2026-12 ask）：default_policy=ask 且全部规则未命中 →
    // 决策中间态 Action::Ask（服务层交 ask handler 决议）；规则命中
    // 时 ask 不触发（正常规则决策）。
    #[test]
    fn tc12_default_policy_ask() {
        let _serial = crate::logging::testing::serial_guard();
        // 无规则 + default ask → Ask 决策。
        let conf = fc(Policy::Ask, vec![]);
        assert_eq!(
            eval("x.com", "GET", "/", &conf),
            Decision {
                rule_id: None,
                action: Action::Ask,
                reason: Reason::DefaultPolicy,
                alert: false
            }
        );
        // 有规则但未命中（host 不符）→ default ask。
        let conf = fc(
            Policy::Ask,
            vec![mk_host_ruleset("a.com", 100, vec![t("*", "*", RuleAction::Allow)])],
        );
        assert_eq!(eval("b.com", "GET", "/", &conf).action, Action::Ask);
        // 规则命中 → 正常决策（ask 不触发）。
        let conf = fc(
            Policy::Ask,
            vec![mk_host_ruleset("a.com", 100, vec![t("*", "*", RuleAction::Deny)])],
        );
        assert_eq!(eval("a.com", "GET", "/", &conf).action, Action::Deny);
    }

    // TC13（2026-12 host-only 求值）：规则集 host 命中取归一化后首条
    // 规则动作（deny>alert>allow；binaryrules 先于 targetrules）；无规则
    // 规则集链式继续；全部未命中走 default_policy（含 ask）。
    #[test]
    fn tc13_host_only_first_action() {
        let _serial = crate::logging::testing::serial_guard();
        // host 命中 + 多动作规则集 → 首条（deny）决策，忽略 method/path。
        let mut rs = mk_host_ruleset(
            "a.com",
            100,
            vec![
                t("GET", "/v1/*", RuleAction::Allow),
                t("*", "*", RuleAction::Alert),
                t("POST", "/x", RuleAction::Deny),
            ],
        );
        // registry 归一化等价形态（deny → alert → allow）。
        rs.targetrules.sort_by_key(|t| match t.action {
            RuleAction::Deny => 0,
            RuleAction::Alert => 1,
            RuleAction::Allow => 2,
        });
        let conf = fc(Policy::Deny, vec![rs]);
        // 任意 method/path（规则维度不参与——含规则实际不匹配的形态）
        // 均取首条动作 deny。
        for (m, p) in [("GET", "/"), ("POST", "/y"), ("PUT", "/any")] {
            assert_eq!(
                evaluate_host_only("a.com", &[], &conf),
                Decision {
                    rule_id: None,
                    action: Action::Deny,
                    reason: Reason::BlacklistMatch,
                    alert: false
                },
                "method={m} path={p}"
            );
        }

        // binaryrules 先于 targetrules：binary deny 优先于 target allow。
        let mut rs2 = mk_host_ruleset("a.com", 100, vec![t("*", "*", RuleAction::Allow)]);
        rs2.binaryrules = vec![BinaryRule {
            path: "/usr/bin/curl".to_string(),
            action: RuleAction::Deny,
        }];
        let conf2 = fc(Policy::Deny, vec![rs2]);
        assert_eq!(
            evaluate_host_only("a.com", &[], &conf2).action,
            Action::Deny
        );

        // alert 首条 → 放行 + 告警标记。
        let conf3 = fc(
            Policy::Deny,
            vec![mk_host_ruleset("a.com", 100, vec![t("*", "*", RuleAction::Alert)])],
        );
        let d = evaluate_host_only("a.com", &[], &conf3);
        assert_eq!(d.action, Action::Allow);
        assert!(d.alert);

        // allow 首条 → 白名单语义。
        let conf4 = fc(
            Policy::Deny,
            vec![mk_host_ruleset("a.com", 100, vec![t("GET", "/v1/*", RuleAction::Allow)])],
        );
        let d = evaluate_host_only("a.com", &[], &conf4);
        assert_eq!(d.action, Action::Allow);
        assert_eq!(d.reason, Reason::WhitelistMatch);

        // 无规则规则集（host 命中但 rules 空）→ 链式继续至 default。
        let empty_rs = RuleSet {
            rule_id: None,
            name: "empty".to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some("a.com".to_string()),
                prio: 100,
            },
            targetrules: vec![],
            binaryrules: vec![],
            port: None,
        };
        let conf5 = fc(Policy::Deny, vec![empty_rs]);
        assert_eq!(
            evaluate_host_only("a.com", &[], &conf5),
            Decision {
                rule_id: None,
                action: Action::Deny,
                reason: Reason::DefaultPolicy,
                alert: false
            }
        );

        // 全部未命中 + default ask → Ask 决策（HTTPS 盲隧道路径触发
        // ask handler 的求值来源）。
        let conf6 = fc(Policy::Ask, vec![]);
        assert_eq!(
            evaluate_host_only("x.com", &[], &conf6).action,
            Action::Ask
        );

        // host.type=ip 维度（DNS 预解析 IP 任一命中——host 匹配含 ip 型）。
        let conf7 = fc(
            Policy::Deny,
            vec![mk_ip_ruleset("10.0.0.0/8", 100, vec![t("*", "*", RuleAction::Deny)])],
        );
        let hit = ["10.1.2.3".parse().unwrap()];
        assert_eq!(
            evaluate_host_only("cdn.com", &hit, &conf7).action,
            Action::Deny
        );
        let miss = ["192.168.1.1".parse().unwrap()];
        // 未命中 → default（conf7 default=Deny）。
        let d = evaluate_host_only("cdn.com", &miss, &conf7);
        assert_eq!(d.action, Action::Deny);
        assert_eq!(d.reason, Reason::DefaultPolicy);

        // rule_id 传播（host 命中决策携带规则集标识）。
        let mut hit_rs = mk_host_ruleset("a.com", 100, vec![t("*", "*", RuleAction::Deny)]);
        hit_rs.rule_id = Some("rule-h-001".to_string());
        let conf8 = fc(Policy::Deny, vec![hit_rs]);
        let d = evaluate_host_only("a.com", &[], &conf8);
        assert_eq!(d.rule_id.as_deref(), Some("rule-h-001"));

        // prio 序：高 prio 规则集先决策（host-only 同链式序——入参为
        // registry 归一化后的降序形态）。
        let conf9 = fc(
            Policy::Deny,
            vec![
                mk_host_ruleset("dual.com", 300, vec![t("*", "*", RuleAction::Deny)]),
                mk_host_ruleset("dual.com", 100, vec![t("*", "*", RuleAction::Allow)]),
            ],
        );
        assert_eq!(
            evaluate_host_only("dual.com", &[], &conf9).action,
            Action::Deny
        );
    }

    // TC11（2026-11 百分号编码防绕过）：两形式求值——deny 规则经解码
    // 形式命中；双重编码（解一层字面）不命中（与源站单层解码一致）。
    #[test]
    fn tc11_percent_encoded_bypass_blocked() {
        let _serial = crate::logging::testing::serial_guard();
        // 镜像手工用例：block `*openeuler/trustruntime`，其余 allow。
        let conf = fc(
            Policy::Allow,
            vec![mk_host_ruleset(
                "atomgit.com",
                200,
                vec![
                    t("POST", "*openeuler/trustruntime", RuleAction::Deny),
                    t("*", "*", RuleAction::Allow),
                ],
            )],
        );
        // C1 基线：明文路径命中 deny。
        let d = evaluate(
            "g",
            "atomgit.com",
            "POST",
            "/openeuler/trustruntime",
            "/openeuler/trustruntime",
            None,
            &[],
            443,
            &conf,
        );
        assert_eq!(d.action, Action::Deny);
        assert_eq!(d.reason, Reason::BlacklistMatch);
        // C2 字母编码（%6F='o'）：解码形式命中 deny——绕过封堵锚点。
        let d = evaluate(
            "g",
            "atomgit.com",
            "POST",
            "/%6Fpeneuler/trustruntime",
            "/openeuler/trustruntime",
            None,
            &[],
            443,
            &conf,
        );
        assert_eq!(d.action, Action::Deny);
        assert_eq!(d.reason, Reason::BlacklistMatch);
        // C3 斜杠编码（%2F='/'）：解码形式命中 deny。
        let d = evaluate(
            "g",
            "atomgit.com",
            "POST",
            "/openeuler%2Ftrustruntime",
            "/openeuler/trustruntime",
            None,
            &[],
            443,
            &conf,
        );
        assert_eq!(d.action, Action::Deny);
        // C4 混合编码（%65='e'）。
        let d = evaluate(
            "g",
            "atomgit.com",
            "POST",
            "/open%65uler/trustruntime",
            "/openeuler/trustruntime",
            None,
            &[],
            443,
            &conf,
        );
        assert_eq!(d.action, Action::Deny);
        // C6 双重编码（解一层得字面 %6F——源站亦单层解码，路由到字面
        // 路径而非被禁资源）：两形式均不命中 → allow 规则放行。
        let d = evaluate(
            "g",
            "atomgit.com",
            "POST",
            "/%256Fpeneuler/trustruntime",
            "/%6Fpeneuler/trustruntime",
            None,
            &[],
            443,
            &conf,
        );
        assert_eq!(d.action, Action::Allow);
        assert_eq!(d.reason, Reason::WhitelistMatch);
        // C7 query 后缀：raw 截 query 后命中 deny（负对照）。
        let d = evaluate(
            "g",
            "atomgit.com",
            "POST",
            "/openeuler/trustruntime?x=1",
            "/openeuler/trustruntime",
            None,
            &[],
            443,
            &conf,
        );
        assert_eq!(d.action, Action::Deny);
    }
}
