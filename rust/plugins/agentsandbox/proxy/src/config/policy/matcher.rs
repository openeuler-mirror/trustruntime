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

//! 四维匹配器与规则求值引擎（过滤引擎 T1，说明书 4.2.2 / D1/D2）。
//!
//! # 维度语义权威（4.2.2 匹配规则表 + 2026-09-05 三维统一通配决策 +
//! 2026-09-09 目标 IP/端口维度）
//!
//! - **单星 glob 通配（domain/method/uri 三维统一）**：至多一个 `*`、
//!   任意位置；`*` 匹配**任意字符序列**（含 `/`、含空串——`/one/box/*/v1`
//!   命中 `/one/box/a/b/v1`）；裸 `*` 全匹配；无星精确。`?`/`[`/`]`/
//!   `{`/`}`/`\` 一律字面（URL/DNS 合法字符——经 globset 转义保字面，
//!   见 [`crate::utils::glob`]）。多星形态由 K10 校验器在注入口判非法
//!   （fail-closed）；
//! - domain：通配与精确均 ASCII 大小写不敏感（DNS 名称等价类，
//!   RFC 4343：SNI 为 Agent 可构造输入，大小写变体解析到同一主机，
//!   字节比较将旁路黑名单）；`*.example.com` 不匹配裸域名
//!   `example.com`（glob 天然边界——模式含字面 `.` 分隔）；纯 glob
//!   语义（2026-09-05 决策：空标签防御不保留——`..example.com` 等
//!   畸形主机可命中通配）；
//! - method：精确与通配均大小写敏感（HTTP 方法按 RFC 9110）；
//! - uri：**匹配对象为路径部分，不含 query string**（自首个 `?` 截断）；
//! - binary：精确全等；`*`/未声明全匹配；**场景一（无 binary_path 入参）
//!   该维度条件视为匹配通过（D2：忽略=条件永真，非跳过条目）**；
//! - **target_ip（2026-09-09）**：CIDR 网段或精确 IP（IPv4/IPv6）；
//!   求值输入 = 请求域名经 DNS 预解析的全部 IP——**任一命中即命中**
//!   （deny 保守：CDN 多 IP 任一在黑名单则拒）；未声明全匹配；
//! - **target_port（2026-09-09）**：精确或范围（含两端）；求值输入：
//!   明文 = Host 头端口（无则 80）、TLS = 443；未声明全匹配。
//!
//! 条件 `None`（维度未声明，等同 "*"）全匹配；条目命中 = 全部已声明维度
//! 匹配通过（AND 短路由求值遍历按固定维度序
//! domain→method→uri→binary→target_ip→target_port 执行，D3）。新维度
//! （header 等）经新增 [`DimensionMatcher`] 实现扩展，不改求值遍历（D1）。
//!
//! # 求值算法（链式——首个**规则**命中即决策）
//!
//! 纯函数决策，无状态、无 I/O、不缓存。**前置条件**：`rule_list` 已按
//! `host.prio` **降序**、各规则集内 targetrules/binaryrules 已按 action
//! rank（deny>alert>allow）排序——由 [`crate::config::global_config::
//! Registry::set_container_config`] 存储时归一化（单一保证点）。
//!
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

use super::define::{BinaryRule, FilterConfig, HostType, Policy, RuleAction, RuleSet};
use crate::response::{Action, Decision, Reason};

/// 请求元数据（求值入参的匹配维度视图——K3 元组的匹配相关子集；
/// group_id 为审计/回调入参，不参与匹配）。
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct RequestMeta<'a> {
    /// 请求域名（SNI）。
    pub domain: &'a str,
    /// HTTP 方法。
    pub method: &'a str,
    /// 请求路径（可能含 query string——uri 匹配器内部剥离）。
    pub url_path: &'a str,
    /// 请求路径的百分号全解码形式（[`crate::proto::http::normalize_path`]——
    /// 已不含 query；解码产生的 `?`/`/` 为路径字面内容，不再切分）。
    /// 与 `url_path` 相同 = 无编码请求（匹配器跳过第二形式）。
    pub url_path_norm: &'a str,
    /// binary 二进制路径（resolver 连接级解析 Some / 未解析 None）。
    pub binary_path: Option<&'a str>,
    /// 目标 IP 集（请求域名经 DNS 预解析的全部 IP；空切片 = 未解析
    /// ——含 IP 条目的未解析拒绝在服务管道前置收敛为
    /// dns_resolve_error，不进入匹配）。
    pub target_ips: &'a [std::net::IpAddr],
    /// 目标端口（明文 = Host 头端口缺省 80；TLS = 443）。
    pub target_port: u16,
}

/// 单星 glob 匹配（大小写敏感——binaryrules 路径匹配用；语义同
/// method/uri 维度：无星精确、单星任意序列含空串）。
pub(crate) fn star_glob_match(pattern: &str, text: &str) -> bool {
    crate::utils::glob::glob_match(pattern, text, false)
}

/// 维度匹配器抽象（D1：输入请求元组 + 条目维度条件 → bool）。
///
/// 实现为无状态纯函数（`Send + Sync` 供求值侧共享）。
pub trait DimensionMatcher: Send + Sync {
    /// 判定请求是否命中该维度条件（`None`=未声明，等同 "*" 全匹配）。
    fn matches(&self, req: &RequestMeta<'_>, cond: Option<&str>) -> bool;
}

/// ASCII 大小写不敏感后缀判定（DNS 名称等价类，RFC 4343；零分配）。
fn ends_with_ignore_ascii_case(hay: &str, needle: &str) -> bool {
    hay.len() >= needle.len()
        && hay.as_bytes()[hay.len() - needle.len()..].eq_ignore_ascii_case(needle.as_bytes())
}

/// ASCII 大小写不敏感前缀判定（零分配）。
fn starts_with_ignore_ascii_case(hay: &str, needle: &str) -> bool {
    hay.len() >= needle.len()
        && hay.as_bytes()[..needle.len()].eq_ignore_ascii_case(needle.as_bytes())
}

/// domain 维度匹配器（2026-09-05 统一 glob：单星任意位置——后缀
/// `*.suffix`/前缀 `api*`/中间 `api.*.com`；纯 glob 语义——空标签
/// 防御不保留；全维 ASCII 大小写不敏感，RFC 4343）。
pub struct DomainMatcher;

impl DimensionMatcher for DomainMatcher {
    fn matches(&self, req: &RequestMeta<'_>, cond: Option<&str>) -> bool {
        let Some(pattern) = cond else {
            return true; // 未声明维度等同 "*"。
        };
        if pattern == "*" {
            return true; // 裸 * = 全匹配（2026-09-05 决策：与 method 对齐）。
        }
        if let Some(suffix) = pattern.strip_prefix('*') {
            // 后缀通配（含 *.suffix 形态）：以 suffix 结尾——纯 glob 语义
            //（*.example.com 不匹配裸域 example.com：模式含字面 '.' 分隔）。
            ends_with_ignore_ascii_case(req.domain, suffix)
        } else if let Some(prefix) = pattern.strip_suffix('*') {
            // 前缀通配 api*：以 prefix 开头。
            starts_with_ignore_ascii_case(req.domain, prefix)
        } else if pattern.contains('*') {
            // 中间星 api.*.example.com：glob（ci）。
            crate::utils::glob::glob_match(pattern, req.domain, true)
        } else {
            // 精确全等（DNS 名称等价类：ASCII 大小写不敏感，RFC 4343）。
            req.domain.eq_ignore_ascii_case(pattern)
        }
    }
}

/// method 维度匹配器（2026-09-05 统一 glob：单星任意位置；精确与通配
/// 均大小写敏感——HTTP 方法按 RFC 9110）。
pub struct MethodMatcher;

impl DimensionMatcher for MethodMatcher {
    fn matches(&self, req: &RequestMeta<'_>, cond: Option<&str>) -> bool {
        let Some(pattern) = cond else {
            return true;
        };
        if pattern == "*" {
            return true; // 全匹配（K3 契约原语义）。
        }
        if pattern.contains('*') {
            // 单星通配（GET* / *ET / G*T）。
            crate::utils::glob::glob_match(pattern, req.method, false)
        } else {
            pattern == req.method
        }
    }
}

/// uri 维度匹配器（2026-09-05 统一 glob：单星任意位置——前缀 `/v1/*` /
/// 后缀 `*.js` / 中间 `/one/box/*/v1`（`*` 任意序列含 `/` 与空串）；
/// 匹配路径部分不含 query；大小写敏感；2026-11 百分号编码防绕过——
/// **两形式匹配**：规则 path 条件命中 = 命中原始 wire 路径或全解码
/// 路径任一——防护源站按 RFC 3986 解码 `%6F` 等编码后路由到被禁资源
/// 的旁路形态）。
pub struct UriMatcher;

impl DimensionMatcher for UriMatcher {
    fn matches(&self, req: &RequestMeta<'_>, cond: Option<&str>) -> bool {
        let Some(pattern) = cond else {
            return true;
        };
        // 形式一（原始 wire）：自首个 '?' 截断 query string（TC-013）。
        let raw_path = req.url_path.split('?').next().unwrap_or("");
        if path_pattern_matches(pattern, raw_path) {
            return true;
        }
        // 形式二（全解码视图，2026-11 百分号编码防绕过）：已不含
        // query（解码视图的 '?' 为路径字面内容——不再切分）；与原始
        // 相同（无编码请求）时跳过，零额外开销。
        if req.url_path_norm != req.url_path && path_pattern_matches(pattern, req.url_path_norm) {
            return true;
        }
        false
    }
}

/// 单条 path 模式对单个路径形式的匹配（前缀/后缀/中间星 glob/精确
/// 全等——原 UriMatcher 主体，两形式各自调用）。
fn path_pattern_matches(pattern: &str, path: &str) -> bool {
    if pattern == "*" {
        return true; // 裸 * = 全匹配（三维统一）。
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        // 前缀模式 /v1/*：path 以 /v1/ 开头（星号前含分隔符）。
        path.starts_with(prefix)
    } else if let Some(suffix) = pattern.strip_prefix('*') {
        // 后缀模式 *.js：path 以 .js 结尾。
        path.ends_with(suffix)
    } else if pattern.contains('*') {
        // 中间星 /one/box/*/v1：glob（cs）。
        crate::utils::glob::glob_match(pattern, path, false)
    } else {
        // 裸值：精确全等。
        path == pattern
    }
}

/// 目标 IP 维度匹配器（2026-09-09）：CIDR 网段或精确 IP（IPv4/IPv6）。
///
/// 求值输入 = 请求域名经 DNS 预解析的全部 IP——**任一命中即命中**
///（deny 保守：CDN 多 IP 场景任一 IP 在黑名单则拒）。语法合法性由
/// K10 校验器注入口保证（非法 CIDR 不会进入匹配——此处防御性不命中）。
pub struct IpMatcher;

impl DimensionMatcher for IpMatcher {
    fn matches(&self, req: &RequestMeta<'_>, cond: Option<&str>) -> bool {
        let Some(pattern) = cond else {
            return true; // 未声明维度等同 "*"。
        };
        if pattern == "*" {
            return true; // 显式通配。
        }
        let Some(network) = parse_cidr(pattern) else {
            return false; // 防御性：非法 CIDR（K10 已拒——不可达路径）。
        };
        // 任一解析 IP 落入网段即命中。
        req.target_ips.iter().any(|ip| ip_in_network(ip, &network))
    }
}

/// CIDR 网络（解析形态：地址位 + 前缀长度——族无关统一表示）。
///
/// IPv4 地址在 u128 中**左移 96 位**（占据高 32 位）——前缀语义统一为
/// 「自 MSB 起 n 位」，掩码计算与 IPv6 共用同一表达式；族标志保证
/// IPv4/IPv6 不互通。
struct CidrNetwork {
    addr: u128,
    prefix: u8,
    /// 地址族（V4/V6 不互通：IPv4 地址不命中 IPv6 网段，反之亦然）。
    is_v6: bool,
}

/// 解析 CIDR 或精确 IP（`a.b.c.d[/n]` / `x::y[/n]`；无前缀 = /32 或
/// /128 精确；非法返回 None）。
fn parse_cidr(pattern: &str) -> Option<CidrNetwork> {
    let (addr_str, prefix_str) = match pattern.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (pattern, None),
    };
    let ip: std::net::IpAddr = addr_str.parse().ok()?;
    let (addr, is_v6, default_prefix) = match ip {
        std::net::IpAddr::V4(v4) => (u128::from(u32::from(v4)) << 96, false, 32u8),
        std::net::IpAddr::V6(v6) => (u128::from(v6), true, 128u8),
    };
    let max_prefix = if is_v6 { 128 } else { 32 };
    let prefix = match prefix_str {
        Some(p) => {
            let p: u8 = p.parse().ok()?;
            if p > max_prefix {
                return None;
            }
            p
        }
        None => default_prefix,
    };
    Some(CidrNetwork {
        addr,
        prefix,
        is_v6,
    })
}

/// IP 是否落入 CIDR 网段（同族前缀比较；跨族不命中）。
fn ip_in_network(ip: &std::net::IpAddr, network: &CidrNetwork) -> bool {
    let (addr, is_v6) = match ip {
        std::net::IpAddr::V4(v4) => (u128::from(u32::from(*v4)) << 96, false),
        std::net::IpAddr::V6(v6) => (u128::from(*v6), true),
    };
    if is_v6 != network.is_v6 {
        return false; // 地址族不互通。
    }
    // 前缀全 1 掩码（自 MSB 起 n 位；prefix=0 → 0 全匹配同族）。
    let mask: u128 = if network.prefix == 0 {
        0
    } else {
        u128::MAX << (128 - network.prefix)
    };
    (addr & mask) == (network.addr & mask)
}

// ===== 规则求值引擎 =====

/// 静态匹配器组（无状态 unit struct，进程内共享）。
static DOMAIN: DomainMatcher = DomainMatcher;
static METHOD: MethodMatcher = MethodMatcher;
static URI: UriMatcher = UriMatcher;
static TARGET_IP: IpMatcher = IpMatcher;

/// 规则求值（K3，2026-09-16 起 [`Decision`] 返回）。
///
/// `group_id` 不参与匹配（契约锚点）；`url_path` 可含 query（uri 匹配器
/// 内部剥离）；`url_path_norm` 为 `url_path` 的百分号全解码形式
///（[`crate::proto::http::normalize_path`]，2026-11 百分号编码防绕过
/// ——uri 维度两形式匹配；无编码请求两形式相同）；`target_ips` 为 DNS
/// 预解析结果（仅 host.type=ip 规则集消费）；`target_port` 当前不参与
/// 匹配（port 预留）。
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
            crate::log_debug!(
                "filter",
                "ruleset skipped: name={} prio={}",
                rs.name,
                rs.host.prio
            );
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
        crate::log_debug!(
            "filter",
            "ruleset no rule hit: name={} prio={}",
            rs.name,
            rs.host.prio
        );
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
        //（见 http 的 resolve_ask）；审计 reason 由决议结果收敛。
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
pub fn evaluate_host_only(
    domain: &str,
    target_ips: &[std::net::IpAddr],
    fc: &FilterConfig,
) -> Decision {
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
    crate::log_debug!(
        "filter",
        "host-only: no ruleset hit; default policy applies"
    );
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
fn binary_rule_matches(br: &BinaryRule, binary_path: Option<&str>) -> bool {
    binary_path.is_some_and(|bp| star_glob_match(&br.path, bp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::policy::define::{HostRule, TargetRule};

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

    fn req<'a>(
        domain: &'a str,
        method: &'a str,
        url_path: &'a str,
        binary: Option<&'a str>,
    ) -> RequestMeta<'a> {
        RequestMeta {
            domain,
            method,
            url_path,
            // 无编码请求：规范化形式与原始相同（匹配器单形式快路径）。
            url_path_norm: url_path,
            binary_path: binary,
            target_ips: &[],
            target_port: 443,
        }
    }

    /// 指定目标 IP 集/端口的请求元数据（IP/端口维度测试辅助）。
    fn req_net<'a>(ips: &'a [std::net::IpAddr], port: u16) -> RequestMeta<'a> {
        RequestMeta {
            domain: "a.com",
            method: "GET",
            url_path: "/",
            url_path_norm: "/",
            binary_path: None,
            target_ips: ips,
            target_port: port,
        }
    }

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    // TC1：prio 降序链式——高优先级规则集先决策；未命中回退低优先级。
    #[test]
    fn tc1_prio_order_chain() {
        let _serial = crate::response::debug::testing::serial_guard();
        let conf = fc(
            Policy::Deny,
            vec![
                mk_host_ruleset("dual.com", 300, vec![t("*", "/admin/*", RuleAction::Deny)]),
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
        let _serial = crate::response::debug::testing::serial_guard();
        let conf = fc(
            Policy::Deny,
            vec![mk_host_ruleset(
                "*.example.com",
                100,
                vec![t("*", "*", RuleAction::Allow)],
            )],
        );
        assert_eq!(
            eval("a.example.com", "GET", "/", &conf).action,
            Action::Allow
        );
        // 裸域不命中（glob 字面 `.` 分隔）。
        assert_eq!(
            eval("example.com", "GET", "/", &conf).reason,
            Reason::DefaultPolicy
        );
        // 无关域名。
        assert_eq!(eval("other.org", "GET", "/", &conf).action, Action::Deny);
    }

    // TC3：host 匹配——type=ip（DNS 预解析 IP 任一命中；CIDR 网段）。
    #[test]
    fn tc3_host_ip_matching() {
        let _serial = crate::response::debug::testing::serial_guard();
        let conf = fc(
            Policy::Deny,
            vec![mk_ip_ruleset(
                "10.0.0.0/8",
                100,
                vec![t("*", "*", RuleAction::Deny)],
            )],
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
        let _serial = crate::response::debug::testing::serial_guard();
        let conf = fc(
            Policy::Deny,
            vec![mk_host_ruleset(
                "a.com",
                100,
                vec![t("GET", "/v1/*", RuleAction::Allow)],
            )],
        );
        assert_eq!(eval("a.com", "GET", "/v1/x", &conf).action, Action::Allow);
        assert_eq!(
            eval("a.com", "GET", "/", &conf).reason,
            Reason::DefaultPolicy
        );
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
        let _serial = crate::response::debug::testing::serial_guard();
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
        let _serial = crate::response::debug::testing::serial_guard();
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
        let _serial = crate::response::debug::testing::serial_guard();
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
            evaluate(
                "g",
                "a.com",
                "GET",
                "/",
                "/",
                Some("/usr/bin/wget"),
                &[],
                443,
                &conf
            ),
            Decision {
                rule_id: None,
                action: Action::Deny,
                reason: Reason::BlacklistMatch,
                alert: false
            }
        );
        // binary alert 命中（放行 + 告警）。
        assert_eq!(
            evaluate(
                "g",
                "a.com",
                "GET",
                "/",
                "/",
                Some("/usr/bin/curl"),
                &[],
                443,
                &conf
            ),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::BlacklistMatch,
                alert: true
            }
        );
        // binary allow（透传）→ target allow 决策。
        assert_eq!(
            evaluate(
                "g",
                "a.com",
                "GET",
                "/",
                "/",
                Some("/usr/bin/python3"),
                &[],
                443,
                &conf
            ),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::WhitelistMatch,
                alert: false
            }
        );
        // binary 未解析（None）：不命中任何 binaryrule → target allow。
        assert_eq!(eval("a.com", "GET", "/", &conf).action, Action::Allow);
    }

    // TC8：默认策略三态（无规则集命中）。
    #[test]
    fn tc8_default_policy_states() {
        let _serial = crate::response::debug::testing::serial_guard();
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
        let _serial = crate::response::debug::testing::serial_guard();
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
        let _serial = crate::response::debug::testing::serial_guard();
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
        let _serial = crate::response::debug::testing::serial_guard();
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
            vec![mk_host_ruleset(
                "a.com",
                100,
                vec![t("*", "*", RuleAction::Allow)],
            )],
        );
        assert_eq!(eval("b.com", "GET", "/", &conf).action, Action::Ask);
        // 规则命中 → 正常决策（ask 不触发）。
        let conf = fc(
            Policy::Ask,
            vec![mk_host_ruleset(
                "a.com",
                100,
                vec![t("*", "*", RuleAction::Deny)],
            )],
        );
        assert_eq!(eval("a.com", "GET", "/", &conf).action, Action::Deny);
    }

    // TC13（2026-12 host-only 求值）：规则集 host 命中取归一化后首条
    // 规则动作（deny>alert>allow；binaryrules 先于 targetrules）；无规则
    // 规则集链式继续；全部未命中走 default_policy（含 ask）。
    #[test]
    fn tc13_host_only_first_action() {
        let _serial = crate::response::debug::testing::serial_guard();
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
            vec![mk_host_ruleset(
                "a.com",
                100,
                vec![t("*", "*", RuleAction::Alert)],
            )],
        );
        let d = evaluate_host_only("a.com", &[], &conf3);
        assert_eq!(d.action, Action::Allow);
        assert!(d.alert);

        // allow 首条 → 白名单语义。
        let conf4 = fc(
            Policy::Deny,
            vec![mk_host_ruleset(
                "a.com",
                100,
                vec![t("GET", "/v1/*", RuleAction::Allow)],
            )],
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
        assert_eq!(evaluate_host_only("x.com", &[], &conf6).action, Action::Ask);

        // host.type=ip 维度（DNS 预解析 IP 任一命中——host 匹配含 ip 型）。
        let conf7 = fc(
            Policy::Deny,
            vec![mk_ip_ruleset(
                "10.0.0.0/8",
                100,
                vec![t("*", "*", RuleAction::Deny)],
            )],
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
        let _serial = crate::response::debug::testing::serial_guard();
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

    // TC3（匹配器层）：domain 通配边界（`*.example.com` 匹配子域、
    // 不匹配裸域）+ 单星任意位置扩展（中间/无点星/前缀）。
    #[test]
    fn tc3_domain_wildcard_boundaries() {
        let m = DomainMatcher;
        // 子域名命中（含多级子域——任意深度）。
        assert!(m.matches(
            &req("a.example.com", "GET", "/", None),
            Some("*.example.com")
        ));
        assert!(m.matches(
            &req("a.b.example.com", "GET", "/", None),
            Some("*.example.com")
        ));
        // 裸域名不命中。
        assert!(!m.matches(&req("example.com", "GET", "/", None), Some("*.example.com")));
        // 前缀串扰不命中（aexample.com 非 example.com 子域）。
        assert!(!m.matches(
            &req("aexample.com", "GET", "/", None),
            Some("*.example.com")
        ));
        // 精确全等。
        assert!(m.matches(&req("example.com", "GET", "/", None), Some("example.com")));
        assert!(!m.matches(&req("other.com", "GET", "/", None), Some("example.com")));
        // 未声明维度：全匹配。
        assert!(m.matches(&req("anything.com", "GET", "/", None), None));

        // 中间星 api.*.example.com：命中结构符合的子域深度形态。
        assert!(m.matches(
            &req("api.v2.example.com", "GET", "/", None),
            Some("api.*.example.com")
        ));
        assert!(!m.matches(
            &req("api.example.com", "GET", "/", None),
            Some("api.*.example.com")
        ));
        assert!(!m.matches(
            &req("apiv2.example.com", "GET", "/", None),
            Some("api.*.example.com")
        ));
        // 无点星 *example.com：命中裸域与任意前缀（标准 glob——空串含）。
        assert!(m.matches(&req("example.com", "GET", "/", None), Some("*example.com")));
        assert!(m.matches(
            &req("x.example.com", "GET", "/", None),
            Some("*example.com")
        ));
        assert!(m.matches(&req("aexample.com", "GET", "/", None), Some("*example.com")));
        // 前缀星 api*。
        assert!(m.matches(&req("api.example.com", "GET", "/", None), Some("api*")));
        assert!(m.matches(&req("apiv2.com", "GET", "/", None), Some("api*")));
        assert!(!m.matches(&req("ap.example.com", "GET", "/", None), Some("api*")));
        // 大小写不敏感到达新星形态（ci 贯穿全分发）。
        assert!(m.matches(
            &req("API.V2.Example.COM", "GET", "/", None),
            Some("api.*.example.com")
        ));
    }

    // F1 锁定：大小写变体不旁路（DNS 名称等价类，RFC 4343——SNI 为 Agent
    // 可构造输入，字节比较将旁路黑名单）。
    #[test]
    fn domain_matching_is_case_insensitive() {
        let m = DomainMatcher;
        // 精确：大小写变体命中同一域名。
        assert!(m.matches(&req("EXAMPLE.com", "GET", "/", None), Some("example.com")));
        assert!(m.matches(&req("Example.COM", "GET", "/", None), Some("example.com")));
        // 通配：大小写变体子域命中。
        assert!(m.matches(
            &req("a.EXAMPLE.com", "GET", "/", None),
            Some("*.example.com")
        ));
        assert!(m.matches(
            &req("A.Example.Com", "GET", "/", None),
            Some("*.Example.com")
        ));
    }

    // F2 翻转（2026-09-05 决策：空标签防御不保留——纯 glob 语义）：
    // 空标签/双点主机命中通配；尾点 FQDN 仍不命中（glob 天然边界：
    // 不以 .example.com 结尾）。
    #[test]
    fn domain_wildcard_matches_empty_label_hosts() {
        let m = DomainMatcher;
        assert!(m.matches(
            &req(".example.com", "GET", "/", None),
            Some("*.example.com")
        ));
        assert!(m.matches(
            &req("..example.com", "GET", "/", None),
            Some("*.example.com")
        ));
        assert!(m.matches(
            &req("a..example.com", "GET", "/", None),
            Some("*.example.com")
        ));
        // 尾点 FQDN 保守不命中。
        assert!(!m.matches(
            &req("a.example.com.", "GET", "/", None),
            Some("*.example.com")
        ));
    }

    // F3 翻转（2026-09-05 决策：裸 * = 全匹配——与 method 对齐；原
    // 「字面精确永不匹配」防旁路语义退役，裸 * 已是合法显式全匹配配置）。
    #[test]
    fn domain_bare_star_matches_all() {
        let m = DomainMatcher;
        assert!(m.matches(&req("a.com", "GET", "/", None), Some("*")));
        assert!(m.matches(&req("anything.example.com", "GET", "/", None), Some("*")));
        // 退化形态 `*.`（空后缀）：命中以点结尾的畸形主机（纯 glob）。
        assert!(!m.matches(&req("a.com", "GET", "/", None), Some("*.")));
    }

    // TC4（匹配器层）：uri 匹配语义（表驱动：前缀/后缀/中间星/裸值
    // 精确/query 不参与/特殊字符字面——2026-09-05 统一 glob）。
    #[test]
    fn tc4_uri_matching_semantics() {
        let m = UriMatcher;
        let cases: &[(&str, &str, bool)] = &[
            // 前缀 "/v1/*"。
            ("/v1/*", "/v1/chat", true),
            ("/v1/*", "/v1/chat?x=1", true), // query 剥离后命中
            ("/v1/*", "/v1/chat/sub", true),
            ("/v1/*", "/v2/chat", false),
            ("/v1/*", "/v1", false), // 不以 /v1/ 开头
            // 后缀 "*.js"。
            ("*.js", "/script.js", true),
            ("*.js", "/script.js?a=b", true),
            ("*.js", "/v1/chat", false),
            ("*.js", "/v1/chat?x=.js", false), // query 不能伪造后缀
            // 裸值精确 "/v1/chat"。
            ("/v1/chat", "/v1/chat", true),
            ("/v1/chat", "/v1/chat?x=1", true),
            ("/v1/chat", "/v1/chat/sub", false),
            ("/v1/chat", "/v2/chat", false),
            // 中间星 "/one/box/*/v1"（* 任意序列含 / 与空串）。
            ("/one/box/*/v1", "/one/box/a/v1", true),
            ("/one/box/*/v1", "/one/box/a/b/v1", true), // 跨段
            ("/one/box/*/v1", "/one/box//v1", true),    // 空串
            ("/one/box/*/v1", "/one/box/a/v1?x=1", true), // query 剥离
            ("/one/box/*/v1", "/one/box/v1", false),    // 结构不符（空标签外的段缺失）
            ("/one/box/*/v1", "/one/box/a/v2", false),
            // 特殊字符字面（globset 转义——[ ] { } 不作 glob 语法；
            // ? 无法直测：URL 路径中即 query 分隔符——字面性归 glob.rs 单测）。
            ("/box/*/v[1]", "/box/x/v[1]", true),
            ("/box/*/v[1]", "/box/x/v1", false), // 非字符类
            ("/box/*/{v}", "/box/x/{v}", true),
            ("/box/*/{v}", "/box/x/v", false), // 非交替
            // 裸 * = 全匹配（三维统一）。
            ("*", "/anything/at/all", true),
        ];
        for (pattern, path, expected) in cases {
            assert_eq!(
                m.matches(&req("a.com", "GET", path, None), Some(pattern)),
                *expected,
                "pattern={pattern:?} path={path:?}"
            );
        }
        // 未声明维度：全匹配。
        assert!(m.matches(&req("a.com", "GET", "/anything", None), None));
    }

    // TC4b（2026-11 百分号编码防绕过）：两形式匹配——规则 path 条件
    // 命中原始 wire 形式或全解码形式任一（源站 RFC 3986 解码语义下
    // 编码路径与明文路径路由到同一资源——仅按 wire 串匹配即旁路）。
    #[test]
    fn tc4b_two_form_percent_decoding() {
        let m = UriMatcher;
        // 两形式请求构造（raw=wire 原文，norm=全解码视图）。
        let req2 = |raw: &'static str, norm: &'static str| RequestMeta {
            domain: "a.com",
            method: "GET",
            url_path: raw,
            url_path_norm: norm,
            binary_path: None,
            target_ips: &[],
            target_port: 443,
        };

        // 字母编码（%62='b'）：解码形式命中 deny 模式。
        assert!(m.matches(&req2("/%62blocked", "/blocked"), Some("/blocked")));
        // 斜杠编码（%2F='/'）：解码形式命中前缀模式。
        assert!(m.matches(&req2("/v1%2Fsecret", "/v1/secret"), Some("/v1/*")));
        assert!(m.matches(&req2("/v1%2Fsecret", "/v1/secret"), Some("*secret")));
        // 多处编码混合（%6F='o'、%65='e'）。
        assert!(m.matches(
            &req2("/%6Fpen%65uler/tr", "/openeuler/tr"),
            Some("*openeuler/tr")
        ));
        // 后缀模式：解码形式命中（%6A='j' → .js）。
        assert!(m.matches(&req2("/x.%6As", "/x.js"), Some("*.js")));
        // 中间星 glob：解码形式命中。
        assert!(m.matches(
            &req2("/one/%62ox/a/v1", "/one/box/a/v1"),
            Some("/one/box/*/v1")
        ));
        // 中文（UTF-8 多字节解码）与含中文模式匹配。
        assert!(m.matches(&req2("/%E4%B8%AD", "/中"), Some("/中")));

        // 双重编码（解一层得字面 %62）：两形式均不命中（与源站单层
        // 解码一致——源站路由到字面路径，非被禁资源）。
        assert!(!m.matches(&req2("/%2562locked", "/%62locked"), Some("/blocked")));
        // 无关路径：两形式均不命中。
        assert!(!m.matches(&req2("/other", "/other"), Some("/blocked")));
        // 无编码请求（norm==raw）：单形式语义（回归——原 TC4 行为不变）。
        assert!(!m.matches(&req2("/blocked", "/blocked"), Some("/v1/*")));
        assert!(m.matches(&req2("/blocked", "/blocked"), Some("/blocked")));
        // raw 含 query（截断后不命中）而 norm 无 query 命中：解码视图
        // 以 path 部分为基准，query 不参与第二形式。
        assert!(m.matches(&req2("/%62locked?q=1", "/blocked"), Some("/blocked")));
    }

    // method 维度语义（精确 / `*` / 未声明 / 单星任意位置；大小写敏感全等）。
    #[test]
    fn method_matcher_semantics() {
        let m = MethodMatcher;
        assert!(m.matches(&req("a.com", "GET", "/", None), Some("GET")));
        assert!(!m.matches(&req("a.com", "get", "/", None), Some("GET"))); // 精确全等
        assert!(m.matches(&req("a.com", "POST", "/", None), Some("*")));
        assert!(m.matches(&req("a.com", "GET", "/", None), None));
        // 单星任意位置（2026-09-05 统一 glob——大小写敏感）。
        assert!(m.matches(&req("a.com", "GET", "/", None), Some("G*T")));
        assert!(m.matches(&req("a.com", "GET", "/", None), Some("GET*")));
        assert!(m.matches(&req("a.com", "POST", "/", None), Some("*T")));
        assert!(!m.matches(&req("a.com", "get", "/", None), Some("G*T"))); // cs
        assert!(!m.matches(&req("a.com", "PUT", "/", None), Some("GET*")));
    }

    // 目标 IP 维度（2026-09-09）：CIDR/精确、任一命中、族不互通、
    // 未声明全匹配、非法模式防御性不命中。
    #[test]
    fn ip_matcher_cidr_semantics() {
        let m = IpMatcher;
        // CIDR 网段命中（网段内/边界/网段外）。
        let ips = [ip("10.1.2.3"), ip("10.255.0.1")];
        assert!(m.matches(&req_net(&ips, 443), Some("10.0.0.0/8")));
        assert!(m.matches(&req_net(&ips, 443), Some("10.1.0.0/16")));
        assert!(!m.matches(&req_net(&ips, 443), Some("10.1.255.0/24")));
        // 精确 IP（无前缀 = /32）。
        assert!(m.matches(&req_net(&ips, 443), Some("10.1.2.3")));
        assert!(!m.matches(&req_net(&ips, 443), Some("10.1.2.4")));
        // 任一命中（CDN 多 IP 场景）。
        let multi = [ip("1.1.1.1"), ip("203.0.113.7")];
        assert!(m.matches(&req_net(&multi, 443), Some("203.0.113.0/24")));
        // IPv6 与族不互通。
        let v6 = [ip("2001:db8::1")];
        assert!(m.matches(&req_net(&v6, 443), Some("2001:db8::/32")));
        assert!(m.matches(&req_net(&v6, 443), Some("2001:db8::1"))); // /128
        assert!(!m.matches(&req_net(&v6, 443), Some("10.0.0.0/8"))); // v6 不入 v4 网段
        let v4 = [ip("10.0.0.1")];
        assert!(!m.matches(&req_net(&v4, 443), Some("2001:db8::/32"))); // v4 不入 v6 网段
                                                                        // /0 全匹配（同族）。
        assert!(m.matches(&req_net(&v4, 443), Some("0.0.0.0/0")));
        // 未声明/显式通配：全匹配。
        assert!(m.matches(&req_net(&ips, 443), None));
        assert!(m.matches(&req_net(&ips, 443), Some("*")));
        // 非法模式防御性不命中（K10 注入口已拒——不可达路径）。
        assert!(!m.matches(&req_net(&ips, 443), Some("10.0.0.0/33")));
        assert!(!m.matches(&req_net(&ips, 443), Some("not-an-ip")));
    }
}
