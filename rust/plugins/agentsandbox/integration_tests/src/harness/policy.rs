//! Policy builder：场景 given 列 → 完整 TOML 配置文件。
//!
//! 生成物 = 业务类型 `TomlConfig` 序列化（version=1，对齐
//! deploy/configs/agent-sandbox.toml）——零手写 TOML，schema 漂移即红。
//!
//! 单测经生产解析器（parse_security_policy / parse_proxy_policy /
//! parse_container_port）回环验证生成物合法性。
//!
//! 形态覆盖：
//! - security-only / proxy-only / 混合——热更删 [security] 段场景的
//!   文件形态由 `without_security` 构造
//! - network action 全集（allow / block / redirect_to_proxy——parser
//!   要求后者 protocol=tcp）
//! - proxy host 两种匹配型（ip→addr / host→context，parser 按型校验）
//!
//! 热更坑（ConfigMonitor 为 mtime 2s 轮询，非 inotify）：同秒 fs::write
//! 重写 mtime 可能不变 → 轮询不触发。热更场景必须用 `hot_rewrite`
//! （先 remove 再 write，重建文件 mtime 必然前进）。

use agentsandbox_config::{
    FilterConfig, HostRuleConfig, ModelRoute, NetworkRule, RuleSetConfig, SecurityPolicy,
    TargetRuleConfig, TomlConfig,
};
use std::io;
use std::path::Path;

/// 场景策略构造器：builder 风格叠加，`to_toml`/`write` 产出 controller
/// 注册与热更的输入文件。
#[derive(Debug, Clone, Default)]
pub struct Policy {
    security: Option<SecurityPolicy>,
    proxy: Option<FilterConfig>,
    model_route: Option<ModelRoute>,
}

fn empty_security() -> SecurityPolicy {
    SecurityPolicy {
        enforcement_mode: "block".to_string(),
        default_action: "allow".to_string(),
        privilege_escalation_rules: vec![],
        filesystem_access_rules: vec![],
        network_rules: vec![],
    }
}

fn network_rule(target: &str, port: u16, protocol: &str, action: &str) -> NetworkRule {
    NetworkRule {
        operation: "connect".to_string(),
        target: target.to_string(),
        port: port.to_string(),
        protocol: protocol.to_string(),
        action: action.to_string(),
    }
}

impl Policy {
    /// security 段空规则 + default_action=allow：注册后不拦任何连接
    /// （直连基线）。
    pub fn allow_direct() -> Self {
        Self {
            security: Some(empty_security()),
            ..Default::default()
        }
    }

    /// 直接采用业务 `SecurityPolicy`（first_light 等已有构造的场景复用）。
    pub fn from_security(sp: SecurityPolicy) -> Self {
        Self {
            security: Some(sp),
            ..Default::default()
        }
    }

    /// network 规则：block 一条 tcp connect。
    pub fn block_connect(target: &str, port: u16) -> Self {
        Self::allow_direct().with_network_rule(network_rule(target, port, "tcp", "block"))
    }

    /// network 规则：显式 allow 一条 tcp connect。
    pub fn allow_connect(target: &str, port: u16) -> Self {
        Self::allow_direct().with_network_rule(network_rule(target, port, "tcp", "allow"))
    }

    /// network 规则：redirect_to_proxy——eBPF 把匹配连接改道
    /// 127.0.0.1:8443（parser 要求 protocol=tcp，已满足）。
    pub fn redirect_to_proxy(target: &str, port: u16) -> Self {
        Self::allow_direct().with_network_rule(network_rule(
            target,
            port,
            "tcp",
            "redirect_to_proxy",
        ))
    }

    /// network 规则：block 一条 udp connect。
    pub fn udp_block(target: &str, port: u16) -> Self {
        Self::allow_direct().with_network_rule(network_rule(target, port, "udp", "block"))
    }

    /// 追加一条 network 规则（底层叠加入口；security 段缺省时自动起
    /// block/allow 空壳）。
    pub fn with_network_rule(mut self, rule: NetworkRule) -> Self {
        self.security
            .get_or_insert_with(empty_security)
            .network_rules
            .push(rule);
        self
    }

    /// [proxy] 段：default_policy（allow/deny/alert）+ 空规则集 +
    /// policy_change_strategy=drain。
    pub fn with_proxy_default(mut self, default_policy: &str) -> Self {
        self.proxy = Some(FilterConfig {
            default_policy: default_policy.to_string(),
            audit_enabled: true,
            policy_change_strategy: "drain".to_string(),
            rule_list: vec![],
        });
        self
    }

    /// [proxy] 段追加规则集：host_type ∈ {"ip","host"}（parser 按型校验
    /// 字段存在：ip→addr 非空、host→context 非空），附一条 targetrule。
    /// proxy 段缺省时自动以 default_policy="deny" 起（带规则集的场景
    /// 通常默认拒绝）。
    pub fn with_proxy_host_rule(
        mut self,
        name: &str,
        host_type: &str,
        host_value: &str,
        prio: u32,
        method: &str,
        path: &str,
        action: &str,
    ) -> Self {
        let host = match host_type {
            "ip" => HostRuleConfig {
                host_type: "ip".to_string(),
                addr: Some(host_value.to_string()),
                context: None,
                prio,
            },
            "host" => HostRuleConfig {
                host_type: "host".to_string(),
                addr: None,
                context: Some(host_value.to_string()),
                prio,
            },
            other => panic!("未知 host_type {other}：parser 只认 ip / host"),
        };
        let ruleset = RuleSetConfig {
            name: name.to_string(),
            host,
            targetrules: vec![TargetRuleConfig {
                method: method.to_string(),
                path: path.to_string(),
                action: action.to_string(),
            }],
            binaryrules: vec![],
            port: None,
        };
        self.proxy
            .get_or_insert_with(|| FilterConfig {
                default_policy: "deny".to_string(),
                audit_enabled: true,
                policy_change_strategy: "drain".to_string(),
                rule_list: vec![],
            })
            .rule_list
            .push(ruleset);
        self
    }

    /// [model_route] 段：container_port（注册时透传 eBPF 镜像）。
    pub fn with_container_port(mut self, port: u16) -> Self {
        self.model_route = Some(ModelRoute {
            container_port: port,
        });
        self
    }

    /// 热更删 [security] 段形态：热更文件删掉 [security] 段——controller 现状为
    /// "sp=None → 跳过 eBPF 更新"（旧策略保留，语义待拍板）。
    pub fn without_security(mut self) -> Self {
        self.security = None;
        self
    }

    pub fn security(&self) -> Option<&SecurityPolicy> {
        self.security.as_ref()
    }

    pub fn proxy_config(&self) -> Option<&FilterConfig> {
        self.proxy.as_ref()
    }

    /// 序列化为 TOML（version=1；None 段省略，与生产样例同形态）。
    pub fn to_toml(&self) -> String {
        let config = TomlConfig {
            version: 1,
            proxy: self.proxy.clone(),
            model_route: self.model_route.clone(),
            security: self.security.clone(),
        };
        toml::to_string(&config).expect("TomlConfig 序列化失败（字段均为基本类型）")
    }

    /// 初写配置文件。
    pub fn write(&self, path: &Path) -> io::Result<()> {
        std::fs::write(path, self.to_toml())
    }

    /// 热更重写：先 remove 再 write——重建文件 mtime 必然前进，
    /// ConfigMonitor（mtime 2s 轮询）才能探测到变化。
    pub fn hot_rewrite(&self, path: &Path) -> io::Result<()> {
        let _ = std::fs::remove_file(path);
        std::fs::write(path, self.to_toml())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentsandbox_config::{parse_container_port, parse_proxy_policy, parse_security_policy};

    /// security-only 形态回环：security 可解析、proxy 段不存在、port=0。
    #[test]
    fn allow_direct_round_trips_as_security_only() {
        let toml = Policy::allow_direct().to_toml();
        let sp = parse_security_policy(&toml).expect("security 段必须可解析");
        assert_eq!(sp.enforcement_mode, "block");
        assert_eq!(sp.default_action, "allow");
        assert!(sp.network_rules.is_empty());
        assert!(
            parse_proxy_policy(&toml).is_err(),
            "security-only 文件不得有 proxy 段"
        );
        assert_eq!(parse_container_port(&toml).unwrap_or(0), 0);
    }

    #[test]
    fn block_connect_rule_round_trips() {
        let toml = Policy::block_connect("127.0.0.1", 8443).to_toml();
        let sp = parse_security_policy(&toml).expect("block 规则必须可解析");
        assert_eq!(sp.network_rules.len(), 1);
        let r = &sp.network_rules[0];
        assert_eq!(r.operation, "connect");
        assert_eq!(r.target, "127.0.0.1");
        assert_eq!(r.port, "8443");
        assert_eq!(r.protocol, "tcp");
        assert_eq!(r.action, "block");
    }

    /// parser 契约：redirect_to_proxy 合法当且仅当 protocol=tcp
    ///（builder 已满足——此用例锁住该组合的可解析性）。
    #[test]
    fn redirect_to_proxy_is_legal_for_tcp() {
        let toml = Policy::redirect_to_proxy("10.0.0.1", 443).to_toml();
        let sp = parse_security_policy(&toml).expect("redirect_to_proxy+tcp 必须过校验");
        assert_eq!(sp.network_rules[0].action, "redirect_to_proxy");
        assert_eq!(sp.network_rules[0].protocol, "tcp");
    }

    #[test]
    fn udp_block_rule_round_trips() {
        let toml = Policy::udp_block("127.0.0.1", 53).to_toml();
        let sp = parse_security_policy(&toml).expect("udp 规则必须可解析");
        assert_eq!(sp.network_rules[0].protocol, "udp");
        assert_eq!(sp.network_rules[0].action, "block");
    }

    #[test]
    fn proxy_default_round_trips() {
        let toml = Policy::allow_direct().with_proxy_default("deny").to_toml();
        let fc = parse_proxy_policy(&toml).expect("proxy 段必须可解析");
        assert_eq!(fc.default_policy, "deny");
        assert_eq!(fc.policy_change_strategy, "drain");
        assert!(fc.rule_list.is_empty());
        assert!(
            parse_security_policy(&toml).is_ok(),
            "security 段应同时在场"
        );
    }

    /// host 两种匹配型（ip→addr / host→context）都必须过 parser 的
    /// 按型校验。
    #[test]
    fn proxy_host_rule_ip_and_host_kinds_round_trip() {
        let toml = Policy::allow_direct()
            .with_proxy_host_rule("vip", "ip", "127.0.0.1", 10, "POST", "/api", "deny")
            .with_proxy_host_rule(
                "by-name",
                "host",
                "evil.example.com",
                20,
                "GET",
                "/",
                "alert",
            )
            .to_toml();
        let fc = parse_proxy_policy(&toml).expect("两种 host 型都必须过校验");
        assert_eq!(fc.rule_list.len(), 2);
        assert_eq!(fc.rule_list[0].host.host_type, "ip");
        assert_eq!(fc.rule_list[0].host.addr.as_deref(), Some("127.0.0.1"));
        assert_eq!(fc.rule_list[0].host.prio, 10);
        assert_eq!(fc.rule_list[1].host.host_type, "host");
        assert_eq!(
            fc.rule_list[1].host.context.as_deref(),
            Some("evil.example.com")
        );
        assert_eq!(fc.rule_list[1].targetrules[0].action, "alert");
    }

    #[test]
    fn container_port_round_trips() {
        let toml = Policy::allow_direct().with_container_port(9090).to_toml();
        assert_eq!(parse_container_port(&toml).expect("port 必须可解析"), 9090);
    }

    /// version=1 与 deploy/configs/agent-sandbox.toml 对齐（直接经
    /// TomlConfig 反序列化回环）。
    #[test]
    fn version_serializes_as_one() {
        let toml = Policy::allow_direct().to_toml();
        let config: TomlConfig = toml::from_str(&toml).expect("整文件必须可解析");
        assert_eq!(config.version, 1);
    }

    /// 复验：without_security 后 [security] 段消失（解析失败），
    /// 其余段不受影响。
    #[test]
    fn without_security_drops_section_shape() {
        let toml = Policy::allow_direct()
            .with_container_port(8080)
            .without_security()
            .to_toml();
        assert!(
            parse_security_policy(&toml).is_err(),
            "无 [security] 段必须解析失败"
        );
        assert_eq!(parse_container_port(&toml).expect("其余段不受影响"), 8080);
    }

    #[test]
    fn write_and_hot_rewrite_create_expected_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("policy.toml");
        let p = Policy::block_connect("127.0.0.1", 8443);
        p.write(&path).expect("write");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), p.to_toml());
        // hot_rewrite 对已存在文件：内容整体替换。
        Policy::allow_direct()
            .hot_rewrite(&path)
            .expect("hot_rewrite");
        let sp = parse_security_policy(&std::fs::read_to_string(&path).expect("read"))
            .expect("hot_rewrite 后内容必须可解析");
        assert!(
            sp.network_rules.is_empty(),
            "hot_rewrite 后应为 allow_direct 内容"
        );
    }

    /// parser 契约负例回环：proxy 侧 targetrules/binaryrules 的 "block"
    /// 是 deny 的动作别名——必须可解析且字符串原样保留。builder 只产
    /// deny/alert/allow，别名路径只能用裸 TOML 锁（旧 tests/ 集成测试的
    /// 锁定点，删除后由本用例接手）。
    #[test]
    fn parser_accepts_block_action_alias_and_binaryrules() {
        let toml = r#"
version = 1
[proxy]
default_policy = "deny"
policy_change_strategy = "drain"
[[proxy.ruleset]]
name = "alias-block"
host = { type = "host", context = "evil.example.com", prio = 10 }
targetrules = [
  { method = "*", path = "*", action = "block" },
]
binaryrules = [
  { path = "*", action = "block" },
]
"#;
        let fc = parse_proxy_policy(toml).expect("block 别名必须可解析");
        assert_eq!(fc.rule_list[0].targetrules[0].action, "block");
        assert_eq!(fc.rule_list[0].binaryrules[0].action, "block");
    }

    /// parser 契约负例回环：default_policy 值域仅 allow/deny/alert，
    /// "warn" 必须在值域校验处被拒绝（TypeMismatch），而非 TOML 语法层
    /// ——断言变体是为杜绝"缺必填字段导致 is_err 假绿"（version 必填，
    /// 漏写会让本用例在语法层就红，值域路径反而没被锁住）。
    #[test]
    fn parser_rejects_invalid_default_policy_value() {
        let toml = r#"
version = 1
[proxy]
default_policy = "warn"
policy_change_strategy = "drain"
[[proxy.ruleset]]
name = "x"
host = { type = "host", context = "a.com", prio = 1 }
"#;
        match parse_proxy_policy(toml) {
            Err(agentsandbox_config::ParseError::TypeMismatch { .. }) => {}
            other => panic!(
                "default_policy=\"warn\" 应因值域被拒（TypeMismatch），实测 {other:?}"
            ),
        }
    }
}
