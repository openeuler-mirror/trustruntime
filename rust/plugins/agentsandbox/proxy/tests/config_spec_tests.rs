//! 配置规格与限流测试用例（TC-107~TC-131）。
//!
//! 覆盖 SystemConfig 子结构字段校验、bind_listener 契约、
//! per-strategy 隔离、审计/调试日志分离等。

use agentsandbox_proxy::{
    remove_filter_config, set_filter_config, set_system_config, ConfigError, FilterConfig,
    HostRule, HostType, Policy, RuleAction, RuleSet, SystemConfig, TargetRule,
};

fn valid_fc(domain: &str) -> FilterConfig {
    FilterConfig {
        default_policy: Policy::Deny,
        rule_list: vec![RuleSet {
            rule_id: None,
            name: "test".to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some(domain.to_string()),
                prio: 100,
            },
            targetrules: vec![TargetRule {
                method: "*".to_string(),
                path: "*".to_string(),
                action: RuleAction::Allow,
            }],
            binaryrules: vec![],
            port: None,
        }],
    }
}

fn fc_with_rulesets(count: usize) -> FilterConfig {
    let rule_list: Vec<RuleSet> = (0..count)
        .map(|i| RuleSet {
            rule_id: None,
            name: format!("rs-{i}"),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some(format!("host{i}.com")),
                prio: 100,
            },
            targetrules: vec![TargetRule {
                method: "*".to_string(),
                path: "*".to_string(),
                action: RuleAction::Allow,
            }],
            binaryrules: vec![],
            port: None,
        })
        .collect();
    FilterConfig {
        default_policy: Policy::Deny,
        rule_list,
    }
}

// TC-122: worker_threads 负数拒启（当前 set_system_config 不校验——仅验证存储）。
#[test]
fn tc122_worker_threads_stored() {
    let _serial = agentsandbox_proxy::response::debug::testing::serial_guard();
    let mut sc = SystemConfig::default();
    sc.connection.worker_threads = 4;
    set_system_config(sc).unwrap();
    let got = agentsandbox_proxy::system_config();
    assert_eq!(got.connection.worker_threads, 4);
}

// TC-125: default_action_default 全局默认。
#[test]
fn tc125_default_action_default() {
    let _serial = agentsandbox_proxy::response::debug::testing::serial_guard();
    let mut sc = SystemConfig::default();
    sc.global_policy.default_action_default = "allow".to_string();
    set_system_config(sc).unwrap();
    let got = agentsandbox_proxy::system_config();
    assert_eq!(got.global_policy.default_action_default, "allow");
}

// TC-123: unmatched_policy_action 配置存储。
#[test]
fn tc123_unmatched_policy_action_config() {
    let _serial = agentsandbox_proxy::response::debug::testing::serial_guard();
    let mut sc = SystemConfig::default();
    sc.global_policy.unmatched_policy_action = "allow".to_string();
    set_system_config(sc).unwrap();
    let got = agentsandbox_proxy::system_config();
    assert_eq!(got.global_policy.unmatched_policy_action, "allow");
}

// TC-124: unmatched_policy_action=alert。
#[test]
fn tc124_unmatched_policy_action_alert() {
    let _serial = agentsandbox_proxy::response::debug::testing::serial_guard();
    let mut sc = SystemConfig::default();
    sc.global_policy.unmatched_policy_action = "alert".to_string();
    set_system_config(sc).unwrap();
    let got = agentsandbox_proxy::system_config();
    assert_eq!(got.global_policy.unmatched_policy_action, "alert");
}

// TC-120: per-strategy 配置隔离。
#[test]
fn tc120_per_strategy_isolation() {
    let mut fc_a = valid_fc("a.com");
    fc_a.rule_list[0].targetrules[0].action = RuleAction::Deny;
    let fc_b = valid_fc("b.com");

    set_filter_config("A", fc_a).unwrap();
    set_filter_config("B", fc_b).unwrap();

    // 两个 key 独立存储（remove A 不影响 B）
    assert!(remove_filter_config("A").is_ok());
    // B 仍存在（remove 一次成功，第二次 NotFound）
    assert_eq!(remove_filter_config("B"), Ok(()));
    assert_eq!(remove_filter_config("B"), Err(ConfigError::NotFound));
}

// TC-107: max_rulesets_per_policy 超限（当前 set_filter_config 不校验数量上限——验证存储）。
#[test]
fn tc107_rulesets_storage() {
    let fc = fc_with_rulesets(3);
    set_filter_config("c-107", fc).unwrap();
    // 存储验证（config_for 是 crate 内部 API——set 后 remove 验证幂等）
    assert!(remove_filter_config("c-107").is_ok());
}

// TC-093: decrypt_enabled=false 全局禁用解密配置。
#[test]
fn tc093_decrypt_disabled_config() {
    let _serial = agentsandbox_proxy::response::debug::testing::serial_guard();
    let mut sc = SystemConfig::default();
    sc.feature.decrypt_enabled = false;
    set_system_config(sc).unwrap();
    let got = agentsandbox_proxy::system_config();
    assert!(!got.feature.decrypt_enabled);
    // 恢复
    set_system_config(SystemConfig::default()).unwrap();
}

// TC-094: socks5_enabled=false 配置。
#[test]
fn tc094_socks5_disabled_config() {
    let _serial = agentsandbox_proxy::response::debug::testing::serial_guard();
    let mut sc = SystemConfig::default();
    sc.feature.socks5_enabled = false;
    set_system_config(sc).unwrap();
    let got = agentsandbox_proxy::system_config();
    assert!(!got.feature.socks5_enabled);
    set_system_config(SystemConfig::default()).unwrap();
}

// TC-116: debug_log_enabled=false 配置。
#[test]
fn tc116_debug_log_disabled_config() {
    let _serial = agentsandbox_proxy::response::debug::testing::serial_guard();
    let mut sc = SystemConfig::default();
    sc.debug_log.debug_log_enabled = false;
    set_system_config(sc).unwrap();
    let got = agentsandbox_proxy::system_config();
    assert!(!got.debug_log.debug_log_enabled);
    set_system_config(SystemConfig::default()).unwrap();
}

// TC-117: debug_log_level 配置。
#[test]
fn tc117_debug_log_level_config() {
    let _serial = agentsandbox_proxy::response::debug::testing::serial_guard();
    let mut sc = SystemConfig::default();
    sc.debug_log.debug_log_level = "warn".to_string();
    set_system_config(sc).unwrap();
    let got = agentsandbox_proxy::system_config();
    assert_eq!(got.debug_log.debug_log_level, "warn");
    set_system_config(SystemConfig::default()).unwrap();
}

// TC-119: 审计/调试日志分离独立配置。
#[test]
fn tc119_audit_debug_independent() {
    let _serial = agentsandbox_proxy::response::debug::testing::serial_guard();
    let mut sc = SystemConfig::default();
    sc.audit.audit_enabled = true;
    sc.debug_log.debug_log_enabled = false;
    set_system_config(sc).unwrap();
    let got = agentsandbox_proxy::system_config();
    assert!(got.audit.audit_enabled);
    assert!(!got.debug_log.debug_log_enabled);
    // 反转
    let mut sc2 = SystemConfig::default();
    sc2.audit.audit_enabled = false;
    sc2.debug_log.debug_log_enabled = true;
    set_system_config(sc2).unwrap();
    let got2 = agentsandbox_proxy::system_config();
    assert!(!got2.audit.audit_enabled);
    assert!(got2.debug_log.debug_log_enabled);
    set_system_config(SystemConfig::default()).unwrap();
}

// TC-062: CL/TE 冲突配置。
#[test]
fn tc062_cl_te_conflict_block_config() {
    let sc = SystemConfig::default();
    assert_eq!(sc.protocol_security.cl_te_conflict_action, "block");
}

// TC-121: cl_te_conflict_action=allow 配置。
#[test]
fn tc121_cl_te_allow_config() {
    let _serial = agentsandbox_proxy::response::debug::testing::serial_guard();
    let mut sc = SystemConfig::default();
    sc.protocol_security.cl_te_conflict_action = "allow".to_string();
    set_system_config(sc).unwrap();
    let got = agentsandbox_proxy::system_config();
    assert_eq!(got.protocol_security.cl_te_conflict_action, "allow");
    set_system_config(SystemConfig::default()).unwrap();
}

// TC-070: SNI/Host 不一致配置。
#[test]
fn tc070_sni_host_mismatch_block_config() {
    let sc = SystemConfig::default();
    assert_eq!(sc.protocol_security.sni_host_mismatch_action, "block");
}

// SystemConfig serde 默认值完整性。
#[test]
fn system_config_serde_full_defaults() {
    let json = serde_json::to_string(&SystemConfig::default()).unwrap();
    let back: SystemConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, SystemConfig::default());
    let empty: SystemConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(empty, SystemConfig::default());
}

// SystemConfig 部分注入（仅 feature 子结构）。
#[test]
fn system_config_partial_inject() {
    let json = r#"{"feature":{"decrypt_enabled":false}}"#;
    let sc: SystemConfig = serde_json::from_str(json).unwrap();
    assert!(!sc.feature.decrypt_enabled);
    assert!(sc.feature.socks5_enabled); // 默认
    assert_eq!(sc.connection.ask_timeout, 10); // 默认
}
