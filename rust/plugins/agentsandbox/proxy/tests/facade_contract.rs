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

//! lib 门面契约测试（容器端点模型：TC1/TC2/TC3/TC5/TC9 重构版 +
//! proxy_init 校验）。

use std::sync::Arc;

use agentsandbox_proxy::config::global_config::testing::{self, InstalledRuntime};
use agentsandbox_proxy::config::global_config::Registry;
use agentsandbox_proxy::config::policy::ConfigError;
use agentsandbox_proxy::response::{LogEvent, LogHandler, LogHandlerError};
use agentsandbox_proxy::config::cert::ContainerCertServices;
use agentsandbox_proxy::PolicyKeyResolver;
use agentsandbox_proxy::{
    CaCert, FilterConfig, HostRule, HostType, InferenceRoute, Policy, RuleAction, RuleSet,
    TargetRule,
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

fn invalid_fc() -> FilterConfig {
    let mut fc = valid_fc("a.com");
    fc.rule_list[0].name = String::new();
    fc
}

fn noop_sink() -> LogHandler {
    Arc::new(|_event: &LogEvent| -> Result<(), LogHandlerError> { Ok(()) })
}

fn noop_resolver() -> PolicyKeyResolver {
    Arc::new(|_src, _dst, _proto, _ctx| {
        Some(agentsandbox_proxy::ResolverOutput {
            key: "c-001".to_string(),
            flow_info: vec![],
        })
    })
}

fn ca() -> CaCert {
    CaCert {
        cert_pem: vec![0x30, 0x82],
        key_pem: vec![0x30, 0x82],
    }
}

fn install_registry() -> (Arc<Registry>, Arc<ContainerCertServices>, InstalledRuntime) {
    let registry = Arc::new(Registry::new());
    let cert_services = Arc::new(ContainerCertServices::new());
    let rt = testing::install(Some((registry.clone(), cert_services.clone())));
    (registry, cert_services, rt)
}

// TC1（重构版）：完整初始化序列——set_filter_config → set_ca
// → register_log_handler → register_identity_resolver，直接落到 Registry。
#[test]
fn tc1_container_api_delegation() {
    let (_reg, _cert, _rt) = install_registry();

    agentsandbox_proxy::set_filter_config("c-001", valid_fc("api.example.com")).unwrap();
    agentsandbox_proxy::set_ca(&ca().cert_pem, &ca().key_pem).unwrap();
    agentsandbox_proxy::register_log_handler(noop_sink());
    agentsandbox_proxy::register_identity_resolver(noop_resolver(), None);

    let fc = agentsandbox_proxy::config::policy::config_for("c-001");
    assert!(fc.is_some());
}

// TC2：门面参数校验——非法入参在门面拦截（不触达内部注册面）。
#[test]
fn tc2_facade_parameter_validation() {
    let (_reg, _cert, _rt) = install_registry();

    // policy_key 空串 → Format。
    assert_eq!(
        agentsandbox_proxy::set_filter_config("", valid_fc("a.com")),
        Err(ConfigError::Format)
    );
    // K10 结构非法 → Format（门面拦截）。
    assert_eq!(
        agentsandbox_proxy::set_filter_config("c-001", invalid_fc()),
        Err(ConfigError::Format)
    );
    // 未落库。
    assert!(agentsandbox_proxy::config::policy::config_for("c-001").is_none());
}

// TC3：set 结构非法 → Err(Format)，旧配置保持。
#[test]
fn tc3_set_invalid_structure_keeps_old() {
    let (_reg, _cert, _rt) = install_registry();

    // 预置旧配置。
    agentsandbox_proxy::set_filter_config("c-001", valid_fc("old.com")).unwrap();

    assert_eq!(
        agentsandbox_proxy::set_filter_config("c-002", invalid_fc()),
        Err(ConfigError::Format)
    );
    // 旧配置保持。
    let fc = agentsandbox_proxy::config::policy::config_for("c-001").unwrap();
    assert_eq!(fc.rule_list[0].host.context.as_deref(), Some("old.com"));
}

// TC5（重构版）：remove 无该容器配置 → Err(NotFound)。
#[test]
fn tc5_remove_missing_container_policy() {
    let (_reg, _cert, _rt) = install_registry();

    assert_eq!(
        agentsandbox_proxy::remove_filter_config("c-none"),
        Err(ConfigError::NotFound)
    );
    // 已注册容器 remove 成功。
    agentsandbox_proxy::set_filter_config("c-001", valid_fc("a.com")).unwrap();
    assert!(agentsandbox_proxy::remove_filter_config("c-001").is_ok());
    assert_eq!(
        agentsandbox_proxy::remove_filter_config("c-001"),
        Err(ConfigError::NotFound)
    );
}

// TC9：惰性初始化时序——未显式初始化时首次调用 API 自动初始化生产
// 运行态（不 panic，委托成功——生产 Registry 路径）。
#[test]
fn tc9_lazy_initialization() {
    let _rt = testing::clear();
    // 首次调用：惰性初始化（生产 Registry）+ 成功。
    assert!(agentsandbox_proxy::set_filter_config("c-001", valid_fc("a.com")).is_ok());
    assert!(agentsandbox_proxy::remove_filter_config("c-001").is_ok());
    assert_eq!(
        agentsandbox_proxy::remove_filter_config("c-001"),
        Err(ConfigError::NotFound)
    );
}

// set_inference_routes 契约（2026-12 职责拆分后承接路由条目校验）：
// host/url 空条目过滤丢弃（防静默失效），合法条目完整保留。
#[test]
fn set_inference_routes_filters_invalid_entries() {
    let route = |host: &str, url: &str| InferenceRoute {
        host: host.to_string(),
        url: url.to_string(),
    };

    // 空 host / 空 url 条目被丢弃；合法条目保留。
    agentsandbox_proxy::set_inference_routes(
        vec![
            route("", "/v1/chat"),
            route("api.example.com", ""),
            route("api.example.com", "/v1/chat"),
        ],
        None,
    );
    let stored = agentsandbox_proxy::config::inference::production_inference_routes();
    assert_eq!(
        stored,
        vec![route("api.example.com", "/v1/chat")],
        "空 host/url 条目须被过滤"
    );
    // 清理（进程级全局态——不影响后续测试的前提是无其他路由消费者）。
    agentsandbox_proxy::set_inference_routes(vec![], None);
}

// TC10（2026-12）：set_system_config / register_ask_handler 门面委托。
#[test]
fn tc10_system_config_and_ask_handler_delegation() {
    let (reg, _cert, _rt) = install_registry();

    // set_system_config：直通 + 状态落 Registry。
    agentsandbox_proxy::set_system_config(agentsandbox_proxy::SystemConfig {
        feature_config: agentsandbox_proxy::FeatureConfig {
            decrypt_enabled: false,
        },
        ask_timeout_ms: 42_000,
    })
    .unwrap();
    let stored = reg.system_config();
    assert!(!stored.feature_config.decrypt_enabled);
    assert_eq!(stored.ask_timeout_ms, 42_000);

    // register_ask_handler：直通（重复注册覆盖语义归 Registry 单测）。
    struct NopAsk;
    #[async_trait::async_trait]
    impl agentsandbox_proxy::ActionAskHandler for NopAsk {
        async fn ask(
            &self,
            _req: agentsandbox_proxy::ActionAskRequest,
        ) -> agentsandbox_proxy::ActionAskResponse {
            agentsandbox_proxy::ActionAskResponse {
                action: agentsandbox_proxy::AskAction::Deny,
                reason: "nop".to_string(),
            }
        }
    }
    agentsandbox_proxy::register_ask_handler(Arc::new(NopAsk));

    assert!(reg.ask_handler().is_some());
}
