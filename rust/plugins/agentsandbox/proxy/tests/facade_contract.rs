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

use agentsandbox_proxy::FlowInfoType;
use std::sync::{Arc, Mutex};

use agentsandbox_proxy::config::global_config::testing::{self, InstalledRuntime};
use agentsandbox_proxy::config::global_config::ConfigError;
use agentsandbox_proxy::config::global_config::RuntimeRegistry;
use agentsandbox_proxy::response::{LogEvent, LogHandler, LogHandlerError};
use agentsandbox_proxy::utils::cert::CaError;
use agentsandbox_proxy::PolicyKeyResolver;
use agentsandbox_proxy::{
    CaCert, FilterConfig, HostRule, HostType, InferenceRoute, Policy, RuleAction, RuleSet,
    TargetRule,
};

/// fake 记录的委托调用（入参摘要）。
#[derive(Debug, Clone, PartialEq)]
enum Call {
    SetConfig(String),
    RemovePolicy(String),
    SetCa(String),
    RegisterIdentityResolver,
    RegisterLogSink,
    SetSystemConfig,
    RegisterAskHandler,
}

/// fake 运行态（记录委托序列与配置状态）。
struct FakeRegistry {
    calls: Mutex<Vec<Call>>,
    config: Mutex<Option<(String, FilterConfig)>>,
    ca: Mutex<Option<String>>,
    system_config: Mutex<Option<agentsandbox_proxy::SystemConfig>>,
}

impl FakeRegistry {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            config: Mutex::new(None),
            ca: Mutex::new(None),
            system_config: Mutex::new(None),
        })
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

impl RuntimeRegistry for FakeRegistry {
    fn set_filter_config(&self, policy_key: &str, fc: FilterConfig) -> Result<(), ConfigError> {
        self.calls
            .lock()
            .unwrap()
            .push(Call::SetConfig(policy_key.to_string()));
        *self.config.lock().unwrap() = Some((policy_key.to_string(), fc));
        Ok(())
    }

    fn remove_filter_config(&self, policy_key: &str) -> Result<(), ConfigError> {
        self.calls
            .lock()
            .unwrap()
            .push(Call::RemovePolicy(policy_key.to_string()));
        let mut config = self.config.lock().unwrap();
        match config.take() {
            Some((existing, _)) if existing == policy_key => Ok(()),
            _ => Err(ConfigError::NotFound),
        }
    }

    fn set_ca(&self, policy_key: &str, _ca: CaCert) -> Result<(), CaError> {
        self.calls
            .lock()
            .unwrap()
            .push(Call::SetCa(policy_key.to_string()));
        *self.ca.lock().unwrap() = Some(policy_key.to_string());
        Ok(())
    }

    fn register_identity_resolver(
        &self,
        _resolver: PolicyKeyResolver,
        _ctx: Option<Arc<dyn std::any::Any + Send + Sync>>,
    ) {
        self.calls
            .lock()
            .unwrap()
            .push(Call::RegisterIdentityResolver);
    }

    fn register_log_handler(&self, _sink: LogHandler) {
        self.calls.lock().unwrap().push(Call::RegisterLogSink);
    }

    fn set_system_config(&self, config: agentsandbox_proxy::SystemConfig) {
        self.calls.lock().unwrap().push(Call::SetSystemConfig);
        *self.system_config.lock().unwrap() = Some(config);
    }

    fn register_ask_handler(&self, _handler: Arc<dyn agentsandbox_proxy::ask::ActionAskHandler>) {
        self.calls.lock().unwrap().push(Call::RegisterAskHandler);
    }
}

fn valid_fc(domain: &str) -> FilterConfig {
    FilterConfig {
        default_policy: Policy::Deny,
        rule_list: vec![RuleSet {
            rule_id: None,
            name: "allow".to_string(),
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

/// path 多星（K10 非法结构）的 fc。
fn invalid_fc() -> FilterConfig {
    FilterConfig {
        default_policy: Policy::Deny,
        rule_list: vec![RuleSet {
            rule_id: None,
            name: "bad".to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some("a.com".to_string()),
                prio: 100,
            },
            targetrules: vec![TargetRule {
                method: "*".to_string(),
                path: "*v1*".to_string(),
                action: RuleAction::Allow,
            }],
            binaryrules: vec![],
            port: None,
        }],
    }
}

fn noop_sink() -> LogHandler {
    Arc::new(|_event: &LogEvent| Ok::<(), LogHandlerError>(()))
}

fn noop_resolver() -> PolicyKeyResolver {
    Arc::new(|_src, _dst, _proto, _ctx| {
        Some(agentsandbox_proxy::ResolverOutput {
            key: "c-001".to_string(),
            flow_info: vec![FlowInfoType::BinaryPath("/usr/bin/python3".to_string())],
        })
    })
}

fn ca() -> CaCert {
    CaCert {
        cert_pem: vec![0x30, 0x82],
        key_pem: vec![0x30, 0x82],
    }
}

// TC1（重构版）：完整初始化序列——set_filter_config → set_ca
// → register_log_handler → register_identity_resolver，fake 收到对应委托。
#[test]
fn tc1_container_api_delegation() {
    let fake = FakeRegistry::new();
    let _rt: InstalledRuntime = testing::install(fake.clone());

    agentsandbox_proxy::set_filter_config("c-001", valid_fc("api.example.com")).unwrap();
    agentsandbox_proxy::set_ca("c-001", ca()).unwrap();
    agentsandbox_proxy::register_log_handler(noop_sink());
    agentsandbox_proxy::register_identity_resolver(noop_resolver(), None);

    assert_eq!(
        fake.calls(),
        vec![
            Call::SetConfig("c-001".to_string()),
            Call::SetCa("c-001".to_string()),
            Call::RegisterLogSink,
            Call::RegisterIdentityResolver,
        ],
        "委托序列与入参一致"
    );
    let (container, _fc) = fake.config.lock().unwrap().clone().unwrap();
    assert_eq!(container, "c-001");
}

// TC2：门面参数校验——非法入参在门面拦截（不触达内部注册面）。
#[test]
fn tc2_facade_parameter_validation() {
    let fake = FakeRegistry::new();
    let _rt = testing::install(fake.clone());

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
    // 委托未发生。
    assert!(fake.calls().is_empty(), "facade 校验应先于委托");
}

// TC3：set 结构非法 → Err(Format)，旧配置保持（委托不发生）。
#[test]
fn tc3_set_invalid_structure_keeps_old() {
    let fake = FakeRegistry::new();
    // 预置旧配置（fake 直接置态）。
    *fake.config.lock().unwrap() = Some(("c-001".to_string(), valid_fc("old.com")));
    let _rt = testing::install(fake.clone());

    assert_eq!(
        agentsandbox_proxy::set_filter_config("c-002", invalid_fc()),
        Err(ConfigError::Format)
    );
    // 委托未发生（无 SetConfig 调用）。
    assert!(fake.calls().is_empty());
    // 旧配置保持。
    let (container, fc) = fake.config.lock().unwrap().clone().unwrap();
    assert_eq!(container, "c-001");
    assert_eq!(fc.rule_list[0].host.context.as_deref(), Some("old.com"));
}

// TC5（重构版）：remove 无该容器配置 → Err(NotFound)。
#[test]
fn tc5_remove_missing_container_policy() {
    let fake = FakeRegistry::new();
    let _rt = testing::install(fake.clone());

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
    // 首次调用：惰性初始化（生产 Registry）+ 委托成功。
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
    let stored = agentsandbox_proxy::config::global_config::production_inference_routes();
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
    let fake = FakeRegistry::new();
    let _rt: InstalledRuntime = testing::install(fake.clone());

    // set_system_config：无校验（infallible）直通委托 + 状态落 fake。
    agentsandbox_proxy::set_system_config(agentsandbox_proxy::SystemConfig {
        feature_config: agentsandbox_proxy::FeatureConfig {
            decrypt_enabled: false,
        },
        ask_timeout_ms: 42_000,
    });
    let stored = fake.system_config.lock().unwrap().clone().unwrap();
    assert!(!stored.feature_config.decrypt_enabled);
    assert_eq!(stored.ask_timeout_ms, 42_000);

    // register_ask_handler：直通委托（重复注册覆盖语义归 Registry 单测）。
    struct NopAsk;
    #[async_trait::async_trait]
    impl agentsandbox_proxy::ask::ActionAskHandler for NopAsk {
        async fn ask(
            &self,
            _req: agentsandbox_proxy::ask::ActionAskRequest,
        ) -> agentsandbox_proxy::ask::ActionAskResponse {
            agentsandbox_proxy::ask::ActionAskResponse {
                action: agentsandbox_proxy::ask::AskAction::Deny,
                reason: "nop".to_string(),
            }
        }
    }
    agentsandbox_proxy::register_ask_handler(Arc::new(NopAsk));

    assert_eq!(
        fake.calls(),
        vec![Call::SetSystemConfig, Call::RegisterAskHandler],
        "新 API 委托序列一致"
    );
}
