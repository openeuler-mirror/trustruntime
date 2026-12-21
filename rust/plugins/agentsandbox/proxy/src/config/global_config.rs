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

//! 系统级配置（10 子结构，默认值按安全策略配置）。

use std::sync::{Arc, OnceLock, RwLock};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// 系统级配置注入错误。
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum SystemConfigError {
    #[error("system_config_invalid")]
    Invalid,
}

// ===== 10 子结构 =====

/// 代理模式配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyModeConfig {
    #[serde(default)]
    pub proxy_mode: String,
}

impl Default for ProxyModeConfig {
    fn default() -> Self {
        Self { proxy_mode: "explicit".to_string() }
    }
}

/// 特性开关配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureConfig {
    #[serde(default = "default_true")]
    pub decrypt_enabled: bool,
    #[serde(default = "default_true")]
    pub socks5_enabled: bool,
}

impl Default for FeatureConfig {
    fn default() -> Self {
        Self { decrypt_enabled: true, socks5_enabled: true }
    }
}

fn default_true() -> bool {
    true
}

/// 连接与并发配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionConfig {
    #[serde(default)]
    pub connection_timeout: u64,
    #[serde(default)]
    pub ask_timeout: u64,
    #[serde(default)]
    pub worker_threads: usize,
    #[serde(default)]
    pub max_concurrent_connections: usize,
    #[serde(default)]
    pub max_connections_per_policy: usize,
    #[serde(default)]
    pub max_policies: usize,
    #[serde(default)]
    pub udp_relay_timeout: u64,
    #[serde(default)]
    pub max_udp_relay_payload: usize,
    #[serde(default)]
    pub dataguard_timeout: u64,
    #[serde(default)]
    pub heartbeat_interval: u64,
    #[serde(default)]
    pub heartbeat_timeout: u64,
    #[serde(default)]
    pub max_streams_per_connection: usize,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            connection_timeout: 30,
            ask_timeout: 10,
            worker_threads: 4,
            max_concurrent_connections: 10000,
            max_connections_per_policy: 500,
            max_policies: 16,
            udp_relay_timeout: 60,
            max_udp_relay_payload: 65535,
            dataguard_timeout: 5000,
            heartbeat_interval: 10,
            heartbeat_timeout: 30,
            max_streams_per_connection: 100,
        }
    }
}

/// 规则数量限制配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleLimitConfig {
    #[serde(default)]
    pub max_rulesets_per_policy: usize,
    #[serde(default)]
    pub max_targetrules_per_ruleset: usize,
    #[serde(default)]
    pub max_binaryrules_per_ruleset: usize,
    #[serde(default)]
    pub max_inference_routes_per_policy: usize,
    #[serde(default)]
    pub max_retained_config_versions: usize,
}

impl Default for RuleLimitConfig {
    fn default() -> Self {
        Self {
            max_rulesets_per_policy: 64,
            max_targetrules_per_ruleset: 128,
            max_binaryrules_per_ruleset: 64,
            max_inference_routes_per_policy: 16,
            max_retained_config_versions: 16,
        }
    }
}

/// 协议安全配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolSecurityConfig {
    #[serde(default)]
    pub sni_host_mismatch_action: String,
    #[serde(default)]
    pub cl_te_conflict_action: String,
}

impl Default for ProtocolSecurityConfig {
    fn default() -> Self {
        Self {
            sni_host_mismatch_action: "block".to_string(),
            cl_te_conflict_action: "block".to_string(),
        }
    }
}

/// 缓存配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheConfig {
    #[serde(default)]
    pub cert_cache_capacity: usize,
    #[serde(default)]
    pub cert_cache_ttl: u64,
    #[serde(default)]
    pub dns_cache_capacity: usize,
    #[serde(default)]
    pub dns_cache_ttl: u64,
    #[serde(default)]
    pub response_action_cache_max_size: usize,
    #[serde(default)]
    pub response_action_cache_timeout: u64,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            cert_cache_capacity: 1024,
            cert_cache_ttl: 3600,
            dns_cache_capacity: 1024,
            dns_cache_ttl: 60,
            response_action_cache_max_size: 0,
            response_action_cache_timeout: 300,
        }
    }
}

/// 上游代理配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamProxyConfig {
    #[serde(default)]
    pub upstream_pool_max_idle_per_host: usize,
    #[serde(default)]
    pub upstream_pool_idle_timeout: u64,
}

impl Default for UpstreamProxyConfig {
    fn default() -> Self {
        Self {
            upstream_pool_max_idle_per_host: 4,
            upstream_pool_idle_timeout: 60,
        }
    }
}

/// 审计日志配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditConfig {
    #[serde(default)]
    pub audit_enabled: bool,
    #[serde(default)]
    pub audit_fail_closed: bool,
    #[serde(default)]
    pub audit_level_filter: String,
    #[serde(default)]
    pub protocol_filter: Vec<String>,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            audit_enabled: true,
            audit_fail_closed: true,
            audit_level_filter: "all".to_string(),
            protocol_filter: Vec::new(),
        }
    }
}

/// 全局策略配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalPolicyConfig {
    #[serde(default)]
    pub unmatched_policy_action: String,
    #[serde(default)]
    pub default_action_default: String,
}

impl Default for GlobalPolicyConfig {
    fn default() -> Self {
        Self {
            unmatched_policy_action: "block".to_string(),
            default_action_default: "block".to_string(),
        }
    }
}

/// 调试日志配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugLogConfig {
    #[serde(default)]
    pub debug_log_enabled: bool,
    #[serde(default)]
    pub debug_log_level: String,
}

impl Default for DebugLogConfig {
    fn default() -> Self {
        Self {
            debug_log_enabled: true,
            debug_log_level: "error".to_string(),
        }
    }
}

// ===== 顶层结构 =====

/// 系统级配置（10 子结构）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemConfig {
    #[serde(default)]
    pub proxy_mode: ProxyModeConfig,
    #[serde(default)]
    pub feature: FeatureConfig,
    #[serde(default)]
    pub connection: ConnectionConfig,
    #[serde(default)]
    pub rule_limit: RuleLimitConfig,
    #[serde(default)]
    pub protocol_security: ProtocolSecurityConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub upstream_proxy: UpstreamProxyConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub global_policy: GlobalPolicyConfig,
    #[serde(default)]
    pub debug_log: DebugLogConfig,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            proxy_mode: ProxyModeConfig::default(),
            feature: FeatureConfig::default(),
            connection: ConnectionConfig::default(),
            rule_limit: RuleLimitConfig::default(),
            protocol_security: ProtocolSecurityConfig::default(),
            cache: CacheConfig::default(),
            upstream_proxy: UpstreamProxyConfig::default(),
            audit: AuditConfig::default(),
            global_policy: GlobalPolicyConfig::default(),
            debug_log: DebugLogConfig::default(),
        }
    }
}

// ===== 系统配置单例 =====

static SYSTEM_CONFIG: OnceLock<RwLock<SystemConfig>> = OnceLock::new();

fn system_config_lock() -> &'static RwLock<SystemConfig> {
    SYSTEM_CONFIG.get_or_init(|| RwLock::new(SystemConfig::default()))
}

/// 设置系统级配置（热更新即时生效）。
pub fn set_system_config(config: SystemConfig) -> Result<(), SystemConfigError> {
    crate::log_info!(
        "registry",
        "system config updated: decrypt_enabled={} ask_timeout={}",
        config.feature.decrypt_enabled,
        config.connection.ask_timeout
    );
    *crate::utils::lock::recovered(system_config_lock().write(), "system_config") = config;
    Ok(())
}

/// 取系统级配置快照。
pub fn system_config() -> SystemConfig {
    crate::utils::lock::recovered(system_config_lock().read(), "system_config").clone()
}

// ===== 测试注入缝 =====

#[cfg(feature = "test-util")]
#[doc(hidden)]
pub mod testing {
    use std::sync::Arc;
    use super::*;

    static INSTALL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    pub struct InstalledRuntime {
        _guard: std::sync::MutexGuard<'static, ()>,
        previous: Option<Arc<Registry>>,
    }

    impl Drop for InstalledRuntime {
        fn drop(&mut self) {
            set_components_override(self.previous.take());
        }
    }

    pub fn clear() -> InstalledRuntime {
        let guard = INSTALL_LOCK.lock().expect("install lock poisoned");
        let previous = crate::utils::lock::recovered(COMPONENTS_OVERRIDE.read(), "components_override").clone().take();
        set_components_override(None);
        InstalledRuntime { _guard: guard, previous }
    }

    pub fn install(components: Option<Arc<Registry>>) -> InstalledRuntime {
        let guard = INSTALL_LOCK.lock().expect("install lock poisoned");
        let previous = crate::utils::lock::recovered(COMPONENTS_OVERRIDE.read(), "components_override").clone().take();
        set_components_override(components);
        InstalledRuntime { _guard: guard, previous }
    }

    pub fn install_fake_noop() -> InstalledRuntime {
        install(Some(Arc::new(Registry::new())))
    }
}

// ===== 向后兼容：Registry 保留为测试注入载体 =====

pub struct Registry;

impl Default for Registry {
    fn default() -> Self { Self }
}

impl Registry {
    pub fn new() -> Self { Self }

    pub fn set_system_config(&self, config: SystemConfig) -> Result<(), SystemConfigError> {
        set_system_config(config)
    }

    pub fn system_config(&self) -> SystemConfig {
        system_config()
    }
}

static COMPONENTS_OVERRIDE: RwLock<Option<Arc<Registry>>> = RwLock::new(None);

pub fn set_components_override(components: Option<Arc<Registry>>) {
    *crate::utils::lock::recovered(COMPONENTS_OVERRIDE.write(), "components_override") = components;
}

pub fn production_components() -> Arc<Registry> {
    if let Some(c) = crate::utils::lock::recovered(COMPONENTS_OVERRIDE.read(), "components_override").as_ref() {
        return c.clone();
    }
    static REGISTRY: OnceLock<Arc<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Arc::new(Registry::new())).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_config_defaults() {
        let d = SystemConfig::default();
        assert_eq!(d.proxy_mode.proxy_mode, "explicit");
        assert!(d.feature.decrypt_enabled);
        assert!(d.feature.socks5_enabled);
        assert_eq!(d.connection.connection_timeout, 30);
        assert_eq!(d.connection.ask_timeout, 10);
        assert_eq!(d.connection.worker_threads, 4);
        assert_eq!(d.connection.max_concurrent_connections, 10000);
        assert_eq!(d.connection.max_connections_per_policy, 500);
        assert_eq!(d.connection.max_policies, 16);
        assert_eq!(d.connection.udp_relay_timeout, 60);
        assert_eq!(d.connection.max_udp_relay_payload, 65535);
        assert_eq!(d.connection.dataguard_timeout, 5000);
        assert_eq!(d.connection.heartbeat_interval, 10);
        assert_eq!(d.connection.heartbeat_timeout, 30);
        assert_eq!(d.connection.max_streams_per_connection, 100);
        assert_eq!(d.rule_limit.max_rulesets_per_policy, 64);
        assert_eq!(d.rule_limit.max_targetrules_per_ruleset, 128);
        assert_eq!(d.rule_limit.max_binaryrules_per_ruleset, 64);
        assert_eq!(d.rule_limit.max_inference_routes_per_policy, 16);
        assert_eq!(d.rule_limit.max_retained_config_versions, 16);
        assert_eq!(d.protocol_security.sni_host_mismatch_action, "block");
        assert_eq!(d.protocol_security.cl_te_conflict_action, "block");
        assert_eq!(d.cache.cert_cache_capacity, 1024);
        assert_eq!(d.cache.cert_cache_ttl, 3600);
        assert_eq!(d.cache.dns_cache_capacity, 1024);
        assert_eq!(d.cache.dns_cache_ttl, 60);
        assert_eq!(d.cache.response_action_cache_max_size, 0);
        assert_eq!(d.cache.response_action_cache_timeout, 300);
        assert_eq!(d.upstream_proxy.upstream_pool_max_idle_per_host, 4);
        assert_eq!(d.upstream_proxy.upstream_pool_idle_timeout, 60);
        assert!(d.audit.audit_enabled);
        assert!(d.audit.audit_fail_closed);
        assert_eq!(d.audit.audit_level_filter, "all");
        assert!(d.audit.protocol_filter.is_empty());
        assert_eq!(d.global_policy.unmatched_policy_action, "block");
        assert_eq!(d.global_policy.default_action_default, "block");
        assert!(d.debug_log.debug_log_enabled);
        assert_eq!(d.debug_log.debug_log_level, "error");
    }

    #[test]
    fn system_config_serde_defaults() {
        let back: SystemConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(back, SystemConfig::default());
    }

    #[test]
    fn system_config_set_and_query() {
        let _serial = crate::response::debug::testing::serial_guard();
        let reg = Registry::new();
        let d = reg.system_config();
        assert!(d.feature.decrypt_enabled);
        let mut new_config = SystemConfig::default();
        new_config.feature.decrypt_enabled = false;
        new_config.connection.ask_timeout = 42;
        reg.set_system_config(new_config).unwrap();
        let got = reg.system_config();
        assert!(!got.feature.decrypt_enabled);
        assert_eq!(got.connection.ask_timeout, 42);
    }
}
