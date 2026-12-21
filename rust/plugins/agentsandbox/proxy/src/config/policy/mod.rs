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

//! 过滤策略层：数据结构 + 结构校验（define）与四维匹配器 + 规则求值
//! 引擎（matcher）。

pub mod define;
pub mod matcher;

pub use define::{validate_filter_config, ConfigError, FilterConfig};
pub use matcher::{evaluate, evaluate_host_only};

// ===== 运行态 API（配置管理面）=====

use std::collections::HashMap;
use std::sync::RwLock;

/// 策略配置存储（policy_key → FilterConfig）。
static CONFIGS: std::sync::OnceLock<RwLock<HashMap<String, FilterConfig>>> =
    std::sync::OnceLock::new();

/// 取策略配置存储锁（惰性初始化）。
fn configs_lock() -> &'static RwLock<HashMap<String, FilterConfig>> {
    CONFIGS.get_or_init(|| RwLock::new(HashMap::new()))
}

/// 取策略配置存储（惰性初始化）。
fn configs() -> std::sync::RwLockWriteGuard<'static, HashMap<String, FilterConfig>> {
    crate::utils::lock::recovered(configs_lock().write(), "policy_configs")
}

/// 设置容器过滤配置（同 key 覆盖）。
///
/// 参数校验：policy_key 非空；结构经 K10 校验（uri 模式等）——非法返回
/// [`ConfigError::Format`] 且保持该 key 旧配置（fail-closed）。
pub fn set_filter_config(policy_key: &str, fc: FilterConfig) -> Result<(), ConfigError> {
    if policy_key.is_empty() {
        return Err(ConfigError::Format);
    }
    validate_filter_config(&fc)?;
    let mut configs = configs();
    configs.insert(policy_key.to_string(), fc);
    Ok(())
}

/// 清除容器过滤配置：无该 key 配置返回 [`ConfigError::NotFound`]（幂等语义，
/// 调用方可忽略）；清除后该 key 流量 fail-closed（config_not_found）。
pub fn remove_filter_config(policy_key: &str) -> Result<(), ConfigError> {
    let mut configs = configs();
    match configs.remove(policy_key) {
        Some(_) => Ok(()),
        None => Err(ConfigError::NotFound),
    }
}

/// 取容器过滤配置快照（服务管道按连接解析的 policy_key 查询）。
pub fn config_for(policy_key: &str) -> Option<FilterConfig> {
    let configs = crate::utils::lock::recovered(configs_lock().read(), "policy_configs");
    configs.get(policy_key).cloned()
}
