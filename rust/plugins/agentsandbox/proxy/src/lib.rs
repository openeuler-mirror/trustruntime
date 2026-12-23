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

//! AgentSandbox HTTPS 透明代理库（**仅以 crate 库形态交付**——集成方经
//! Cargo 引入，不作为独立进程）。
//!
//! 职责：对 Agent 出站 HTTPS 流量做 MITM 解密、四维过滤（domain/method/uri/binary）、
//! 审计与动态证书签发（统一服务路径：端口监听 + 全局运行态单例）。
//! 日志（审计 + 运行日志[四级 debug/info/warn/error]）统一经 [`response`]
//! 模块以 [`response::register_log_handler`] 回调交付（**必需
//! API**——未注册时审计 fail-closed）。
//! 结构分层（utils → response → config → forward → proto →
//! init）见 `.sdd/architecture/proxy.md`；架构决策见
//! `.sdd/SR.IR20260711000103.001`（SR-design v2.4）。

// 模块声明顺序：`#[macro_export]` 宏（response::debug 的 log_*!）依赖
// 编译顺序——宏定义模块（response）必须先于全部使用方声明。
pub mod response;

mod config;
mod forward;
pub mod init;
mod proto;
mod utils;

// ===== proxy 初始化（SR §4.0.3a）=====
pub use init::{bind_listener, BindError, ListenSpec};
pub use init::{proxy_init, ProxyInitError};

// ===== 系统规格配置 =====
pub use config::global_config::{set_system_config, system_config, SystemConfig};
pub use config::global_config::{
    AuditConfig, CacheConfig, ConnectionConfig, DebugLogConfig, FeatureConfig, GlobalPolicyConfig,
    ProtocolSecurityConfig, ProxyModeConfig, RuleLimitConfig, SystemConfigError,
    UpstreamProxyConfig,
};

// ===== 配置管理 API（SR §4.7）=====
pub use config::policy::define::{
    BinaryRule, FilterConfig, HostRule, HostType, Policy, RuleAction, RuleSet, TargetRule,
};
pub use config::policy::{remove_filter_config, set_filter_config, ConfigError};

// ===== CA 注入 API（SR §4.1）=====
pub use config::cert::{set_ca, CaCert, CertError};

// ===== 策略获取注册 API（SR §4.12）=====
pub use config::streams_handler::register_identity_resolver;
pub use config::streams_handler::{FlowInfoType, PolicyKeyResolver, Protocol, ResolverOutput};

// ===== ask 模式回调 =====
pub use config::streams_handler::register_ask_handler;
pub use config::streams_handler::{
    ActionAskHandler, ActionAskRequest, ActionAskResponse, AskAction, ConnectionInfo,
    MatchedDimension,
};

// ===== 日志回调注册 API（SR §4.10）=====
pub use response::register_log_handler;
pub use response::{LogEvent, LogHandler, LogHandlerError, LogKind, LogLevel};

// ===== 推理路由配置 API（SR §4.17）=====
pub use config::inference::{set_inference_routes, InferenceRoute};
pub use forward::inference_uds::{set_api_key, set_inference_router_override};
