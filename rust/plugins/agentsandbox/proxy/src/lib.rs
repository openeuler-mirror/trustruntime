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
//! 模块以 [`config::global_config::register_log_handler`] 回调交付（**必需
//! API**——未注册时审计 fail-closed）。
//! 结构分层（utils/context → response → config → forward → proto →
//! init）见 `.sdd/architecture/proxy.md`；架构决策见
//! `.sdd/SR.IR20260711000103.001`（SR-design v2.4）。

// 模块声明顺序：`#[macro_export]` 宏（response::debug 的 log_*!）依赖
// 编译顺序——宏定义模块（response）必须先于全部使用方声明。
pub mod response;

pub mod ask;
pub mod config;
pub mod context;
pub mod forward;
pub mod init;
pub mod proto;
pub mod utils;

// ===== proxy 初始化（SR §4.0.3a）=====
pub use config::global_config::BindError;
pub use init::{bind_listener, ListenSpec};
pub use init::{proxy_init, ProxyInitError};

// ===== 配置管理 API（SR §4.7）=====
pub use config::global_config::ConfigError;
pub use config::global_config::Registry;
pub use config::global_config::{remove_filter_config, set_filter_config};
pub use config::policy::define::FilterConfig;

// ===== 系统规格配置 =====
pub use config::global_config::{set_system_config, SystemConfig};
pub use config::global_config::FeatureConfig;

// ===== ask模式回调 =====
pub use config::global_config::register_ask_handler;
pub use ask::{
    ActionAskHandler, ActionAskRequest, ActionAskResponse, AskAction, ConnectionInfo, RequestInfo,
};

// ===== 日志回调注册 API（SR §4.10）=====
pub use config::global_config::register_log_handler;
pub use response::{LogEvent, LogHandler, LogHandlerError, LogKind, LogLevel};

// ===== 审计日志类型（SR §4.9）=====
pub use response::audit::SCENARIO_LIB;
pub use response::{Action, Decision, Reason};
pub use response::{AuditEntryType, AuditLogEntry};

// ===== 策略获取注册 API（SR §4.12）=====
pub use config::global_config::register_identity_resolver;
pub use config::global_config::{FlowInfoType, Protocol};
pub use config::global_config::{PolicyKeyResolver, ResolverOutput};

// ===== CA 注入 API（SR §4.1）=====
pub use config::global_config::set_ca;
pub use utils::cert::{parse_ca, CertCache, CertIssuer, CertService, ParsedCa};
pub use utils::cert::{CaCert, CaError};

// ===== 推理路由配置 API（SR §4.17）=====
pub use config::global_config::set_api_key;
pub use config::global_config::set_inference_routes;
pub use config::global_config::InferenceRoute;

// ===== API key 管理契约类型（inference crate 契约面经 proxy 根部
// 重导出——集成方单一引入面，2026-09-17）=====
pub use agentsandbox_inference::{ApiKeyAction, ApiKeyError, ApiKeyItem, ApiKeyRequest};

// ===== UDS 信封协议常量与类型（SR §4.17，AR-005）=====
pub use utils::inference_uds::{UdsEnvelope, MSG_TYPE_API_KEY, MSG_TYPE_ROUTE};

// ===== 过滤策略类型（配置交付契约，SR §4.7 配套）=====
pub use config::policy::define::{
    BinaryRule, HostRule, HostType, Policy, RuleAction, RuleSet, TargetRule,
};
