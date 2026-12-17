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
//! 审计与动态证书签发（统一服务路径：端口监听 + 当前全局配置）。
//! 日志（审计 + 运行日志[四级 debug/info/warn/error]）统一经 [`logging`]
//! 模块以 [`facade::register_log_sink`] 回调交付（**必需 API**——未注册
//! 时审计 fail-closed）。
//! 架构决策见 `.sdd/SR.IR20260711000103.001`（SR-design v2.4）。

pub mod ask;
pub mod block_response;
pub mod cert;
pub mod error;
pub mod facade;
pub mod filter;
pub mod forward;
pub mod inference_uds;
pub mod logging;
pub mod mitm;
pub mod model;
pub mod server;
pub(crate) mod lock_util;
pub mod registry;
pub mod sni_peek;

pub use error::{BindError, CaError, ConfigError};
pub use model::{
    Action, AuditEntryType, AuditLogEntry, BinaryRule, CaCert, Decision, FeatureConfig,
    FilterConfig, HostRule, HostType, InferenceRoute, ListenSpec, Policy, Protocol, ProxyConfig,
    Reason, ResolverOutput, RuleAction, RuleSet, SystemConfig, TargetRule, SCENARIO_LIB,
};
pub use cert::{parse_ca, CertCache, CertIssuer, CertService, ParsedCa};
pub use registry::{Registry, Resolver};
pub use facade::{
    bind_listener, proxy_init, register_ask_handler, register_identity_resolver,
    register_log_sink, remove_container_policy, set_api_key, set_container_ca,
    set_container_config, set_system_config,
};
pub use facade::ProxyInitError;
// API key 管理契约类型（inference crate 契约面经 proxy 根部重导出——
// 集成方单一引入面，2026-09-17）。
pub use agentsandbox_inference::{ApiKeyAction, ApiKeyError, ApiKeyItem, ApiKeyRequest};
pub use ask::{
    ActionAskHandler, ActionAskRequest, ActionAskResponse, AskAction, ConnectionInfo, RequestInfo,
};
pub use inference_uds::{MSG_TYPE_API_KEY, MSG_TYPE_ROUTE, UdsEnvelope};
pub use logging::{LogEvent, LogKind, LogLevel, LogSink, LogSinkError};
