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

//! 回调注册：策略身份解析（identity resolver）与 ask 异步询问。
//!
//! 回调按进程级单份存储，初始化期一次性注册。

use std::any::Any;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock, RwLock};

use serde::{Deserialize, Serialize};

// ===== identity resolver 相关类型 =====

/// 连接协议类型（[`PolicyKeyResolver`] 入参；当前监听统一 TCP）。
///
/// serde 小写形态 `"tcp"`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// TCP 连接。
    Tcp,
}

/// 流量信息类型枚举（[`ResolverOutput::flow_info`] 数组元素——
/// binaryrules 求值输入）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowInfoType {
    /// 触发连接的二进制文件路径（空串视为未解析——规则含 binary 条件
    /// 时按 binary_not_found fail-closed）。
    BinaryPath(String),
}

impl FlowInfoType {
    /// 二进制路径提取。
    pub fn binary_path(&self) -> Option<String> {
        let FlowInfoType::BinaryPath(p) = self;
        Some(p.clone())
    }
}

/// [`PolicyKeyResolver`] 回调输出：连接身份（策略 key）+ 流量信息列表。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverOutput {
    /// 策略 key（非空；`set_filter_config`/`set_ca` 的查表键）。
    pub key: String,
    /// 流量信息列表（binary 维度求值输入——[`FlowInfoType`]）。
    pub flow_info: Vec<FlowInfoType>,
}

/// 策略获取回调类型。
pub type PolicyKeyResolver = Arc<
    dyn Fn(
            SocketAddr,
            SocketAddr,
            Protocol,
            Option<&(dyn Any + Send + Sync)>,
        ) -> Option<ResolverOutput>
        + Send
        + Sync,
>;

// ===== ask 相关类型 =====

/// TCP 层流量信息（连接四元组摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub source: SocketAddr,
    pub target: SocketAddr,
    pub protocol: Protocol,
}

/// 命中维度枚举（ActionAskRequest.matched_dimensions 数组元素）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "lowercase")]
pub enum MatchedDimension {
    /// 命中的 host 域名。
    Host(String),
    /// 命中的 method+path。
    #[serde(rename = "targetrule")]
    TargetRule(String),
    /// 命中的 binary_path。
    #[serde(rename = "binaryrule")]
    BinaryRule(String),
    /// 未命中任何规则（default_action 触发）。
    Default,
}

/// ask 询问请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionAskRequest {
    /// TCP 层流量信息。
    pub connection: ConnectionInfo,
    /// 策略键（连接级 resolver 解析；配置/CA 查表键）。
    pub policy_key: String,
    /// 命中的维度列表（≥1 个元素）。
    pub matched_dimensions: Vec<MatchedDimension>,
}

/// ask 询问响应动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AskAction {
    /// 放行。
    Allow,
    /// 拒绝。
    Deny,
    /// 告警（放行 + 审计标记 alert）。
    Alert,
}

/// ask 询问响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionAskResponse {
    /// 最终动作。
    pub action: AskAction,
    /// 决策原因（自由文本）。
    pub reason: String,
}

/// ask 异步询问回调（集成方注册；重复注册覆盖）。
#[async_trait::async_trait]
pub trait ActionAskHandler: Send + Sync {
    /// 异步询问：确认后返回最终动作。
    async fn ask(&self, req: ActionAskRequest) -> ActionAskResponse;
}

// ===== identity resolver =====

struct IdentityResolverSlot {
    resolver: PolicyKeyResolver,
    ctx: Option<Arc<dyn Any + Send + Sync>>,
}

static IDENTITY_RESOLVER: OnceLock<RwLock<Option<IdentityResolverSlot>>> = OnceLock::new();

fn identity_resolver_lock() -> &'static RwLock<Option<IdentityResolverSlot>> {
    IDENTITY_RESOLVER.get_or_init(|| RwLock::new(None))
}

/// 注册策略获取回调（K7）：**仅初始化期调用一次**，重复调用 panic。
///
/// 回调签名 `(source, target, protocol, ctx) -> Option<ResolverOutput>`：
/// - **source**：发起方地址（连接对端）；
/// - **target**：本地监听地址（流量到达的端点）；
/// - **protocol**：连接协议（当前统一 `Protocol::Tcp`）；
/// - **ctx**：注册期上下文（类型擦除，每次回调原样透传——proxy 不解析）；
/// - 输出 `ResolverOutput { key, flow_info }`——连接身份策略 key
///   + 流量信息列表（binary 维度求值输入）。
///
/// 调用语义：**每连接一次**（accept 后同步调用，连接级缓存）；
/// 未注册 / 返回 None / key 空串 → 身份未解析——该连接
/// fail-closed（配置 503 / TLS 拒握手 / binary_not_found）。
pub fn register_identity_resolver(
    resolver: PolicyKeyResolver,
    ctx: Option<Arc<dyn Any + Send + Sync>>,
) {
    let mut slot = crate::utils::lock::recovered(identity_resolver_lock().write(), "identity_resolver");
    if slot.is_some() {
        panic!("register_identity_resolver called more than once");
    }
    *slot = Some(IdentityResolverSlot { resolver, ctx });
}

/// 取当前 identity resolver（未注册返回 None——调用方 fail-closed）。
pub(crate) fn identity_resolver() -> Option<(PolicyKeyResolver, Option<Arc<dyn Any + Send + Sync>>)> {
    let slot = crate::utils::lock::recovered(identity_resolver_lock().read(), "identity_resolver");
    slot.as_ref()
        .map(|s| (s.resolver.clone(), s.ctx.clone()))
}

/// 解析连接身份（便捷封装：未注册 → fallback key）。
pub(crate) fn resolve_identity(peer: SocketAddr, local: SocketAddr) -> (String, Option<String>) {
    let Some((resolver, ctx)) = identity_resolver() else {
        crate::log_warn!(
            "server",
            "identity resolve: no resolver registered (peer={peer}, local={local}, proto=tcp)"
        );
        return (crate::response::group_id_stub().to_string(), None);
    };
    let out = resolver(peer, local, Protocol::Tcp, ctx.as_deref());
    match out {
        Some(out) if !out.key.is_empty() => {
            let binary_path = out
                .flow_info
                .iter()
                .find_map(FlowInfoType::binary_path)
                .filter(|p| !p.is_empty());
            (out.key, binary_path)
        }
        _ => (crate::response::group_id_stub().to_string(), None),
    }
}

// ===== ask handler =====

static ASK_HANDLER: OnceLock<RwLock<Option<Arc<dyn ActionAskHandler>>>> = OnceLock::new();

fn ask_handler_lock() -> &'static RwLock<Option<Arc<dyn ActionAskHandler>>> {
    ASK_HANDLER.get_or_init(|| RwLock::new(None))
}

/// 注册 ask 异步询问回调（2026-12，`default_policy=ask` 决议通道）：
/// 重复注册覆盖。
///
/// 当求值落到 `default_policy=ask` 时，proxy 调用本回调异步询问。
/// 未注册（或 handler 失败）时 fail-closed deny（`ask_handler_missing`）；
/// 等待超时 fail-closed deny（`ask_timeout`）。
pub fn register_ask_handler(handler: Arc<dyn ActionAskHandler>) {
    *crate::utils::lock::recovered(ask_handler_lock().write(), "ask_handler") = Some(handler);
}

/// 取当前 ask handler（未注册返回 None——调用方 fail-closed）。
pub(crate) fn ask_handler() -> Option<Arc<dyn ActionAskHandler>> {
    crate::utils::lock::recovered(ask_handler_lock().read(), "ask_handler").clone()
}
