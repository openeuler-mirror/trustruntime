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

//! 全局配置类型 + 运行态存储 + 全局单例 + 运行态 API（容器端点模型，
//! 2026-09-01 API 重设计：单容器实现 + 多容器扩展预留）。
//!
//! 运行态 API（配置管理 / CA 注入 / 日志回调 / 身份解析回调 / ask
//! 回调 / 系统配置 / API key）经本模块单点暴露；配置与 CA 均按
//! `policy_key` 键控存储（`HashMap<policy_key, ...>`——多容器语义
//! 就绪），连接身份（policy_key）经 [`Resolver`] 回调**连接级运行时
//! 解析**——服务管道按连接解析出的 policy_key 查表。
//!
//! 全局单例（`production_components` / `production_connector` /
//! `production_inference_routes` 等 + 各 override 注入缝）供 proto /
//! forward / init 层取用——对齐 `.sdd/architecture/proxy.md` §3 分层。

use std::any::Any;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::ask::ActionAskHandler;
use crate::config::policy::define::validate_filter_config;
use crate::config::policy::define::{FilterConfig, RuleAction};
use crate::response::LogHandler;
use crate::utils::cert::{CaCert, CaError};

// ===== 配置类型（模型层——运行态 API/registry/服务管道共用）=====

/// 连接协议类型（[`PolicyKeyResolver`] 入参；当前监听统一 TCP——后续
/// 协议扩展经新增变体）。
///
/// serde（2026-12，ask 契约 [`crate::ask::ActionAskRequest`] 交付需要）
/// 小写形态 `"tcp"`。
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
    /// 二进制路径提取（`BinaryPath` 变体 → Some；其余 → None）。
    pub fn binary_path(&self) -> Option<String> {
        match self {
            FlowInfoType::BinaryPath(p) => Some(p.clone()),
        }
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

/// 推理路由条目（`{host, url}`——host 对请求域名（SNI/Host 头）精确
/// 匹配（大小写不敏感，DNS 语义），url 对请求路径精确匹配（区分
/// 大小写，不含 query string））。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferenceRoute {
    /// 目标域名（非空）。
    pub host: String,
    /// 请求路径（非空，如 `/v1/chat/completions`）。
    pub url: String,
}

/// 系统级功能配置（`set_system_config` 入参，2026-12）。
///
/// 进程级全局开关（与 policy_key 键控的容器配置正交）；默认值见
/// [`Default`]——未调用 `set_system_config` 时为默认行为（与
/// 历史版本零差异）。热更新即时生效（服务管道按请求/按连接实时读取）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemConfig {
    /// 功能开关组。
    #[serde(default)]
    pub feature_config: FeatureConfig,
    /// ask 等待超时（毫秒，2026-12）：`default_policy=ask` 决策交由
    /// ask handler 异步决议的等待上限；超时 fail-closed deny
    ///（reason=`ask_timeout`）。默认 300_000（5 分钟——人工审批量级）；
    /// **0 = 不超时**（无限等待，连接保持）。
    #[serde(default = "default_ask_timeout_ms")]
    pub ask_timeout_ms: u64,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            feature_config: FeatureConfig::default(),
            ask_timeout_ms: default_ask_timeout_ms(),
        }
    }
}

/// 功能开关组（`SystemConfig.feature_config`，2026-12 单开关合并语义）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureConfig {
    /// **唯一合并开关**（默认 `true`）：
    /// - `true`：全量行为——MITM 解密（动态证书）+ 全维规则求值
    ///   （domain/method/path/binary）+ 推理路由分流 + 全部消息处理
    ///   与审计（现状）；
    /// - `false`：降级模式——**不解密**（全链无 MITM，不消费容器 CA），
    ///   求值**仅 host 维度**（规则集 host 命中取归一化后首条规则动作），
    ///   http/https **仅处理 CONNECT 消息**（唯一执法点：CONNECT 层
    ///   host 求值 + 审计 + ask）；其余流量全部放过——明文非 CONNECT
    ///   请求解析转发（不求值不审计）、透明 TLS 与 CONNECT 隧道内部
    ///   **非 CONNECT 流量纯盲**（SNI 仅用于建连路由，不求值不审计）。
    #[serde(default = "default_true")]
    pub decrypt_enabled: bool,
}

impl Default for FeatureConfig {
    fn default() -> Self {
        Self {
            decrypt_enabled: default_true(),
        }
    }
}

/// serde 默认值辅助。
fn default_true() -> bool {
    true
}

/// ask 超时默认值（5 分钟）。
fn default_ask_timeout_ms() -> u64 {
    300_000
}

// ===== 错误类型（K14：每接口独立枚举，`#[non_exhaustive]` 演进兼容）=====

/// 过滤策略注入错误（K5）。
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// filter_config 结构非法（含三维通配模式不合法——空值/多星），保持
    /// 旧策略（fail-closed）。
    #[error("config_format_error")]
    Format,
    /// 无生效配置（remove 幂等语义，调用方可忽略）。
    #[error("config_not_found")]
    NotFound,
}

/// 端口绑定错误（K6；2026-12 bind_listener 契约对齐——`bind_listener`
/// 使用新变体，旧变体废弃保留）。
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BindError {
    /// 监听地址已被其他程序占用（bind_listener Fixed 模式失败回滚；
    /// Range 模式跳过）。
    #[error("addr_in_use")]
    AddrInUse,
    /// 监听地址不合法（结构校验失败 / IP 未配置 / bind 非 EADDRINUSE
    /// io 错误 / tokio 注册失败），回滚已 bind 端口。
    #[error("invalid_addr")]
    InvalidAddr,
    /// Range 模式范围内可用端口不足 `max_bind`，回滚已 bind 端口。
    #[error("insufficient_ports")]
    InsufficientPorts,
    /// **废弃**（2026-12）：端口占用语义由 [`BindError::AddrInUse`] 承载
    /// （`bind_listener` 契约错误码 `addr_in_use`）；保留仅为演进兼容。
    #[deprecated(note = "use BindError::AddrInUse")]
    #[error("port_in_use")]
    PortInUse,
    /// **废弃**（2026-12）：地址非法语义由 [`BindError::InvalidAddr`]
    /// 承载（`bind_listener` 契约错误码 `invalid_addr`）；保留仅为
    /// 演进兼容。
    #[deprecated(note = "use BindError::InvalidAddr")]
    #[error("invalid_port")]
    InvalidPort,
}

// ===== 运行态注册面（策略键控）=====

/// 策略获取回调（K7，2026-09-05 重定义；名称对齐参考实现）：入参
/// `(source, target, protocol, ctx)`——发起方地址、本地监听地址、
/// 连接协议、注册期上下文（类型擦除，proxy 不解析只透传）；输出
/// [`ResolverOutput`]（策略 key + 流量信息列表）。
///
/// 调用语义：**每连接一次**（accept 后同步调用，连接级缓存）；
/// 返回 `None` / key 空串 = 身份不可解析——该连接 fail-closed
///（配置查表 miss → 503；TLS 侧 CA 查表 miss → 拒绝握手）。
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

/// 策略获取回调 + 注册期上下文的槽位形态（Registry.resolver 存储）。
pub(crate) type ResolverSlot = (PolicyKeyResolver, Option<Arc<dyn Any + Send + Sync>>);

/// filter_config 结构校验器（K10，AR-002 实现；本模块经注入消费以保持边界）。
pub type ConfigValidator = Arc<dyn Fn(&FilterConfig) -> Result<(), ConfigError> + Send + Sync>;
/// CA 格式校验器（rustls/X.509 解析，cert 子模块实现；经注入消费）。
pub type CaValidator = Arc<dyn Fn(&CaCert) -> Result<(), CaError> + Send + Sync>;

/// 运行态注册面：按 policy_key 键控的配置与 CA 唯一持有方。
pub struct Registry {
    /// 容器过滤配置（policy_key → FilterConfig；同 key 覆盖）。
    configs: RwLock<HashMap<String, FilterConfig>>,
    /// 容器 CA 材料（policy_key → CaCert；同 key 覆盖）。
    cas: RwLock<HashMap<String, CaCert>>,
    /// 策略获取回调 + 注册期上下文（进程级单份；重复注册覆盖）。
    resolver: RwLock<Option<ResolverSlot>>,
    /// 系统级配置（进程级单份，2026-12；默认 = 现状行为——热更新
    /// 即时生效：服务管道按请求/按连接实时读取快照）。
    system: RwLock<SystemConfig>,
    /// ask 异步询问回调（进程级单份，2026-12；重复注册覆盖；
    /// None = 未注册——ask 决策 fail-closed deny）。
    ask_handler: RwLock<Option<Arc<dyn ActionAskHandler>>>,
    config_validator: Option<ConfigValidator>,
    ca_validator: Option<CaValidator>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    /// 创建注册面。
    pub fn new() -> Self {
        Self {
            configs: RwLock::new(HashMap::new()),
            cas: RwLock::new(HashMap::new()),
            resolver: RwLock::new(None),
            system: RwLock::new(SystemConfig::default()),
            ask_handler: RwLock::new(None),
            config_validator: None,
            ca_validator: None,
        }
    }

    /// 注入 filter_config 结构校验器（未注入时不校验，供测试使用）。
    pub fn with_config_validator(mut self, v: ConfigValidator) -> Self {
        self.config_validator = Some(v);
        self
    }

    /// 注入 CA 格式校验器。
    pub fn with_ca_validator(mut self, v: CaValidator) -> Self {
        self.ca_validator = Some(v);
        self
    }

    /// 设置容器过滤配置（按 policy_key 键控，同 key 覆盖）。
    ///
    /// 语义：结构非法拒绝并保持该容器旧配置（fail-closed）；**存储前
    /// 归一化排序**（2026-09-16）——rule_list 按 host.prio 降序（稳定
    /// 排序）、各规则集内 targetrules/binaryrules 按 action rank
    ///（deny>alert>allow）排序——evaluate 的有序前置条件由本存储层
    /// 单点保证（任意注入路径生效）。
    pub fn set_filter_config(
        &self,
        policy_key: &str,
        mut fc: FilterConfig,
    ) -> Result<(), ConfigError> {
        if policy_key.is_empty() {
            return Err(ConfigError::Format);
        }
        match &self.config_validator {
            Some(validate) => validate(&fc)?,
            None => crate::log_warn!(
                "registry",
                "config validator not injected; filter_config accepted without structure validation"
            ),
        }
        normalize_rule_order(&mut fc);
        // 配置热更新落地确认（info——release 可见；HC 推送结果可观测）。
        // 内容全量 JSON（2026-10 观测补齐）：归一化**之后**打印——展示
        // evaluate 实际遍历顺序（prio 降序 / 规则集内 deny>alert>allow），
        // 与求值行为可核对；binaryrules 进程路径原样输出（策略语义，
        // 先例 identity resolve）。序列化失败回退占位（防御性——不影响
        // 配置落地）。
        crate::log_info!(
            "registry",
            "container config updated: policy_key={} rulesets={} config={}",
            policy_key,
            fc.rule_list.len(),
            serde_json::to_string(&fc).unwrap_or_else(|_| "<serialize-failed>".to_string())
        );
        let mut configs = crate::utils::lock::recovered(self.configs.write(), "registry");
        configs.insert(policy_key.to_string(), fc);
        Ok(())
    }

    /// 清除容器过滤配置：无该 key 配置返回 `ConfigError::NotFound`；
    /// 清除后该 key 流量 fail-closed（config_not_found）。
    pub fn remove_filter_config(&self, policy_key: &str) -> Result<(), ConfigError> {
        let mut configs = crate::utils::lock::recovered(self.configs.write(), "registry");
        match configs.remove(policy_key) {
            Some(_) => {
                // 配置移除落地确认（info——2026-10 补齐静默缺口；与 set
                // 路径对称，流量 fail-closed 转变可观测）。
                crate::log_info!(
                    "registry",
                    "container config removed: policy_key={policy_key}"
                );
                Ok(())
            }
            None => Err(ConfigError::NotFound),
        }
    }

    /// 取容器过滤配置快照（服务管道按连接解析的 policy_key 查询）。
    pub fn config_for(&self, policy_key: &str) -> Option<FilterConfig> {
        let configs = crate::utils::lock::recovered(self.configs.read(), "registry");
        configs.get(policy_key).cloned()
    }

    /// 设置容器 CA（按 policy_key 键控，同 key 覆盖；校验经注入 validator）。
    pub fn set_ca(&self, policy_key: &str, ca: CaCert) -> Result<(), CaError> {
        if policy_key.is_empty() {
            // policy_key 空属调用方程序错误——Err 收敛（CaError 单变体）。
            return Err(CaError::Invalid);
        }
        match &self.ca_validator {
            Some(validate) => validate(&ca)?,
            None => crate::log_warn!(
                "registry",
                "ca validator not injected; ca material accepted without format validation"
            ),
        }
        let mut cas = crate::utils::lock::recovered(self.cas.write(), "registry");
        cas.insert(policy_key.to_string(), ca);
        Ok(())
    }

    /// 取容器 CA 材料快照（MITM 动态证书签发的 CA 来源）。
    pub fn ca_for(&self, policy_key: &str) -> Option<CaCert> {
        let cas = crate::utils::lock::recovered(self.cas.read(), "registry");
        cas.get(policy_key).cloned()
    }

    /// 注册策略获取回调（K7）：重复注册覆盖；`ctx` 注册期上下文
    ///（类型擦除，proxy 不解析只透传——每次回调经第 4 入参下发）。
    pub fn register_identity_resolver(
        &self,
        resolver: PolicyKeyResolver,
        ctx: Option<Arc<dyn Any + Send + Sync>>,
    ) {
        let mut slot = crate::utils::lock::recovered(self.resolver.write(), "registry");
        *slot = Some((resolver, ctx));
    }

    /// 取当前策略获取回调（resolver + 注册期上下文元组）。
    pub fn identity_resolver(
        &self,
    ) -> Option<(PolicyKeyResolver, Option<Arc<dyn Any + Send + Sync>>)> {
        crate::utils::lock::recovered(self.resolver.read(), "registry").clone()
    }

    /// 设置系统级配置（2026-12，进程级全局开关——整体覆盖）。
    ///
    /// 热更新即时生效：服务管道按请求/按连接实时读取快照（无缓存
    /// 订阅——配置面低频，读锁开销可忽略）。
    pub fn set_system_config(&self, config: SystemConfig) {
        crate::log_info!(
            "registry",
            "system config updated: decrypt_enabled={} ask_timeout_ms={}",
            config.feature_config.decrypt_enabled,
            config.ask_timeout_ms
        );
        *crate::utils::lock::recovered(self.system.write(), "registry") = config;
    }

    /// 取系统级配置快照（默认 = 现状行为）。
    pub fn system_config(&self) -> SystemConfig {
        crate::utils::lock::recovered(self.system.read(), "registry").clone()
    }

    /// 注册 ask 异步询问回调（2026-12）：重复注册覆盖。
    pub fn register_ask_handler(&self, handler: Arc<dyn ActionAskHandler>) {
        *crate::utils::lock::recovered(self.ask_handler.write(), "registry") = Some(handler);
    }

    /// 取当前 ask 异步询问回调（None = 未注册——ask 决策 fail-closed）。
    pub fn ask_handler(&self) -> Option<Arc<dyn ActionAskHandler>> {
        crate::utils::lock::recovered(self.ask_handler.read(), "registry").clone()
    }
}

/// 规则顺序归一化（存储前——2026-09-16）：
/// - rule_list 按 `host.prio` **降序**（稳定排序——同 prio 保持配置序）；
/// - 各规则集内 targetrules/binaryrules 按 action rank（deny=0 > alert=1
///   > allow=2）稳定排序——黑名单类规则先于白名单类评估。
///
/// evaluate 依赖该序实现"首个命中即决策"（匹配效率）。
fn normalize_rule_order(fc: &mut FilterConfig) {
    fn action_rank(a: RuleAction) -> u8 {
        match a {
            RuleAction::Deny => 0,
            RuleAction::Alert => 1,
            RuleAction::Allow => 2,
        }
    }
    fc.rule_list
        .sort_by_key(|rs| std::cmp::Reverse(rs.host.prio));
    for rs in &mut fc.rule_list {
        rs.targetrules.sort_by_key(|t| action_rank(t.action));
        rs.binaryrules.sort_by_key(|b| action_rank(b.action));
    }
}

// ===== 全局单例（运行态 + 目标覆盖 + 推理路由）=====

/// 内部运行态抽象（委托分发面；生产=Registry 委托实现，
/// 测试=fake 注入——测试注入缝）。
#[doc(hidden)]
pub trait RuntimeRegistry: Send + Sync {
    /// 设置容器过滤配置。
    fn set_filter_config(&self, policy_key: &str, fc: FilterConfig) -> Result<(), ConfigError>;
    /// 清除容器过滤配置。
    fn remove_filter_config(&self, policy_key: &str) -> Result<(), ConfigError>;
    /// 设置容器 CA。
    fn set_ca(&self, policy_key: &str, ca: CaCert) -> Result<(), CaError>;
    /// 注册策略获取回调（含注册期上下文）。
    fn register_identity_resolver(
        &self,
        resolver: PolicyKeyResolver,
        ctx: Option<Arc<dyn Any + Send + Sync>>,
    );
    /// 注册日志回调。
    fn register_log_handler(&self, handler: LogHandler);
    /// 设置系统级配置（2026-12，进程级全局开关）。
    fn set_system_config(&self, config: SystemConfig);
    /// 注册 ask 异步询问回调（2026-12）。
    fn register_ask_handler(&self, handler: Arc<dyn ActionAskHandler>);
}

/// 全局运行态（惰性初始化；测试注入缝见 `testing` 模块——feature 门禁）。
pub static RUNTIME: RwLock<Option<Arc<dyn RuntimeRegistry>>> = RwLock::new(None);

/// 组件覆盖（测试注入用——None 时回退生产单例）。
static COMPONENTS_OVERRIDE: std::sync::RwLock<
    Option<(
        Arc<Registry>,
        Arc<crate::utils::cert::ContainerCertServices>,
    )>,
> = std::sync::RwLock::new(None);

/// 设置组件覆盖（测试注入用——传入测试 Registry + ContainerCertServices）。
pub fn set_components_override(
    components: Option<(
        Arc<Registry>,
        Arc<crate::utils::cert::ContainerCertServices>,
    )>,
) {
    *crate::utils::lock::recovered(COMPONENTS_OVERRIDE.write(), "components_override") = components;
}

/// 生产组件单例（覆盖优先——测试注入可见；set_container_* 与 proxy_init
/// 的 serve 装配**共享同一份**运行态——初始化前注入的配置/CA 状态
/// 在 serve 启动后连续生效）。
pub fn production_components() -> (
    Arc<Registry>,
    Arc<crate::utils::cert::ContainerCertServices>,
) {
    if let Some(c) =
        crate::utils::lock::recovered(COMPONENTS_OVERRIDE.read(), "components_override").as_ref()
    {
        return c.clone();
    }
    static REGISTRY: std::sync::OnceLock<Arc<Registry>> = std::sync::OnceLock::new();
    static CERTS: std::sync::OnceLock<Arc<crate::utils::cert::ContainerCertServices>> =
        std::sync::OnceLock::new();
    (
        REGISTRY
            .get_or_init(|| {
                Arc::new(Registry::new().with_config_validator(Arc::new(validate_filter_config)))
            })
            .clone(),
        CERTS
            .get_or_init(|| Arc::new(crate::utils::cert::ContainerCertServices::new()))
            .clone(),
    )
}

/// 推理路由列表共享静态（set 与 production 同源——修正此前函数级 static 互不可见）。
static INFERENCE_ROUTES: std::sync::OnceLock<std::sync::Mutex<Vec<InferenceRoute>>> =
    std::sync::OnceLock::new();

/// 生产推理路由列表单例。
pub fn production_inference_routes() -> Vec<InferenceRoute> {
    let lock = INFERENCE_ROUTES.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    crate::utils::lock::recovered(lock.lock(), "inference routes").clone()
}

/// 推理路由真实库配置目录共享静态（`set_inference_routes` 注入、
/// `proxy_init` 消费：Some → `init(dir)`；None → `init_default`）。
static ROUTER_CONFIG_DIR: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

/// 取推理路由真实库配置目录（proxy_init 消费）。
pub fn router_config_dir() -> Option<String> {
    crate::utils::lock::recovered(ROUTER_CONFIG_DIR.read(), "router_config_dir").clone()
}

/// 设置推理路由配置（公共注入 API，proxy_init 前调用）：
/// - **routes**：host+url 精确匹配路由列表（命中的请求旁通过滤引擎，
///   交推理路由外部库裁决——AR-005）；
/// - **router_config_dir**：推理路由真实库配置目录——`Some(dir)` →
///   `init(dir)`（四配置文件目录）；`None` → 内嵌默认配置
///   （`init_default`——api_keys 落状态目录）。`proxy_init` 期消费；
///   初始化失败 → `ProxyInitError::InferenceInit`（fail-closed）。
pub fn set_inference_routes(routes: Vec<InferenceRoute>, router_config_dir: Option<String>) {
    // 空条目防御（host/url 空串无法命中任何请求——过滤丢弃，防静默
    // 失效；条目计数可观测）。
    let valid: Vec<InferenceRoute> = routes
        .into_iter()
        .filter(|r| {
            let ok = !r.host.is_empty() && !r.url.is_empty();
            if !ok {
                crate::log_warn!(
                    "registry",
                    "inference route entry rejected: empty host/url ({} entries dropped)",
                    1usize
                );
            }
            ok
        })
        .collect();
    let lock = INFERENCE_ROUTES.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    *crate::utils::lock::recovered(lock.lock(), "inference routes") = valid;
    *crate::utils::lock::recovered(ROUTER_CONFIG_DIR.write(), "router_config_dir") =
        router_config_dir;
}

/// 推理路由器覆盖（测试注入用——None 时回退生产单例）。
static ROUTER_OVERRIDE: std::sync::RwLock<
    Option<Arc<dyn agentsandbox_inference::InferenceRouter>>,
> = std::sync::RwLock::new(None);

/// 设置推理路由器覆盖（测试注入用）。
pub fn set_inference_router_override(
    router: Option<Arc<dyn agentsandbox_inference::InferenceRouter>>,
) {
    *crate::utils::lock::recovered(ROUTER_OVERRIDE.write(), "router_override") = router;
}

/// 生产推理路由器单例（覆盖优先——测试注入可见）。
///
/// 默认装配 [`crate::utils::inference_uds::UdsRouteDispatcher`] 双模式
/// 分发（env `UDS_PATH` → UDS 远程 / 未设 → 本地真实库
/// （`agentsandbox_inference::default_router`——init 过则 AgentRouter，
/// 否则 mock Forward））。
pub fn production_inference_router() -> Arc<dyn agentsandbox_inference::InferenceRouter> {
    if let Some(r) =
        crate::utils::lock::recovered(ROUTER_OVERRIDE.read(), "router_override").as_ref()
    {
        return r.clone();
    }
    static ROUTER: std::sync::OnceLock<Arc<dyn agentsandbox_inference::InferenceRouter>> =
        std::sync::OnceLock::new();
    ROUTER
        .get_or_init(|| {
            Arc::new(crate::utils::inference_uds::UdsRouteDispatcher::new(
                agentsandbox_inference::default_router(),
            ))
        })
        .clone()
}

// ===== 目标主机/端口覆盖（全局单例，可更新——测试注入用）=====

/// 目标端口覆盖全局单例。
static TARGET_PORT_OVERRIDE: std::sync::RwLock<Option<u16>> = std::sync::RwLock::new(None);

/// 目标主机覆盖全局单例。
static TARGET_HOST_OVERRIDE: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

/// 设置目标端口覆盖（测试注入用——生产 None = 443/80）。
pub fn set_target_port_override(port: Option<u16>) {
    *crate::utils::lock::recovered(TARGET_PORT_OVERRIDE.write(), "target_port_override") = port;
}

/// 设置目标主机覆盖（测试注入用——生产 None = SNI 域名）。
pub fn set_target_host_override(host: Option<String>) {
    *crate::utils::lock::recovered(TARGET_HOST_OVERRIDE.write(), "target_host_override") = host;
}

/// 获取目标主机（覆盖优先，无覆盖用 SNI 域名；SNI 校验名恒为 SNI）。
pub fn target_host(sni: &str) -> std::borrow::Cow<'_, str> {
    let guard = crate::utils::lock::recovered(TARGET_HOST_OVERRIDE.read(), "target_host_override");
    match guard.as_ref() {
        Some(s) => std::borrow::Cow::Owned(s.clone()),
        None => std::borrow::Cow::Borrowed(sni),
    }
}

/// 解析目标端口（协议相关；2026-09-15 提取——连接逻辑与转发日志共用）。
///
/// 优先级：测试注入 override > 请求级端口（h1 Host 头 / h2 authority，
/// 2026-09-12）> 协议默认（明文 80 / TLS 443）。
pub fn resolved_target_port(plaintext: bool, host_port: Option<u16>) -> u16 {
    let override_port =
        *crate::utils::lock::recovered(TARGET_PORT_OVERRIDE.read(), "target_port_override");
    if plaintext {
        override_port.or(host_port).unwrap_or(80)
    } else {
        override_port.or(host_port).unwrap_or(443)
    }
}

// ===== 运行态 API（公共配置面）=====

/// 取当前运行态（未初始化时惰性创建生产实现）。
pub fn runtime() -> Arc<dyn RuntimeRegistry> {
    let mut guard = crate::utils::lock::recovered(RUNTIME.write(), "runtime");
    guard.get_or_insert_with(production_runtime).clone()
}

/// 生产运行态：Registry 委托 + 策略键控 CA 持有器。
struct RegistryRuntime {
    registry: Arc<Registry>,
    cert_services: Arc<crate::utils::cert::ContainerCertServices>,
}

impl RuntimeRegistry for RegistryRuntime {
    fn set_filter_config(&self, policy_key: &str, fc: FilterConfig) -> Result<(), ConfigError> {
        self.registry.set_filter_config(policy_key, fc)
    }

    fn remove_filter_config(&self, policy_key: &str) -> Result<(), ConfigError> {
        self.registry.remove_filter_config(policy_key)
    }

    fn set_ca(&self, policy_key: &str, ca: CaCert) -> Result<(), CaError> {
        // registry 记账 + cert_services 供证面同步（同一调用内更新——
        // serve 装配从 production_components() 读取，状态即时生效）。
        self.registry.set_ca(policy_key, ca.clone())?;
        self.cert_services
            .set_ca(policy_key, &ca)
            .map_err(|_| CaError::Invalid)
    }

    fn register_identity_resolver(
        &self,
        resolver: PolicyKeyResolver,
        ctx: Option<Arc<dyn Any + Send + Sync>>,
    ) {
        self.registry.register_identity_resolver(resolver, ctx);
    }

    fn register_log_handler(&self, handler: LogHandler) {
        // 统一日志回调：安装到 response 模块（激活回调路径——
        // 审计/运行日志全部经回调交付）。
        crate::response::install_callback(handler);
    }

    fn set_system_config(&self, config: SystemConfig) {
        self.registry.set_system_config(config);
    }

    fn register_ask_handler(&self, handler: Arc<dyn ActionAskHandler>) {
        self.registry.register_ask_handler(handler);
    }
}

/// 生产运行态装配（共享组件单例——状态连续性）。
fn production_runtime() -> Arc<dyn RuntimeRegistry> {
    let (registry, cert_services) = production_components();
    Arc::new(RegistryRuntime {
        registry,
        cert_services,
    })
}

/// 设置容器过滤配置（同 key 覆盖）。
///
/// 参数校验：policy_key 非空；结构经 K10 校验（uri 模式等）——非法返回
/// `ConfigError::Format` 且保持该 key 旧配置（fail-closed）。
pub fn set_filter_config(policy_key: &str, fc: FilterConfig) -> Result<(), ConfigError> {
    if policy_key.is_empty() {
        return Err(ConfigError::Format);
    }
    validate_filter_config(&fc)?;
    runtime().set_filter_config(policy_key, fc)
}

/// 清除容器过滤配置：无该 key 配置返回 `ConfigError::NotFound`（幂等语义，
/// 调用方可忽略）；清除后该 key 流量 fail-closed（config_not_found）。
pub fn remove_filter_config(policy_key: &str) -> Result<(), ConfigError> {
    runtime().remove_filter_config(policy_key)
}

/// 设置容器 CA（MITM 动态证书签发的 CA 来源；同 key 覆盖并清该 key
/// 证书缓存）。格式非法（PEM/X.509/PKCS#8 解析失败）返回
/// `CaError::Invalid`；未设置 CA 的 key 其 TLS 流量被拒（ca_error）。
pub fn set_ca(policy_key: &str, ca: CaCert) -> Result<(), CaError> {
    runtime().set_ca(policy_key, ca)
}

/// 注册策略获取回调（K7，2026-09-05 重定义；名称对齐参考实现）：
/// 重复注册覆盖。
///
/// 回调签名 `(source, target, protocol, ctx) -> Option<ResolverOutput>`：
/// - **source**：发起方地址（连接对端）；
/// - **target**：本地监听地址（流量到达的端点）；
/// - **protocol**：连接协议（当前统一 `Protocol::Tcp`）；
/// - **ctx**：注册期上下文（类型擦除，每次回调原样透传——proxy 不解析）；
/// - 输出 `ResolverOutput { key, flow_info }`——连接身份策略 key
///   （配置/CA 查表键）+ 流量信息列表（binary 维度求值输入）。
///
/// 调用语义：**每连接一次**（accept 后同步调用，连接级缓存）；
/// 未注册 / 返回 None / key 空串 → 身份未解析——该连接
/// fail-closed（配置 503 / TLS 拒握手 / binary_not_found）。
pub fn register_identity_resolver(
    resolver: PolicyKeyResolver,
    ctx: Option<Arc<dyn Any + Send + Sync>>,
) {
    runtime().register_identity_resolver(resolver, ctx);
}

/// 注册统一日志回调（K13）：重复注册覆盖。回调承接全部日志类别
/// （审计 + 运行日志四级），由集成方自行处理（落盘/转发）。审计回调
/// 返回 Err 时转发管道 fail-closed 关闭连接（无未审计流量通过）。
pub fn register_log_handler(handler: LogHandler) {
    runtime().register_log_handler(handler);
}

/// 设置系统级配置（2026-12，进程级全局开关——整体覆盖，热更新即时
/// 生效：服务管道按请求/按连接实时读取）。
///
/// - `feature_config.decrypt_enabled`（默认 `true`，**唯一合并开关**）：
///   - `true`：全量行为——MITM 解密 + 全维规则求值 + 推理路由分流 +
///     全部消息处理与审计（现状）；
///   - `false`：降级模式——**不解密**（全链无 MITM，不消费容器 CA），
///     求值**仅 host 维度**（规则集 host 命中取归一化后首条规则动作），
///     http/https **仅处理 CONNECT 消息**（唯一执法点：CONNECT 层
///     host 求值 + 审计 + ask）；其余流量全部放过——明文非 CONNECT
///     请求解析转发（不求值不审计）、透明 TLS 与 CONNECT 隧道内部
///     非 CONNECT 流量纯盲（SNI 仅用于建连路由）；
/// - `ask_timeout_ms`（默认 300_000；0 = 不超时）：ask 决议等待上限
///   （超时 fail-closed deny）。
///
/// 未调用本函数时为默认值 = 历史行为（零差异）。
pub fn set_system_config(config: SystemConfig) {
    runtime().set_system_config(config);
}

/// 注册 ask 异步询问回调（2026-12，`default_policy=ask` 决议通道）：
/// 重复注册覆盖。
///
/// 当求值落到 `default_policy=ask`（全部规则集未命中）时，proxy 不
/// 立即决策，转而调用本回调异步询问——集成方可在 handler 内部发起
/// 异步操作（查询外部服务、人工审批等），确认后返回最终动作。等待
/// 期间 proxy 保持 TCP 连接不关闭（流量保活），受
/// `SystemConfig.ask_timeout_ms` 约束。
///
/// 未注册（或 handler 任务失败）时 ask 决策 fail-closed deny
/// （`ask_handler_missing`）；等待超时 fail-closed deny（`ask_timeout`）。
/// handler 返回的 `reason` 自由文本仅进运行日志（info），审计条目
/// reason 统一为 `ask`。
pub fn register_ask_handler(handler: Arc<dyn ActionAskHandler>) {
    runtime().register_ask_handler(handler);
}

/// 设置/删除推理服务的 API key（2026-09-17，AR-005 配套管理面）。
///
/// 入参形态（serde）：
/// `{"action":"set|delete","items":[{"model_id":"GLM_53","api_key":"sk-112"}]}`
///
/// - **set**：有则更新、无则添加（upsert）；**delete**：按 `model_id`
///   删除（`api_key` 字段忽略；不存在幂等成功）；空 `items` = no-op；
/// - **双模式分发**（与推理路由裁决同模式，每调用读 env
///   [`ROUTE_ENV_VAR`](crate::utils::inference_uds::ROUTE_ENV_VAR)）：
///   env 设置 → UDS 远程（`msg_type=1`，失败返回
///   [`ApiKeyError::Delivery`]——**可重试**，管理面操作不做流量面
///   fail-closed）；env 未设 → 本地打桩存储
///   （[`apply_api_key`](agentsandbox_inference::apply_api_key)——真实
///   外部库落地后替换）。
pub fn set_api_key(
    req: agentsandbox_inference::ApiKeyRequest,
) -> Result<(), agentsandbox_inference::ApiKeyError> {
    // 参数校验：set → model_id/api_key 均非空；delete → model_id 非空
    //（api_key 忽略）；空 items 短路成功。
    if !req.items.is_empty() {
        for item in &req.items {
            match req.action {
                agentsandbox_inference::ApiKeyAction::Set => {
                    if item.model_id.is_empty() || item.api_key.is_empty() {
                        return Err(agentsandbox_inference::ApiKeyError::Invalid);
                    }
                }
                agentsandbox_inference::ApiKeyAction::Delete => {
                    if item.model_id.is_empty() {
                        return Err(agentsandbox_inference::ApiKeyError::Invalid);
                    }
                }
            }
        }
    }
    let path =
        std::env::var_os(crate::utils::inference_uds::ROUTE_ENV_VAR).filter(|v| !v.is_empty());
    match path {
        Some(path) => {
            let path = path.to_string_lossy().into_owned();
            crate::utils::inference_uds::uds_api_key(&path, &req)
                .ok_or(agentsandbox_inference::ApiKeyError::Delivery)
        }
        None => agentsandbox_inference::apply_api_key(&req),
    }
}

/// 测试注入缝（集成测试 fake registry；**仅测试构建可达**——`test-util`
/// feature 门禁，经自引用 dev-dependency 启用，生产构建完全编译排除）。
///
/// guard 持有期间独占全局运行态（测试间串行化），丢弃时恢复先前运行态。
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub mod testing {
    use std::sync::Arc;

    use super::*;

    /// 注入互斥锁（测试间串行化，防并行交叉污染全局态）。
    static INSTALL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// 已注入运行态 guard（Drop 恢复先前运行态并释放锁）。
    pub struct InstalledRuntime {
        _guard: std::sync::MutexGuard<'static, ()>,
        previous: Option<Arc<dyn RuntimeRegistry>>,
    }

    impl Drop for InstalledRuntime {
        fn drop(&mut self) {
            *crate::utils::lock::recovered(RUNTIME.write(), "runtime") = self.previous.take();
        }
    }

    /// 清空运行态为未初始化（后续 API 调用惰性重装生产运行态；
    /// 恢复于 guard 丢弃——TC9 惰性初始化路径测试用）。
    pub fn clear() -> InstalledRuntime {
        let guard = INSTALL_LOCK.lock().expect("install lock poisoned");
        let previous = crate::utils::lock::recovered(RUNTIME.write(), "runtime").take();
        InstalledRuntime {
            _guard: guard,
            previous,
        }
    }

    /// 注入 fake 运行态（恢复于 guard 丢弃）。
    pub fn install(registry: Arc<dyn RuntimeRegistry>) -> InstalledRuntime {
        let guard = INSTALL_LOCK.lock().expect("install lock poisoned");
        let previous = crate::utils::lock::recovered(RUNTIME.write(), "runtime").replace(registry);
        InstalledRuntime {
            _guard: guard,
            previous,
        }
    }

    /// 注入恒 Ok / 忽略的 fake 运行态（lib_api 契约测试全局态隔离）。
    pub fn install_fake_noop() -> InstalledRuntime {
        struct Noop;
        impl RuntimeRegistry for Noop {
            fn set_filter_config(&self, _: &str, _: FilterConfig) -> Result<(), ConfigError> {
                Ok(())
            }
            fn remove_filter_config(&self, _: &str) -> Result<(), ConfigError> {
                Ok(())
            }
            fn set_ca(&self, _: &str, _: CaCert) -> Result<(), CaError> {
                Ok(())
            }
            fn register_identity_resolver(
                &self,
                _: PolicyKeyResolver,
                _: Option<Arc<dyn Any + Send + Sync>>,
            ) {
            }
            fn register_log_handler(&self, handler: LogHandler) {
                // 与生产语义一致：回调真实装进 response 模块（audit 路径
                // 可测——契约测试断言 fail-closed 传播依赖此行为）。
                crate::response::install_callback(handler);
            }
            fn set_system_config(&self, _: SystemConfig) {}
            fn register_ask_handler(&self, _: Arc<dyn ActionAskHandler>) {}
        }
        install(Arc::new(Noop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::policy::define::{HostRule, HostType, Policy, RuleSet, TargetRule};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn fc(domain: &str) -> FilterConfig {
        FilterConfig {
            default_policy: Policy::Deny,
            rule_list: vec![RuleSet {
                rule_id: None,
                name: "test-rs".to_string(),
                host: HostRule {
                    host_type: HostType::Host,
                    addr: None,
                    context: Some(domain.to_string()),
                    prio: 100,
                },
                targetrules: vec![TargetRule {
                    method: "*".to_string(),
                    path: "*".to_string(),
                    action: crate::config::policy::define::RuleAction::Allow,
                }],
                binaryrules: vec![],
                port: None,
            }],
        }
    }

    fn ca() -> CaCert {
        CaCert {
            cert_pem: vec![1, 2, 3],
            key_pem: vec![4, 5, 6],
        }
    }

    // 容器配置：set 覆盖 / config_for 查询 / remove NotFound。
    //（串行锁：无 validator 路径发出全局 log_warn——与日志计数
    // 测试互斥，防回调断言交叉污染。）
    #[test]
    fn container_config_set_query_remove() {
        let _serial = crate::response::debug::testing::serial_guard();
        let reg = Registry::new();
        assert_eq!(reg.config_for("c1"), None);
        reg.set_filter_config("c1", fc("a.com")).unwrap();
        assert_eq!(reg.config_for("c1"), Some(fc("a.com")));
        // 同容器覆盖。
        reg.set_filter_config("c1", fc("b.com")).unwrap();
        assert_eq!(reg.config_for("c1"), Some(fc("b.com")));
        // 多容器隔离（扩展预留语义验证）。
        reg.set_filter_config("c2", fc("c.com")).unwrap();
        assert_eq!(reg.config_for("c1"), Some(fc("b.com")));
        assert_eq!(reg.config_for("c2"), Some(fc("c.com")));
        // remove。
        reg.remove_filter_config("c1").unwrap();
        assert_eq!(reg.config_for("c1"), None);
        assert_eq!(reg.config_for("c2"), Some(fc("c.com")));
        assert_eq!(reg.remove_filter_config("c1"), Err(ConfigError::NotFound));
    }

    // 配置内容落地日志（2026-10 观测补齐）：set 后 info 日志含归一化
    // 完整 JSON（default_policy/host 模式/action）；remove 后含移除确认。
    //（串行锁：日志捕获断言——与全局回调槽相关测试互斥。）
    #[test]
    fn config_content_logged_on_set_and_remove() {
        let _serial = crate::response::debug::testing::serial_guard();
        let capture = crate::response::debug::testing::install_capture();
        let reg = Registry::new();

        reg.set_filter_config("c-log", fc("*.trusted.com")).unwrap();
        let events = capture.events();
        let updated = events.iter().any(|e| {
            e.subsystem == "registry"
                && e.message.contains("container config updated")
                && e.message.contains("policy_key=c-log")
                && e.message.contains("\"default_policy\":\"deny\"")
                && e.message.contains("*.trusted.com")
                && e.message.contains("\"action\":\"allow\"")
        });
        assert!(updated, "set 日志应含归一化完整 JSON 内容");

        reg.remove_filter_config("c-log").unwrap();
        let removed = capture.events().iter().any(|e| {
            e.subsystem == "registry"
                && e.message
                    .contains("container config removed: policy_key=c-log")
        });
        assert!(removed, "remove 日志应含移除确认");
    }

    // 空容器 ID 拒绝。
    #[test]
    fn empty_policy_key_rejected() {
        let reg = Registry::new();
        assert_eq!(
            reg.set_filter_config("", fc("a.com")),
            Err(ConfigError::Format)
        );
        assert_eq!(reg.set_ca("", ca()), Err(CaError::Invalid));
    }

    // 容器配置：结构非法拒绝并保持旧配置。
    #[test]
    fn invalid_config_rejected_keeps_old() {
        let reg = Registry::new().with_config_validator(Arc::new(|fc| {
            if fc
                .rule_list
                .iter()
                .any(|rs| rs.host.context.as_deref() == Some("b.com"))
            {
                Err(ConfigError::Format)
            } else {
                Ok(())
            }
        }));
        reg.set_filter_config("c1", fc("a.com")).unwrap();
        assert_eq!(
            reg.set_filter_config("c1", fc("b.com")),
            Err(ConfigError::Format)
        );
        assert_eq!(reg.config_for("c1"), Some(fc("a.com")));
    }

    // 容器 CA：set 覆盖 / ca_for 查询 / 多容器隔离。
    //（串行锁：无 validator 路径发出全局 log_warn——同上互斥。）
    #[test]
    fn container_ca_set_query() {
        let _serial = crate::response::debug::testing::serial_guard();
        let reg = Registry::new();
        assert!(reg.ca_for("c1").is_none());
        let first = ca();
        reg.set_ca("c1", first.clone()).unwrap();
        let got = reg.ca_for("c1").expect("ca exists");
        assert_eq!(got.cert_pem, first.cert_pem);
        assert_eq!(got.key_pem, first.key_pem);
        // 覆盖。
        let second = CaCert {
            cert_pem: vec![7],
            key_pem: vec![8],
        };
        reg.set_ca("c1", second.clone()).unwrap();
        let got = reg.ca_for("c1").expect("ca exists");
        assert_eq!(got.cert_pem, second.cert_pem);
        assert_eq!(got.key_pem, second.key_pem);
        // 多容器隔离（c2 有 CA、c1 不受影响——经各自 cert_pem 断言）。
        reg.set_ca("c2", ca()).unwrap();
        assert!(reg.ca_for("c2").is_some());
        assert_eq!(reg.ca_for("c1").unwrap().cert_pem, second.cert_pem);
    }

    // CA 校验器：非法拒绝并保持旧 CA。
    #[test]
    fn ca_validator_rejects_keeps_old() {
        let reg = Registry::new().with_ca_validator(Arc::new(|c| {
            if c.cert_pem == [9u8] {
                Err(CaError::Invalid)
            } else {
                Ok(())
            }
        }));
        let good = ca();
        reg.set_ca("c1", good.clone()).unwrap();
        let bad = CaCert {
            cert_pem: vec![9],
            key_pem: vec![9],
        };
        assert_eq!(reg.set_ca("c1", bad), Err(CaError::Invalid));
        let kept = reg.ca_for("c1").expect("old ca kept");
        assert_eq!(kept.cert_pem, good.cert_pem);
    }

    // resolver 注册覆盖与未注册语义（新签名：source/target/protocol/ctx
    // → 策略 key + flow_info；ctx 注册期存储、回调期透传）。
    #[test]
    fn resolver_registration() {
        let reg = Registry::new();
        assert!(reg.identity_resolver().is_none());
        let mk = |id: &'static str| -> PolicyKeyResolver {
            Arc::new(move |_src, _dst, _proto, _ctx| {
                Some(ResolverOutput {
                    key: id.to_string(),
                    flow_info: vec![FlowInfoType::BinaryPath("/usr/bin/test".to_string())],
                })
            })
        };
        reg.register_identity_resolver(mk("first"), None);
        reg.register_identity_resolver(mk("second"), None);
        let (r, ctx) = reg.identity_resolver().expect("resolver registered");
        let src: SocketAddr = "10.0.0.1:40000".parse().unwrap();
        let dst: SocketAddr = "10.0.0.2:443".parse().unwrap();
        let out = r(src, dst, Protocol::Tcp, ctx.as_deref()).expect("resolved");
        assert_eq!(out.key, "second");
        assert_eq!(
            out.flow_info,
            vec![FlowInfoType::BinaryPath("/usr/bin/test".to_string())]
        );
    }

    // 覆盖语义原子计数（并发安全形态简化验证）。
    #[test]
    fn set_overwrite_count() {
        let reg = Registry::new();
        let count = Arc::new(AtomicUsize::new(0));
        let c = count.clone();
        let reg = reg.with_config_validator(Arc::new(move |_| {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));
        reg.set_filter_config("c1", fc("a.com")).unwrap();
        reg.set_filter_config("c1", fc("b.com")).unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    // 归一化排序（2026-09-16）：rule_list 按 prio 降序；规则集内
    // targetrules/binaryrules 按 deny>alert>allow——evaluate 有序前置
    // 条件的存储层单点保证。
    #[test]
    fn rule_order_normalized_on_store() {
        let reg = Registry::new();
        let fc = FilterConfig {
            default_policy: Policy::Deny,
            rule_list: vec![
                RuleSet {
                    rule_id: None,
                    name: "low".to_string(),
                    host: HostRule {
                        host_type: HostType::Host,
                        addr: None,
                        context: Some("low.com".to_string()),
                        prio: 10,
                    },
                    targetrules: vec![TargetRule {
                        method: "*".to_string(),
                        path: "*".to_string(),
                        action: crate::config::policy::define::RuleAction::Allow,
                    }],
                    binaryrules: vec![],
                    port: None,
                },
                RuleSet {
                    rule_id: None,
                    name: "high".to_string(),
                    host: HostRule {
                        host_type: HostType::Host,
                        addr: None,
                        context: Some("high.com".to_string()),
                        prio: 999,
                    },
                    // 乱序 action：allow → deny → alert（存储后应归一
                    // deny → alert → allow）。
                    targetrules: vec![
                        TargetRule {
                            method: "*".to_string(),
                            path: "*".to_string(),
                            action: crate::config::policy::define::RuleAction::Allow,
                        },
                        TargetRule {
                            method: "GET".to_string(),
                            path: "/x".to_string(),
                            action: crate::config::policy::define::RuleAction::Deny,
                        },
                        TargetRule {
                            method: "POST".to_string(),
                            path: "/y".to_string(),
                            action: crate::config::policy::define::RuleAction::Alert,
                        },
                    ],
                    binaryrules: vec![],
                    port: None,
                },
            ],
        };
        reg.set_filter_config("c1", fc.clone()).unwrap();
        let stored = reg.config_for("c1").expect("stored");
        // prio 降序：high(999) 在前。
        assert_eq!(stored.rule_list[0].name, "high");
        assert_eq!(stored.rule_list[1].name, "low");
        // action rank：deny → alert → allow。
        let actions: Vec<RuleAction> = stored.rule_list[0]
            .targetrules
            .iter()
            .map(|t| t.action)
            .collect();
        assert_eq!(
            actions,
            vec![RuleAction::Deny, RuleAction::Alert, RuleAction::Allow]
        );
        // 原 fc 不被修改（归一化发生在存储副本上）。
        assert_eq!(fc.rule_list[0].name, "low");
    }

    // 系统级配置（2026-12）：默认 = 现状行为（单开关 true + 默认
    // ask 超时）；set 覆盖 + 快照读取。
    //（串行锁：set 路径发出全局 info 日志——与日志计数测试互斥。）
    #[test]
    fn system_config_set_and_query() {
        let _serial = crate::response::debug::testing::serial_guard();
        let reg = Registry::new();
        // 默认。
        let d = reg.system_config();
        assert!(d.feature_config.decrypt_enabled);
        assert_eq!(d.ask_timeout_ms, 300_000);
        // 覆盖。
        reg.set_system_config(SystemConfig {
            feature_config: FeatureConfig {
                decrypt_enabled: false,
            },
            ask_timeout_ms: 1_000,
        });
        let got = reg.system_config();
        assert!(!got.feature_config.decrypt_enabled);
        assert_eq!(got.ask_timeout_ms, 1_000);
    }

    // ask handler 注册（2026-12）：未注册 None；注册覆盖（后注册生效）。
    #[test]
    fn ask_handler_registration() {
        let reg = Registry::new();
        assert!(reg.ask_handler().is_none());

        /// 计数 handler（覆盖语义断言用）。
        struct Counting {
            tag: &'static str,
        }
        #[async_trait::async_trait]
        impl ActionAskHandler for Counting {
            async fn ask(
                &self,
                req: crate::ask::ActionAskRequest,
            ) -> crate::ask::ActionAskResponse {
                crate::ask::ActionAskResponse {
                    action: crate::ask::AskAction::Allow,
                    reason: format!("{}:{}", self.tag, req.policy_key),
                }
            }
        }
        reg.register_ask_handler(Arc::new(Counting { tag: "first" }));
        reg.register_ask_handler(Arc::new(Counting { tag: "second" }));
        let handler = reg.ask_handler().expect("registered");
        // 同步侧仅校验持有（异步调用语义在 e2e 层覆盖）。
        let req = crate::ask::ActionAskRequest {
            connection: crate::ask::ConnectionInfo {
                source: "10.0.0.1:40000".parse().unwrap(),
                target: "127.0.0.1:19443".parse().unwrap(),
                protocol: Protocol::Tcp,
            },
            request: crate::ask::RequestInfo {
                domain: "a.com".to_string(),
                method: "GET".to_string(),
                url_path: "/".to_string(),
            },
            policy_key: "c1".to_string(),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let resp = rt.block_on(handler.ask(req));
        assert_eq!(resp.action, crate::ask::AskAction::Allow);
        assert_eq!(resp.reason, "second:c1");
    }

    // SystemConfig / FeatureConfig 默认值与 serde 兜底（2026-12）：
    // 未调用 set_system_config 时全量默认 = 现状行为（单开关 true）。
    #[test]
    fn system_config_defaults() {
        let d = SystemConfig::default();
        assert!(d.feature_config.decrypt_enabled);
        assert_eq!(d.ask_timeout_ms, 300_000);
        // serde 缺省字段兜底（向后/向前兼容形态）。
        let back: SystemConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(back, SystemConfig::default());
        let partial: SystemConfig =
            serde_json::from_str(r#"{"feature_config":{"decrypt_enabled":false}}"#).unwrap();
        assert!(!partial.feature_config.decrypt_enabled);
        // 序列化往返。
        let json = serde_json::to_string(&d).unwrap();
        assert_eq!(serde_json::from_str::<SystemConfig>(&json).unwrap(), d);
    }
}
