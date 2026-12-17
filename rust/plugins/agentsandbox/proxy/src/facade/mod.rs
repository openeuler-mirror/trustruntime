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

//! 公共 API 门面（容器端点模型，2026-09-01 API 重设计：单容器实现 +
//! 多容器扩展预留）。
//!
//! 6 个配置 API + 1 个初始化 API + 1 个绑定 API：
//! - [`set_container_config`] / [`remove_container_policy`]：按 policy_key
//!   键控的过滤配置（同 key 覆盖 / 按 key 删除）；
//! - [`set_container_ca`]：按 policy_key 键控的 MITM CA（双 PEM 结构体）；
//! - [`set_system_config`]（2026-12）：进程级全局开关（decrypt 合并
//!   语义 / ask 超时——热更新即时生效）；
//! - [`register_ask_handler`]（2026-12）：ask 异步询问回调
//!   （`default_policy=ask` 决议通道）；
//! - [`proxy_init`]：一次性装配初始化（推理库初始化 / 上游代理 env
//!   解析 / serve 上下文构建存储——2026-12 起不再绑定监听端口）；
//! - [`bind_listener`]：监听端口绑定（[`ListenSpec`] Fixed/Range 二选一；
//!   绑定即自动启动完整服务管道——MITM/过滤/审计/转发；重复调用覆盖
//!   旧绑定。返回实际绑定地址列表，调用方据此构建 port→policy_key
//!   映射（连接级身份经 [`register_identity_resolver`] 回调按 target
//!   端口区分）；
//! - [`register_identity_resolver`] / [`register_log_sink`]：进程级回调注册。
//!
//! 配置与 CA 均可独立调用（每请求实时查表）；未 set 配置或 CA 的容器
//! 流量 fail-closed 拒绝（503 / TLS 层关闭）。
//!
//! K10 结构校验：filter_config 合法性由门面层承接（uri 模式等，
//! `validate_filter_config`——crate 内部面）。

use std::sync::{Arc, RwLock};

use agentsandbox_inference::ApiKeyError;

use crate::ask::ActionAskHandler;
use crate::error::{BindError, CaError, ConfigError};
use crate::logging::LogSink;
use crate::model::{CaCert, FilterConfig, ListenSpec, ProxyConfig, SystemConfig};
use crate::registry::{Registry, Resolver};

/// 内部运行态抽象（委托分发面；生产=Registry 委托实现，
/// 测试=fake 注入——测试注入缝）。
#[doc(hidden)]
pub trait RuntimeRegistry: Send + Sync {
    /// 设置容器过滤配置。
    fn set_container_config(&self, policy_key: &str, fc: FilterConfig)
        -> Result<(), ConfigError>;
    /// 清除容器过滤配置。
    fn remove_container_policy(&self, policy_key: &str) -> Result<(), ConfigError>;
    /// 设置容器 CA。
    fn set_container_ca(&self, policy_key: &str, ca: CaCert) -> Result<(), CaError>;
    /// 注册 binary 解析回调。
    fn register_identity_resolver(&self, resolver: Resolver);
    /// 注册日志回调。
    fn register_log_sink(&self, sink: LogSink);
    /// 设置系统级配置（2026-12，进程级全局开关）。
    fn set_system_config(&self, config: SystemConfig);
    /// 注册 ask 异步询问回调（2026-12）。
    fn register_ask_handler(&self, handler: Arc<dyn ActionAskHandler>);
}

/// 全局运行态（惰性初始化；测试注入缝见 `testing` 模块——feature 门禁）。
static RUNTIME: RwLock<Option<Arc<dyn RuntimeRegistry>>> = RwLock::new(None);

/// 生产组件单例（set_container_* 与 proxy_init 的 serve 装配**共享同一份**
/// 运行态——proxy_init 前注入的配置/CA 状态在 serve 启动后连续生效）。
fn production_components() -> (Arc<Registry>, Arc<crate::cert::ContainerCertServices>) {
    static REGISTRY: std::sync::OnceLock<Arc<Registry>> = std::sync::OnceLock::new();
    static CERTS: std::sync::OnceLock<Arc<crate::cert::ContainerCertServices>> =
        std::sync::OnceLock::new();
    (
        REGISTRY
            .get_or_init(|| {
                Arc::new(Registry::new().with_config_validator(Arc::new(validate_filter_config)))
            })
            .clone(),
        CERTS
            .get_or_init(|| Arc::new(crate::cert::ContainerCertServices::new()))
            .clone(),
    )
}

/// 取当前运行态（未初始化时惰性创建生产实现）。
fn runtime() -> Arc<dyn RuntimeRegistry> {
    let mut guard = crate::lock_util::recovered(RUNTIME.write(), "runtime");
    guard.get_or_insert_with(production_runtime).clone()
}

/// 生产运行态：Registry 委托 + 策略键控 CA 持有器。
struct RegistryRuntime {
    registry: Arc<Registry>,
    cert_services: Arc<crate::cert::ContainerCertServices>,
}

impl RuntimeRegistry for RegistryRuntime {
    fn set_container_config(
        &self,
        policy_key: &str,
        fc: FilterConfig,
    ) -> Result<(), ConfigError> {
        self.registry.set_container_config(policy_key, fc)
    }

    fn remove_container_policy(&self, policy_key: &str) -> Result<(), ConfigError> {
        self.registry.remove_container_policy(policy_key)
    }

    fn set_container_ca(&self, policy_key: &str, ca: CaCert) -> Result<(), CaError> {
        // registry 记账 + cert_services 供证面同步（同一调用内更新——
        // serve 装配从 production_components() 读取，状态即时生效）。
        self.registry.set_container_ca(policy_key, ca.clone())?;
        self.cert_services
            .set_ca(policy_key, &ca)
            .map_err(|_| CaError::Invalid)
    }

    fn register_identity_resolver(&self, resolver: Resolver) {
        self.registry.register_identity_resolver(resolver);
    }

    fn register_log_sink(&self, sink: LogSink) {
        // 统一日志回调：安装到 logging 模块（激活回调路径——
        // 审计/运行日志全部经回调交付）。
        crate::logging::install_callback(sink);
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
pub fn set_container_config(policy_key: &str, fc: FilterConfig) -> Result<(), ConfigError> {
    if policy_key.is_empty() {
        return Err(ConfigError::Format);
    }
    validate_filter_config(&fc)?;
    runtime().set_container_config(policy_key, fc)
}

/// 清除容器过滤配置：无该 key 配置返回 `ConfigError::NotFound`（幂等语义，
/// 调用方可忽略）；清除后该 key 流量 fail-closed（config_not_found）。
pub fn remove_container_policy(policy_key: &str) -> Result<(), ConfigError> {
    runtime().remove_container_policy(policy_key)
}

/// 设置容器 CA（MITM 动态证书签发的 CA 来源；同 key 覆盖并清该 key
/// 证书缓存）。格式非法（PEM/X.509/PKCS#8 解析失败）返回
/// `CaError::Invalid`；未设置 CA 的 key 其 TLS 流量被拒（ca_error）。
pub fn set_container_ca(policy_key: &str, ca: CaCert) -> Result<(), CaError> {
    runtime().set_container_ca(policy_key, ca)
}

/// 注册连接身份解析回调（K7，2026-09-05 重定义）：重复注册覆盖。
///
/// 回调签名 `(source, target, protocol) -> Option<ResolverOutput>`：
/// - **source**：发起方地址（连接对端）；
/// - **target**：本地监听地址（流量到达的端点）；
/// - **protocol**：连接协议（当前统一 `Protocol::Tcp`）；
/// - 输出 `ResolverOutput { policy_key, binary_path }`——连接身份
///   policy_key（配置/CA 查表键）+ 进程二进制路径（规则 binary 维度求值输入）。
///
/// 调用语义：**每连接一次**（accept 后同步调用，连接级缓存）；
/// 未注册 / 返回 None / policy_key 空串 → 身份未解析——该连接
/// fail-closed（配置 503 / TLS 拒握手 / binary_not_found）。
pub fn register_identity_resolver(resolver: Resolver) {
    runtime().register_identity_resolver(resolver);
}

/// 注册统一日志回调（K13）：重复注册覆盖。回调承接全部日志类别
/// （审计 + 运行日志四级），由集成方自行处理（落盘/转发）。审计回调
/// 返回 Err 时转发管道 fail-closed 关闭连接（无未审计流量通过）。
pub fn register_log_sink(handler: LogSink) {
    runtime().register_log_sink(handler);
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
///   [`ROUTE_ENV_VAR`](crate::inference_uds::ROUTE_ENV_VAR)）：
///   env 设置 → UDS 远程（`msg_type=1`，失败返回
///   [`ApiKeyError::Delivery`]——**可重试**，管理面操作不做流量面
///   fail-closed）；env 未设 → 本地打桩存储
///   （[`apply_api_key`](agentsandbox_inference::apply_api_key)——真实
///   外部库落地后替换）。
pub fn set_api_key(req: agentsandbox_inference::ApiKeyRequest) -> Result<(), ApiKeyError> {
    // 参数校验：set → model_id/api_key 均非空；delete → model_id 非空
    //（api_key 忽略）；空 items 短路成功。
    if !req.items.is_empty() {
        for item in &req.items {
            match req.action {
                agentsandbox_inference::ApiKeyAction::Set => {
                    if item.model_id.is_empty() || item.api_key.is_empty() {
                        return Err(ApiKeyError::Invalid);
                    }
                }
                agentsandbox_inference::ApiKeyAction::Delete => {
                    if item.model_id.is_empty() {
                        return Err(ApiKeyError::Invalid);
                    }
                }
            }
        }
    }
    let path = std::env::var_os(crate::inference_uds::ROUTE_ENV_VAR).filter(|v| !v.is_empty());
    match path {
        Some(path) => {
            let path = path.to_string_lossy().into_owned();
            crate::inference_uds::uds_api_key(&path, &req).ok_or(ApiKeyError::Delivery)
        }
        None => agentsandbox_inference::apply_api_key(&req),
    }
}

/// proxy 初始化错误。
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum ProxyInitError {
    /// proxy_init 已初始化（单容器模型下仅可调用一次）。
    #[error("already initialized")]
    AlreadyInitialized,
    /// 配置非法（路由条目 host 或 url 空）。
    #[error("invalid endpoint")]
    InvalidEndpoint,
    /// 上游代理 env 非法（`http_proxy`/`https_proxy` 非
    /// `[http://]host:port` 形态或端口 0——fail-closed 拒启，防
    /// 「以为走代理实际直连」的静默降级）。
    #[error("invalid upstream proxy env")]
    InvalidUpstreamProxy,
    /// 推理路由库初始化失败（目录不存在/配置非法等——细节仅运行日志，
    /// 不含路径；发生于一次性 guard 之前，修正配置后可重调）。
    #[error("inference init failed")]
    InferenceInit,
}

/// 全局初始化标记（proxy_init 一次性）。
static INITIALIZED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// serve 上下文全局存储（proxy_init 装配写入；bind_listener 读取派生
/// serve 任务——**绑定时刻取定**：bind_listener 先于 proxy_init 时惰性
/// 装配默认上下文，proxy_init 后续写入覆盖默认值，已派生的 serve 任务
/// 按各自绑定时刻的上下文运行、不追溯切换）。
static SERVE_CTX: RwLock<Option<Arc<crate::server::ServeContext>>> = RwLock::new(None);

/// 监听绑定集条目：监听地址 → serve 任务句柄。
type BindingEntry = (std::net::SocketAddr, tokio::task::JoinHandle<()>);

/// 当前监听绑定集（bind_listener 进程内持有器；重复调用覆盖旧绑定——
/// abort 旧任务即关闭旧 listener、停止 accept，存量连接自然排空）。
static BINDING: RwLock<Option<Vec<BindingEntry>>> = RwLock::new(None);

/// proxy 装配初始化（一次性调用；2026-12 职责拆分——**不再绑定监听
/// 端口**，端口绑定由 [`bind_listener`] 独立承担）。
///
/// - **inference_routes**：推理路由列表（host+url 精确匹配；命中即旁通
///   过滤引擎，交推理路由外部库裁决——AR-005；空列表 = 无分流）；
/// - **router_config_dir**：推理路由真实库初始化（AR-005）——
///   `Some(dir)` → `init(dir)`；`None` → 内嵌默认配置（`init_default`）。
///   初始化先于服务装配（`ServeContext::new` 的 `default_router()` 拾取
///   `AgentRouter`）；
/// - **上游代理 env**（2026-10）：进程环境 `http_proxy`（明文路径）/
///   `https_proxy`（TLS 路径；均支持大写形态，小写优先；值形态
///   `[http://]host:port`）。设置后出站目标连接经上游 CONNECT 隧道
///   转发（目标 DNS 由上游解析），未设直连（现状行为不变）；两变量
///   独立生效。非法值返回 [`ProxyInitError::InvalidUpstreamProxy`]
///   拒启（fail-closed——防「以为走代理实际直连」的静默降级）。
/// - **显式 CONNECT**（2026-10，CONNECT-MITM）：客户端可以
///   `http_proxy`/`https_proxy` 指向本 proxy（curl 等标准工具的显式
///   代理形态）——`CONNECT host:port` 经域名级求值（推理宿主命中则库
///   裁决隧道门）→ 容器 CA 前置（缺失 503 fail-closed）→ 200 →
///   **隧道内 MITM**：proxy 以容器 CA 与客户端完成 TLS（客户端须信任
///   该 CA——生产容器已注入，手工测试需 `--cacert`），内部请求走完整
///   标准管道（过滤引擎域名+method+path 全维求值 / 推理路由 host+url
///   完整匹配）——**显式模式获得与透明 eBPF 模式同等的过滤能力**。
///   非 TLS 隧道内容 → 盲隧道回退（不过滤）。
///
/// 前置校验：路由条目 host/url 非空；推理库初始化失败返回
/// `ProxyInitError::InferenceInit`（guard 未消耗——修正后可重调）；重复
/// 调用返回 `ProxyInitError::AlreadyInitialized`。
///
/// 装配成功后集成方调用 [`bind_listener`] 绑定监听端口（返回实际
/// 绑定地址列表——调用方据此构建 port→policy_key 映射）。
pub fn proxy_init(config: &ProxyConfig) -> Result<(), ProxyInitError> {
    validate_inference_routes(&config.inference_routes)?;
    init_inference_router(config)?;
    // 上游代理 env 解析（guard 之前——修正 env 后可重调；非法值拒启）。
    let upstream_http = read_upstream_env(ENV_HTTP_PROXY, ENV_HTTP_PROXY_UPPER)?;
    let upstream_https = read_upstream_env(ENV_HTTPS_PROXY, ENV_HTTPS_PROXY_UPPER)?;
    if INITIALIZED.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return Err(ProxyInitError::AlreadyInitialized);
    }

    // 装配并存储 serve 上下文（bind_listener 取用——绑定时刻取定；
    // 此处写入覆盖 bind_listener 先行装配的默认上下文，已派生的 serve
    // 任务不受影响）。
    let ctx = build_serve_ctx(config, upstream_http, upstream_https);
    *crate::lock_util::recovered(SERVE_CTX.write(), "serve ctx") = Some(ctx);
    crate::log_info!("facade", "proxy initialized (serve context assembled)");
    Ok(())
}

/// 监听端口绑定（2026-12 职责拆分：自 proxy_init 抽取的绑定逻辑独立
/// 成公开 API）。
///
/// 按规格绑定监听端口并**自动启动完整服务管道**（每监听端口一个
/// serve 任务，共享同一 serve 上下文——MITM/过滤/审计/转发）；返回
/// 实际绑定的地址列表（**按端口号升序**），调用方据此构建
/// port→policy_key 映射（连接身份经 [`register_identity_resolver`]
/// 回调的 target 入参按端口区分）。
///
/// 两种绑定模式（[`ListenSpec`] 二选一，不混合）：
/// - **Fixed**：固定地址列表逐个 bind，任一失败回滚本次已 bind 端口
///   （被占用 → [`BindError::AddrInUse`]；其他 io 错误 →
///   [`BindError::InvalidAddr`]）；
/// - **Range**：自 `port_start` 升序逐个尝试（**跳过被占用端口**），
///   bind 满 `max_bind` 个为止；范围内可用端口不足 → 回滚 +
///   [`BindError::InsufficientPorts`]；非占用类 io 错误 → 回滚 +
///   [`BindError::InvalidAddr`]。
///
/// **覆盖语义**：重复调用覆盖旧绑定——返回集替换旧监听集：与新 spec
/// 重叠的本 proxy 端口**复用**（不重建——无 accept 间隙，也不依赖任务
/// 终结时序）；其余旧端口待新集全部就绪后整体关闭（abort serve 任务
/// → listener fd 关闭、停止 accept，存量连接自然排空）；其他程序占用
/// 的端口不接管。失败时本次新 bind 端口全部回滚，旧绑定集**原样
/// 保留**（服务连续）。
///
/// **上下文捕获**：serve 上下文在**绑定时刻**取定——proxy_init 已调用
/// 则用其装配的上下文（含推理路由/上游代理）；未调用则惰性装配默认
/// 上下文（生产组件单例 + 系统根连接器，**不读上游代理 env**——
/// 上游 env 非法值无法经 [`BindError`] 表达，需要上游代理能力须先
/// 调用 proxy_init，其 env 校验 fail-closed 拒启）。
///
/// **运行时要求**：与历史 proxy_init 绑定路径一致——须在 tokio
/// runtime 上下文（含 IO driver）内调用（`from_std`/`tokio::spawn`
/// 隐式要求；缺失时 panic 而非返回 Err）。
///
/// **并发上限**：连接级 16 许可为**进程级全局**——全部监听端口的
/// serve 任务共享同组许可（`crate::server::ServeContext::permits`）。
pub fn bind_listener(spec: ListenSpec) -> Result<Vec<std::net::SocketAddr>, BindError> {
    validate_listen_spec(&spec)?;

    // 绑定集写锁全程持有（绑定为低频启动操作——串行化防并发重绑交错）。
    let mut binding = crate::lock_util::recovered(BINDING.write(), "binding");

    // 目标绑定数：Fixed = 列表长度；Range = max_bind。
    let target = match &spec {
        ListenSpec::Fixed(addrs) => addrs.len(),
        ListenSpec::Range { max_bind, .. } => *max_bind,
    };

    // 候选流：Fixed = 列表原序；Range = 升序端口扫描。
    let candidates: Box<dyn Iterator<Item = std::net::SocketAddr>> = match &spec {
        ListenSpec::Fixed(addrs) => Box::new(addrs.iter().copied()),
        ListenSpec::Range {
            ip,
            port_start,
            port_end,
            ..
        } => Box::new(
            (*port_start..=*port_end).map(|p| std::net::SocketAddr::new(*ip, p)),
        ),
    };

    // 阶段 1：逐个 bind（std 阻塞 bind——本地 syscall 瞬时完成）。
    // `reused`：与新 spec 重叠的本 proxy 旧端口条目（复用——从旧集
    // 暂离，成功则归入新集，失败则归还旧集）；`bound`：本次新 bind 的
    // std listener（任一失败即 return——`bound` drop 即回滚关闭，而
    // `reused` 须经 [`restore_reused`] 归还持有器）。
    let mut reused: Vec<BindingEntry> = Vec::new();
    let mut bound: Vec<std::net::TcpListener> = Vec::with_capacity(target);
    for addr in candidates {
        if reused.len() + bound.len() >= target {
            break;
        }
        // 本 proxy 已绑定的候选端口：复用纳入新绑定集（不重建——无
        // accept 间隙；其余旧端口待新集就绪后整体关闭）。
        if let Some(entries) = binding.as_mut() {
            if let Some(pos) = entries.iter().position(|(a, _)| *a == addr) {
                reused.push(entries.remove(pos));
                continue;
            }
        }
        match std::net::TcpListener::bind(addr) {
            Ok(l) => bound.push(l),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => match &spec {
                ListenSpec::Fixed(_) => {
                    // 端口可打印（日志安全豁免）；io 错误消息不含路径。
                    crate::log_error!(
                        "facade",
                        "bind failed on port {}: addr in use",
                        addr.port()
                    );
                    restore_reused(&mut binding, &mut reused);
                    return Err(BindError::AddrInUse);
                }
                ListenSpec::Range { .. } => continue, // 跳过被占用端口。
            },
            Err(e) => {
                crate::log_error!(
                    "facade",
                    "bind failed on port {}: kind={:?} msg={e}",
                    addr.port(),
                    e.kind()
                );
                restore_reused(&mut binding, &mut reused);
                return Err(BindError::InvalidAddr);
            }
        }
    }
    // 扫描耗尽仍不足目标数（Range——Fixed 首错即返，不达此处）。
    if reused.len() + bound.len() < target {
        crate::log_error!(
            "facade",
            "range exhausted: {}/{} ports bound",
            reused.len() + bound.len(),
            target
        );
        restore_reused(&mut binding, &mut reused);
        return Err(BindError::InsufficientPorts);
    }

    // 阶段 2：nonblocking + tokio 注册（失败 → `listeners`/剩余 std
    // listener drop 即回滚）。from_std 要求 tokio runtime 上下文——
    // 见函数 doc。
    let mut listeners: Vec<tokio::net::TcpListener> = Vec::with_capacity(bound.len());
    for listener in bound {
        if let Err(e) = listener.set_nonblocking(true) {
            crate::log_error!(
                "facade",
                "listener set_nonblocking failed: kind={:?} msg={e}",
                e.kind()
            );
            restore_reused(&mut binding, &mut reused);
            return Err(BindError::InvalidAddr);
        }
        match tokio::net::TcpListener::from_std(listener) {
            Ok(t) => listeners.push(t),
            Err(e) => {
                crate::log_error!(
                    "facade",
                    "listener tokio registration failed: kind={:?} msg={e}",
                    e.kind()
                );
                restore_reused(&mut binding, &mut reused);
                return Err(BindError::InvalidAddr);
            }
        }
    }

    // 阶段 3：派生 serve 任务（共享绑定时刻的上下文；进程级 16 许可）。
    // 复用条目的 serve 任务全程持续运行——不中断、不重建，最终归位
    // 新集；fresh 条目失败时仅 abort 已派生的 fresh 任务（复用条目
    // 归还持有器——旧绑定原样保留语义）。
    let ctx = serve_ctx();
    let mut addrs = Vec::with_capacity(reused.len() + listeners.len());
    let mut fresh_entries: Vec<BindingEntry> =
        Vec::with_capacity(listeners.len());
    for (addr, _) in &reused {
        addrs.push(*addr);
    }
    for listener in listeners {
        let addr = match listener.local_addr() {
            Ok(a) => a,
            Err(e) => {
                crate::log_error!(
                    "facade",
                    "listener local_addr failed: kind={:?} msg={e}",
                    e.kind()
                );
                // 回滚：已派生 fresh serve 任务 abort + 剩余 listener
                // drop（随 listeners 移动消耗）；复用条目归还持有器。
                for (_, handle) in fresh_entries.drain(..) {
                    handle.abort();
                }
                restore_reused(&mut binding, &mut reused);
                return Err(BindError::InvalidAddr);
            }
        };
        let serve_ctx = ctx.clone();
        let handle = tokio::spawn(async move {
            crate::server::serve(listener, serve_ctx).await;
        });
        fresh_entries.push((addr, handle));
        addrs.push(addr);
    }

    // 阶段 4：换入新绑定集——其余旧条目整体关闭（新集已全部就绪，
    // 无零监听窗口；存量旧连接自然排空）。
    if let Some(old) = binding.take() {
        for (_, handle) in old {
            handle.abort();
        }
    }
    let mut entries = reused;
    entries.extend(fresh_entries);
    *binding = Some(entries);

    // 端口升序（同端口按 IP 稳定排序）。
    addrs.sort_by_key(|a| (a.port(), a.ip()));
    crate::log_info!("facade", "listening on {} port(s)", addrs.len());
    Ok(addrs)
}

/// 失败路径归还复用条目（旧绑定集原样保留——服务连续；复用端口的
/// serve 任务全程未中断）。
fn restore_reused(
    binding: &mut Option<Vec<BindingEntry>>,
    reused: &mut Vec<BindingEntry>,
) {
    if let Some(entries) = binding.as_mut() {
        entries.append(reused);
    }
}

/// [`ListenSpec`] 结构校验（fail-fast——任何 bind 之前拒绝，统一映射
/// [`BindError::InvalidAddr`]）。
fn validate_listen_spec(spec: &ListenSpec) -> Result<(), BindError> {
    match spec {
        ListenSpec::Fixed(addrs) => {
            if addrs.is_empty() {
                return Err(BindError::InvalidAddr);
            }
            // 端口 0 = 内核随机分配，对监听规格无意义——拒绝。
            if addrs.iter().any(|a| a.port() == 0) {
                return Err(BindError::InvalidAddr);
            }
            // 重复地址拒绝（否则自我 EADDRINUSE 误报外部占用）。
            let mut seen = std::collections::HashSet::new();
            if addrs.iter().any(|a| !seen.insert(*a)) {
                return Err(BindError::InvalidAddr);
            }
        }
        ListenSpec::Range {
            port_start,
            port_end,
            max_bind,
            ..
        } => {
            if *port_start == 0 || *port_start > *port_end {
                return Err(BindError::InvalidAddr);
            }
            let range_len = (*port_end - *port_start + 1) as usize;
            if *max_bind == 0 || *max_bind > range_len {
                return Err(BindError::InvalidAddr);
            }
        }
    }
    Ok(())
}

/// 装配 serve 上下文（proxy_init 装配路径——共享生产组件单例，
/// proxy_init 前注入的 set_container_* 状态连续生效）。
fn build_serve_ctx(
    config: &ProxyConfig,
    upstream_http: Option<crate::model::UpstreamEndpoint>,
    upstream_https: Option<crate::model::UpstreamEndpoint>,
) -> Arc<crate::server::ServeContext> {
    let (registry, cert_services) = production_components();

    // 目标信任锚：系统根（生产——真实目标站点验证）；连接超时 30s。
    let mut roots = rustls::RootCertStore::empty();
    if let Err(e) = load_system_roots(&mut roots) {
        crate::log_error!("facade", "system roots load failed: {e}");
    }
    let connector = Arc::new(crate::forward::TargetConnector::new(
        Arc::new(roots),
        std::time::Duration::from_secs(30),
    ));
    let mut serve_ctx = crate::server::ServeContext::new(registry, cert_services, connector);
    // 推理路由列表装配（router 默认装配在 ServeContext::new——真实库
    // 优先：crate init 过则 AgentRouter，否则 mock——2026-09-17）。
    serve_ctx.inference_routes = config.inference_routes.clone();
    // 上游代理装配（env `http_proxy`/`https_proxy`——None = 直连）。
    serve_ctx.upstream_http = upstream_http;
    serve_ctx.upstream_https = upstream_https;
    if serve_ctx.upstream_http.is_some() || serve_ctx.upstream_https.is_some() {
        crate::log_info!(
            "facade",
            "upstream proxy enabled: http={} https={}",
            serve_ctx.upstream_http.as_ref().map_or_else(
                || "direct".to_string(),
                |u| format!("{}:{}", u.host, u.port)
            ),
            serve_ctx.upstream_https.as_ref().map_or_else(
                || "direct".to_string(),
                |u| format!("{}:{}", u.host, u.port)
            )
        );
    }
    Arc::new(serve_ctx)
}

/// 取当前 serve 上下文（**绑定时刻取定**）：proxy_init 已装配 → 其
/// 上下文；未装配 → 惰性默认上下文（生产组件单例 + 系统根连接器；
/// **不读上游代理 env**、推理路由空、裁决器默认装配——见
/// [`bind_listener`] 上下文捕获说明）。默认上下文进程级单份缓存
///（并发许可单一实例——16 上限全局成立）。
fn serve_ctx() -> Arc<crate::server::ServeContext> {
    {
        let guard = crate::lock_util::recovered(SERVE_CTX.read(), "serve ctx");
        if let Some(ctx) = guard.as_ref() {
            return ctx.clone();
        }
    }
    // 升级写锁双检（防并发重复装配默认上下文）。
    let mut guard = crate::lock_util::recovered(SERVE_CTX.write(), "serve ctx");
    if let Some(ctx) = guard.as_ref() {
        return ctx.clone();
    }
    let (registry, cert_services) = production_components();
    let mut roots = rustls::RootCertStore::empty();
    if let Err(e) = load_system_roots(&mut roots) {
        crate::log_error!("facade", "system roots load failed: {e}");
    }
    let connector = Arc::new(crate::forward::TargetConnector::new(
        Arc::new(roots),
        std::time::Duration::from_secs(30),
    ));
    let ctx = Arc::new(crate::server::ServeContext::new(registry, cert_services, connector));
    *guard = Some(ctx.clone());
    ctx
}

/// 上游代理 env 变量（标准转发代理语义——小写优先，大写兜底；
/// 值形态 `[http://]host:port`，未设/空 = 直连）。
const ENV_HTTP_PROXY: &str = "http_proxy";
const ENV_HTTP_PROXY_UPPER: &str = "HTTP_PROXY";
const ENV_HTTPS_PROXY: &str = "https_proxy";
const ENV_HTTPS_PROXY_UPPER: &str = "HTTPS_PROXY";

/// 读取上游代理 env（小写优先，大写兜底；空值视为未设）。
///
/// 非法值返回 [`ProxyInitError::InvalidUpstreamProxy`]（fail-closed
/// 拒启——不静默降级直连）。
fn read_upstream_env(
    name: &str,
    upper: &str,
) -> Result<Option<crate::model::UpstreamEndpoint>, ProxyInitError> {
    let raw = std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var(upper).ok().filter(|v| !v.is_empty()));
    match raw {
        None => Ok(None),
        Some(v) => parse_upstream(&v).map(Some),
    }
}

/// 解析上游代理地址：`[http://]host:port`。
///
/// 仅支持 http scheme（`socks5://` 等显式拒绝）；host 支持域名、IPv4
/// 与 `[IPv6]:port` 形态；端口 0 或解析失败拒绝。
fn parse_upstream(raw: &str) -> Result<crate::model::UpstreamEndpoint, ProxyInitError> {
    let rest = if let Some(r) = raw.strip_prefix("http://") {
        r
    } else if raw.contains("://") {
        return Err(ProxyInitError::InvalidUpstreamProxy);
    } else {
        raw
    };
    // host:port 拆分（IPv6 `[addr]:port` 形态优先）。
    let (host, port_str) = if let Some(stripped) = rest.strip_prefix('[') {
        let Some((h, tail)) = stripped.split_once(']') else {
            return Err(ProxyInitError::InvalidUpstreamProxy);
        };
        let Some(p) = tail.strip_prefix(':') else {
            return Err(ProxyInitError::InvalidUpstreamProxy);
        };
        (h, p)
    } else {
        let Some((h, p)) = rest.rsplit_once(':') else {
            return Err(ProxyInitError::InvalidUpstreamProxy);
        };
        (h, p)
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| ProxyInitError::InvalidUpstreamProxy)?;
    if host.is_empty() || port == 0 {
        return Err(ProxyInitError::InvalidUpstreamProxy);
    }
    Ok(crate::model::UpstreamEndpoint {
        host: host.to_string(),
        port,
    })
}

/// 推理路由条目校验（host/url 非空——空条目无法命中任何请求，
/// 配置面拒绝防静默失效）。
fn validate_inference_routes(
    routes: &[crate::model::InferenceRoute],
) -> Result<(), ProxyInitError> {
    if routes.iter().any(|r| r.host.is_empty() || r.url.is_empty()) {
        return Err(ProxyInitError::InvalidEndpoint);
    }
    Ok(())
}

/// 推理路由真实库初始化（proxy_init 期，一次性 guard 之前）。
///
/// `Some(dir)` → `init(dir)`；`None` → 内嵌默认配置（`init_default`）。
/// 失败仅运行日志记录错误类别（Display 不含路径——日志安全），返回
/// [`ProxyInitError::InferenceInit`]；guard 未消耗，修正配置后可重调。
fn init_inference_router(config: &ProxyConfig) -> Result<(), ProxyInitError> {
    let result = match &config.router_config_dir {
        Some(dir) => agentsandbox_inference::init(dir),
        None => agentsandbox_inference::init_default(),
    };
    if let Err(e) = result {
        crate::log_error!("facade", "inference router init failed: {}", e);
        return Err(ProxyInitError::InferenceInit);
    }
    Ok(())
}

/// K10 filter_config 结构校验（AR-002 说明书 4.3.2 规则——权威实现
/// 归 AR-002 T3，落地前由门面承接；crate 内部面，公共契约不含此项）。
///
/// 规则（2026-09-16 结构重设计）：每个规则集——name 非空；host 按类型
/// 校验（ip → addr 为合法 IP/CIDR；host → context 为合法 glob）；
/// targetrules 的 method/path 与 binaryrules 的 path 均为合法 glob
///（非空且星号数 ≤ 1）；port 预留（不校验）；action 取值由类型系统
/// 保证；default_policy 取值由类型系统保证。
pub(crate) fn validate_filter_config(fc: &FilterConfig) -> Result<(), ConfigError> {
    for rs in &fc.rule_list {
        validate_ruleset(rs)?;
    }
    Ok(())
}

/// 单规则集校验（K10 规则逐条）。
fn validate_ruleset(rs: &crate::model::RuleSet) -> Result<(), ConfigError> {
    if rs.name.is_empty() {
        return Err(ConfigError::Format);
    }
    // host 按类型校验（字段存在性 + 模式合法性）。
    let host_ok = match rs.host.host_type {
        crate::model::HostType::Ip => rs.host.addr.as_deref().is_some_and(is_valid_ip_pattern),
        crate::model::HostType::Host => rs
            .host
            .context
            .as_deref()
            .is_some_and(is_valid_glob_pattern),
    };
    if !host_ok {
        return Err(ConfigError::Format);
    }
    // targetrules：method + path 均为合法 glob。
    if rs
        .targetrules
        .iter()
        .any(|t| !is_valid_glob_pattern(&t.method) || !is_valid_glob_pattern(&t.path))
    {
        return Err(ConfigError::Format);
    }
    // binaryrules：path 为合法 glob。
    if rs
        .binaryrules
        .iter()
        .any(|b| !is_valid_glob_pattern(&b.path))
    {
        return Err(ConfigError::Format);
    }
    Ok(())
}

/// 通配模式合法性（K10：非空且星号数 ≤ 1——host context / targetrule
/// method·path / binaryrule path 统一规则；多星语义应拆分表达，
/// 配置面拒绝防歧义）。
fn is_valid_glob_pattern(pattern: &str) -> bool {
    !pattern.is_empty() && pattern.matches('*').count() <= 1
}

/// IP 模式合法性（K10，host.type=ip 的 addr）：精确 IP（IPv4/IPv6）
/// 或 CIDR（`a.b.c.d/n` / `x::y/n`，前缀 ≤ 族上限）。
fn is_valid_ip_pattern(pattern: &str) -> bool {
    let (addr_str, prefix_str) = match pattern.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (pattern, None),
    };
    let Ok(ip) = addr_str.parse::<std::net::IpAddr>() else {
        return false;
    };
    match prefix_str {
        None => true, // 精确 IP（/32 或 /128）。
        Some(p) => match p.parse::<u8>() {
            Ok(prefix) => match ip {
                std::net::IpAddr::V4(_) => prefix <= 32,
                std::net::IpAddr::V6(_) => prefix <= 128,
            },
            Err(_) => false,
        },
    }
}

/// 加载系统信任锚（platform certs；失败时返回错误由调用方告警）。
fn load_system_roots(roots: &mut rustls::RootCertStore) -> Result<(), String> {
    let certs = rustls_native_roots(roots)?;
    let _ = certs;
    Ok(())
}

/// 平台根证书加载（UNIX 标准路径；无三方依赖的最小实现）。
fn rustls_native_roots(roots: &mut rustls::RootCertStore) -> Result<usize, String> {
    use std::io::Read as _;
    let mut count = 0usize;
    for path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
    ] {
        let Ok(mut file) = std::fs::File::open(path) else {
            continue;
        };
        let mut buf = Vec::new();
        if file.read_to_end(&mut buf).is_err() {
            continue;
        }
        for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(&buf)).flatten() {
            if roots.add(cert).is_ok() {
                count += 1;
            }
        }
        if count > 0 {
            return Ok(count);
        }
    }
    Err("no system root store found".to_string())
}

/// 测试注入缝（集成测试 fake registry；**仅测试构建可达**——`test-util`
/// feature 门禁，经自引用 dev-dependency 启用，生产构建完全编译排除）。
///
/// guard 持有期间独占全局运行态（测试间串行化），丢弃时恢复先前运行态。
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub mod testing {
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
            *crate::lock_util::recovered(RUNTIME.write(), "runtime") = self.previous.take();
        }
    }

    /// 清空运行态为未初始化（后续 API 调用惰性重装生产运行态；
    /// 恢复于 guard 丢弃——TC9 惰性初始化路径测试用）。
    pub fn clear() -> InstalledRuntime {
        let guard = INSTALL_LOCK.lock().expect("install lock poisoned");
        let previous = crate::lock_util::recovered(RUNTIME.write(), "runtime").take();
        InstalledRuntime {
            _guard: guard,
            previous,
        }
    }

    /// 注入 fake 运行态（恢复于 guard 丢弃）。
    pub fn install(registry: Arc<dyn RuntimeRegistry>) -> InstalledRuntime {
        let guard = INSTALL_LOCK.lock().expect("install lock poisoned");
        let previous = crate::lock_util::recovered(RUNTIME.write(), "runtime").replace(registry);
        InstalledRuntime {
            _guard: guard,
            previous,
        }
    }

    /// 注入恒 Ok / 忽略的 fake 运行态（lib_api 契约测试全局态隔离）。
    pub fn install_fake_noop() -> InstalledRuntime {
        struct Noop;
        impl RuntimeRegistry for Noop {
            fn set_container_config(&self, _: &str, _: FilterConfig) -> Result<(), ConfigError> {
                Ok(())
            }
            fn remove_container_policy(&self, _: &str) -> Result<(), ConfigError> {
                Ok(())
            }
            fn set_container_ca(&self, _: &str, _: CaCert) -> Result<(), CaError> {
                Ok(())
            }
            fn register_identity_resolver(&self, _: Resolver) {}
            fn register_log_sink(&self, sink: LogSink) {
                // 与生产语义一致：回调真实装进 logging 模块（audit 路径
                // 可测——契约测试断言 fail-closed 传播依赖此行为）。
                crate::logging::install_callback(sink);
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
    use crate::model::{HostRule, HostType, RuleAction, RuleSet, TargetRule};

    // K10 IP 模式判定（host.type=ip 的 addr）：精确/CIDR 合法；非 IP、
    // 前缀越界/非数字非法。
    #[test]
    fn ip_pattern_validity() {
        assert!(is_valid_ip_pattern("1.2.3.4"));
        assert!(is_valid_ip_pattern("10.0.0.0/8"));
        assert!(is_valid_ip_pattern("2001:db8::/32"));
        assert!(is_valid_ip_pattern("::1/128"));
        assert!(!is_valid_ip_pattern("not-an-ip"));
        assert!(!is_valid_ip_pattern("10.0.0.0/33"));
        assert!(!is_valid_ip_pattern("2001:db8::/129"));
        assert!(!is_valid_ip_pattern("10.0.0.0/abc"));
        assert!(!is_valid_ip_pattern(""));
    }

    // K10 通配模式判定（非空 + 星号数 ≤ 1——host context / targetrule
    // method·path / binaryrule path 统一规则）。
    #[test]
    fn glob_pattern_validity() {
        assert!(is_valid_glob_pattern("/v1/chat"));
        assert!(is_valid_glob_pattern("/v1/*"));
        assert!(is_valid_glob_pattern("*.js"));
        assert!(is_valid_glob_pattern("/one/box/*/v1"));
        assert!(is_valid_glob_pattern("*"));
        assert!(is_valid_glob_pattern("api.*.example.com"));
        // 多星 / 空——非法。
        assert!(!is_valid_glob_pattern("*v1*"));
        assert!(!is_valid_glob_pattern("a*b*c"));
        assert!(!is_valid_glob_pattern("**"));
        assert!(!is_valid_glob_pattern(""));
    }

    /// 构造规则集（host 型 + 单 targetrule + 可选 binaryrules）。
    fn rs_host(name: &str, context: &str, method: &str, path: &str) -> RuleSet {
        RuleSet {
            rule_id: None,
            name: name.to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some(context.to_string()),
                prio: 100,
            },
            targetrules: vec![TargetRule {
                method: method.to_string(),
                path: path.to_string(),
                action: RuleAction::Allow,
            }],
            binaryrules: vec![],
            port: None,
        }
    }

    // K10 规则集校验：name 空 / host 字段缺失或非法 / 规则 glob 多星
    // → Format；合法结构通过；port 预留不校验。
    #[test]
    fn ruleset_validation_rules() {
        // 合法：host 型完整结构（含 port 预留字段）。
        let ok = RuleSet {
            port: Some(8843),
            ..rs_host("allow-trusted", "*.trusted.com", "*", "*")
        };
        assert!(validate_ruleset(&ok).is_ok());

        // name 空。
        let bad_name = rs_host("", "*.trusted.com", "*", "*");
        assert_eq!(validate_ruleset(&bad_name), Err(ConfigError::Format));

        // host 型缺 context。
        let mut missing_ctx = rs_host("rs", "*.trusted.com", "*", "*");
        missing_ctx.host.context = None;
        assert_eq!(validate_ruleset(&missing_ctx), Err(ConfigError::Format));

        // host context 多星。
        let bad_ctx = rs_host("rs", "*a**b.com", "*", "*");
        assert_eq!(validate_ruleset(&bad_ctx), Err(ConfigError::Format));

        // ip 型缺 addr。
        let mut ip_missing = rs_host("rs", "a.com", "*", "*");
        ip_missing.host.host_type = HostType::Ip;
        assert_eq!(validate_ruleset(&ip_missing), Err(ConfigError::Format));

        // ip 型 addr 非法 CIDR。
        let mut ip_bad = rs_host("rs", "a.com", "*", "*");
        ip_bad.host.host_type = HostType::Ip;
        ip_bad.host.addr = Some("10.0.0.0/33".to_string());
        assert_eq!(validate_ruleset(&ip_bad), Err(ConfigError::Format));

        // targetrule method 多星。
        let bad_method = rs_host("rs", "a.com", "G*T*", "*");
        assert_eq!(validate_ruleset(&bad_method), Err(ConfigError::Format));

        // targetrule path 空。
        let bad_path = rs_host("rs", "a.com", "*", "");
        assert_eq!(validate_ruleset(&bad_path), Err(ConfigError::Format));

        // binaryrule path 多星。
        let mut bad_bin = rs_host("rs", "a.com", "*", "*");
        bad_bin.binaryrules = vec![crate::model::BinaryRule {
            path: "/a/*/b/*".to_string(),
            action: RuleAction::Deny,
        }];
        assert_eq!(validate_ruleset(&bad_bin), Err(ConfigError::Format));
    }

    // 上游代理地址解析：`[http://]host:port` 全形态 + 非法拒绝。
    //（2026-10 上游代理转发——env 值形态契约。）
    #[test]
    fn upstream_addr_parse() {
        use crate::model::UpstreamEndpoint;
        let ep = |h: &str, p: u16| UpstreamEndpoint {
            host: h.to_string(),
            port: p,
        };

        // 裸 host:port / http:// 前缀。
        assert_eq!(
            parse_upstream("90.255.90.235:7777").unwrap(),
            ep("90.255.90.235", 7777)
        );
        assert_eq!(
            parse_upstream("http://90.255.90.235:7777").unwrap(),
            ep("90.255.90.235", 7777)
        );
        // 域名 host。
        assert_eq!(
            parse_upstream("proxy.corp.local:3128").unwrap(),
            ep("proxy.corp.local", 3128)
        );
        // IPv6 [addr]:port。
        assert_eq!(parse_upstream("[::1]:7777").unwrap(), ep("::1", 7777));

        // 非法：非 http scheme / 无端口 / 端口 0 / 端口非数字 / host 空 /
        // IPv6 括号残缺。
        let invalid =
            |v: &str| matches!(parse_upstream(v), Err(ProxyInitError::InvalidUpstreamProxy));
        assert!(invalid("socks5://1.2.3.4:1080"));
        assert!(invalid("1.2.3.4"));
        assert!(invalid("1.2.3.4:0"));
        assert!(invalid("1.2.3.4:port"));
        assert!(invalid(":7777"));
        assert!(invalid("[::1"));
        // 尾部杂散字符（`host:port/`）拒绝——严格形态。
        assert!(invalid("1.2.3.4:7777/"));
    }

    // 上游代理 env 读取：未设 → None；小写优先于大写；空值视为未设。
    //（env 全局态——串行锁防并行测试交叉。）
    #[test]
    fn upstream_env_read_precedence() {
        let _serial = crate::logging::testing::serial_guard();
        // 唯一测试专用变量名（避免与其他测试的 http_proxy 语义耦合）。
        const LO: &str = "up_test_lo";
        const UP: &str = "UP_TEST_LO";

        // 均未设 → None。
        std::env::remove_var(LO);
        std::env::remove_var(UP);
        assert!(read_upstream_env(LO, UP).unwrap().is_none());

        // 仅大写 → 大写生效。
        std::env::set_var(UP, "10.1.1.1:1111");
        let got = read_upstream_env(LO, UP).unwrap().unwrap();
        assert_eq!((got.host.as_str(), got.port), ("10.1.1.1", 1111));

        // 小写优先。
        std::env::set_var(LO, "10.2.2.2:2222");
        let got = read_upstream_env(LO, UP).unwrap().unwrap();
        assert_eq!((got.host.as_str(), got.port), ("10.2.2.2", 2222));

        // 空值视为未设（大写兜底生效）。
        std::env::set_var(LO, "");
        let got = read_upstream_env(LO, UP).unwrap().unwrap();
        assert_eq!((got.host.as_str(), got.port), ("10.1.1.1", 1111));

        // 非法值 → InvalidUpstreamProxy（fail-closed）。
        std::env::set_var(LO, "socks5://x:1");
        assert!(matches!(
            read_upstream_env(LO, UP),
            Err(ProxyInitError::InvalidUpstreamProxy)
        ));

        std::env::remove_var(LO);
        std::env::remove_var(UP);
    }
}
