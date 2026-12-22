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

//! proxy 初始化（proxy_init 一次性启动）+ 监听绑定（bind_listener）+
//! accept 循环 + 连接级协议分流。
//!
//! 启动契约（对齐参考实现）：集成方先完成全部配置注入
//! （`set_filter_config` / `set_ca` / `set_inference_routes` /
//! 回调注册 / `bind_listener`——仅绑定存储，不启动服务），最后
//! `proxy_init()` 拉起 serve 循环。服务管道经 `config::global_config`
//! 全局运行态单例实时取用组件（Registry / ContainerCertServices /
//! TargetConnector / 推理路由 / 上游代理 / 目标覆盖）。

use std::net::SocketAddr;

use tokio::net::TcpListener;

use crate::config::global_config;
use crate::forward;
use crate::proto::{self, SniffedProtocol};

// ===== proxy 初始化 =====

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

/// 全局初始化标记（proxy_init 一次性）。
static INITIALIZED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// proxy 初始化（一次性启动；**无入参**——全部配置经公开 setter 先行
/// 注入：`set_filter_config` / `set_ca` / `set_system_config` /
/// `set_inference_routes`（含推理库配置目录）/ 回调注册 /
/// [`bind_listener`]）。
///
/// 职责（对齐参考实现）：
/// - **推理库初始化**：消费 [`crate::config::inference::set_inference_routes`] 注入
///   的 `router_config_dir`——`Some(dir)` → `init(dir)`；`None` → 内嵌
///   默认配置（`init_default`——api_keys 落状态目录）；失败返回
///   [`ProxyInitError::InferenceInit`]（guard 未消耗——修正后可重调）；
/// - **上游代理 env**（2026-10）：进程环境 `http_proxy`（明文路径）/
///   `https_proxy`（TLS 路径；均支持大写形态，小写优先；值形态
///   `[http://]host:port`）。设置后出站目标连接经上游 CONNECT 隧道
///   转发（目标 DNS 由上游解析），未设直连；非法值返回
///   [`ProxyInitError::InvalidUpstreamProxy`] 拒启（fail-closed）；
/// - **拉起 serve**：消费 [`bind_listener`] 先行绑定的监听集
///   （`LISTENERS`——**未先 bind_listener 即 panic**，启动契约违背属
///   调用方程序错误）；每监听端口一个 serve 任务，共享全局运行态
///   单例与进程级 16 并发许可。
///
/// 重复调用返回 [`ProxyInitError::AlreadyInitialized`]
/// （服务已启动——serve 任务持久运行）。
///
/// **运行时要求**：须在 tokio runtime 上下文（含 IO driver）内调用
/// （serve spawn 隐式要求；缺失时 panic 而非返回 Err）。
///
/// **显式 CONNECT**（2026-10，CONNECT-MITM）：客户端可以
/// `http_proxy`/`https_proxy` 指向本 proxy（curl 等标准工具的显式
/// 代理形态）——`CONNECT host:port` 经域名级求值（推理宿主命中则库
/// 裁决隧道门）→ 容器 CA 前置（缺失 503 fail-closed）→ 200 →
/// **隧道内 MITM**：内部请求走完整标准管道——**显式模式获得与透明
/// eBPF 模式同等的过滤能力**；非 TLS 隧道内容 → 盲隧道回退。
pub fn proxy_init() -> Result<(), ProxyInitError> {
    init_inference_router()?;
    // 上游代理 env 解析 + 存储（guard 之前——修正 env 后可重调；非法值拒启）。
    crate::config::upstream_env::init_from_env()
        .map_err(|_| ProxyInitError::InvalidUpstreamProxy)?;
    if INITIALIZED.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return Err(ProxyInitError::AlreadyInitialized);
    }

    // 取 bind_listener 先行绑定的监听集（消费后清空——后续重绑走
    // 「绑定即 serve」路径）。空集 = 启动契约违背（bind_listener 必须
    // 先于 proxy_init）——调用方程序错误，panic（fail-loud）。
    let staged = {
        let mut guard = crate::utils::lock::recovered(LISTENERS.write(), "listeners");
        std::mem::take(&mut *guard)
    };
    assert!(
        !staged.is_empty(),
        "bind_listener must be called before proxy_init"
    );

    // 拉起 serve（每监听端口一个任务；BINDING 记录句柄供后续重绑覆盖）。
    let mut entries: Vec<BindingEntry> = Vec::with_capacity(staged.len());
    for (addr, listener) in staged {
        let handle = tokio::spawn(async move {
            serve(listener).await;
        });
        entries.push((addr, handle));
    }
    *crate::utils::lock::recovered(BINDING.write(), "binding") = Some(entries);

    crate::log_info!("init", "proxy initialized (serve started)");
    Ok(())
}

// ===== 监听绑定 =====

/// 监听绑定规格（[`bind_listener`] 入参；两种模式二选一，不混合）：
/// - [`ListenSpec::Fixed`]：固定地址列表——逐个 bind，任一失败回滚本次
///   已 bind 端口；
/// - [`ListenSpec::Range`]：端口范围——自 `port_start` 升序逐个尝试
///   （跳过被占用端口），bind 满 `max_bind` 个为止；范围内可用端口
///   不足 `max_bind` 或非占用类 bind 错误 → 回滚。
///
/// 重复调用 [`bind_listener`] 覆盖旧绑定（关闭旧 listener 停止 accept，
/// 存量连接自然排空）；返回按端口号升序的实际绑定地址列表——调用方
/// 据此构建 port→policy_key 映射（连接级身份解析经
/// [`crate::config::global_config::Resolver`] 的 target 入参按端口区分）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListenSpec {
    /// 固定监听地址列表（≥1 个；地址端口须非 0、无重复）。
    Fixed(Vec<std::net::SocketAddr>),
    /// 端口范围监听（单一 IP，升序扫描）。
    Range {
        /// 监听 IP 地址（IPv4/IPv6）。
        ip: std::net::IpAddr,
        /// 端口范围起始（1-65535；≤ port_end）。
        port_start: u16,
        /// 端口范围结束（1-65535；≥ port_start）。
        port_end: u16,
        /// 范围内最多 bind 的端口数（≥1；≤ 范围长度）。
        max_bind: usize,
    },
}

/// 监听端口绑定（2026-12 职责拆分：自 proxy_init 抽取的绑定逻辑独立
/// 成公开 API）。
///
/// 按规格绑定监听端口并**自动启动完整服务管道**（每监听端口一个
/// serve 任务，共享全局运行态单例——MITM/过滤/审计/转发）；返回
/// 实际绑定的地址列表（**按端口号升序**），调用方据此构建
/// port→policy_key 映射（连接身份经
/// [`crate::config::global_config::register_identity_resolver`] 回调的
/// target 入参按端口区分）。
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
/// **运行态取用**：serve 任务经全局运行态单例取用组件（Registry /
/// CertServices / TargetConnector / 推理路由 / 上游代理）——`proxy_init`
/// 已调用则用其装配值；未调用则惰性默认单例（生产组件 + 系统根连接
/// 器，**不读上游代理 env**——上游 env 非法值无法经 [`BindError`]
/// 表达，需要上游代理能力须先调用 proxy_init，其 env 校验 fail-closed
/// 拒启）。
///
/// **运行时要求**：与历史 proxy_init 绑定路径一致——须在 tokio
/// runtime 上下文（含 IO driver）内调用（`from_std`/`tokio::spawn`
/// 隐式要求；缺失时 panic 而非返回 Err）。
///
/// **并发上限**：连接级 16 许可为**进程级全局**——全部监听端口的
/// serve 任务共享同组许可（[`serve`] 的进程级静态信号量）。
pub fn bind_listener(spec: ListenSpec) -> Result<Vec<std::net::SocketAddr>, BindError> {
    validate_listen_spec(&spec)?;
    if initialized() {
        // post-init：服务已启动——绑定即 spawn serve（覆盖重绑语义）。
        bind_listener_serving(spec)
    } else {
        // pre-init：仅绑定存储（LISTENERS），serve 由 proxy_init 拉起。
        bind_listener_staged(spec)
    }
}

/// proxy_init 是否已完成（post-init 重绑走「绑定即 serve」路径）。
fn initialized() -> bool {
    INITIALIZED.load(std::sync::atomic::Ordering::Acquire)
}

/// pre-init 绑定（仅存储——serve 由 [`proxy_init`] 拉起）。
///
/// 语义与 [`bind_listener_serving`] 对称（Fixed/Range 校验、端口复用、
/// 覆盖重绑回滚），区别仅在存储形态：复用对象为**listener 本体**
/// （尚无 serve 任务），覆盖时旧集非重叠 listener 直接 drop（fd 关闭）。
fn bind_listener_staged(spec: ListenSpec) -> Result<Vec<std::net::SocketAddr>, BindError> {
    // 暂存集写锁全程持有（串行化防并发重绑交错）。
    let mut staged = crate::utils::lock::recovered(LISTENERS.write(), "listeners");

    let target = match &spec {
        ListenSpec::Fixed(addrs) => addrs.len(),
        ListenSpec::Range { max_bind, .. } => *max_bind,
    };
    let candidates: Box<dyn Iterator<Item = std::net::SocketAddr>> = match &spec {
        ListenSpec::Fixed(addrs) => Box::new(addrs.iter().copied()),
        ListenSpec::Range {
            ip,
            port_start,
            port_end,
            ..
        } => Box::new((*port_start..=*port_end).map(|p| std::net::SocketAddr::new(*ip, p))),
    };

    // 阶段 1：逐个 bind（重叠端口从旧暂存集复用 listener 本体——取出
    // 移入新集，失败归还；新 bind 的 std listener 失败即回滚）。
    let mut reused: Vec<StagedEntry> = Vec::new();
    let mut bound: Vec<std::net::TcpListener> = Vec::with_capacity(target);
    for addr in candidates {
        if reused.len() + bound.len() >= target {
            break;
        }
        if let Some(pos) = staged.iter().position(|(a, _)| *a == addr) {
            reused.push(staged.remove(pos));
            continue;
        }
        match std::net::TcpListener::bind(addr) {
            Ok(l) => bound.push(l),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => match &spec {
                ListenSpec::Fixed(_) => {
                    crate::log_error!("init", "bind failed on port {}: addr in use", addr.port());
                    restore_staged(&mut staged, &mut reused);
                    return Err(BindError::AddrInUse);
                }
                ListenSpec::Range { .. } => continue, // 跳过被占用端口。
            },
            Err(e) => {
                crate::log_error!(
                    "init",
                    "bind failed on port {}: kind={:?} msg={e}",
                    addr.port(),
                    e.kind()
                );
                restore_staged(&mut staged, &mut reused);
                return Err(BindError::InvalidAddr);
            }
        }
    }
    if reused.len() + bound.len() < target {
        crate::log_error!(
            "init",
            "range exhausted: {}/{} ports bound",
            reused.len() + bound.len(),
            target
        );
        restore_staged(&mut staged, &mut reused);
        return Err(BindError::InsufficientPorts);
    }

    // 阶段 2：nonblocking + tokio 注册（from_std 要求 tokio runtime 上下文）。
    let mut listeners: Vec<TcpListener> = Vec::with_capacity(bound.len());
    for listener in bound {
        if let Err(e) = listener.set_nonblocking(true) {
            crate::log_error!(
                "init",
                "listener set_nonblocking failed: kind={:?} msg={e}",
                e.kind()
            );
            restore_staged(&mut staged, &mut reused);
            return Err(BindError::InvalidAddr);
        }
        match TcpListener::from_std(listener) {
            Ok(t) => listeners.push(t),
            Err(e) => {
                crate::log_error!(
                    "init",
                    "listener tokio registration failed: kind={:?} msg={e}",
                    e.kind()
                );
                restore_staged(&mut staged, &mut reused);
                return Err(BindError::InvalidAddr);
            }
        }
    }

    // 阶段 3：换入新暂存集（旧集非重叠 listener drop 即关闭——尚无
    // serve 任务，无连接需要排空；新集已就绪，无零监听窗口）。
    *staged = std::mem::take(&mut reused);
    staged.extend(listeners.into_iter().map(|l| {
        let addr = l
            .local_addr()
            .expect("tokio listener local_addr after bind");
        (addr, l)
    }));

    let mut addrs: Vec<std::net::SocketAddr> = staged.iter().map(|(a, _)| *a).collect();
    addrs.sort_by_key(|a| (a.port(), a.ip()));
    crate::log_info!(
        "init",
        "bound {} port(s) (awaiting proxy_init)",
        addrs.len()
    );
    Ok(addrs)
}

/// post-init 绑定（服务已启动——绑定即 spawn serve）。
fn bind_listener_serving(spec: ListenSpec) -> Result<Vec<std::net::SocketAddr>, BindError> {
    // 绑定集写锁全程持有（绑定为低频启动操作——串行化防并发重绑交错）。
    let mut binding = crate::utils::lock::recovered(BINDING.write(), "binding");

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
        } => Box::new((*port_start..=*port_end).map(|p| std::net::SocketAddr::new(*ip, p))),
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
                    crate::log_error!("init", "bind failed on port {}: addr in use", addr.port());
                    restore_reused(&mut binding, &mut reused);
                    return Err(BindError::AddrInUse);
                }
                ListenSpec::Range { .. } => continue, // 跳过被占用端口。
            },
            Err(e) => {
                crate::log_error!(
                    "init",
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
            "init",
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
    let mut listeners: Vec<TcpListener> = Vec::with_capacity(bound.len());
    for listener in bound {
        if let Err(e) = listener.set_nonblocking(true) {
            crate::log_error!(
                "init",
                "listener set_nonblocking failed: kind={:?} msg={e}",
                e.kind()
            );
            restore_reused(&mut binding, &mut reused);
            return Err(BindError::InvalidAddr);
        }
        match TcpListener::from_std(listener) {
            Ok(t) => listeners.push(t),
            Err(e) => {
                crate::log_error!(
                    "init",
                    "listener tokio registration failed: kind={:?} msg={e}",
                    e.kind()
                );
                restore_reused(&mut binding, &mut reused);
                return Err(BindError::InvalidAddr);
            }
        }
    }

    // 阶段 3：派生 serve 任务（全局运行态单例取用组件；进程级 16 许可）。
    // 复用条目的 serve 任务全程持续运行——不中断、不重建，最终归位
    // 新集；fresh 条目失败时仅 abort 已派生的 fresh 任务（复用条目
    // 归还持有器——旧绑定原样保留语义）。
    let mut addrs = Vec::with_capacity(reused.len() + listeners.len());
    let mut fresh_entries: Vec<BindingEntry> = Vec::with_capacity(listeners.len());
    for (addr, _) in &reused {
        addrs.push(*addr);
    }
    for listener in listeners {
        let addr = match listener.local_addr() {
            Ok(a) => a,
            Err(e) => {
                crate::log_error!(
                    "init",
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
        let handle = tokio::spawn(async move {
            serve(listener).await;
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
    crate::log_info!("init", "listening on {} port(s)", addrs.len());
    Ok(addrs)
}

/// 监听绑定集条目：监听地址 → serve 任务句柄（post-init / proxy_init
/// 拉起后填充）。
type BindingEntry = (std::net::SocketAddr, tokio::task::JoinHandle<()>);

/// 当前监听绑定集（post-init 覆盖重绑持有器；重复调用覆盖旧绑定——
/// abort 旧任务即关闭旧 listener、停止 accept，存量连接自然排空）。
static BINDING: std::sync::RwLock<Option<Vec<BindingEntry>>> = std::sync::RwLock::new(None);

/// pre-init 暂存集条目：监听地址 → tokio listener（尚无 serve 任务）。
type StagedEntry = (std::net::SocketAddr, TcpListener);

/// pre-init 监听暂存集（bind_listener 写入，proxy_init 消费拉起 serve；
/// 消费后清空——后续重绑走 [`bind_listener_serving`] 路径）。
static LISTENERS: std::sync::RwLock<Vec<StagedEntry>> = std::sync::RwLock::new(Vec::new());

/// pre-init 失败路径归还复用条目（旧暂存集原样保留）。
fn restore_staged(staged: &mut Vec<StagedEntry>, reused: &mut Vec<StagedEntry>) {
    staged.append(reused);
}

/// post-init 失败路径归还复用条目（旧绑定集原样保留——服务连续；
/// 复用端口的 serve 任务全程未中断）。
fn restore_reused(binding: &mut Option<Vec<BindingEntry>>, reused: &mut Vec<BindingEntry>) {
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

// ===== accept 循环与连接级协议分流 =====

/// 进程级并发许可（D3——**全局 16**）：同一进程的全部 serve 任务
/// （每监听端口一个）共享同一组许可，全进程并发上限恒 16
/// （2026-12 多监听共享语义；const 构造——无 OnceLock 装配间隙）。
static PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(16);

/// accept 循环：并发上限 16（D3，**进程级全局**——许可为 [`PERMITS`]
/// 静态信号量，多监听场景全部 serve 任务共享同组许可）。
///
/// 由 [`bind_listener`] 自动 spawn（每监听端口一个 serve 任务）。返回
/// ()——serve 循环仅因 listener 关闭/致命错误退出。
pub async fn serve(listener: TcpListener) {
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                crate::log_warn!("server", "accept failed: {e}");
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        // 本地地址（身份解析 target 入参）。
        let Ok(local) = tcp.local_addr() else {
            continue;
        };
        let permit = match PERMITS.acquire().await {
            Ok(p) => p,
            Err(_) => return, // 信号量关闭——进程终止路径。
        };
        tokio::spawn(async move {
            let _permit = permit;
            serve_connection(tcp, peer, local).await;
        });
    }
}

/// 单连接服务：连接级身份解析 → 首字节嗅探分流 → TLS 走 MITM 终止 /
/// 明文直连 hyper。
///
/// TLS 层失败（CA 缺失/无 SNI/签发失败/握手失败）发生在 HTTP 之前——
/// 关闭连接（经日志观测，无 HTTP 响应可发）。
///
/// 系统级开关分流（2026-12 单开关，每连接读一次）：
/// `decrypt_enabled=false` → [`proto::tls::serve_tls_bypass`]（降级
/// 模式：透明 TLS 纯盲——SNI 仅建连路由，不求值不审计）；默认 →
/// [`proto::tls::serve_tls`]（MITM 全链，现状）。
async fn serve_connection(tcp: tokio::net::TcpStream, peer: SocketAddr, local: SocketAddr) {
    let timeout = forward::production_connector().timeout();
    // 连接级身份解析（resolver 回调一次；结果连接级缓存）。
    let (policy_key, binary_path) = forward::resolve_identity(peer, local);
    if policy_key == crate::response::group_id_stub() {
        crate::log_warn!(
            "server",
            "connection identity unresolved; fail-closed downstream"
        );
    }
    // 首字节嗅探分流（peek 不消费；未知/超时 → 关闭，fail-closed）。
    match proto::sniff_protocol(&tcp, timeout).await {
        Some(SniffedProtocol::Http) => {
            // 明文 HTTP：CA 仅 MITM 需要——未注入照常服务（2026-09-01
            // 决策 3）；TCP 流直接交 hyper（无 ALPN → h1）。
            proto::http::serve_plaintext(tcp, peer, local, policy_key, binary_path).await;
            return;
        }
        Some(SniffedProtocol::Tls) => { /* 落入下方 TLS 路径 */ }
        None => {
            crate::log_debug!("server", "connection closed: unknown protocol/timeout");
            return;
        }
    }
    // TLS 两态分流（系统级开关——见函数文档）。
    let syscfg = global_config::production_components().system_config();
    if !syscfg.feature.decrypt_enabled {
        proto::tls::serve_tls_bypass(tcp, peer, local, policy_key).await;
    } else {
        proto::tls::serve_tls(tcp, peer, local, policy_key, binary_path).await;
    }
}

// ===== 推理路由初始化 =====

/// 推理路由真实库初始化（proxy_init 期，一次性 guard 之前）。
///
/// 配置目录消费 [`crate::config::inference::set_inference_routes`] 注入的
/// `router_config_dir`：`Some(dir)` → `init(dir)`；`None` → 内嵌默认
/// 配置（`init_default`）。失败仅运行日志记录错误类别（Display 不含
/// 路径——日志安全），返回 [`ProxyInitError::InferenceInit`]；guard 未
/// 消耗，修正配置后可重调。
fn init_inference_router() -> Result<(), ProxyInitError> {
    let dir = crate::config::inference::router_config_dir();
    let result = match dir.as_deref() {
        Some(dir) => agentsandbox_inference::init(dir),
        None => agentsandbox_inference::init_default(),
    };
    if let Err(e) = result {
        crate::log_error!("init", "inference router init failed: {}", e);
        return Err(ProxyInitError::InferenceInit);
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    // 审计条目类型组装：alert 标记 → type=Alert(1)；常规 allow/deny →
    // Audit(0)（2026-09-09 default_policy=alert 场景）。
    #[test]
    fn audit_entry_type_assembly() {
        use crate::forward::context::ConnContext;
        use crate::response::audit::{build_entry, ProtocolFields};
        use crate::response::{Action, Reason};

        let conn = ConnContext {
            policy_key: "c-test".to_string(),
            binary_path: None,
            protocol: crate::forward::context::ProtocolContext::Http {
                sni: Some("a.com".to_string()),
                plaintext: false,
            },
            peer: "127.0.0.1:9000".parse().unwrap(),
            local: "127.0.0.1:19443".parse().unwrap(),
        };

        // alert 标记 → Action::Alert + reason=default_policy。
        let entry = build_entry(
            &conn.policy_key,
            Action::Alert,
            Reason::DefaultPolicy,
            Some(&conn.peer.ip().to_string()),
            None,
            None,
            ProtocolFields::Http {
                domain: "a.com".to_string(),
                method: "GET".to_string(),
                url_path: "/x".to_string(),
                status_code: 200,
                is_tls: true,
            },
        );
        assert_eq!(entry.action, Action::Alert);
        assert_eq!(entry.reason, Reason::DefaultPolicy);

        // 常规 allow → Action::Allow。
        let entry = build_entry(
            &conn.policy_key,
            Action::Allow,
            Reason::WhitelistMatch,
            Some(&conn.peer.ip().to_string()),
            None,
            None,
            ProtocolFields::Http {
                domain: "a.com".to_string(),
                method: "GET".to_string(),
                url_path: "/x".to_string(),
                status_code: 200,
                is_tls: true,
            },
        );
        assert_eq!(entry.action, Action::Allow);

        // deny 路径恒 Deny。
        let entry = build_entry(
            &conn.policy_key,
            Action::Deny,
            Reason::BlacklistMatch,
            None,
            None,
            None,
            ProtocolFields::Http {
                domain: "a.com".to_string(),
                method: "GET".to_string(),
                url_path: "/x".to_string(),
                status_code: 0,
                is_tls: true,
            },
        );
        assert_eq!(entry.action, Action::Deny);
    }
}
