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

//! accept 循环与 hyper 服务模型（完整流程闭环核心，说明书 4.1-4.3）。
//!
//! 双协议首字节嗅探（2026-09-01 用户决策，方案 B）：每连接 peek 1 字节
//! 分流——`0x16`（TLS ClientHello record type）→ MITM TLS 路径；
//! ASCII 大写字母（HTTP 方法名首字符）→ 明文 HTTP 路径（TCP 流直接交
//! hyper，domain 取请求级 Host 头，目标同协议透传 :80）；其余关闭
//! （fail-closed）。peek 不消费缓冲——嗅探后字节流完整交给对应协议层。
//!
//! 统一服务路径（双场景合并：端口监听 + 当前全局配置）：
//!
//! ```text
//! accept（Semaphore(16) 并发上限——进程级全局，多监听共享）→ 连接身份解析（resolver 回调：
//!   source/target/protocol → policy_key + binary_path，连接级缓存）
//!   → 首字节嗅探 → MITM TLS 终止（SNI 捕获/动态证书/ALPN[h2,http/1.1]）
//!   → hyper auto server → 每请求/每流：
//!   域名解析（TLS=SNI / 明文=Host 头）
//!     ├─ 命中推理路由列表（host+url 精确匹配，AR-005）→ 旁通过滤引擎：
//!     │    body 全量缓冲 → 外部库裁决 → Block:403 / Forward(Modified):
//!     │    重建缓冲请求 → 转发 + 审计（reason=inference_route）
//!     │    （Upgrade 请求不参与——修改语义与隧道不兼容，走原管道）
//!     ├─ 未命中 → current_global() 配置快照（热更新天然生效）
//!     │    ├─ 配置缺失 → 503 + 审计 config_not_found
//!     │    ├─ [规则含 binary 条件] binary_path 未解析 → 403 binary_not_found
//!     │    ├─ 路径百分号解码失败（非法 % 序列/非 UTF-8）→ 403 malformed_path
//!     │    ├─ evaluate()（黑>白>默认，四维 AND 短路；uri 维度两形式
//!     │    │    匹配——wire 原始 + 百分号全解码，2026-11 编码防绕过）
//!     │    │    └─ deny → 403/503 阻断响应 + 审计
//!     │    ├─ allow → 懒建目标连接（按协商 ALPN，D5）→ hyper client 转发
//!     │    │    → 流式回传响应 → 审计（真实 status_code——Q6 修复）
//!     │    ├─ Upgrade(h1) → on_upgrade 双向流 → relay_with_idle_timeout 隧道
//!     │    └─ CONNECT(显式正向代理形态，2026-10) → 出站原始流（上游
//!     │         隧道/直连）→ 200 + 盲隧道（relay_with_idle_timeout）
//! ```
//!
//! **推理路由匹配双形态**（2026-10）：普通请求 host+url 精确匹配（原
//! AR-005）；**CONNECT 按宿主匹配**（authority-form 无路径语义，url
//! 忽略）——命中后 CONNECT 层由库裁决隧道放行（Block:403 / 其余放行）。
//!
//! **显式 CONNECT 语义**（2026-10，CONNECT-MITM）：客户端可以
//! `http_proxy`/`https_proxy` 指向本 proxy（curl 等标准工具显式代理
//! 形态）。CONNECT 经域名级求值（推理宿主命中则库裁决隧道门）→ CA
//! 前置（缺失 403 fail-closed）→ 200 → **隧道内 MITM**：proxy 以容器
//! CA 与客户端完成 TLS（客户端须信任该 CA——生产容器已注入，手工测试
//! 需 `--cacert`），内部请求走完整标准管道（过滤引擎域名+method+path
//! 全维求值 / 推理路由 host+url 完整匹配）——**显式模式获得与透明
//! eBPF 模式同等的过滤能力**；出站按内部请求懒建（upstream_https/
//! 直连）。非 TLS 隧道内容（首字节非 0x16）→ 盲隧道回退（不过滤）。
//! URI 归一化：authority-form 空 path → "/"（求值/审计/匹配的 path
//! 语义与 origin-form 一致）。
//!
//! 身份解析失败（未注册回调/None/policy_key 空）：policy_key 占位
//! "-"——下游查表 miss fail-closed（配置 503 / TLS CA 拒握手）；规则含
//! binary 条件且 binary_path 未解析 → binary_not_found。
//!
//! 关键语义：
//! - **逐请求/逐流求值**（Q3 闭环）：hyper service 每请求/每流回调一次；
//! - **真实 status_code**（Q6 修复）：目标响应状态码可观测；审计先于响应
//!   回传发起方（fail-closed 排序保留：审计 Err 时无流量通过）；
//! - **阻断响应**：403（策略）/502（目标失败）/503（配置缺失），
//!   `Connection: close`；
//! - **连接级超时**：初始请求头读取、目标出站（单一 deadline）与隧道
//!   空闲均受 connection_timeout 约束（D3）。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use agentsandbox_inference::{
    InferenceModification, InferenceRequest, InferenceResult, InferenceRouteResult,
    InferenceRouter, ModifyAction, ModifyTarget,
};
use http::{Method, Request, Response, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use crate::block_response::block_response;
use crate::filter::engine::evaluate;
use crate::forward::{relay_with_idle_timeout, AsyncReadWrite, TargetConnector};
use crate::logging;
use crate::mitm::{self, SniResolvingCert};
use crate::model::{
    Action, AuditEntryType, AuditLogEntry, Decision, Protocol, Reason, SCENARIO_LIB,
};
use crate::registry::Registry;

/// 阻断响应体类型（服务层统一 body 形态：Full 或目标流式 body 装箱）。
type B = http_body_util::combinators::BoxBody<bytes::Bytes, std::io::Error>;

/// 转发请求体类型（出站统一 body 形态：流式 Incoming 包装或缓冲 Full
/// 装箱——推理路由缓冲 body 与普通流式 body 共用转发路径）。
type ReqBody = http_body_util::combinators::BoxBody<bytes::Bytes, std::io::Error>;

/// Full body → 服务层统一 body 形态装箱。
fn box_body(resp: Response<Full<bytes::Bytes>>) -> Response<B> {
    resp.map(|b| b.map_err(|never| match never {}).boxed())
}

/// serve 运行上下文（进程内共享单份；构造于 facade/runtime 装配层）。
pub struct ServeContext {
    /// 注册面（策略键控配置 / CA / 身份解析回调取用）。
    pub registry: Arc<Registry>,
    /// 策略键控证书服务持有器（MITM 动态供证——按连接 policy_key 取）。
    pub cert_services: Arc<crate::cert::ContainerCertServices>,
    /// 目标出站连接器（ALPN 按连接传入）。
    pub connector: Arc<TargetConnector>,
    /// 审计条目 scenario 标签（默认 "lib"，K4 契约字段）。
    pub scenario: &'static str,
    /// 目标端口覆盖（测试注入本地 fake 目标；生产 None = 443）。
    pub target_port_override: Option<u16>,
    /// 目标主机覆盖（测试注入本地 fake 目标地址；生产 None = SNI 域名）。
    pub target_host_override: Option<String>,
    /// 上游转发代理（明文路径——env `http_proxy`；None = 直连）。
    /// 出站 TCP 经上游 CONNECT 隧道，目标 DNS 由上游解析。
    pub upstream_http: Option<crate::model::UpstreamEndpoint>,
    /// 上游转发代理（TLS 路径——env `https_proxy`；None = 直连）。
    /// CONNECT 隧道内与真实目标 TLS 握手（SNI/ALPN/MITM 语义保留）。
    pub upstream_https: Option<crate::model::UpstreamEndpoint>,
    /// 推理路由列表（host+url 精确匹配；空列表 = 无推理路由分流）。
    pub inference_routes: Vec<crate::model::InferenceRoute>,
    /// 推理路由裁决器（默认 [`crate::inference_uds::UdsRouteDispatcher`]
    /// 双模式：env `UDS_PATH` → UDS 远程 / 未设 → 本地真实库
    /// （`agentsandbox_inference::default_router`——init 过则 AgentRouter，
    /// 否则 mock Forward））。
    pub inference_router: Arc<dyn InferenceRouter>,
    /// 连接并发许可（**进程级全局 16**，D3——2026-12 多监听共享）：
    /// 同一 ServeContext 派生的全部 serve 任务（每监听端口一个）共享
    /// 同一组许可，全进程并发上限恒 16（原单监听局部信号量上提）。
    pub permits: Arc<tokio::sync::Semaphore>,
}

impl ServeContext {
    /// 以默认参数构造（target timeout 30s，scenario "lib"，无推理路由；
    /// 裁决器 = UDS 双模式分发，本地实现 = 真实库优先（init 过则
    /// AgentRouter，未设则 mock 空实现——2026-09-17 真实库落地））。
    pub fn new(
        registry: Arc<Registry>,
        cert_services: Arc<crate::cert::ContainerCertServices>,
        connector: Arc<TargetConnector>,
    ) -> Self {
        Self {
            registry,
            cert_services,
            connector,
            scenario: SCENARIO_LIB,
            target_port_override: None,
            target_host_override: None,
            upstream_http: None,
            upstream_https: None,
            inference_routes: Vec::new(),
            inference_router: Arc::new(crate::inference_uds::UdsRouteDispatcher::new(
                agentsandbox_inference::default_router(),
            )),
            permits: Arc::new(tokio::sync::Semaphore::new(16)),
        }
    }

    /// 目标主机（覆盖或 SNI 域名；SNI 校验名恒为 SNI）。
    fn target_host(&self, sni: &str) -> std::borrow::Cow<'_, str> {
        self.target_host_override
            .as_deref()
            .map(std::borrow::Cow::Borrowed)
            .unwrap_or_else(|| std::borrow::Cow::Owned(sni.to_string()))
    }

    /// 解析目标端口（协议相关；2026-09-15 提取——连接逻辑与转发日志共用）。
    ///
    /// 优先级：测试注入 override > 请求级端口（h1 Host 头 / h2 authority，
    /// 2026-09-12）> 协议默认（明文 80 / TLS 443）。
    fn resolved_target_port(&self, conn: &ConnContext, host_port: Option<u16>) -> u16 {
        if conn.plaintext {
            self.target_port_override.or(host_port).unwrap_or(80)
        } else {
            self.target_port_override.or(host_port).unwrap_or(443)
        }
    }
}

/// accept 循环：并发上限 16（D3，**进程级全局**——许可位于
/// [`ServeContext::permits`]，多监听场景全部 serve 任务共享同组许可）。
///
/// 由 [`crate::facade`] 的 bind_listener 自动 spawn（每监听端口一个
/// serve 任务）。返回 ()——serve 循环仅因 listener 关闭/致命错误退出。
pub async fn serve(listener: TcpListener, ctx: Arc<ServeContext>) {
    // 并发许可（进程级共享——见 ServeContext::permits 字段注释）。
    let permits = ctx.permits.clone();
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
        let permit = match permits.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => return,
        };
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            serve_connection(tcp, peer, local, ctx).await;
        });
    }
}

/// 连接身份解析（resolver 回调：source/target/protocol → policy_key + 二进制
/// 路径；**每连接一次**，结果连接级缓存）。
///
/// 未注册回调 / 返回 None / policy_key 空串 → 未解析占位
/// （policy_key `"-"`、binary_path None）——fail-closed 由下游查表
/// miss 承接：配置 503 / TLS CA 缺失拒握手 / binary_not_found。
fn resolve_identity(
    ctx: &ServeContext,
    peer: SocketAddr,
    local: SocketAddr,
) -> (String, Option<String>) {
    let Some(resolver) = ctx.registry.identity_resolver() else {
        crate::log_warn!(
            "server",
            "identity resolve: no resolver registered (peer={peer}, local={local}, proto=tcp)"
        );
        return (group_id_stub(), None);
    };
    let out = resolver(peer, local, Protocol::Tcp);
    let resolved = match out {
        Some(out) if !out.policy_key.is_empty() => {
            let binary_path = if out.binary_path.is_empty() {
                None
            } else {
                Some(out.binary_path)
            };
            (out.policy_key, binary_path)
        }
        _ => (group_id_stub(), None),
    };
    crate::log_debug!(
        "server",
        "identity resolve: peer={peer} local={local} proto=tcp -> policy_key={} binary={:?}",
        resolved.0,
        resolved.1
    );
    resolved
}

/// 连接协议判定（首字节嗅探，2026-09-01 方案 B）。
///
/// 与 [`crate::model::Protocol`]（传输层协议，resolver 入参）区分：
/// 本枚举为嗅探出的应用层承载形态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SniffedProtocol {
    /// TLS（首字节 0x16——ClientHello record type，TLS 1.0-1.3 恒定）。
    Tls,
    /// 明文 HTTP（首字节为 ASCII 大写字母——HTTP 方法名首字符）。
    Http,
}

/// 首字节嗅探：peek 1 字节判定协议（**peek 不消费缓冲**——嗅探后流
/// 完整交给对应协议层，对下游透明）。EOF/超时/未知首字节 → None（关闭）。
async fn sniff_protocol(tcp: &tokio::net::TcpStream, timeout: Duration) -> Option<SniffedProtocol> {
    let mut probe = [0u8; 1];
    match tokio::time::timeout(timeout, tcp.peek(&mut probe)).await {
        Ok(Ok(1)) => match probe[0] {
            0x16 => Some(SniffedProtocol::Tls),
            b if b.is_ascii_uppercase() => Some(SniffedProtocol::Http),
            _ => None,
        },
        _ => None,
    }
}

/// 单连接服务：连接级身份解析 → 首字节嗅探分流 → TLS 走 MITM 终止 /
/// 明文直连 hyper。
///
/// TLS 层失败（CA 缺失/无 SNI/签发失败/握手失败）发生在 HTTP 之前——
/// 关闭连接（经日志观测，无 HTTP 响应可发）。
///
/// 系统级开关分流（2026-12 单开关，每连接读一次）：
/// `decrypt_enabled=false` → [`serve_tls_bypass`]（降级模式：透明 TLS
/// 纯盲——SNI 仅建连路由，不求值不审计）；默认 → [`serve_tls`]
/// （MITM 全链，现状）。
async fn serve_connection(
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    ctx: Arc<ServeContext>,
) {
    let timeout = ctx.connector.timeout();
    // 连接级身份解析（resolver 回调一次；结果连接级缓存）。
    let (policy_key, binary_path) = resolve_identity(&ctx, peer, local);
    if policy_key == group_id_stub() {
        crate::log_warn!(
            "server",
            "connection identity unresolved; fail-closed downstream"
        );
    }
    // 首字节嗅探分流（peek 不消费；未知/超时 → 关闭，fail-closed）。
    match sniff_protocol(&tcp, timeout).await {
        Some(SniffedProtocol::Http) => {
            // 明文 HTTP：CA 仅 MITM 需要——未注入照常服务（2026-09-01
            // 决策 3）；TCP 流直接交 hyper（无 ALPN → h1）。
            serve_plaintext(tcp, peer, local, policy_key, binary_path, ctx).await;
            return;
        }
        Some(SniffedProtocol::Tls) => { /* 落入下方 TLS 路径 */ }
        None => {
            crate::log_debug!("server", "connection closed: unknown protocol/timeout");
            return;
        }
    }
    // TLS 两态分流（系统级开关——见函数文档）。
    let syscfg = ctx.registry.system_config();
    if !syscfg.feature_config.decrypt_enabled {
        serve_tls_bypass(tcp, peer, local, policy_key, ctx).await;
    } else {
        serve_tls(tcp, peer, local, policy_key, binary_path, ctx).await;
    }
}

/// 明文 HTTP 连接服务：TCP 流直接交 hyper auto（h1；h2c 不支持——
/// 解析失败即关闭）+ 复用统一 service 闭包（求值/审计/阻断/转发全链）。
async fn serve_plaintext(
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    policy_key: String,
    binary_path: Option<String>,
    ctx: Arc<ServeContext>,
) {
    crate::log_info!(
        "server",
        "plaintext http connection: policy_key={policy_key}"
    );
    let conn_ctx = Arc::new(ConnContext {
        policy_key,
        binary_path,
        sni: None,
        plaintext: true,
        peer,
        local,
    });
    serve_hyper(TokioIo::new(tcp), conn_ctx, ctx).await;
}

/// TLS 连接服务：CA 前置 → MITM 终止（SNI 捕获/动态证书/ALPN）→ hyper。
async fn serve_tls(
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    policy_key: String,
    binary_path: Option<String>,
    ctx: Arc<ServeContext>,
) {
    // 前置：该容器 CA 未设置 → TLS 流量 fail-closed（ca_error——TLS 未
    // 建立，无 HTTP 响应可发，仅日志关连接）。
    if ctx.cert_services.service_for(&policy_key).is_none() {
        crate::log_error!(
            "server",
            "connection rejected: ca_error (policy_key={policy_key})"
        );
        return;
    }
    mitm_serve_io(tcp, peer, local, policy_key, binary_path, ctx).await;
}

/// TLS 放过路径（`decrypt_enabled=false` 降级模式，2026-12 单开关
/// 合并语义）：窥探 SNI（**仅用于建连路由**）→ 盲隧道直通目标。
///
/// 透明 TLS 为非 CONNECT 流量——按「非 CONNECT 纯盲」原则**不求值、
/// 不审计**（纯放过，仅运行日志）；唯一执法点是 CONNECT 消息
/// （明文管道内 host 维度求值）。无 SNI → 关闭（无法路由，
/// fail-closed）。不消费容器 CA / 配置。
async fn serve_tls_bypass(
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    policy_key: String,
    ctx: Arc<ServeContext>,
) {
    let timeout = ctx.connector.timeout();
    let Some(sni) = crate::sni_peek::peek_sni(&tcp, timeout).await else {
        crate::log_debug!(
            "server",
            "bypass tunnel closed: no sni / peek failed (peer={peer})"
        );
        return;
    };
    crate::log_info!(
        "server",
        "bypass tunnel (decrypt disabled): sni={sni} policy_key={policy_key} peer={peer}"
    );
    let conn = ConnContext {
        policy_key,
        binary_path: None,
        sni: Some(sni.clone()),
        plaintext: false,
        peer,
        local,
    };
    match tls_blind_outbound(&ctx, &conn, &sni, None, timeout).await {
        Ok(target) => {
            // peek 不消费——ClientHello 原样留在流中进盲隧道。
            relay_with_idle_timeout(tcp, target, timeout).await;
        }
        Err(e) => {
            crate::log_warn!(
                "server",
                "bypass tunnel outbound failed: sni={sni} reason={:?}",
                e.reason()
            );
        }
    }
}

/// TLS 盲隧道出站（`decrypt_enabled=false` 降级模式共用，2026-12）：
/// `upstream_https` CONNECT 隧道或直连（目标 = override > SNI 域名；
/// 端口 = override > host_port > 443）。
async fn tls_blind_outbound(
    ctx: &ServeContext,
    conn: &ConnContext,
    domain: &str,
    host_port: Option<u16>,
    timeout: Duration,
) -> Result<tokio::net::TcpStream, crate::forward::TargetConnectError> {
    let port = ctx.resolved_target_port(conn, host_port);
    let host = ctx.target_host(domain);
    match &ctx.upstream_https {
        Some(upstream) => {
            crate::forward::connect_upstream_plain(upstream, host.as_ref(), port, timeout).await
        }
        None => connect_plain_tcp(host.as_ref(), port, timeout).await,
    }
}

/// MITM TLS 服务核心（泛型 IO——透明路径 TcpStream 与显式 CONNECT 隧道
/// Upgraded 流共用，2026-10 CONNECT-MITM）。
///
/// 流程：CA 查表（防御性复检——CONNECT 路径已在 200 响应前前置检查）
/// → `SniResolvingCert` 动态证书 acceptor → 握手（deadline 约束）→
/// SNI/ALPN 捕获 → 连接级上下文（plaintext=false）→ [`serve_hyper`]
/// （内部请求走完整标准管道：过滤引擎 / 推理路由全维求值）。
async fn mitm_serve_io<I>(
    io: I,
    peer: SocketAddr,
    local: SocketAddr,
    policy_key: String,
    binary_path: Option<String>,
    ctx: Arc<ServeContext>,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let timeout = ctx.connector.timeout();
    // CA 查表（防御性——透明入口已查，CONNECT 入口已前置）。
    let Some(cert_service) = ctx.cert_services.service_for(&policy_key) else {
        crate::log_error!(
            "server",
            "mitm io rejected: ca_error (policy_key={policy_key})"
        );
        return;
    };
    // MITM TLS 终止（含 deadline：慢握手客户端不得无限占用连接任务）。
    let resolver = Arc::new(SniResolvingCert::new(cert_service));
    let tls_config = mitm::server_config(resolver.clone());
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));
    let tls = match tokio::time::timeout(timeout, acceptor.accept(io)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(_)) => {
            // 握手失败：无 SNI（config_not_found 语义）/ 签发失败（cert_error）
            // / 客户端中止（如不信任 CA）——无法返回 HTTP（TLS 未建立），仅日志。
            crate::log_debug!(
                "server",
                "mitm handshake rejected (no sni / cert_error / aborted)"
            );
            return;
        }
        Err(_) => {
            crate::log_debug!("server", "mitm handshake timeout");
            return;
        }
    };
    // SNI + ALPN（协商协议分发依据，D5）。
    let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    let Ok(handshake) = mitm::handshake_context(&resolver, alpn.as_deref()) else {
        return;
    };
    let sni = handshake.sni;
    crate::log_info!(
        "server",
        "mitm established: sni={sni} alpn={:?}",
        alpn.as_deref()
    );

    // 连接级上下文（每请求共享：SNI/对端/本地地址/身份缓存）。
    let conn_ctx = Arc::new(ConnContext {
        policy_key,
        binary_path,
        sni: Some(sni.clone()),
        plaintext: false,
        peer,
        local,
    });

    serve_hyper(TokioIo::new(tls), conn_ctx, ctx).await;
}

/// hyper 服务装配（TLS/明文共用）：service 闭包 + auto Builder
/// （按 ALPN 协商 h2/h1；明文无 ALPN → h1）。
async fn serve_hyper<I>(io: TokioIo<I>, conn_ctx: Arc<ConnContext>, ctx: Arc<ServeContext>)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service_ctx = ctx.clone();
    let conn_ctx_ref = conn_ctx.clone();
    let service = service_fn(move |req: Request<Incoming>| {
        let ctx = service_ctx.clone();
        let conn = conn_ctx_ref.clone();
        async move { handle_request(req, ctx, conn).await }
    });

    // hyper auto：按 ALPN 协商协议（h2/h1）分发达层；with_upgrades 启用
    // h1 升级流交付（Upgrade 隧道必需——否则 on_upgrade 报
    // "upgrade expected but low level API in use"）。
    let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor);
    let serve_result = builder.serve_connection_with_upgrades(io, service).await;
    match serve_result {
        Ok(()) => {}
        Err(e) => {
            // 常见：客户端在 Upgrade 前中断/非 HTTP 字节——debug 级观测。
            crate::log_debug!("server", "connection closed: {e}");
        }
    }
}

/// 每连接共享上下文（身份/SNI 按连接缓存——resolver 一次解析全连接
/// 复用）。
#[derive(Clone)]
struct ConnContext {
    /// 策略键（连接级 resolver 解析；未解析占位 "-"——下游查表 miss
    /// fail-closed）。
    policy_key: String,
    /// 进程二进制路径（连接级 resolver 解析；None = 未解析——规则含
    /// binary 条件时 binary_not_found fail-closed）。
    binary_path: Option<String>,
    /// MITM 捕获的 SNI 域名（TLS 路径必有；明文路径为 None——domain
    /// 降级为请求级 Host 头，见 [`resolve_domain`]）。
    sni: Option<String>,
    /// 是否明文 HTTP 连接（目标透传协议与端口依据：明文→TCP :80）。
    plaintext: bool,
    /// 发起方对端地址。
    peer: SocketAddr,
    /// 本地监听地址（ask 询问请求的 target 入参，2026-12）。
    local: SocketAddr,
}

/// hyper executor（tokio 任务的薄包装）。
#[derive(Clone, Copy)]
struct TokioExecutor;

impl<F> hyper::rt::Executor<F> for TokioExecutor
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        tokio::spawn(fut);
    }
}

/// 单请求处理（每请求/每流回调——Q3 逐请求求值闭环）。
///
/// 返回 `Err` 仅用于 hyper 内部错误（连接层）；业务阻断统一为 `Ok(响应)`。
///
/// 系统级开关（2026-12 单开关 `decrypt_enabled`）：
/// - `false` → http/https **仅处理 CONNECT**——非 CONNECT 消息全部
///   放过（解析转发，不求值不审计——见 [`handle_bypass`]）；CONNECT
///   为唯一执法点，求值**仅 host 维度**
///   （[`crate::filter::engine::evaluate_host_only`]）；
/// - `default_policy=ask` 决策 → [`resolve_ask`] 异步决议（等待期连接
///   保持）。
async fn handle_request(
    req: Request<Incoming>,
    ctx: Arc<ServeContext>,
    conn: Arc<ConnContext>,
) -> Result<Response<B>, std::convert::Infallible> {
    // 0. 域名与端口解析（TLS=SNI 连接级、端口恒 443；明文=Host 头请求级
    //    ——缺失即 503，与无 SNI 对齐 fail-closed；Host 头可带端口——
    //    2026-09-09 目标端口维度输入与明文转发端口依据）。
    let Some((domain, host_port)) = resolve_host(&conn, &req) else {
        return Ok(config_missing_response(&ctx, &conn, &req, "-"));
    };
    // 0.1 CONNECT 归一化（2026-10 显式代理形态）：authority-form URI 的
    //     path 为空串（http crate 语义）——归一为 "/"，使求值
    //     targetrules、审计 url_path 与推理匹配的 path 语义与 origin-form
    //     一致（"*/"规则均可按惯例匹配）。归一失败维持原样（防御性）。
    let req = normalize_connect_uri(req);
    // 目标端口：明文 = Host 显式端口缺省 80；TLS = 请求级端口（h1 Host
    // 头 / h2 authority——非默认端口客户端必携带）缺省 443（2026-09-12）。
    let target_port = if conn.plaintext {
        host_port.unwrap_or(80)
    } else {
        host_port.unwrap_or(443)
    };

    // 0.2 系统级开关快照（2026-12 单开关，每请求读——热更新即时生效）：
    //     decrypt_enabled=false → http/https 仅处理 CONNECT——其余消息
    //     不求值不审计直接放过（推理分流同旁路）；CONNECT 求值仅 host
    //     维度。
    let syscfg = ctx.registry.system_config();
    if !syscfg.feature_config.decrypt_enabled && req.method() != Method::CONNECT {
        return handle_bypass(req, ctx, conn, domain, host_port).await;
    }
    // 降级模式下 CONNECT 的求值粒度：host 维度（binary/path 维度不参与）。
    let host_only = !syscfg.feature_config.decrypt_enabled;

    // 0.5 推理路由分流（AR-005）：命中路由列表即完全旁通过滤引擎（不查
    //     容器配置/binary/求值——容器未配置也可路由），交推理路由外部库
    //     裁决；Upgrade 请求不参与（修改语义与隧道不兼容——走原管道）。
    //     CONNECT 按宿主匹配（2026-10：authority 无路径语义，忽略 url——
    //     推理域名的显式代理流量不落在过滤引擎，交库裁决隧道放行）。
    if !is_upgrade_request(&req) && inference_route_hit(&ctx, &domain, &req) {
        return handle_inference(req, ctx, conn, domain, host_port).await;
    }

    // 1. 策略配置快照（连接解析 policy_key；热更新天然生效：
    //    每请求实时查表；未注册 key → 503 拒绝——fail-closed）。
    let policy_key = conn.policy_key.clone();
    let Some(fc) = ctx.registry.config_for(&policy_key) else {
        return Ok(config_missing_response(&ctx, &conn, &req, &domain));
    };

    // binary 维度 + 路径规范化（host-only 模式跳过——维度不参与匹配；
    //    CONNECT 于本函数上游归一化，二进制条件仅全维模式消费）。
    let raw_path = req.uri().path();
    let norm_path = if host_only {
        String::new()
    } else {
        // 2. binary 维度（连接级已解析——resolver 一次解析全连接复用；
        //    规则含 binary 条件且未解析 → binary_not_found fail-closed）。
        if fc.has_binary_condition() && conn.binary_path.is_none() {
            let meta = ReqMeta {
                policy_key: &policy_key,
                domain: &domain,
                method: req.method(),
                uri: req.uri(),
                target_ips: &None,
            };
            let entry = deny_entry(&ctx, &conn, &meta, Reason::BinaryNotFound, None);
            return Ok(audit_deny(&entry, Reason::BinaryNotFound));
        }

        // 2.2 路径规范化（2026-11 百分号编码防绕过）：原始 wire 路径与
        //     全解码路径两形式参与 uri 维度匹配（源站按 RFC 3986 解码
        //     `%6F` 等编码后路由到与明文形式相同的资源——仅按 wire 串
        //     匹配将放行被禁资源）。上游转发不改写原始字节（判定与转发
        //     解耦）。非法 % 序列/非 UTF-8 解码 → fail-closed 403
        //     （malformed_path——审计 url_path 记原始串留证）。
        match crate::filter::normalize_path(raw_path) {
            Ok(n) => n,
            Err(_) => {
                crate::log_info!("server", "deny: malformed path policy_key={policy_key}");
                let meta = ReqMeta {
                    policy_key: &policy_key,
                    domain: &domain,
                    method: req.method(),
                    uri: req.uri(),
                    target_ips: &None,
                };
                let entry = deny_entry(&ctx, &conn, &meta, Reason::MalformedPath, None);
                return Ok(audit_deny(&entry, Reason::MalformedPath));
            }
        }
    };

    // 2.5 目标 IP 预解析（2026-09-09：条件性激活——仅含 IP 条件的配置
    //     触发 DNS 解析，带缓存；失败 → dns_resolve_error fail-closed；
    //     host-only 模式同查——ip 型 host 条件参与 host 匹配）。
    let target_ips: Arc<Vec<std::net::IpAddr>> = if fc.has_ip_condition() {
        match resolve_target_ips(&domain, ctx.connector.timeout()).await {
            Some(ips) => ips,
            None => {
                crate::log_warn!("server", "dns resolve failed; blocked (fail-closed)");
                let meta = ReqMeta {
                    policy_key: &policy_key,
                    domain: &domain,
                    method: req.method(),
                    uri: req.uri(),
                    target_ips: &None,
                };
                let entry = deny_entry(&ctx, &conn, &meta, Reason::DnsResolveError, None);
                return Ok(audit_deny(&entry, Reason::DnsResolveError));
            }
        }
    } else {
        Arc::new(Vec::new())
    };
    let target_ip_str = if target_ips.is_empty() {
        None
    } else {
        // 审计 target_ip 字段（现状恒 None——2026-09-09 起填充解析集，
        // 逗号连接多 IP 完整记录）。
        Some(
            target_ips
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(","),
        )
    };

    // 3. 求值（K3，2026-09-16 Decision 返回：ruleset 链式——prio 降序
    //    host 匹配 → binaryrules（deny/alert 即决策）→ targetrules
    //    （首中即决策）→ default_policy；alert 标记随 Decision 携带；
    //    2026-11 uri 维度两形式匹配——wire 原始 + 百分号全解码。
    //    2026-12 host-only 模式：evaluate_host_only（host 命中取规则集
    //    归一化后首条规则动作）。
    let mut decision = if host_only {
        crate::filter::engine::evaluate_host_only(&domain, &target_ips, &fc)
    } else {
        evaluate(
            &policy_key,
            &domain,
            req.method().as_str(),
            raw_path,
            &norm_path,
            conn.binary_path.as_deref(),
            &target_ips,
            target_port,
            &fc,
        )
    };

    // 3.5 ask 决议（2026-12，default_policy=ask）：Action::Ask → 调用
    //     集成方注册的 ask handler 异步决议（handler 缺失/panic/超时
    //     fail-closed deny；等待期间 TCP 连接保持不关闭）。
    if decision.action == Action::Ask {
        match resolve_ask(
            &ctx,
            &conn,
            &syscfg,
            &policy_key,
            &domain,
            req.method().as_str(),
            raw_path,
        )
        .await
        {
            AskOutcome::Allowed => {
                decision = Decision {
                    action: Action::Allow,
                    reason: Reason::Ask,
                    alert: false,
                    rule_id: None,
                };
            }
            AskOutcome::Denied(reason) => {
                decision = Decision {
                    action: Action::Deny,
                    reason,
                    alert: false,
                    rule_id: None,
                };
            }
        }
    }

    let (action, reason, alert) = (decision.action, decision.reason, decision.alert);
    // 命中规则集标识（规则命中决策携带——随审计/告警条目输出）。
    let rule_id = decision.rule_id.as_deref();
    if action == Action::Deny {
        // 策略拒绝观测（info 级——release 可见；debug→info 升级，
        // 2026-09-15）。
        crate::log_info!(
            "server",
            "deny: host={} method={} path={} reason={:?} policy_key={}",
            domain,
            req.method(),
            req.uri().path(),
            reason,
            policy_key
        );
        let meta = ReqMeta {
            policy_key: &policy_key,
            domain: &domain,
            method: req.method(),
            uri: req.uri(),
            target_ips: &target_ip_str,
        };
        let entry = deny_entry(&ctx, &conn, &meta, reason, rule_id);
        return Ok(audit_deny(&entry, reason));
    }

    // 4. CONNECT（显式正向代理形态，2026-10）：allow → 200 + 盲隧道
    //    （proxy 不做 MITM/不做 TLS——客户端经隧道端到端 TLS；推理路由
    //    命中的 CONNECT 已在 0.5 旁通，此处为过滤引擎语义路径）。
    if req.method() == Method::CONNECT {
        return handle_connect(
            req,
            ctx,
            conn,
            domain,
            policy_key,
            reason,
            alert,
            rule_id,
            host_port,
            target_ip_str,
        )
        .await;
    }

    // 5. Upgrade（h1）：101 升级后转纯隧道（本函数在 upgrade 前返回
    //    101 响应骨架——隧道由 on_upgrade 任务承接）。
    if is_upgrade_request(&req) {
        return handle_upgrade(
            req,
            ctx,
            conn,
            domain,
            policy_key,
            reason,
            alert,
            rule_id,
            host_port,
            target_ip_str,
            true,
        )
        .await;
    }

    // 5. allow：目标连接 + 转发 + 流式回传 + 审计（真实 status_code——Q6 修复）。
    //    body 装箱为统一出站形态（流式透传——零缓冲；与推理路由缓冲
    //    body 共用转发路径）。
    let req = req.map(|b| {
        b.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
            .boxed()
    });
    forward_request(
        req,
        ctx,
        conn,
        domain,
        policy_key,
        reason,
        alert,
        rule_id,
        host_port,
        target_ip_str,
        true,
    )
    .await
}

/// `decrypt_enabled=false` 的非 CONNECT 放过（2026-12 降级模式）：
/// 解析转发——hyper 已解析请求/Host，跳过求值/ask/推理分流，直接转发
/// （**不产出审计条目**——纯放过，仅运行日志）。
async fn handle_bypass(
    req: Request<Incoming>,
    ctx: Arc<ServeContext>,
    conn: Arc<ConnContext>,
    domain: String,
    host_port: Option<u16>,
) -> Result<Response<B>, std::convert::Infallible> {
    let policy_key = conn.policy_key.clone();
    crate::log_info!(
        "server",
        "bypass forward (decrypt disabled): host={} method={} path={} policy_key={}",
        domain,
        req.method(),
        req.uri().path(),
        policy_key
    );
    // Upgrade：隧道照建（不求值不审计）。
    if is_upgrade_request(&req) {
        return handle_upgrade(
            req,
            ctx,
            conn,
            domain,
            policy_key,
            Reason::DefaultPolicy,
            false,
            None,
            host_port,
            None,
            false,
        )
        .await;
    }
    let req = req.map(|b| {
        b.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
            .boxed()
    });
    forward_request(
        req,
        ctx,
        conn,
        domain,
        policy_key,
        Reason::DefaultPolicy,
        false,
        None,
        host_port,
        None,
        false,
    )
    .await
}

/// ask 决议结果（2026-12）。
enum AskOutcome {
    /// handler 放行——转发继续（审计 reason=ask）。
    Allowed,
    /// fail-closed 拒绝（reason：ask=handler 拒绝 / ask_handler_missing=
    /// handler 未注册或任务失败 / ask_timeout=等待超时）。
    Denied(Reason),
}

/// ask 异步决议（2026-12，`default_policy=ask` 决策通道）。
///
/// 调用集成方经 [`crate::facade::register_ask_handler`] 注册的
/// [`crate::ask::ActionAskHandler`]：handler 缺失 → fail-closed deny
///（`ask_handler_missing`）；handler 任务失败（panic）→ deny
///（`ask_handler_missing`）；等待超过 `ask_timeout_ms` → deny
///（`ask_timeout`；0 = 不超时）；决议放行 → 审计 reason=ask，handler
/// 返回的自由文本 reason 仅进运行日志。等待期间连接保持（调用方处于
/// hyper 请求处理——无处理侧超时）。
#[allow(clippy::too_many_arguments)] // ask 契约平铺入参。
async fn resolve_ask(
    ctx: &ServeContext,
    conn: &ConnContext,
    syscfg: &crate::model::SystemConfig,
    policy_key: &str,
    domain: &str,
    method: &str,
    url_path: &str,
) -> AskOutcome {
    let Some(handler) = ctx.registry.ask_handler() else {
        crate::log_warn!(
            "server",
            "ask decision but no handler registered; fail-closed deny (policy_key={policy_key})"
        );
        return AskOutcome::Denied(Reason::AskHandlerMissing);
    };
    let req = crate::ask::ActionAskRequest {
        connection: crate::ask::ConnectionInfo {
            source: conn.peer,
            target: conn.local,
            protocol: Protocol::Tcp,
        },
        request: crate::ask::RequestInfo {
            domain: domain.to_string(),
            method: method.to_string(),
            url_path: url_path.to_string(),
        },
        policy_key: policy_key.to_string(),
    };
    crate::log_info!(
        "server",
        "ask pending: domain={} method={} policy_key={}",
        domain,
        method,
        policy_key
    );
    // spawn 隔离 handler panic（JoinErr → fail-closed）。
    let task = tokio::spawn(async move { handler.ask(req).await });
    let joined = if syscfg.ask_timeout_ms == 0 {
        task.await
    } else {
        match tokio::time::timeout(
            Duration::from_millis(syscfg.ask_timeout_ms),
            task,
        )
        .await
        {
            Ok(r) => r,
            Err(_) => {
                crate::log_warn!(
                    "server",
                    "ask decision timeout; fail-closed deny (policy_key={policy_key})"
                );
                return AskOutcome::Denied(Reason::AskTimeout);
            }
        }
    };
    match joined {
        Ok(resp) => {
            crate::log_info!(
                "server",
                "ask resolved: action={:?} reason={} policy_key={}",
                resp.action,
                resp.reason,
                policy_key
            );
            match resp.action {
                crate::ask::AskAction::Allow => AskOutcome::Allowed,
                crate::ask::AskAction::Deny => AskOutcome::Denied(Reason::Ask),
            }
        }
        Err(_) => {
            crate::log_warn!(
                "server",
                "ask handler task failed; fail-closed deny (policy_key={policy_key})"
            );
            AskOutcome::Denied(Reason::AskHandlerMissing)
        }
    }
}

/// Upgrade 请求判定（h1：GET + 非空 Upgrade 头——隧道分支判别器）。
fn is_upgrade_request(req: &Request<Incoming>) -> bool {
    req.method() == Method::GET
        && req
            .headers()
            .get(http::header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| !v.trim().is_empty())
}

/// CONNECT 请求 URI 归一化（2026-10 显式代理形态）。
///
/// hyper 解析 `CONNECT host:port` 得 authority-form URI——`path()` 为
/// **空串**（http crate 语义）。归一为 origin-form `"/"`，使求值
/// targetrules、审计 url_path 与推理匹配的 path 语义与 origin-form 请求
/// 一致（"*" 与 "/" 规则均按惯例可命中）。
///
/// 不保留 authority：带 authority + path 而无 scheme 的组合被
/// `Uri::from_parts` 拒绝（`SchemeMissing`）；且 authority 无下游消费者
/// ——域名/端口已由 [`resolve_host`] 提取，审计只用 path。非 CONNECT /
/// path 非空原样返回。
fn normalize_connect_uri<B>(req: Request<B>) -> Request<B> {
    if req.method() != Method::CONNECT || !req.uri().path().is_empty() {
        return req;
    }
    let (mut parts, body) = req.into_parts();
    parts.uri = Uri::from_static("/");
    Request::from_parts(parts, body)
}

/// 推理路由命中判别（含 CONNECT 宿主匹配形态，2026-10）。
///
/// - **CONNECT → 宿主精确匹配**（authority-form 无路径语义——url 忽略：
///   推理域名的显式代理流量不落在过滤引擎，交库裁决隧道放行）；
/// - 其余请求 → 宿主 + url 精确匹配（原 AR-005 语义，见
///   [`inference_route_matched`]）。
fn inference_route_hit(ctx: &ServeContext, domain: &str, req: &Request<Incoming>) -> bool {
    if req.method() == Method::CONNECT {
        ctx.inference_routes
            .iter()
            .any(|r| r.host.eq_ignore_ascii_case(domain))
    } else {
        inference_route_matched(ctx, domain, req.uri().path())
    }
}

// ===== 推理路由（AR-005：命中即旁通过滤引擎，交外部库裁决）=====

/// 推理路由条目匹配：host 精确（大小写不敏感——DNS 语义）AND url 精确
///（区分大小写，不含 query string）；任一条目命中即分流。
fn inference_route_matched(ctx: &ServeContext, domain: &str, path: &str) -> bool {
    ctx.inference_routes
        .iter()
        .any(|r| r.host.eq_ignore_ascii_case(domain) && r.url == path)
}

/// 推理路由请求处理：缓冲 body → 交外部库裁决 → 决策分发。
///
/// 裁决三态（[`InferenceResult`]）：
/// - Block → 403 + 审计 deny（status=0，reason=inference_route）；
/// - Forward → 原样重建缓冲请求（修改列表忽略）→ 统一转发；
/// - Modified → 应用修改列表（header 添加/修改 + body 整体替换，见
///   [`apply_inference_modifications`]）→ 重建 → 统一转发
///   （Content-Length 按最终 body 覆写，审计 allow + 真实 status）。
///
/// body 缓冲失败/超时：运行日志 warn + 503 关闭，不产出审计（无流量
/// 通过——与 TLS 层失败仅日志的先例一致）。
async fn handle_inference(
    req: Request<Incoming>,
    ctx: Arc<ServeContext>,
    conn: Arc<ConnContext>,
    domain: String,
    host_port: Option<u16>,
) -> Result<Response<B>, std::convert::Infallible> {
    // CONNECT 分流（2026-10 显式代理形态）：盲隧道语义——裁决仅
    // Block/放行（修改列表对 CONNECT 无意义：无 body、隧道内容加密
    // 不可改——防御性忽略）。
    if req.method() == Method::CONNECT {
        return handle_inference_connect(req, ctx, conn, domain, host_port).await;
    }
    let timeout = ctx.connector.timeout();
    let policy_key = conn.policy_key.clone();
    let (parts, incoming) = req.into_parts();

    // 1. body 全量缓冲（deadline 约束——慢客户端不得无限占用连接任务）。
    let body = match tokio::time::timeout(timeout, incoming.collect()).await {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(_)) | Err(_) => {
            crate::log_warn!(
                "server",
                "inference route: request body collect failed/timeout"
            );
            // ConfigNotFound 仅取其 503 映射（不审计——无流量通过）。
            return Ok(box_body(block_response(Reason::ConfigNotFound)));
        }
    };

    // 2. 外部库裁决——spawn_blocking 承载（本地实现可能重计算；UDS
    //    模式为阻塞 I/O——均不得占用 async worker 线程）。
    //    外部库不构造请求——返回决策码 + 修改列表，proxy 统一应用。
    //    入参 body 为 lossy UTF-8 文本（仅库可见性；Forward 路径转发
    //    原始 Bytes 保真，二进制 body 不被 U+FFFD 破坏）。
    let route_req = InferenceRequest {
        headers: parts.headers.clone(),
        body: String::from_utf8_lossy(&body).into_owned(),
    };
    // 调试观测（debug 级——release 构建过滤）：推理路由输入全量
    //（headers + body；body 为库可见的 lossy 文本）。
    crate::log_debug!(
        "server",
        "inference route input: headers={} body={}",
        format_headers_for_log(&route_req.headers),
        route_req.body
    );
    let router = ctx.inference_router.clone();
    let decision = tokio::task::spawn_blocking(move || router.route(route_req))
        .await
        .unwrap_or_else(|_| {
            crate::log_warn!("server", "inference route task panicked; blocked");
            InferenceRouteResult {
                result: InferenceResult::Block,
                modifications: Vec::new(),
            }
        });

    // 调试观测（debug 级）：裁决返回全量——决策码 + 逐条修改项
    //（action/target/key/value；鉴权头含凭据明文，仅限 debug 构建）。
    crate::log_debug!(
        "server",
        "inference route output: result={:?} modifications={}",
        decision.result,
        decision
            .modifications
            .iter()
            .map(|m| {
                format!(
                    "[action={:?} target={:?} key={} value={}]",
                    m.action, m.target, m.key, m.value
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    );

    // 裁决结果观测（2026-09-15 info 级——release 可见；辅助定位推理
    // 路由分流：决策码 + 修改条数（Forward 忽略列表/Block 阻断/Modified
    // 应用——经 forward_request 的 reason=inference_route 完成日志闭环）。
    crate::log_info!(
        "server",
        "inference decision: result={} modifications={} policy_key={} host={}",
        match decision.result {
            InferenceResult::Forward => "forward",
            InferenceResult::Modified => "modified",
            InferenceResult::Block => "block",
        },
        decision.modifications.len(),
        policy_key,
        domain
    );

    // 3. 决策分发：Block → 403 + 审计 deny；Forward → 原样；Modified →
    //    应用修改列表（method/uri 不可改——新契约收敛为仅 header/body）。
    let (headers, body) = match decision.result {
        InferenceResult::Block => {
            let meta = ReqMeta {
                policy_key: &policy_key,
                domain: &domain,
                method: &parts.method,
                uri: &parts.uri,
                target_ips: &None,
            };
            let entry = deny_entry(&ctx, &conn, &meta, Reason::InferenceRoute, None);
            return Ok(audit_deny(&entry, Reason::InferenceRoute));
        }
        // Forward：修改列表忽略（防御性——外部库应为空列表）。
        InferenceResult::Forward => (parts.headers, body),
        InferenceResult::Modified => {
            let applied =
                apply_inference_modifications(parts.headers, body, &decision.modifications);
            // 调试观测（debug 级）：应用修改后的最终请求形态（headers +
            // body——转发到目标的实际内容）。
            crate::log_debug!(
                "server",
                "inference request after modifications: headers={} body={}",
                format_headers_for_log(&applied.0),
                String::from_utf8_lossy(&applied.1)
            );
            // 修改应用观测（2026-09-15）：应用后 body 长度（info 级不打印
            // 内容——日志安全；全量内容观测见上方 debug 级）。
            crate::log_info!(
                "server",
                "inference modifications applied: entries={} body_len={} policy_key={}",
                decision.modifications.len(),
                applied.1.len(),
                policy_key
            );
            applied
        }
    };
    let body_len = body.len();
    let mut fwd_req = match build_buffered_request(parts.method, parts.uri, headers, body) {
        Ok(r) => r,
        // 程序不变量破坏（已解析类型 + Full body 理论不可失败）——防御性 502。
        Err(_) => return Ok(box_body(block_response(Reason::TargetTlsError))),
    };
    normalize_buffered_request(&mut fwd_req, body_len);

    // 4. 统一转发路径（目标连接 + 转发 + 审计 allow + 真实 status +
    //    流式回传；reason=inference_route；host_port 透传——与非推理
    //    路径端口语义一致，2026-09-15 日志观测暴露的传递缺失修复）。
    forward_request(
        fwd_req,
        ctx,
        conn,
        domain,
        policy_key,
        Reason::InferenceRoute,
        false,
        None,
        host_port,
        None,
        true,
    )
    .await
}

/// 推理路由 CONNECT 处理（2026-10 显式代理形态，宿主命中分流至此）。
///
/// 语义：**双层裁决**（2026-10 CONNECT-MITM 起）——
/// - CONNECT 层（隧道门）：库只见 CONNECT 头部 + 空 body（CONNECT 无
///   body）——Block → 403 拒绝隧道；Forward/Modified → 放行（修改列表
///   对 CONNECT 无意义，防御性忽略）；
/// - **MITM 层**（200 后）：隧道内 TLS 由本 proxy 终止（容器 CA 签发
///   证书），内部请求走完整标准管道——推理路由恢复 **host+url 完整
///   路径匹配**（AR-005 语义在显式模式下完整还原），库可见完整
///   path/body 并可改写。
async fn handle_inference_connect(
    req: Request<Incoming>,
    ctx: Arc<ServeContext>,
    conn: Arc<ConnContext>,
    domain: String,
    host_port: Option<u16>,
) -> Result<Response<B>, std::convert::Infallible> {
    let policy_key = conn.policy_key.clone();
    // 元数据先行提取（on_upgrade 消耗请求——receiver 在其 extensions 中，
    // 重建实例无效；headers 克隆供裁决输入）。
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();
    let client_upgrade = hyper::upgrade::on(req);

    // 裁决输入：headers + 空 body（CONNECT 无 body）。spawn_blocking
    // 承载（UDS 模式阻塞 I/O 不占 async worker——同主路径）。
    let route_req = InferenceRequest {
        headers,
        body: String::new(),
    };
    let router = ctx.inference_router.clone();
    let decision = tokio::task::spawn_blocking(move || router.route(route_req))
        .await
        .unwrap_or_else(|_| {
            crate::log_warn!("server", "inference route task panicked; blocked");
            InferenceRouteResult {
                result: InferenceResult::Block,
                modifications: Vec::new(),
            }
        });
    // 裁决结果观测（info 级——release 可见；同主路径形态）。
    crate::log_info!(
        "server",
        "inference decision (connect): result={} policy_key={} host={}",
        match decision.result {
            InferenceResult::Forward => "forward",
            InferenceResult::Modified => "modified",
            InferenceResult::Block => "block",
        },
        policy_key,
        domain
    );

    if decision.result == InferenceResult::Block {
        let meta = ReqMeta {
            policy_key: &policy_key,
            domain: &domain,
            method: &method,
            uri: &uri,
            target_ips: &None,
        };
        let entry = deny_entry(&ctx, &conn, &meta, Reason::InferenceRoute, None);
        return Ok(audit_deny(&entry, Reason::InferenceRoute));
    }
    // Forward/Modified → 盲隧道（修改列表忽略——隧道内容加密不可改）。
    establish_connect_tunnel(
        client_upgrade,
        method,
        uri,
        ctx,
        conn,
        domain,
        policy_key,
        Reason::InferenceRoute,
        false,
        None,
        host_port,
        None,
    )
    .await
}

/// CONNECT 处理（过滤引擎语义路径——求值已在 handle_request 上游完成）。
///
/// allow 后交 [`establish_connect_tunnel`]：出站原始流 + 审计 + 盲隧道
/// + 200 回传（reason/alert/rule_id 随过滤决策语义）。
#[allow(clippy::too_many_arguments)] // 隧道管道上下文（同 handle_upgrade）。
async fn handle_connect(
    req: Request<Incoming>,
    ctx: Arc<ServeContext>,
    conn: Arc<ConnContext>,
    domain: String,
    policy_key: String,
    reason: Reason,
    alert: bool,
    rule_id: Option<&str>,
    host_port: Option<u16>,
    target_ip_str: Option<String>,
) -> Result<Response<B>, std::convert::Infallible> {
    // 元数据先行提取（on_upgrade 消耗请求）。
    let method = req.method().clone();
    let uri = req.uri().clone();
    let client_upgrade = hyper::upgrade::on(req);
    establish_connect_tunnel(
        client_upgrade,
        method,
        uri,
        ctx,
        conn,
        domain,
        policy_key,
        reason,
        alert,
        rule_id,
        host_port,
        target_ip_str,
    )
    .await
}

/// CONNECT 隧道建立（过滤引擎与推理路由两路径共用核心，2026-10
/// CONNECT-MITM）。
///
/// 流程：
/// 1. **CA 前置检查（先于 200）**：容器 CA 缺失 → 403 + 审计
///    deny(ca_error)——fail-closed 对齐透明 TLS 语义（MITM 需以容器 CA
///    为客户端签发目标域名证书；生产容器已注入，手工客户端需信任）；
/// 2. 审计 allow（status=200，先于响应回传——fail-closed 排序）；
/// 3. 回传 `200 Connection Established`（hyper 对 CONNECT 的 2xx 响应
///    自动转交原始 IO）；spawn [`spawn_connect_tunnel`]：首字节分流——
///    - `0x16`（TLS ClientHello）→ [`mitm_serve_io`]：MITM 终止后内部
///      请求走**完整标准管道**（过滤引擎域名+method+path 全维求值 /
///      推理路由 host+url 完整匹配——显式模式获得与透明模式同等过滤
///      能力；出站按内部请求懒建：upstream_https / 直连）；
///    - 非 TLS → 盲隧道回退（[`connect_raw_outbound`] + relay——非 TLS
///      隧道内容不过滤；出站懒建于 200 之后，失败仅关连接 + warn——
///      200 后无法回 502，已知边界）。
#[allow(clippy::too_many_arguments)] // 隧道管道上下文（同 handle_upgrade）。
async fn establish_connect_tunnel(
    client_upgrade: hyper::upgrade::OnUpgrade,
    method: Method,
    uri: Uri,
    ctx: Arc<ServeContext>,
    conn: Arc<ConnContext>,
    domain: String,
    policy_key: String,
    reason: Reason,
    alert: bool,
    rule_id: Option<&str>,
    host_port: Option<u16>,
    target_ip_str: Option<String>,
) -> Result<Response<B>, std::convert::Infallible> {
    let timeout = ctx.connector.timeout();
    let meta = ReqMeta {
        policy_key: &policy_key,
        domain: &domain,
        method: &method,
        uri: &uri,
        target_ips: &target_ip_str,
    };

    // 1. CA 前置（先于 200——缺失可回 403 + 审计）。2026-12 起仅当
    //    隧道内将做 MITM 时（decrypt_enabled=true）——降级模式下隧道
    //    内为纯盲隧道，CA 不再是前置依赖。
    let syscfg = ctx.registry.system_config();
    if syscfg.feature_config.decrypt_enabled
        && ctx.cert_services.service_for(&policy_key).is_none()
    {
        crate::log_error!(
            "server",
            "connect rejected: ca_error (policy_key={policy_key})"
        );
        let entry = deny_entry(&ctx, &conn, &meta, Reason::CaError, rule_id);
        return Ok(audit_deny(&entry, Reason::CaError));
    }

    // 2. 审计 allow（status=200；先于 200 回传——fail-closed 排序）。
    if let Some(blocked) = audit_allow(&allow_entry(
        &ctx, &conn, &meta, reason, 200, alert, rule_id,
    )) {
        return Ok(blocked);
    }

    // 3. 200 回传 + 隧道任务（首字节分流——MITM / 盲回退）。
    spawn_connect_tunnel(client_upgrade, ctx, conn, domain, host_port, timeout);

    Ok(connect_established_response())
}

/// CONNECT 隧道任务（200 后运行）：读首字节分流——TLS → 系统级开关
/// 两态（2026-12 单开关合并语义）：
/// - `decrypt_enabled=false` → **纯盲隧道**到 CONNECT authority 目标
///   （目标已知——无 SNI 窥探/求值/审计；PrefixedIo 回放首字节）——
///   CONNECT 层已求值（唯一执法点），内部非 CONNECT 流量纯盲；
/// - 默认 → [`mitm_serve_io`]（内部请求走完整标准管道）。
///
/// 非 TLS → 盲隧道回退（原始流出站 + relay——现状行为）。
fn spawn_connect_tunnel(
    client_upgrade: hyper::upgrade::OnUpgrade,
    ctx: Arc<ServeContext>,
    conn: Arc<ConnContext>,
    domain: String,
    host_port: Option<u16>,
    timeout: Duration,
) {
    use tokio::io::AsyncReadExt as _;
    tokio::spawn(async move {
        let Ok(upgraded) = client_upgrade.await else {
            return;
        };
        let io = TokioIo::new(upgraded);
        // 首字节读取（deadline 约束——慢客户端不无限占用任务）。
        let mut first = [0u8; 1];
        let mut io = io;
        match tokio::time::timeout(timeout, io.read(&mut first)).await {
            Ok(Ok(1)) => {}
            _ => return, // EOF / 错误 / 超时——无隧道数据，关闭。
        }
        let prefixed = PrefixedIo::new(first[0], io);
        if first[0] == 0x16 {
            let syscfg = ctx.registry.system_config();
            if !syscfg.feature_config.decrypt_enabled {
                // 纯盲隧道（降级模式——CONNECT 层已求值，内部非 CONNECT
                // 流量纯盲）。
                crate::log_info!(
                    "server",
                    "connect tunnel blind (decrypt disabled): host={domain}"
                );
                match connect_raw_outbound(&ctx, &conn, &domain, host_port, timeout).await {
                    Ok(target) => {
                        relay_with_idle_timeout(prefixed, target, timeout).await;
                    }
                    Err(e) => {
                        let port = ctx.resolved_target_port(&conn, host_port);
                        crate::log_warn!(
                            "server",
                            "connect blind outbound failed: host={} port={} reason={:?}",
                            domain,
                            port,
                            e.reason()
                        );
                    }
                }
            } else {
                // TLS ClientHello → MITM（内部请求走完整标准管道）。
                crate::log_debug!("server", "connect tunnel mitm: host={domain}");
                mitm_serve_io(
                    prefixed,
                    conn.peer,
                    conn.local,
                    conn.policy_key.clone(),
                    conn.binary_path.clone(),
                    ctx,
                )
                .await;
            }
        } else {
            // 非 TLS → 盲隧道回退（不过滤；出站懒建——失败仅关连接 + warn）。
            crate::log_info!(
                "server",
                "connect tunnel blind fallback (non-tls): host={domain}"
            );
            match connect_raw_outbound(&ctx, &conn, &domain, host_port, timeout).await {
                Ok(target) => {
                    relay_with_idle_timeout(prefixed, target, timeout).await;
                }
                Err(e) => {
                    let port = ctx.resolved_target_port(&conn, host_port);
                    crate::log_warn!(
                        "server",
                        "connect fallback outbound failed: host={} port={} reason={:?}",
                        domain,
                        port,
                        e.reason()
                    );
                }
            }
        }
    });
}

/// 前缀回放 IO（CONNECT 隧道分流包装，2026-10）。
///
/// [`hyper::upgrade::Upgraded`] 无 peek API——分流须读出首字节判定
/// TLS/非 TLS；读出的字节经本包装**回放**给下游消费者（TLS acceptor /
/// relay），保证字节流零丢失。
struct PrefixedIo<I> {
    /// 待回放的首字节（消费一次后 None）。
    prefix: Option<u8>,
    inner: I,
}

impl<I> PrefixedIo<I> {
    fn new(first: u8, inner: I) -> Self {
        Self {
            prefix: Some(first),
            inner,
        }
    }
}

impl<I: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrefixedIo<I> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // 回放首字节（缓冲数据——恒 Ready，不 Pending）。
        if let Some(b) = this.prefix.take() {
            buf.put_slice(&[b]);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<I: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PrefixedIo<I> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::result::Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// CONNECT 出站原始流（盲隧道形态——无 TLS / 无 MITM）。
///
/// 上游配置（`upstream_http`——CONNECT 为明文形态入口，恒用明文上游
/// 变量）→ [`connect_upstream_plain`]（CONNECT 隧道）；未配置 →
/// [`connect_plain_tcp`]（直连目标，DNS 本地解析）。
async fn connect_raw_outbound(
    ctx: &ServeContext,
    conn: &ConnContext,
    domain: &str,
    host_port: Option<u16>,
    timeout: Duration,
) -> Result<tokio::net::TcpStream, crate::forward::TargetConnectError> {
    let port = ctx.resolved_target_port(conn, host_port);
    let host = ctx.target_host(domain);
    match &ctx.upstream_http {
        Some(upstream) => {
            crate::forward::connect_upstream_plain(upstream, host.as_ref(), port, timeout).await
        }
        None => connect_plain_tcp(host.as_ref(), port, timeout).await,
    }
}

/// CONNECT 成功响应（`200 Connection Established`，空 body——hyper 2xx
/// → 连接转隧道）。
fn connect_established_response() -> Response<B> {
    match Response::builder()
        .status(200)
        .body(Full::new(bytes::Bytes::new()))
    {
        Ok(resp) => box_body(resp),
        // 程序不变量破坏（合法 status + 空 body 理论不可失败）——防御性
        // 502（拒绝优先于崩溃）。
        Err(_) => box_body(block_response(Reason::TargetTlsError)),
    }
}

/// 调试日志用请求头格式化：`[name: value; ...]`（多值头逐值展开；
/// 非 UTF-8 头值以 `<binary>` 占位）。
fn format_headers_for_log(headers: &http::HeaderMap) -> String {
    let pairs: Vec<String> = headers
        .iter()
        .map(|(name, value)| {
            format!(
                "{}: {}",
                name.as_str(),
                value.to_str().unwrap_or("<binary>")
            )
        })
        .collect();
    format!("[{}]", pairs.join("; "))
}

/// 应用外部库修改列表（仅 result=Modified 路径调用）。
///
/// 语义（2026-09-05 契约）：
/// - **Header + Add(1)**：key 已存在 → **跳过**（只加新头）；
/// - **Header + Modify(2)**：key 不存在 → **补写**（upsert）；存在 → 替换；
/// - **Header 非法项**（头名/头值构造失败，如值含 `\n`）：防御性跳过
///   + warn 日志（单条失败不阻断整体——其余条目继续应用）；
/// - **Body（任意 action）**：**整体替换**（key 忽略；多条按列表序覆盖，
///   最后一条生效）。
fn apply_inference_modifications(
    mut headers: http::HeaderMap,
    mut body: bytes::Bytes,
    modifications: &[InferenceModification],
) -> (http::HeaderMap, bytes::Bytes) {
    for m in modifications {
        match m.target {
            ModifyTarget::Header => {
                let (Ok(name), Ok(value)) = (
                    http::HeaderName::from_bytes(m.key.as_bytes()),
                    http::HeaderValue::from_str(&m.value),
                ) else {
                    // 非法头名/头值（外部库产出缺陷）——跳过该条并告警
                    //（不含 key/value 内容——日志安全）。
                    crate::log_warn!(
                        "server",
                        "inference route: invalid header modification skipped"
                    );
                    continue;
                };
                match m.action {
                    // Add：已存在跳过（只加新头）。
                    ModifyAction::Add => {
                        if !headers.contains_key(&name) {
                            headers.insert(name, value);
                        }
                    }
                    // Modify：upsert（不存在补写）。
                    ModifyAction::Modify => {
                        headers.insert(name, value);
                    }
                }
            }
            ModifyTarget::Body => {
                // key 与 action 均忽略——整体替换，最后一条生效。
                body = bytes::Bytes::from(m.value.clone());
            }
        }
    }
    (headers, body)
}

/// 缓冲请求重建（method/uri/headers/body → 统一出站 body 形态请求）。
///
/// Err 仅在程序不变量破坏时出现（入参均为已解析类型 + Full body）。
fn build_buffered_request(
    method: Method,
    uri: Uri,
    headers: http::HeaderMap,
    body: bytes::Bytes,
) -> Result<Request<ReqBody>, ()> {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .body(Full::new(body).map_err(|never| match never {}).boxed())
        .map_err(|_| ())?;
    *req.headers_mut() = headers;
    Ok(req)
}

/// 缓冲请求规范化：剥 Transfer-Encoding、覆写 Content-Length（body 已
/// 全量缓冲定长——原文 chunked/过期长度不得残留）。
fn normalize_buffered_request(req: &mut Request<ReqBody>, body_len: usize) {
    let headers = req.headers_mut();
    headers.remove(http::header::TRANSFER_ENCODING);
    if let Ok(v) = http::HeaderValue::from_str(&body_len.to_string()) {
        headers.insert(http::header::CONTENT_LENGTH, v);
    }
}

/// 目标连接/转发：懒建 h1 目标连接（按 MITM ALPN——h2 目标连接暂以 h1
/// 承载出站，见 doc 尾注）→ 转发请求 → 流式回传响应 → 审计。
///
/// 请求体为统一出站形态 [`ReqBody`]（普通路径流式 Incoming 包装零缓冲；
/// 推理路由路径缓冲 Full 装箱——库可能改写 body）。
///
/// `alert`：default_policy=alert 的放行——审计条目标记告警（type=1）。
/// `audit`（2026-12）：false = `decrypt_enabled=false` 降级模式的放过
/// 转发——跳过全部审计门（不产出审计条目；目标失败仅回映射状态码）。
#[allow(clippy::too_many_arguments)] // 转发管道上下文（请求/连接/决策/维度产物传递）。
async fn forward_request(
    req: Request<ReqBody>,
    ctx: Arc<ServeContext>,
    conn: Arc<ConnContext>,
    domain: String,
    policy_key: String,
    reason: Reason,
    alert: bool,
    rule_id: Option<&str>,
    host_port: Option<u16>,
    target_ip_str: Option<String>,
    audit: bool,
) -> Result<Response<B>, std::convert::Infallible> {
    let timeout = ctx.connector.timeout();
    let (method, uri) = (req.method().clone(), req.uri().clone());
    let meta = ReqMeta {
        policy_key: &policy_key,
        domain: &domain,
        method: &method,
        uri: &uri,
        target_ips: &target_ip_str,
    };
    // 转发观测辅助（2026-09-15）：host/port 与连接逻辑同源
    //（resolved_target_port——测试 override > 请求级端口 > 协议默认）。
    let fwd_port = ctx.resolved_target_port(&conn, host_port);
    let fwd_host = ctx.target_host(&domain).into_owned();

    // 懒建目标连接（单一 deadline；K9 三类错误 → 502；放过模式不审计
    //——仅映射状态码）。
    let (sender, conn_handle) = match connect_target(&ctx, &conn, &domain, host_port, timeout).await
    {
        Ok(x) => x,
        Err(e) => {
            crate::log_warn!(
                "server",
                "target connect failed: host={} port={} reason={:?} policy_key={}",
                fwd_host,
                fwd_port,
                e.reason(),
                policy_key
            );
            if audit {
                let entry = deny_entry(&ctx, &conn, &meta, e.reason(), rule_id);
                return Ok(audit_deny(&entry, e.reason()));
            }
            return Ok(box_body(block_response(e.reason())));
        }
    };

    // 转发请求（重建 URI 为 absolute-form 或 authority 形态——目标侧
    // hyper client 要求；重写 Host 保持原语义）。
    let mut sender = sender;
    let response = match send_forwarded(&mut sender, req, timeout).await {
        Ok(resp) => resp,
        Err(_) => {
            conn_handle.abort();
            crate::log_warn!(
                "server",
                "target send failed: host={} port={} policy_key={}",
                fwd_host,
                fwd_port,
                policy_key
            );
            return Ok(box_body(block_response(Reason::TargetTlsError)));
        }
    };
    let status = response.status();

    // 审计（真实 status_code——Q6 修复；先于响应回传发起方：审计 Err
    // 时不回传，无未审计流量；放过模式跳过——无审计条目）。
    if audit {
        if let Some(blocked) = audit_allow(&allow_entry(
            &ctx,
            &conn,
            &meta,
            reason,
            status.as_u16(),
            alert,
            rule_id,
        )) {
            conn_handle.abort();
            return Ok(blocked);
        }
    }
    // 转发完成观测（info 级——release 构建可见；辅助定位主链路：
    // host/port/响应码/决策原因/容器。debug→info 升级 + 字段扩展，
    // 2026-09-15。放过模式以 bypass 前缀区分——2026-12）。
    if audit {
        crate::log_info!(
            "server",
            "forward: host={} port={} method={} path={} status={} reason={:?} policy_key={}",
            fwd_host,
            fwd_port,
            method,
            uri.path(),
            status.as_u16(),
            reason,
            policy_key
        );
    } else {
        crate::log_info!(
            "server",
            "bypass forward: host={} port={} method={} path={} status={} policy_key={}",
            fwd_host,
            fwd_port,
            method,
            uri.path(),
            status.as_u16(),
            policy_key
        );
    }

    // 流式回传（body 透传——不缓冲不解析，审计不含响应体）。
    Ok(passthrough_response(response))
}

/// 重建并发送转发请求：头部逐条复制 + body 透传 → 目标 → 接收响应
/// （deadline 约束；Err 统一 TargetTlsError 语义由调用方映射 502）。
async fn send_forwarded(
    sender: &mut hyper::client::conn::http1::SendRequest<ReqBody>,
    req: Request<ReqBody>,
    timeout: Duration,
) -> Result<Response<Incoming>, ()> {
    let mut fwd = Request::builder()
        .method(req.method().clone())
        .uri(req.uri().to_string());
    for (name, value) in req.headers().iter() {
        fwd = fwd.header(name, value);
    }
    let fwd = fwd.body(req.into_body()).map_err(|_| ())?;
    tokio::time::timeout(timeout, sender.send_request(fwd))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

/// 建立目标连接（h1；按连接协议分流——TLS 走 MITM 协商 ALPN 与 :443，
/// 明文走纯 TCP :80 同协议透传，2026-09-01 决策 1；配置上游代理时经
/// CONNECT 隧道——语义详见 `ServeContext::upstream_http/https`）。
async fn connect_target(
    ctx: &ServeContext,
    conn: &ConnContext,
    domain: &str,
    host_port: Option<u16>,
    timeout: Duration,
) -> Result<
    (
        hyper::client::conn::http1::SendRequest<ReqBody>,
        tokio::task::JoinHandle<()>,
    ),
    crate::forward::TargetConnectError,
> {
    let stream = if conn.plaintext {
        // 明文：直连纯 TCP 或上游 CONNECT 隧道（端口优先级见
        // resolved_target_port；原始错误观测见 connect_plain_tcp /
        // forward::connect_upstream_plain）。
        let port = ctx.resolved_target_port(conn, host_port);
        let host = ctx.target_host(domain);
        let tcp = match &ctx.upstream_http {
            Some(upstream) => {
                crate::forward::connect_upstream_plain(upstream, host.as_ref(), port, timeout)
                    .await?
            }
            None => connect_plain_tcp(host.as_ref(), port, timeout).await?,
        };
        TargetStream::Plain(tcp)
    } else {
        // TLS：直连（TargetConnector——K9 三类错误映射 + 单一 deadline；
        // ALPN 与 MITM 协商一致，D5）或上游 CONNECT 隧道内握手（SNI/ALPN
        // 语义一致）。端口优先级见 resolved_target_port。
        let port = ctx.resolved_target_port(conn, host_port);
        let alpn = if ctx.connector_alpn_h2() {
            vec!["h2".to_string(), "http/1.1".to_string()]
        } else {
            vec!["http/1.1".to_string()]
        };
        let host = ctx.target_host(domain);
        let tls = match &ctx.upstream_https {
            Some(upstream) => {
                ctx.connector
                    .connect_via(upstream, host.as_ref(), port, domain, &alpn)
                    .await?
            }
            None => {
                ctx.connector
                    .connect(host.as_ref(), port, domain, &alpn)
                    .await?
            }
        };
        TargetStream::Tls(Box::new(tls))
    };
    hyper_handshake(TokioIo::new(stream), timeout).await
}

/// 明文 TCP 目标连接（单一 deadline 预算；DNS 解析内建于
/// `TcpStream::connect`——域名在此解析）。
///
/// 失败路径 warn 级原始错误观测（对齐 forward 模块 TLS 路径双层日志）：
/// deadline 超时/连接失败在 [`map_plain_connect_error`] 归类前先落日志
/// ——DNS 解析失败（getaddrinfo 错误串）与网络不可达等被兜底归
/// TargetTls 的根因由此保留。
async fn connect_plain_tcp(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<tokio::net::TcpStream, crate::forward::TargetConnectError> {
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect((host, port))).await {
        Err(_) => {
            crate::log_warn!(
                "server",
                "plain target connect deadline exceeded: host={host} port={port}"
            );
            Err(crate::forward::TargetConnectError::Timeout)
        }
        Ok(Err(e)) => {
            crate::log_warn!(
                "server",
                "plain target connect failed: host={host} port={port} err={e}"
            );
            Err(map_plain_connect_error(e))
        }
        Ok(Ok(tcp)) => {
            let _ = tcp.set_nodelay(true);
            crate::log_debug!("server", "plain target connected: host={host} port={port}");
            Ok(tcp)
        }
    }
}

/// 目标连接流双形态（协议分流：TLS rustls 流 / 明文 TCP 流）。
///
/// 经 [`TokioIo`] 桥接为 hyper 的 Read/Write；poll 委派到具体变体。
enum TargetStream {
    /// TLS 目标（rustls 客户端流；装箱——变体大小差异收敛）。
    Tls(Box<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
    /// 明文 TCP 目标（同协议透传）。
    Plain(tokio::net::TcpStream),
}

impl tokio::io::AsyncRead for TargetStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            TargetStream::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            TargetStream::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for TargetStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            TargetStream::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            TargetStream::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            TargetStream::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
            TargetStream::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            TargetStream::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            TargetStream::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// 明文 TCP 连接错误映射（K9 复用：拒绝/超时精确归类；TargetTls 变体
/// 在明文语境为「目标侧连接失败」兜底——审计 reason 枚举不变）。
fn map_plain_connect_error(e: std::io::Error) -> crate::forward::TargetConnectError {
    match e.kind() {
        std::io::ErrorKind::ConnectionRefused => crate::forward::TargetConnectError::Refused,
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
            crate::forward::TargetConnectError::Timeout
        }
        _ => crate::forward::TargetConnectError::TargetTls,
    }
}

/// 目标流 → hyper h1 client 连接（handshake + 连接任务持有）。
async fn hyper_handshake(
    io: TokioIo<TargetStream>,
    timeout: Duration,
) -> Result<
    (
        hyper::client::conn::http1::SendRequest<ReqBody>,
        tokio::task::JoinHandle<()>,
    ),
    crate::forward::TargetConnectError,
> {
    let (sender, connection) = match tokio::time::timeout(
        timeout,
        hyper::client::conn::http1::handshake::<TokioIo<TargetStream>, ReqBody>(io),
    )
    .await
    {
        Ok(Ok(x)) => x,
        Ok(Err(_)) | Err(_) => {
            return Err(crate::forward::TargetConnectError::TargetTls);
        }
    };
    let conn_handle = tokio::spawn(async move {
        if let Err(e) = connection.await {
            crate::log_debug!("server", "target connection ended: {e}");
        }
    });
    Ok((sender, conn_handle))
}

impl ServeContext {
    /// 目标侧是否请求 h2（与 MITM 协商一致，D5）——由 serve 装配时按
    /// 连接协商结果动态决定；此处经连接上下文传递（见 serve_connection）。
    fn connector_alpn_h2(&self) -> bool {
        // 连接级 ALPN 已传入 connect_target 调用点；此方法保留给非连接
        // 路径的默认（false = http/1.1）。实际 h2 判定在 handle 层完成。
        false
    }
}

/// h1 Upgrade 处理：升级握手透传 + 双侧原始流纯隧道。
///
/// 流程（避免依赖 hyper client 的 upgrade 语义）：
/// 1. 经 [`TargetConnector`] 建目标 TLS 连接（K9 三类错误 → 502）；
/// 2. **手工写出**原始升级请求头（客户端原文，不经过 hyper client 改写）；
/// 3. 读取目标 101 响应头并原样回传发起方；
/// 4. 审计（status=101，先于 101 回传——fail-closed 排序）；
/// 5. 双侧原始流（发起方经 hyper `on_upgrade()`，目标即该 TLS 流）交
///    [`relay_with_idle_timeout`]（连接级空闲超时 + 半关闭传播）。
///
/// Upgrade 求值已在 handle_request 上游完成（基于初始请求元数据，4.3.2）。
/// `audit`（2026-12）：false = 降级模式的放过路径（不求值不审计——
/// 跳过步骤 4）。
#[allow(clippy::too_many_arguments)] // 升级管道上下文（同 forward_request）。
async fn handle_upgrade(
    req: Request<Incoming>,
    ctx: Arc<ServeContext>,
    conn: Arc<ConnContext>,
    domain: String,
    policy_key: String,
    reason: Reason,
    alert: bool,
    rule_id: Option<&str>,
    host_port: Option<u16>,
    target_ip_str: Option<String>,
    audit: bool,
) -> Result<Response<B>, std::convert::Infallible> {
    let timeout = ctx.connector.timeout();
    // 元数据先行提取（on_upgrade 消耗原始请求——升级 receiver 在其
    // extensions 中，重建实例无效）。
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers: Vec<(http::HeaderName, http::HeaderValue)> = req
        .headers()
        .iter()
        .map(|(n, v)| (n.clone(), v.clone()))
        .collect();
    let client_upgrade = hyper::upgrade::on(req);
    let meta = ReqMeta {
        policy_key: &policy_key,
        domain: &domain,
        method: &method,
        uri: &uri,
        target_ips: &target_ip_str,
    };
    let up_port = ctx.resolved_target_port(&conn, host_port);
    let up_host = ctx.target_host(&domain).into_owned();

    // 1. 目标连接（协议分流：TLS→rustls 流；明文→纯 TCP；K9 → 502）。
    let mut target = match connect_upgrade_target(&ctx, &conn, &domain, host_port, timeout).await {
        Ok(t) => t,
        Err(e) => {
            crate::log_warn!(
                "server",
                "upgrade target connect failed: host={} port={} reason={:?} policy_key={}",
                up_host,
                up_port,
                e.reason(),
                policy_key
            );
            let entry = deny_entry(&ctx, &conn, &meta, e.reason(), rule_id);
            return Ok(audit_deny(&entry, e.reason()));
        }
    };

    // 2. 手工写出原始升级请求 → 3. 读目标响应头。
    if write_upgrade_request(&mut target, &method, &uri, &headers)
        .await
        .is_err()
    {
        crate::log_warn!(
            "server",
            "upgrade target write failed: host={} port={} policy_key={}",
            up_host,
            up_port,
            policy_key
        );
        return Ok(box_body(block_response(Reason::TargetTlsError)));
    }
    let resp_buf = match read_target_head(&mut target, timeout).await {
        Ok(buf) => buf,
        Err(_) => {
            crate::log_warn!(
                "server",
                "upgrade target read failed: host={} port={} policy_key={}",
                up_host,
                up_port,
                policy_key
            );
            return Ok(box_body(block_response(Reason::TargetTlsError)));
        }
    };
    let status = parse_status_line(&resp_buf);

    // 4. 审计（升级连接 status；先于 101 回传发起方——fail-closed；
    //    放过模式跳过——decrypt_enabled=false 的放过升级）。
    if audit {
        if let Some(blocked) = audit_allow(&allow_entry(
            &ctx, &conn, &meta, reason, status, alert, rule_id,
        )) {
            return Ok(blocked);
        }
    }

    // 5. 隧道：发起方升级流 ↔ 目标 TLS 流（残留字节先行写出）。
    spawn_upgrade_tunnel(client_upgrade, target, split_leftover(&resp_buf), timeout);

    // 6. 回传 101 响应（原状态码 + 原升级响应头）。
    Ok(build_upgrade_response(&resp_buf, status))
}

/// 建立 Upgrade 目标原始流（协议分流：TLS→rustls 流 :443；明文→纯
/// TCP :80——同协议透传；配置上游代理时经 CONNECT 隧道；复用
/// [`TargetStream`] 双形态；K9 映射复用）。
async fn connect_upgrade_target(
    ctx: &ServeContext,
    conn: &ConnContext,
    domain: &str,
    host_port: Option<u16>,
    timeout: Duration,
) -> Result<TargetStream, crate::forward::TargetConnectError> {
    if conn.plaintext {
        let port = ctx.resolved_target_port(conn, host_port);
        let host = ctx.target_host(domain);
        let tcp = match &ctx.upstream_http {
            Some(upstream) => {
                crate::forward::connect_upstream_plain(upstream, host.as_ref(), port, timeout)
                    .await?
            }
            None => connect_plain_tcp(host.as_ref(), port, timeout).await?,
        };
        Ok(TargetStream::Plain(tcp))
    } else {
        // TLS：端口优先级见 resolved_target_port。
        let port = ctx.resolved_target_port(conn, host_port);
        let host = ctx.target_host(domain);
        let tls = match &ctx.upstream_https {
            Some(upstream) => {
                ctx.connector
                    .connect_via(
                        upstream,
                        host.as_ref(),
                        port,
                        domain,
                        &["http/1.1".to_string()],
                    )
                    .await?
            }
            None => {
                ctx.connector
                    .connect(host.as_ref(), port, domain, &["http/1.1".to_string()])
                    .await?
            }
        };
        Ok(TargetStream::Tls(Box::new(tls)))
    }
}

/// 手工写出原始升级请求（请求行 + 头部原文；Upgrade 请求无 body——
/// 客户端尚未发送升级后帧）。
async fn write_upgrade_request<T>(
    target: &mut T,
    method: &Method,
    uri: &Uri,
    headers: &[(http::HeaderName, http::HeaderValue)],
) -> Result<(), std::io::Error>
where
    T: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt as _;
    let mut raw = Vec::new();
    raw.extend_from_slice(format!("{} {} HTTP/1.1\r\n", method, uri).as_bytes());
    for (name, value) in headers {
        raw.extend_from_slice(format!("{name}: ").as_bytes());
        raw.extend_from_slice(value.as_bytes());
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    target.write_all(&raw).await
}

/// 读取目标响应头（至 `\r\n\r\n` 终结符；16KB 上限防异常目标；
/// 超时/EOF/超限统一 Err）。
async fn read_target_head<T>(target: &mut T, timeout: Duration) -> Result<Vec<u8>, ()>
where
    T: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        let n = tokio::time::timeout(timeout, target.read(&mut chunk))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
        if buf.len() > 16 * 1024 {
            return Err(());
        }
    }
}

/// 解析目标响应状态行（"HTTP/1.1 101 ..." → 101；失败归 502）。
fn parse_status_line(buf: &[u8]) -> u16 {
    String::from_utf8_lossy(buf)
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502)
}

/// 切分 101 头后的残留字节（读头时同批到达的隧道首包，不丢弃）。
fn split_leftover(buf: &[u8]) -> Vec<u8> {
    let head_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(buf.len());
    buf[head_end..].to_vec()
}

/// 启动升级隧道任务：发起方 hyper 升级流 ↔ 目标 TLS 流（残留字节先行
/// 写出后交 [`relay_with_idle_timeout`]——连接级空闲超时 + 半关闭传播）。
fn spawn_upgrade_tunnel<T>(
    client_upgrade: hyper::upgrade::OnUpgrade,
    target: T,
    leftover: Vec<u8>,
    idle: Duration,
) where
    T: AsyncReadWrite + Send + 'static,
{
    use tokio::io::AsyncWriteExt as _;
    tokio::spawn(async move {
        if let Ok(client_upgraded) = client_upgrade.await {
            let mut client_io = TokioIo::new(client_upgraded);
            // 首包残留写出（目标已收到的隧道字节不丢）。
            if !leftover.is_empty() && client_io.write_all(&leftover).await.is_err() {
                return;
            }
            relay_with_idle_timeout(client_io, target, idle).await;
        }
    });
}

/// 审计条目组装（完整字段；entry_type 见 [`crate::model::AuditEntryType`]）。
#[allow(clippy::too_many_arguments)]
fn build_entry(
    scenario: &str,
    policy_key: &str,
    domain: &str,
    method: &Method,
    uri: &Uri,
    action: Action,
    reason: Reason,
    status_code: u16,
    source_ip: Option<&str>,
    target_ip: Option<&str>,
    entry_type: crate::model::AuditEntryType,
    rule_id: Option<&str>,
) -> AuditLogEntry {
    AuditLogEntry {
        timestamp: crate::model::utc_now_millis(),
        policy_key: policy_key.to_string(),
        scenario: scenario.to_string(),
        domain: domain.to_string(),
        url_path: uri.path().to_string(),
        method: method.as_str().to_string(),
        status_code,
        action,
        reason,
        source_ip: source_ip.map(str::to_string),
        target_ip: target_ip.map(str::to_string),
        entry_type,
        rule_id: rule_id.map(str::to_string),
    }
}

// ===== 审计与阻断样板辅助（deny/allow 分支的共性收敛；纯提取，行为不变）=====

/// 请求元数据摘要（审计条目组装的通用入参形态）。
struct ReqMeta<'a> {
    policy_key: &'a str,
    /// 求值/审计域名（TLS=SNI；明文=Host 头——见 [`resolve_host`]）。
    domain: &'a str,
    method: &'a Method,
    uri: &'a Uri,
    /// 目标 IP 审计串（解析集逗号连接；未解析 None——2026-09-09 起
    /// 填充，此前恒 None）。
    target_ips: &'a Option<String>,
}

/// deny 路径审计条目（status=0、source_ip=None、type=Audit——
/// 求值拒绝/binary 缺失/目标连接失败的统一字段形态）。
fn deny_entry(
    ctx: &ServeContext,
    conn: &ConnContext,
    meta: &ReqMeta<'_>,
    reason: Reason,
    rule_id: Option<&str>,
) -> AuditLogEntry {
    let _ = conn;
    build_entry(
        ctx.scenario,
        meta.policy_key,
        meta.domain,
        meta.method,
        meta.uri,
        Action::Deny,
        reason,
        0,
        None,
        meta.target_ips.as_deref(),
        crate::model::AuditEntryType::Audit,
        rule_id,
    )
}

/// allow 路径审计条目（source_ip=发起方对端 IP；status 为目标响应码——
/// 普通转发为真实 status_code，Upgrade 为 101）。
///
/// `alert`：default_policy=alert 且黑白未命中的放行——条目标记告警
///（type=1，2026-09-09）；其余常规审计（type=0）。`rule_id`：命中
/// 规则集的语义标识（规则命中决策携带；默认策略/旁路类 None）。
fn allow_entry(
    ctx: &ServeContext,
    conn: &ConnContext,
    meta: &ReqMeta<'_>,
    reason: Reason,
    status: u16,
    alert: bool,
    rule_id: Option<&str>,
) -> AuditLogEntry {
    build_entry(
        ctx.scenario,
        meta.policy_key,
        meta.domain,
        meta.method,
        meta.uri,
        Action::Allow,
        reason,
        status,
        Some(&conn.peer.ip().to_string()),
        meta.target_ips.as_deref(),
        if alert {
            crate::model::AuditEntryType::Alert
        } else {
            crate::model::AuditEntryType::Audit
        },
        rule_id,
    )
}

/// deny 出口：尽力审计（Err 仅告警——deny 语义本即关闭，审计失败不改变
/// 行为）+ 阻断响应（403/502/503 按 reason 映射）。
fn audit_deny(entry: &AuditLogEntry, reason: Reason) -> Response<B> {
    if let Err(e) = logging::audit(entry) {
        crate::log_error!("server", "audit delivery failed: {e}");
    }
    box_body(block_response(reason))
}

/// allow 出口（fail-closed）：审计 Err 时返回 Some(503 阻断响应)——
/// 调用方直接 return（无未审计流量通过，SR TC-005）。
fn audit_allow(entry: &AuditLogEntry) -> Option<Response<B>> {
    match logging::audit(entry) {
        Ok(()) => None,
        Err(e) => {
            crate::log_error!("server", "audit delivery failed: {e}");
            Some(box_body(block_response(Reason::LogWriteError)))
        }
    }
}

/// 配置缺失/域名缺失/容器未注册分支整体（503 + 审计 config_not_found；
/// source_ip=Some(peer)——该路径原字段形态，与其余 deny 的 None 差异保留）。
///
/// `domain`：配置缺失时（明文路径可能尚未解析 Host）取 SNI 或占位 "-"；
/// 明文 Host 缺失复用本分支（与无 SNI 对齐拒绝）。
fn config_missing_response(
    ctx: &ServeContext,
    conn: &ConnContext,
    req: &Request<Incoming>,
    domain: &str,
) -> Response<B> {
    let entry = build_entry(
        ctx.scenario,
        &group_id_stub(),
        domain,
        req.method(),
        req.uri(),
        Action::Deny,
        Reason::ConfigNotFound,
        0,
        Some(&conn.peer.ip().to_string()),
        None,
        AuditEntryType::Audit,
        None,
    );
    audit_deny(&entry, Reason::ConfigNotFound)
}

/// 求值/审计域名解析（每请求一次——明文路径 Host 可变，不缓存于连接级）。
///
/// 返回 `(域名, 显式端口)`：
/// - **TLS** = (SNI 域名, 请求级端口)——域名取 SNI（连接级权威）；
///   端口取解密后 HTTP 层（2026-09-12）：h1 的 `Host: host:port` 头显式
///   端口 ∪ h2 的 `:authority` 归一化结果（`req.uri().port_u16()`——
///   h2 无 Host 头、h1 无 authority，互补覆盖）。RFC 9110 §7.2：非默认
///   端口客户端 MUST 在 host/:authority 携带——默认端口省略（调用方
///   兜底 443），规范客户端下覆盖完备；
///
/// - **明文** = (Host 域名, 显式端口)——`Host: api.example.com:8443` 的
///   端口提取为求值目标端口维度输入与明文转发端口依据（缺省由调用方
///   补 80）。
///
/// 域名缺失/空 → None（调用方按 config_not_found 语义 503 拒绝——
/// 2026-09-01 决策 2，与无 SNI 对齐）。
fn resolve_host<T>(conn: &ConnContext, req: &Request<T>) -> Option<(String, Option<u16>)> {
    if let Some(sni) = &conn.sni {
        // TLS：域名取 SNI；端口取解密后请求层（h1 Host 头 / h2 authority
        // ——二者至多其一存在，均无则 None）。
        let port = tls_request_port(req);
        return Some((sni.clone(), port));
    }
    let host = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())?
        .trim();
    if host.is_empty() {
        return None;
    }
    // 剥端口：IPv6 [::1]:80 形态保留括号内地址；域名/IPv4 host:port 剥
    // 后缀（端口非数字时不视为端口——域名含非数字冒号仅 IPv6 形态）。
    if host.starts_with('[') {
        // [::1]:8080 → ([::1], 8080)；[::1] → ([::1], None)。
        let (bare, port) = match host.split_once(']') {
            Some((bare, rest)) => {
                let port = rest.strip_prefix(':').and_then(|p| p.parse().ok());
                (format!("{bare}]"), port)
            }
            None => (host.to_string(), None),
        };
        Some((bare, port))
    } else {
        match host.rsplit_once(':') {
            Some((h, p)) => match p.parse::<u16>() {
                Ok(port) => Some((h.to_string(), Some(port))),
                // 端口段非数字（如裸 IPv6 无括号——畸形 Host）：整串为
                // 域名处理。
                Err(_) => Some((host.to_string(), None)),
            },
            None => Some((host.to_string(), None)),
        }
    }
}

/// TLS 路径请求级端口提取（h1 Host 头 ∪ h2 URI authority 互补）。
///
/// h2 经 hyper 归一化：`:authority: host:port` → `req.uri()` 的 authority
/// 部分（Host 头为空）——从 `port_u16()` 取；h1 无 authority，从 Host 头
/// 剥端口。二者至多其一存在；均无（默认端口省略）→ None。
fn tls_request_port<T>(req: &Request<T>) -> Option<u16> {
    // h2（或显式 absolute-form URI）：authority 携带端口。
    if let Some(port) = req.uri().port_u16() {
        return Some(port);
    }
    let host = req.headers().get(http::header::HOST)?.to_str().ok()?.trim();
    if host.starts_with('[') {
        // IPv6 [::1]:8443 → 闭括号后端口段直接解析（已是纯端口串）。
        let rest = host.strip_prefix('[')?;
        let (_, tail) = rest.split_once(']')?;
        return tail.strip_prefix(':').and_then(|p| p.parse().ok());
    }
    // 域名/IPv4 `host:port` 剥后缀。
    host.rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
}

/// DNS 预解析（2026-09-09：目标 IP 维度条件性激活）。
///
/// 仅当配置含 IP 条件（[`FilterConfig::has_ip_condition`]）时调用——
/// 无 IP 条件的配置零解析开销。带域名→IP 集缓存（容量 1024，满时整体
/// 清空——容器内域名变更低频，避免 LRU 复杂度）；deadline 约束。
/// 失败（超时/无记录/空结果）→ None → 调用方 fail-closed
///（`Reason::DnsResolveError`）。
async fn resolve_target_ips(domain: &str, timeout: Duration) -> Option<Arc<Vec<std::net::IpAddr>>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, Arc<Vec<std::net::IpAddr>>>>,
    > = std::sync::OnceLock::new();
    const CACHE_CAP: usize = 1024;

    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let cached = {
        let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
        guard.get(domain).cloned()
    };
    if let Some(hit) = cached {
        return Some(hit);
    }
    // 解析（deadline 约束；lookup_host 需要端口形式——用 0 端口仅取 IP；
    // 失败路径 warn 级原始错误观测——fail-closed 前保留根因）。
    let lookup = tokio::time::timeout(timeout, tokio::net::lookup_host((domain, 0))).await;
    let ips: Vec<std::net::IpAddr> = match lookup {
        Err(_) => {
            crate::log_warn!("server", "dns resolve deadline exceeded: host={domain}");
            return None;
        }
        Ok(Err(e)) => {
            crate::log_warn!("server", "dns resolve failed: host={domain} err={e}");
            return None;
        }
        Ok(Ok(addrs)) => addrs.map(|addr| addr.ip()).collect(),
    };
    if ips.is_empty() {
        crate::log_warn!("server", "dns resolve empty: host={domain}");
        return None;
    }
    crate::log_debug!(
        "server",
        "dns resolved: host={domain} ips={}",
        ips.iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    let ips = Arc::new(ips);
    let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
    if guard.len() >= CACHE_CAP {
        guard.clear(); // 容量上限整体清空（简单策略）。
    }
    guard.insert(domain.to_string(), ips.clone());
    Some(ips)
}

// ===== 响应构建辅助 =====

/// 目标响应流式回传（状态码+头部逐条复制；body 装箱透传——零缓冲零解析）。
fn passthrough_response(response: Response<Incoming>) -> Response<B> {
    let status = response.status();
    let mut outbound = Response::builder().status(status);
    for (name, value) in response.headers().iter() {
        outbound = outbound.header(name, value);
    }
    match outbound.body(http_body_util::combinators::BoxBody::new(
        response.into_body().map_err(|e| {
            crate::log_warn!("server", "target body error: {e}");
            std::io::Error::new(std::io::ErrorKind::Other, "target body error")
        }),
    )) {
        // 已解析头部复制回 builder 理论不可失败；失败（程序不变量破坏）
        // 时降级 502——拒绝优先于崩溃。
        Ok(resp) => resp,
        Err(e) => {
            crate::log_error!("server", "response build failed: {e}");
            box_body(block_response(Reason::TargetTlsError))
        }
    }
}

/// 101 升级响应重建（原状态码 + 目标响应头逐行透传，跳过状态行；空 body）。
fn build_upgrade_response(buf: &[u8], status: u16) -> Response<B> {
    let text = String::from_utf8_lossy(buf);
    let code = http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::SWITCHING_PROTOCOLS);
    let mut outbound = Response::builder().status(code);
    for line in text.lines().skip(1) {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            outbound = outbound.header(name.trim(), value.trim());
        }
    }
    match outbound.body(Full::new(bytes::Bytes::new())) {
        Ok(r) => box_body(r),
        Err(_) => box_body(block_response(Reason::TargetTlsError)),
    }
}

/// 配置缺失路径的占位 group_id（审计 group_id 字段非空约束）。
fn group_id_stub() -> String {
    "-".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx_with_routes(routes: &[(&str, &str)]) -> ServeContext {
        let registry = Arc::new(Registry::new());
        let cert_services = Arc::new(crate::cert::ContainerCertServices::new());
        let connector = Arc::new(TargetConnector::new(
            Arc::new(rustls::RootCertStore::empty()),
            Duration::from_secs(30),
        ));
        let mut ctx = ServeContext::new(registry, cert_services, connector);
        ctx.inference_routes = routes
            .iter()
            .map(|(host, url)| crate::model::InferenceRoute {
                host: host.to_string(),
                url: url.to_string(),
            })
            .collect();
        ctx
    }

    // 推理路由条目匹配：host 精确（大小写不敏感）/ url 精确（区分
    // 大小写）/ 空列表不命中。
    #[test]
    fn inference_route_matching_semantics() {
        let ctx = ctx_with_routes(&[("api.example.com", "/v1/chat")]);
        // 精确命中。
        assert!(inference_route_matched(&ctx, "api.example.com", "/v1/chat"));
        // host 大小写不敏感（DNS 语义）。
        assert!(inference_route_matched(&ctx, "API.Example.COM", "/v1/chat"));
        // path 不匹配（精确——非前缀）。
        assert!(!inference_route_matched(
            &ctx,
            "api.example.com",
            "/v1/chat/extra"
        ));
        assert!(!inference_route_matched(&ctx, "api.example.com", "/v1"));
        // path 区分大小写。
        assert!(!inference_route_matched(
            &ctx,
            "api.example.com",
            "/V1/CHAT"
        ));
        // host 不匹配。
        assert!(!inference_route_matched(
            &ctx,
            "other.example.com",
            "/v1/chat"
        ));
        // 多条目任一命中。
        let ctx2 = ctx_with_routes(&[("a.com", "/x"), ("b.com", "/y")]);
        assert!(inference_route_matched(&ctx2, "b.com", "/y"));
        // 空列表永不命中。
        let empty = ctx_with_routes(&[]);
        assert!(!inference_route_matched(
            &empty,
            "api.example.com",
            "/v1/chat"
        ));
    }

    // 缓冲请求规范化：剥 Transfer-Encoding、覆写 Content-Length。
    #[test]
    fn normalize_buffered_request_headers() {
        let req = build_buffered_request(
            Method::POST,
            "/v1/chat".parse().unwrap(),
            {
                let mut h = http::HeaderMap::new();
                h.insert(
                    http::header::TRANSFER_ENCODING,
                    http::HeaderValue::from_static("chunked"),
                );
                h
            },
            bytes::Bytes::from_static(b"hello"),
        )
        .unwrap();
        let mut req = req;
        normalize_buffered_request(&mut req, 5);
        assert!(req.headers().get(http::header::TRANSFER_ENCODING).is_none());
        assert_eq!(
            req.headers().get(http::header::CONTENT_LENGTH).unwrap(),
            "5"
        );
    }

    // 修改列表应用语义（2026-09-05 契约）：header add 跳过/modify 补写、
    // 非法头跳过、body 整体替换最后一条生效。
    //（串行锁：非法条目分支发出全局日志——与 logging 计数测试互斥。）
    #[test]
    fn inference_modifications_application() {
        let _serial = crate::logging::testing::serial_guard();

        let header_mod = |action: ModifyAction, key: &str, value: &str| InferenceModification {
            action,
            target: ModifyTarget::Header,
            key: key.to_string(),
            value: value.to_string(),
        };
        let body_mod = |value: &str| InferenceModification {
            action: ModifyAction::Modify, // action 对 body 无区分。
            target: ModifyTarget::Body,
            key: String::new(),
            value: value.to_string(),
        };

        // 基础 headers：x-test 已存在。
        let mut headers = http::HeaderMap::new();
        headers.insert("x-test", http::HeaderValue::from_static("orig"));
        let body = bytes::Bytes::from_static(b"orig-body");

        // Add 已存在 → 跳过；Add 新头 → 写入。
        let (h, _) = apply_inference_modifications(
            headers.clone(),
            body.clone(),
            &[
                header_mod(ModifyAction::Add, "x-test", "must-skip"),
                header_mod(ModifyAction::Add, "x-trace", "t1"),
            ],
        );
        assert_eq!(h.get("x-test").unwrap(), "orig");
        assert_eq!(h.get("x-trace").unwrap(), "t1");

        // Modify 不存在 → 补写；存在 → 替换。
        let (h, _) = apply_inference_modifications(
            headers.clone(),
            body.clone(),
            &[
                header_mod(ModifyAction::Modify, "x-test", "replaced"),
                header_mod(ModifyAction::Modify, "x-new", "upserted"),
            ],
        );
        assert_eq!(h.get("x-test").unwrap(), "replaced");
        assert_eq!(h.get("x-new").unwrap(), "upserted");

        // 非法头值（含 \n）→ 跳过该条，其余条目继续应用。
        let (h, _) = apply_inference_modifications(
            headers.clone(),
            body.clone(),
            &[
                header_mod(ModifyAction::Add, "x-bad", "bad\nvalue"),
                header_mod(ModifyAction::Add, "x-good", "ok"),
            ],
        );
        assert!(h.get("x-bad").is_none());
        assert_eq!(h.get("x-good").unwrap(), "ok");

        // Body 整体替换：多条按序覆盖，最后一条生效；key 忽略。
        let (_, b) = apply_inference_modifications(
            headers.clone(),
            body.clone(),
            &[body_mod("first"), body_mod("second")],
        );
        assert_eq!(b, bytes::Bytes::from_static(b"second"));

        // 空修改列表：headers/body 原样。
        let (h, b) = apply_inference_modifications(headers, body.clone(), &[]);
        assert_eq!(h.get("x-test").unwrap(), "orig");
        assert_eq!(b, body);
    }

    // 嗅探判定：0x16→Tls；HTTP 方法首字符→Http；其他→None。
    #[tokio::test]
    async fn sniff_classifies_protocols() {
        let pairs: [([u8; 3], Option<SniffedProtocol>); 7] = [
            ([0x16, 0x03, 0x01], Some(SniffedProtocol::Tls)), // TLS ClientHello
            ([b'G', b'E', b'T'], Some(SniffedProtocol::Http)), // GET
            ([b'P', b'O', b'S'], Some(SniffedProtocol::Http)), // POST
            ([b'C', b'O', b'N'], Some(SniffedProtocol::Http)), // CONNECT
            ([0x00, 0x01, 0x02], None),                       // 二进制非 TLS
            ([0x80, 0x01, 0x02], None),                       // SSLv2 旧客户端
            ([b'a', b'b', b'c'], None),                       // 小写（非方法）
        ];
        for (payload, expected) in pairs {
            // 真实回环 socket：对端写入首字节后 peek 判定。
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let mut writer = std::net::TcpStream::connect(addr).unwrap();
            use std::io::Write as _;
            writer.write_all(&payload).unwrap();
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_nonblocking(true).unwrap();
            let tcp = tokio::net::TcpStream::from_std(tcp).unwrap();
            let got = sniff_protocol(&tcp, Duration::from_secs(2)).await;
            assert_eq!(got, expected, "payload={payload:?}");
            drop(writer);
        }
    }

    // 嗅探超时：静默对端 → None（fail-closed）。
    #[tokio::test]
    async fn sniff_timeout_returns_none() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _writer = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (tcp, _) = listener.accept().await.unwrap();
        let got = sniff_protocol(&tcp, Duration::from_millis(100)).await;
        assert_eq!(got, None);
    }

    // 明文目标连接观测：TCP 失败原始错误落日志（warn）+ K9 精确归类
    //（refused）——兜底归类前的根因保留（2026-10-19 观测补齐）。
    //（串行锁跨 await：current-thread 运行时单测试任务持有，其余持锁
    // 测试均为同步形态——无同线程重入，安全。）
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn plain_connect_failure_logged_and_classified() {
        let _serial = crate::logging::testing::serial_guard();
        let capture = crate::logging::testing::install_capture();

        // 绑定后立即释放 → 端口无监听 → ECONNREFUSED。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let err = connect_plain_tcp("127.0.0.1", port, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err, crate::forward::TargetConnectError::Refused);

        // 原始错误日志（server 子系统 warn 级，含 host/port 与 err 串）。
        let logged = capture.events().into_iter().any(|e| {
            e.subsystem == "server"
                && e.level == crate::logging::LogLevel::Warn
                && e.message.contains("plain target connect failed")
                && e.message.contains("port=")
        });
        assert!(logged, "raw plain connect failure must be observed");
    }

    // 明文目标连接观测：成功路径 debug 级连接日志 + 流可用。
    //（串行锁跨 await：同上——current-thread 运行时，安全。）
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn plain_connect_success_logged() {
        let _serial = crate::logging::testing::serial_guard();
        let capture = crate::logging::testing::install_capture();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let tcp = connect_plain_tcp("127.0.0.1", port, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(
            tcp.peer_addr().unwrap().port(),
            port,
            "connected to the fake target port"
        );

        let logged = capture.events().into_iter().any(|e| {
            e.subsystem == "server"
                && e.level == crate::logging::LogLevel::Debug
                && e.message.contains("plain target connected")
        });
        assert!(logged, "plain connect success must be observed (debug)");
    }

    // PrefixedIo（2026-10 CONNECT-MITM 分流包装）：首字节回放 + 内层读
    // 透传 + 写路径透传——分流读出的字节零丢失。
    #[tokio::test]
    async fn prefixed_io_replays_first_byte() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (mut peer, inner) = tokio::io::duplex(64);
        peer.write_all(b"ello").await.unwrap();
        let mut io = PrefixedIo::new(b'H', inner);

        // 读：先回放 'H'，再透传内层 "ello"。
        let mut buf = [0u8; 5];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"Hello", "首字节回放 + 内层数据连续无丢失");

        // 写：透传到对端。
        io.write_all(b"resp").await.unwrap();
        let mut rb = [0u8; 4];
        peer.read_exact(&mut rb).await.unwrap();
        assert_eq!(&rb, b"resp");
    }

    // 审计条目类型组装：alert 标记 → type=Alert(1)；常规 allow/deny →
    // Audit(0)（2026-09-09 default_policy=alert 场景）。
    #[test]
    fn audit_entry_type_assembly() {
        let registry = Arc::new(Registry::new());
        let cert_services = Arc::new(crate::cert::ContainerCertServices::new());
        let connector = Arc::new(TargetConnector::new(
            Arc::new(rustls::RootCertStore::empty()),
            Duration::from_secs(30),
        ));
        let ctx = ServeContext::new(registry, cert_services, connector);
        let conn = ConnContext {
            policy_key: "c-test".to_string(),
            binary_path: None,
            sni: Some("a.com".to_string()),
            plaintext: false,
            peer: "127.0.0.1:9000".parse().unwrap(),
            local: "127.0.0.1:19443".parse().unwrap(),
        };
        let method = Method::GET;
        let uri: Uri = "/x".parse().unwrap();
        let meta = ReqMeta {
            policy_key: "c-test",
            domain: "a.com",
            method: &method,
            uri: &uri,
            target_ips: &None,
        };

        // alert 标记 → type=Alert + action=allow。
        let entry = allow_entry(&ctx, &conn, &meta, Reason::DefaultPolicy, 200, true, None);
        assert_eq!(entry.entry_type, AuditEntryType::Alert);
        assert_eq!(entry.action, Action::Allow);
        assert_eq!(entry.reason, Reason::DefaultPolicy);
        assert_eq!(entry.status_code, 200);

        // 常规 allow → type=Audit。
        let entry = allow_entry(&ctx, &conn, &meta, Reason::WhitelistMatch, 200, false, None);
        assert_eq!(entry.entry_type, AuditEntryType::Audit);

        // deny 路径恒 Audit。
        let entry = deny_entry(&ctx, &conn, &meta, Reason::BlacklistMatch, None);
        assert_eq!(entry.entry_type, AuditEntryType::Audit);
        assert_eq!(entry.action, Action::Deny);
    }

    // CONNECT URI 归一化（2026-10 显式代理形态）：authority-form 空
    // path → "/"（求值/审计/匹配语义统一）；非 CONNECT 原样。
    #[test]
    fn connect_uri_normalization() {
        // CONNECT + authority-form → 归一 "/"。
        let req = http::Request::builder()
            .method(Method::CONNECT)
            .uri("api.example.com:443")
            .body(())
            .unwrap();
        assert_eq!(req.uri().path(), "", "authority-form path 为空串");
        let normalized = normalize_connect_uri(req);
        assert_eq!(normalized.uri().path(), "/");

        // 非 CONNECT：origin-form 原样。
        let req = http::Request::builder().uri("/x").body(()).unwrap();
        assert_eq!(normalize_connect_uri(req).uri().path(), "/x");

        // CONNECT + 已有 path：原样（不重复归一）。
        let req = http::Request::builder()
            .method(Method::CONNECT)
            .uri("/")
            .body(())
            .unwrap();
        assert_eq!(normalize_connect_uri(req).uri().path(), "/");
    }

    // Host 解析：纯域名/带端口/IPv6 带端口/缺失/空值（域名 + 端口——
    // 2026-09-09 端口保留）。
    #[test]
    fn resolve_host_from_host_header() {
        let conn_tls = |sni: &str| ConnContext {
            policy_key: "c-test".to_string(),
            binary_path: None,
            sni: Some(sni.to_string()),
            plaintext: false,
            peer: "127.0.0.1:9000".parse().unwrap(),
            local: "127.0.0.1:19443".parse().unwrap(),
        };
        let conn_plain = || ConnContext {
            policy_key: "c-test".to_string(),
            binary_path: None,
            sni: None,
            plaintext: true,
            peer: "127.0.0.1:9000".parse().unwrap(),
            local: "127.0.0.1:19443".parse().unwrap(),
        };

        // TLS：SNI 域名（连接级权威）+ h1 Host 头显式端口（2026-09-12
        // ——TLS 端口从解密后请求层提取；Host 域名不参与）。
        let req = http::Request::builder()
            .header("host", "other.com:8080")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_tls("sni.com"), &req),
            Some(("sni.com".to_string(), Some(8080)))
        );

        // TLS：h2 authority 端口（URI absolute-form——hyper 将
        // :authority 归一化到 uri；Host 头缺省）。
        let req = http::Request::builder()
            .uri("https://sni.com:8443/v1/chat")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_tls("sni.com"), &req),
            Some(("sni.com".to_string(), Some(8443)))
        );

        // TLS：URI authority 与 Host 头并存时 URI 优先（h2 形态归一）。
        let req = http::Request::builder()
            .uri("https://sni.com:9000/x")
            .header("host", "other.com:7000")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_tls("sni.com"), &req),
            Some(("sni.com".to_string(), Some(9000)))
        );

        // TLS：默认端口省略（无 Host 端口、无 authority 端口）→ None
        //（调用方兜底 443——RFC 9110 §7.2 规范客户端覆盖完备）。
        let req = http::Request::builder()
            .uri("/v1/chat")
            .header("host", "sni.com")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_tls("sni.com"), &req),
            Some(("sni.com".to_string(), None))
        );

        // TLS：Host 头 IPv6 带端口形态。
        let req = http::Request::builder()
            .header("host", "[::1]:8443")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_tls("sni.com"), &req),
            Some(("sni.com".to_string(), Some(8443)))
        );

        // 明文：Host 带端口（域名 + 端口提取——端口维度输入）。
        let req = http::Request::builder()
            .header("host", "api.example.com:8080")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_plain(), &req),
            Some(("api.example.com".to_string(), Some(8080)))
        );

        // 明文：纯域名（无端口 → None）。
        let req = http::Request::builder()
            .header("host", "api.example.com")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_plain(), &req),
            Some(("api.example.com".to_string(), None))
        );

        // 明文：IPv6 [::1]:8080 形态（保留地址 + 端口）。
        let req = http::Request::builder()
            .header("host", "[::1]:8080")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_plain(), &req),
            Some(("[::1]".to_string(), Some(8080)))
        );

        // 明文：IPv6 裸地址（无端口）。
        let req = http::Request::builder()
            .header("host", "[::1]")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_plain(), &req),
            Some(("[::1]".to_string(), None))
        );

        // 明文：Host 缺失 → None（503 路径，决策 2）。
        let req = http::Request::builder().body(()).unwrap();
        assert_eq!(resolve_host(&conn_plain(), &req), None);

        // 明文：Host 空值 → None。
        let req = http::Request::builder()
            .header("host", "  ")
            .body(())
            .unwrap();
        assert_eq!(resolve_host(&conn_plain(), &req), None);
    }
}
