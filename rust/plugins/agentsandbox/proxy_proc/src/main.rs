//! proxy_proc：agentsandbox-proxy 的生产进程宿主。
//!
//! 环境变量面：
//! - 必填：`AGENTSANDBOX_PROXY_LISTEN_ADDR` / `AGENTSANDBOX_PROXY_LISTEN_PORT` /
//!   `AGENTSANDBOX_PROXY_SOCK`（UDS 绝对路径）/ `AGENTSANDBOX_CA_CERT_PATH` /
//!   `AGENTSANDBOX_CA_KEY_PATH`；
//! - 可选：`AGENTSANDBOX_INFERENCE_ROUTE`（JSON）/ `AGENTSANDBOX_API_KEY` /
//!   `AGENT_ROUTER_CONFIG_DIR`（绝对路径）；
//! - 系统级开关（2026-12，未设/空 → 库默认值——行为零差异）：
//!   - `AGENTSANDBOX_DECRYPT_ENABLED`（`true`|`false`，默认 `true`）：
//!     经 `set_system_config` 装配——`false` 为降级模式（不解密 + 仅 host
//!     维度求值 + http/https 仅处理 CONNECT，其余流量纯盲放过）；
//!   - `AGENTSANDBOX_ASK_TIMEOUT_MS`（u64，默认 `300_000`；0 = 不超时）；
//!   - `AGENTSANDBOX_ASK_ACTION`（`allow`|`deny`，默认 `allow`）：内置 ask
//!     决策 handler 的动作——`default_policy=ask` 决议放行/拒绝；
//!   - 三者非法值均启动 FATAL（与 AGENTSANDBOX_API_KEY 校验风格一致）；
//! - 透传（2026-10，库侧 `proxy_init` 读取）：`http_proxy` / `https_proxy`
//!   （支持大写，小写优先；`[http://]host:port`）——出站目标连接经上游
//!   CONNECT 隧道转发，未设直连；非法值启动失败（fail-closed）。
//!
//! 双向代理形态（2026-10）：
//! - **入站**：透明 eBPF 拦截（MITM 全解密过滤）+ 显式 CONNECT
//!   （客户端可将 `http_proxy`/`https_proxy` 指向本进程——CONNECT 经
//!   域名级求值后**隧道内 MITM**：内部请求走完整标准管道，与透明模式
//!   同等过滤能力；客户端须信任容器 CA）；
//! - **出站**：`http_proxy`/`https_proxy` 设置时经上游转发，未设直连。

use agentsandbox_proxy::response::{LogEvent, LogHandler, LogHandlerError};
use agentsandbox_proxy::PolicyKeyResolver;
use agentsandbox_proxy::{
    bind_listener, proxy_init, register_ask_handler, register_identity_resolver,
    register_log_handler, set_inference_routes, set_system_config,
};
use agentsandbox_proxy::{CaCert, InferenceRoute, ListenSpec, SystemConfig};
use agentsandbox_proxy_proc::{
    create_ebpf_resolver, set_global_ca, ConfigReceiver, ProcAskHandler,
};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

fn main() {
    match run() {
        Ok(()) => {}
        Err(e) => {
            eprintln!("[FATAL] proxy_proc startup failed: {}", e);
            std::process::exit(1);
        }
    }
}

fn run() -> anyhow::Result<()> {
    // tokio runtime（multi-thread，IO + time driver）：`bind_listener` 的
    // `TcpListener::from_std` 注册与 `tokio::spawn`（serve 任务）隐式
    // 要求当前线程处于 runtime 上下文——缺失时 from_std 直接 panic
    //（"must be called from the context of a Tokio 1.x runtime"，
    // 2026-09-12 修复的 startup panic）。enter guard 使下方 sync 启动链
    // 获得上下文；主线程随后阻塞于 UDS 配置监听，serve 任务在 runtime
    // worker 线程运转。
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| anyhow::anyhow!("tokio runtime init failed: {}", e))?;
    let _rt_guard = rt.enter();

    let config = ProxyProcConfig::from_env()?;
    load_ca(&config)?;
    register_ebpf_resolver()?;
    setup_log_handler();
    // 系统级开关 + ask 决议通道（2026-12）：先于 start_proxy——serve 起
    // 即生效（无窗口）。env 未设 → 库默认值（行为零差异）；装配经
    // `set_system_config` 落 registry（热读语义由库侧承接）。
    let system_config = parse_system_config()?;
    set_system_config(system_config);
    register_ask_handler(Arc::new(ProcAskHandler::from_env()?));
    // 启动顺序（AR-005，2026-09-18）：start_proxy（内含推理库初始化）
    // 先于 apply_startup_api_key——key 交付依赖已初始化的全局状态
    //（"先 init 再 set key"）。serve 已启动而 key 尚未落库的窗口内，
    // 推理流量按未配置模型语义处理（Bearer EMPTY——与 UDS 远程模式
    // 服务延迟就绪的既有语义一致）。
    // 容器策略不经启动装配——HC 经 UDS refresh_policy 下发
    //（未下发容器 fail-closed 503，生产语义；self-test 打桩已移除）。
    start_proxy(&config)?;
    apply_startup_api_key(&config);
    start_config_receiver(&config)
}

/// 启动期 API key 配置应用（2026-09-17）：AGENTSANDBOX_API_KEY 解析
/// 结果（parse 期已 FATAL 校验）经 facade `set_api_key` 下发——
/// 双模式自动生效（env UDS_PATH → msg_type=1 远程 / 未设 → 本地
/// 真实库加密存储）。
///
/// 时序：后于 `start_proxy`（推理库已初始化——本地分支可用）。
/// 交付失败（Delivery）→ WARN 继续（远程服务可能未就绪；HC 可经
/// `set_api_key` 管理消息后续补发）——管理面操作不做流量面 fail-closed。
fn apply_startup_api_key(config: &ProxyProcConfig) {
    if let Some(req) = &config.api_key {
        if let Err(e) = agentsandbox_proxy::set_api_key(req.clone()) {
            eprintln!(
                "[WARN] proxy_proc: startup set_api_key delivery failed: {:?}",
                e
            );
        }
    }
}

// ---- CA loading ----

fn load_ca(config: &ProxyProcConfig) -> anyhow::Result<()> {
    let cert_pem = read_cert_file(&config.ca_cert_path)?;
    let key_pem = read_key_file(&config.ca_key_path)?;
    set_global_ca(CaCert { cert_pem, key_pem });
    Ok(())
}

fn read_cert_file(path: &str) -> anyhow::Result<Vec<u8>> {
    let meta = std::fs::metadata(path)
        .map_err(|e| anyhow::anyhow!("CA cert file not accessible {}: {}", path, e))?;
    if !meta.is_file() {
        anyhow::bail!("CA cert must be a regular file: {}", path);
    }
    if meta.len() == 0 {
        anyhow::bail!("CA cert file is empty: {}", path);
    }
    std::fs::read(path).map_err(|e| anyhow::anyhow!("failed to read CA cert {}: {}", path, e))
}

fn read_key_file(path: &str) -> anyhow::Result<Vec<u8>> {
    let meta = std::fs::metadata(path)
        .map_err(|e| anyhow::anyhow!("CA key file not accessible {}: {}", path, e))?;
    if !meta.is_file() {
        anyhow::bail!("CA key must be a regular file: {}", path);
    }
    if meta.len() == 0 {
        anyhow::bail!("CA key file is empty: {}", path);
    }
    let mode = meta.permissions().mode();
    if mode & (libc::S_IRGRP | libc::S_IROTH) != 0 {
        anyhow::bail!(
            "CA key file is group/world readable (mode {:o}); require 0o600 or stricter",
            mode & 0o777
        );
    }
    std::fs::read(path).map_err(|e| anyhow::anyhow!("failed to read CA key {}: {}", path, e))
}

// ---- eBPF resolver registration ----

fn register_ebpf_resolver() -> anyhow::Result<()> {
    // proxy_proc 不再自行加载 sockops 程序——那会创建一个独立（且为空）的
    // cgroup_lookup_map 内核实例，与 controller 加载的实例互相不可见，导致
    // resolver 永远查不到 flow→cgroup_id。改为打开 controller 已 pin 到 bpffs
    // 的同一 map 实例（跨进程共享）。此处启动时先尝试打开一次（提前把 WARN
    // 暴露出来）；若 controller 尚未 pin（后启动），lookup_cgroup_by_flow 会
    // 在每次查表 miss 时懒重试打开，一旦 controller pin 完成即自愈，无需重启。
    let loader = Arc::new(agentsandbox_security::EbpfLoader::new());
    if let Err(e) = loader.open_pinned_lookup_map(agentsandbox_security::CGROUP_LOOKUP_MAP_PIN_PATH)
    {
        eprintln!(
            "[WARN] eBPF cgroup lookup map not ready yet (will retry on demand): {}",
            e
        );
    }
    let resolver: PolicyKeyResolver = create_ebpf_resolver(loader);
    register_identity_resolver(resolver, None);
    Ok(())
}

// ---- Log sink registration ----

fn setup_log_handler() {
    let sink: LogHandler = Arc::new(|event: &LogEvent| -> Result<(), LogHandlerError> {
        eprintln!("[AUDIT] {}", event.message);
        Ok(())
    });
    register_log_handler(sink);
}

// ---- Proxy serve startup ----

fn start_proxy(config: &ProxyProcConfig) -> anyhow::Result<()> {
    // 启动契约（对齐参考实现）：配置先行注入（set_*），绑定先行存储
    // （bind_listener——pre-init 仅绑定不拉 serve），最后 proxy_init()
    // 无参拉起 serve（推理库初始化 + 上游 env + serve 启动一体）。
    match config.listen_ip {
        std::net::IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                anyhow::bail!("listen address must not be 0.0.0.0 (bind to loopback)");
            }
            if v4.is_broadcast() {
                anyhow::bail!("listen address must not be broadcast");
            }
        }
        std::net::IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                anyhow::bail!("listen address must not be :: (bind to loopback)");
            }
        }
    }
    // 推理路由配置注入（AR-005）：路由列表 + 推理库配置目录（env
    // AGENT_ROUTER_CONFIG_DIR → 指定目录；未设 → None 即内嵌默认配置）
    // 经公开 setter 先行注入——proxy_init 期消费。
    set_inference_routes(
        config.inference_route.iter().cloned().collect(),
        config.agent_router_config_dir.clone(),
    );
    // 绑定先行（pre-init 仅存储监听集——Fixed 单地址，env LISTEN_ADDR/PORT）。
    let spec = ListenSpec::Fixed(vec![std::net::SocketAddr::new(
        config.listen_ip,
        config.listen_port,
    )]);
    let bound = bind_listener(spec).map_err(|e| anyhow::anyhow!("bind_listener failed: {e}"))?;
    // 拉起服务（一次性）：推理库初始化 + 上游代理 env 解析 + serve 启动。
    proxy_init().map_err(|e| anyhow::anyhow!("proxy_init failed: {:?}", e))?;
    let bound_list = bound
        .iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join(",");
    eprintln!(
        "[INFO] proxy_proc started, listening on {}, config socket: {}",
        bound_list, config.proxy_sock
    );
    Ok(())
}

// ---- Config receiver (blocks) ----

fn start_config_receiver(config: &ProxyProcConfig) -> anyhow::Result<()> {
    if !config.proxy_sock.starts_with('/') {
        anyhow::bail!(
            "AGENTSANDBOX_PROXY_SOCK must be an absolute path: {}",
            config.proxy_sock
        );
    }
    let parent = std::path::Path::new(&config.proxy_sock)
        .parent()
        .ok_or_else(|| anyhow::anyhow!("AGENTSANDBOX_PROXY_SOCK has no parent directory"))?;
    if !parent.exists() {
        anyhow::bail!(
            "AGENTSANDBOX_PROXY_SOCK parent directory does not exist: {}",
            parent.display()
        );
    }
    let receiver = ConfigReceiver::new(&config.proxy_sock);
    receiver.listen().map_err(|e| {
        anyhow::anyhow!(
            "config receiver listen on {} failed: {}",
            config.proxy_sock,
            e
        )
    })
}

// ---- Config struct ----

struct ProxyProcConfig {
    proxy_sock: String,
    ca_cert_path: String,
    ca_key_path: String,
    listen_ip: std::net::IpAddr,
    listen_port: u16,
    inference_route: Option<InferenceRoute>,
    /// 启动期 API key 配置（AGENTSANDBOX_API_KEY——2026-09-17）。
    api_key: Option<agentsandbox_proxy::ApiKeyRequest>,
    /// 推理路由真实库配置目录（AGENT_ROUTER_CONFIG_DIR——可选）：
    /// 经 `set_inference_routes` 注入，由 `proxy_init` 统一
    /// 初始化（未设 → 内嵌默认配置）。
    agent_router_config_dir: Option<String>,
}

impl ProxyProcConfig {
    fn from_env() -> anyhow::Result<Self> {
        let listen_addr = require_env("AGENTSANDBOX_PROXY_LISTEN_ADDR")?;
        let listen_port: u16 = std::env::var("AGENTSANDBOX_PROXY_LISTEN_PORT")
            .map_err(|_| anyhow::anyhow!("AGENTSANDBOX_PROXY_LISTEN_PORT is required"))?
            .parse()
            .map_err(|_| anyhow::anyhow!("AGENTSANDBOX_PROXY_LISTEN_PORT must be a valid u16"))?;
        let listen_ip: std::net::IpAddr = listen_addr
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid listen address: {}", listen_addr))?;

        let proxy_sock = require_env("AGENTSANDBOX_PROXY_SOCK")?;
        if proxy_sock.starts_with("tcp://") || proxy_sock.starts_with("http") {
            anyhow::bail!("AGENTSANDBOX_PROXY_SOCK must be a Unix socket path, not a network URL");
        }

        let ca_cert_path = require_env("AGENTSANDBOX_CA_CERT_PATH")?;
        if !ca_cert_path.starts_with('/') {
            anyhow::bail!(
                "AGENTSANDBOX_CA_CERT_PATH must be an absolute path: {}",
                ca_cert_path
            );
        }

        let ca_key_path = require_env("AGENTSANDBOX_CA_KEY_PATH")?;
        if !ca_key_path.starts_with('/') {
            anyhow::bail!(
                "AGENTSANDBOX_CA_KEY_PATH must be an absolute path: {}",
                ca_key_path
            );
        }

        let inference_route = parse_inference_route()?;
        let api_key = parse_api_key()?;
        let agent_router_config_dir = parse_agent_router_config_dir()?;

        Ok(Self {
            proxy_sock,
            ca_cert_path,
            ca_key_path,
            listen_ip,
            listen_port,
            inference_route,
            api_key,
            agent_router_config_dir,
        })
    }
}

/// Parses the system-level config from env vars (2026-12，启动期一次性装配).
///
/// - `AGENTSANDBOX_DECRYPT_ENABLED`（默认 true——未设/空 = 库默认行为）；
/// - `AGENTSANDBOX_ASK_TIMEOUT_MS`（默认 300_000；0 = 不超时）。
///
/// 未设/空 → 默认值；非法值 → Err（FATAL——与 api_key 校验风格一致）。
/// 日志仅输出解析结果（布尔/数值——无敏感内容）。
fn parse_system_config() -> anyhow::Result<SystemConfig> {
    let decrypt = std::env::var("AGENTSANDBOX_DECRYPT_ENABLED").unwrap_or_default();
    let decrypt = if decrypt.trim().is_empty() {
        None
    } else {
        Some(decrypt.trim())
    };
    let ask_timeout = std::env::var("AGENTSANDBOX_ASK_TIMEOUT_MS").unwrap_or_default();
    let ask_timeout = if ask_timeout.trim().is_empty() {
        None
    } else {
        Some(ask_timeout.trim())
    };
    let sc = SystemConfig {
        feature_config: parse_decrypt_enabled(decrypt)?,
        ask_timeout_ms: parse_ask_timeout_ms(ask_timeout)?,
    };
    eprintln!(
        "[INFO] proxy_proc: system config loaded: decrypt_enabled={} ask_timeout_ms={}",
        sc.feature_config.decrypt_enabled, sc.ask_timeout_ms
    );
    Ok(sc)
}

/// decrypt 开关解析（纯函数——便于单测）：None → 默认 true。
fn parse_decrypt_enabled(raw: Option<&str>) -> anyhow::Result<agentsandbox_proxy::FeatureConfig> {
    let decrypt_enabled = match raw {
        None | Some("true") => true,
        Some("false") => false,
        Some(other) => anyhow::bail!(
            "AGENTSANDBOX_DECRYPT_ENABLED must be \"true\" or \"false\", got: {}",
            other
        ),
    };
    Ok(agentsandbox_proxy::FeatureConfig { decrypt_enabled })
}

/// ask 超时解析（纯函数——便于单测）：None → 默认 300_000。
fn parse_ask_timeout_ms(raw: Option<&str>) -> anyhow::Result<u64> {
    match raw {
        None => Ok(300_000),
        Some(s) => s.parse::<u64>().map_err(|_| {
            anyhow::anyhow!(
                "AGENTSANDBOX_ASK_TIMEOUT_MS must be a valid u64, got: {}",
                s
            )
        }),
    }
}

/// Parses the agent router config directory from AGENT_ROUTER_CONFIG_DIR
/// env var (optional).
///
/// Set (absolute path) → set_inference_routes (custom config dir
/// init at proxy_init); unset/empty → None (embedded default configs).
/// Non-absolute value → Err (FATAL — consistent with CA path rules).
/// Log carries no path content (security).
fn parse_agent_router_config_dir() -> anyhow::Result<Option<String>> {
    match std::env::var("AGENT_ROUTER_CONFIG_DIR") {
        Ok(raw) => {
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if !trimmed.starts_with('/') {
                anyhow::bail!("AGENT_ROUTER_CONFIG_DIR must be an absolute path");
            }
            eprintln!("[INFO] agent router config dir configured");
            Ok(Some(trimmed))
        }
        Err(_) => Ok(None),
    }
}

/// Parses the API key config from AGENTSANDBOX_API_KEY env var (optional,
/// 2026-09-17).
///
/// Format: simplified `model_id:api_key` pairs, comma-separated
/// (first-colon split — api_key may contain colons):
/// `GLM_53:sk-112` / `GLM_53:sk-112,M2:sk2`.
/// Empty/unset → no api key config (Ok(None)).
/// Malformed pairs (missing colon / empty fields) → Err (FATAL —
/// consistent with inference_route).
/// Log carries item count only (no key content — security).
fn parse_api_key() -> anyhow::Result<Option<agentsandbox_proxy::ApiKeyRequest>> {
    use agentsandbox_proxy::{ApiKeyAction, ApiKeyItem, ApiKeyRequest};

    let raw = match std::env::var("AGENTSANDBOX_API_KEY") {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut items = Vec::new();
    for pair in trimmed.split(',') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue; // Trailing/duplicate commas — tolerant skip.
        }
        let (model_id, api_key) = pair.split_once(':').ok_or_else(|| {
            anyhow::anyhow!(
                "AGENTSANDBOX_API_KEY: pair missing ':' separator: use model_id:api_key"
            )
        })?;
        let (model_id, api_key) = (model_id.trim(), api_key.trim());
        if model_id.is_empty() || api_key.is_empty() {
            anyhow::bail!("AGENTSANDBOX_API_KEY: model_id and api_key must be non-empty");
        }
        items.push(ApiKeyItem {
            model_id: model_id.to_string(),
            api_key: api_key.to_string(),
        });
    }
    if items.is_empty() {
        return Ok(None);
    }
    eprintln!("[INFO] loaded api key config: items={}", items.len());
    Ok(Some(ApiKeyRequest {
        action: ApiKeyAction::Set,
        items,
    }))
}

/// Parses a single inference route from AGENTSANDBOX_INFERENCE_ROUTE env var (optional).
///
/// Format: JSON object `{"host":"...","url":"..."}`.
/// Example: {"host":"api.openai.com","url":"/v1/chat/completions"}
/// Empty or unset → no inference route.
fn parse_inference_route() -> anyhow::Result<Option<InferenceRoute>> {
    match std::env::var("AGENTSANDBOX_INFERENCE_ROUTE") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let route: InferenceRoute = serde_json::from_str(trimmed)
                .map_err(|e| anyhow::anyhow!("AGENTSANDBOX_INFERENCE_ROUTE parse error: {}", e))?;
            if route.host.is_empty() || route.url.is_empty() {
                anyhow::bail!("AGENTSANDBOX_INFERENCE_ROUTE: host and url must be non-empty");
            }
            eprintln!(
                "[INFO] loaded inference route: {} {}",
                route.host, route.url
            );
            Ok(Some(route))
        }
        Err(_) => Ok(None),
    }
}

// ---- Helpers ----

fn require_env(key: &str) -> anyhow::Result<String> {
    let val = std::env::var(key)
        .map_err(|_| anyhow::anyhow!("environment variable {} is required", key))?;
    let trimmed = val.trim().to_string();
    if trimmed.is_empty() {
        anyhow::bail!("environment variable {} must not be empty", key);
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    // 系统级开关解析三态（纯函数——未设 → 默认 / 合法值 / 非法 FATAL）：
    // 未设 = 库默认行为（decrypt=true, 300ms 超时）——行为零差异锚点。
    #[test]
    fn system_config_env_parsing() {
        // decrypt：未设 → true（默认）。
        assert!(parse_decrypt_enabled(None).unwrap().decrypt_enabled);
        assert!(parse_decrypt_enabled(Some("true")).unwrap().decrypt_enabled);
        assert!(
            !parse_decrypt_enabled(Some("false"))
                .unwrap()
                .decrypt_enabled
        );
        assert!(parse_decrypt_enabled(Some("yes")).is_err());
        assert!(parse_decrypt_enabled(Some("")).is_err());

        // ask 超时：未设 → 300_000；0 = 不超时合法；非法 u64 / 负数拒绝。
        assert_eq!(parse_ask_timeout_ms(None).unwrap(), 300_000);
        assert_eq!(parse_ask_timeout_ms(Some("1500")).unwrap(), 1_500);
        assert_eq!(parse_ask_timeout_ms(Some("0")).unwrap(), 0);
        assert!(parse_ask_timeout_ms(Some("abc")).is_err());
        assert!(parse_ask_timeout_ms(Some("-1")).is_err());
    }
}
