//! proxy_proc 进程编排：真透明代理二进制的 spawn / 就绪 / 审计
//! 证据捕获 / 生命周期清理。
//!
//! 契约（proxy_proc/src/main.rs 现状）：
//! - 五个必填 env：LISTEN_ADDR / LISTEN_PORT / PROXY_SOCK /
//!   CA_CERT_PATH / CA_KEY_PATH；CA 私钥必须 0600（certlab 已满足），
//!   任何校验失败 → `[FATAL]` + exit(1)（ExitedEarly 证据面）。
//! - 数据面监听 = redirect 目标端口（controller set_proxy 硬编码 8443）。
//! - **不加载 eBPF**：打开 controller pin 到 bpffs 的 cgroup_lookup_map
//!   （懒重试），与 controller 无 attach 冲突；controller 先起或后起均可。
//! - 全部日志（含审计事件）经 LogSink 落 stderr，行前缀 `[AUDIT]`——
//!   上游错误归类（上游 TLS 错误/拒连/超时 → 502 + connection_refused
//!   等三类 reason 字符串）是场景断言面。
//! - 无信号处理器：SIGTERM 即死；UDS 文件由本编排清理。

use crate::harness::orchestrator::{pump_lines, SpawnError};
use std::io::Write as _;
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// proxy_proc 启动参数（五个必填 env 的显式装配）。
#[derive(Debug, Clone)]
pub struct ProxyEnv {
    pub listen_addr: String,
    pub listen_port: u16,
    pub sock_path: PathBuf,
    pub ca_cert: PathBuf,
    pub ca_key: PathBuf,
    /// 系统级开关注入（2026-12）：Some(false) → AGENTSANDBOX_DECRYPT_ENABLED=false
    /// （降级模式）；None → 不设 env（库默认 true——行为零差异）。
    pub decrypt_enabled: Option<bool>,
    /// ask 决策注入（2026-12）：Some("deny") → AGENTSANDBOX_ASK_ACTION=deny
    /// （内置 handler 拒绝——负例测试）；None → 不设 env（默认 allow 放行）。
    pub ask_action: Option<String>,
}

impl ProxyEnv {
    /// 标准形态：数据面 127.0.0.1:8443（redirect 目标），UDS 与 CA
    /// 文件路径由调用方（场景 rig）给定。
    pub fn p4(sock_path: &Path, ca_cert: &Path, ca_key: &Path) -> Self {
        Self {
            listen_addr: "127.0.0.1".to_string(),
            listen_port: 8443,
            sock_path: sock_path.to_path_buf(),
            ca_cert: ca_cert.to_path_buf(),
            ca_key: ca_key.to_path_buf(),
            decrypt_enabled: None,
            ask_action: None,
        }
    }

    /// 降级模式变体（2026-12）：decrypt_enabled=false 注入。
    pub fn p4_decrypt_off(sock_path: &Path, ca_cert: &Path, ca_key: &Path) -> Self {
        Self {
            decrypt_enabled: Some(false),
            ..Self::p4(sock_path, ca_cert, ca_key)
        }
    }

    /// ask 拒绝决策变体（2026-12）：AGENTSANDBOX_ASK_ACTION=deny 注入
    ///（负例——内置 handler 拒绝）。
    pub fn p4_ask_deny(sock_path: &Path, ca_cert: &Path, ca_key: &Path) -> Self {
        Self {
            ask_action: Some("deny".to_string()),
            ..Self::p4(sock_path, ca_cert, ca_key)
        }
    }
}

/// 真 proxy_proc 进程句柄。Drop 即停机（SIGTERM → 兜底 SIGKILL）。
pub struct ProxyProc {
    child: Child,
    stderr: Arc<Mutex<Vec<String>>>,
    pub env: ProxyEnv,
}

impl ProxyProc {
    /// spawn + 等就绪（数据面端口可连接）。
    pub fn spawn(env: ProxyEnv) -> Result<Self, SpawnError> {
        let bin = ensure_proxy_proc_bin()?;
        let mut cmd = Command::new(&bin);
        // 隔离继承环境：清掉全部 AGENTSANDBOX_* 再显式注入本场景的五个。
        let inherited: Vec<String> = std::env::vars()
            .filter(|(k, _)| k.starts_with("AGENTSANDBOX_"))
            .map(|(k, _)| k)
            .collect();
        for k in inherited {
            cmd.env_remove(&k);
        }
        cmd.env("AGENTSANDBOX_PROXY_LISTEN_ADDR", &env.listen_addr)
            .env(
                "AGENTSANDBOX_PROXY_LISTEN_PORT",
                env.listen_port.to_string(),
            )
            .env("AGENTSANDBOX_PROXY_SOCK", &env.sock_path)
            .env("AGENTSANDBOX_CA_CERT_PATH", &env.ca_cert)
            .env("AGENTSANDBOX_CA_KEY_PATH", &env.ca_key);
        // 系统级开关注入（2026-12）：None → 不设 env（库默认）。
        if let Some(v) = env.decrypt_enabled {
            cmd.env("AGENTSANDBOX_DECRYPT_ENABLED", v.to_string());
        }
        // ask 决策注入：None → 不设 env（handler 默认 allow 放行）。
        if let Some(v) = &env.ask_action {
            cmd.env("AGENTSANDBOX_ASK_ACTION", v);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(SpawnError::Io)?;
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let stderr_sink = Arc::clone(&stderr);
        pump_lines(child.stderr.take(), &stderr_sink);
        // stdout 不参与断言，但必须排空避免管道写满阻塞子进程。
        let stdout_sink = Arc::new(Mutex::new(Vec::new()));
        pump_lines(child.stdout.take(), &stdout_sink);

        let mut me = Self { child, stderr, env };
        me.wait_ready(Duration::from_secs(20))?;
        Ok(me)
    }

    /// 就绪 = 数据面端口可连接；期间退出 → ExitedEarly（`[FATAL]` 证据）。
    fn wait_ready(&mut self, timeout: Duration) -> Result<(), SpawnError> {
        let deadline = Instant::now() + timeout;
        let addr = format!("{}:{}", self.env.listen_addr, self.env.listen_port);
        loop {
            if let Ok(Some(exit)) = self.child.try_wait() {
                std::thread::sleep(Duration::from_millis(150));
                return Err(SpawnError::ExitedEarly {
                    code: exit.code(),
                    stderr_tail: self.stderr_tail(),
                });
            }
            if Instant::now() >= deadline {
                return Err(SpawnError::Timeout {
                    stderr_tail: self.stderr_tail(),
                });
            }
            if TcpStream::connect(&addr).is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn stderr_lines(&self) -> Vec<String> {
        self.stderr.lock().map(|s| s.clone()).unwrap_or_default()
    }

    /// 审计证据：reason 命中（serde 小写或 Debug 大写驼峰任一形态）。
    /// 上游错误归类 reason（target_tls_error / connection_refused /
    /// connection_timeout）是 HTTPS 混沌场景的核心断言面。
    pub fn stderr_has_reason(&self, spellings: &[&str]) -> Result<(), String> {
        let lines = self.stderr_lines();
        let hit = spellings
            .iter()
            .any(|s| lines.iter().any(|l| l.contains(s)));
        if hit {
            Ok(())
        } else {
            Err(format!(
                "[proxy_proc] 审计 reason 缺失：期望含 {:?} 之一，实际 stderr 尾部：\n{}",
                spellings,
                self.stderr_tail()
            ))
        }
    }

    fn stderr_tail(&self) -> String {
        let lines = self.stderr_lines();
        let start = lines.len().saturating_sub(25);
        lines[start..].join("\n")
    }

    pub fn sock_path(&self) -> &Path {
        &self.env.sock_path
    }

    /// 停机：SIGTERM（无处理器即死）→ 3s 兜底 SIGKILL；清理 UDS 文件。
    pub fn stop(&mut self) {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = std::fs::remove_file(&self.env.sock_path);
            return;
        }
        let pid = self.child.id() as libc::pid_t;
        unsafe { libc::kill(pid, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                break;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = std::fs::remove_file(&self.env.sock_path);
        let _ = std::io::stdout().flush();
    }

    /// 发送任意信号并等待退出（超时兜底 SIGKILL），返回退出状态。
    ///
    /// proxy 中途被杀（存量连接死亡形态）场景专用：proxy_proc 无信号
    /// 处理器，SIGTERM/SIGKILL 同为裸死（无优雅路径之分），场景取
    /// SIGKILL 为意外死亡规范型。
    /// 断言面：`code() == None` + `signal() == Some(9)`（确死而非退出码）。
    /// 与 `stop` 的区别：信号可指定且**暴露退出状态**。stderr 捕获管道
    /// 与进程死亡解耦（pump_lines 线程持有另一端），死后仍可读审计尾行。
    pub fn signal_and_wait(
        &mut self,
        sig: i32,
        timeout: Duration,
    ) -> std::io::Result<std::process::ExitStatus> {
        if let Ok(Some(status)) = self.child.try_wait() {
            return Ok(status);
        }
        let pid = self.child.id() as libc::pid_t;
        unsafe { libc::kill(pid, sig) };
        let deadline = Instant::now() + timeout;
        loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                return self.child.wait();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for ProxyProc {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 二进制路径：[[bin]] name = "agentsandbox-proxy"（与包名不同，注意）。
/// AGENTSANDBOX_TEST_PROXY_PROC_BIN 可强制指定；缺失现场构建。
fn ensure_proxy_proc_bin() -> Result<PathBuf, SpawnError> {
    if let Ok(p) = std::env::var("AGENTSANDBOX_TEST_PROXY_PROC_BIN") {
        let bin = PathBuf::from(p);
        return if bin.exists() {
            Ok(bin)
        } else {
            Err(SpawnError::Build(format!(
                "AGENTSANDBOX_TEST_PROXY_PROC_BIN 指定的二进制不存在：{}",
                bin.display()
            )))
        };
    }
    let ws = crate::harness::orchestrator::workspace_root_pub();
    let bin = ws.join("target/x86_64-unknown-linux-gnu/debug/agentsandbox-proxy");
    if bin.exists() {
        return Ok(bin);
    }
    let out = Command::new("cargo")
        .args([
            "build",
            "-p",
            "agentsandbox-proxy-proc",
            "--target",
            "x86_64-unknown-linux-gnu",
        ])
        .current_dir(&ws)
        .output()
        .map_err(SpawnError::Io)?;
    if !out.status.success() {
        return Err(SpawnError::Build(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    Ok(bin)
}

/// 供场景探测 proxy UDS 是否已有人监听（真实例占用检测）。
pub fn uds_listening(sock_path: &Path) -> bool {
    UnixStream::connect(sock_path).is_ok()
}
