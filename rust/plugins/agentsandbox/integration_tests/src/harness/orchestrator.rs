//! 进程编排：spawn 真 controller（可切 stub 二进制）、harness 内
//! 假 proxy 管理面对端、stderr/证据捕获、生命周期清理。
//!
//! 契约（controller/src/main.rs 现状）：
//! - 五个必填 env：AGENTSANDBOX_CONFIG_DIR / SOCK_PATH / PROXY_SOCK /
//!   LOG_DIR / LOG_LEVEL；任一缺失或非法 → 进程 exit(1) + stderr 报错
//!   （启动失败矩阵的证据面）。
//! - 就绪信号：sock 文件可连接（SockListener 在 eBPF 加载成功后才 bind）。
//! - 优雅停机：SIGTERM → 卸载 eBPF → exit 0；Drop 兜底 SIGKILL。
//! - stub 模式：CLANG 指向不存在路径 + 独立 target-dir 构建（CLANG env
//!   变化不会触发 build.rs 重跑，必须换 target-dir 才会重新生成字节码）
//!   → 空字节码 → 用户态镜像注册必成功。
//!
//! UDS 纪律：服务器一律先同步 bind 再起 accept 线程（防客户端在
//! bind 完成前 connect 抢跑）。

use crate::harness::registration::Registrar;
use serde_json::Value;
use std::io::{BufRead as _, ErrorKind, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// controller 运行模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControllerMode {
    /// 真 eBPF（需 root+BTF+bpffs，env_probe 门控）。
    Real,
    /// stub 字节码（管理面协议 / 无 root 环境）。
    Stub,
}

/// 五个 env 的显式装配；None = 不设置（启动失败矩阵用）。
#[derive(Debug, Clone, Default)]
pub struct ControllerEnv {
    pub config_dir: Option<PathBuf>,
    pub sock_path: Option<PathBuf>,
    pub proxy_sock: Option<PathBuf>,
    pub log_dir: Option<PathBuf>,
    pub log_level: Option<String>,
}

impl ControllerEnv {
    /// 默认全量装配：base/{config,logs,controller.sock,proxy.sock}，INFO 级。
    pub fn full(base: &Path) -> Self {
        Self {
            config_dir: Some(base.join("config")),
            sock_path: Some(base.join("controller.sock")),
            proxy_sock: Some(base.join("proxy.sock")),
            log_dir: Some(base.join("logs")),
            log_level: Some("INFO".to_string()),
        }
    }

    /// 去掉一个 env（传 env 变量名，如 "AGENTSANDBOX_LOG_LEVEL"）。
    pub fn omit(mut self, key: &str) -> Self {
        match key {
            "AGENTSANDBOX_CONFIG_DIR" => self.config_dir = None,
            "AGENTSANDBOX_SOCK_PATH" => self.sock_path = None,
            "AGENTSANDBOX_PROXY_SOCK" => self.proxy_sock = None,
            "AGENTSANDBOX_LOG_DIR" => self.log_dir = None,
            "AGENTSANDBOX_LOG_LEVEL" => self.log_level = None,
            _ => panic!("未知 env 名：{key}"),
        }
        self
    }
}

/// spawn 失败的形态（启动失败矩阵的断言面）。
#[derive(Debug)]
pub enum SpawnError {
    /// 进程启动后退出：退出码 + stderr 尾部。
    ExitedEarly {
        code: Option<i32>,
        stderr_tail: String,
    },
    /// 就绪超时（sock 一直不可连接）：stderr 尾部。
    Timeout {
        stderr_tail: String,
    },
    /// controller 二进制缺失或现场构建失败。
    Build(String),
    Io(std::io::Error),
}

impl std::fmt::Display for SpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpawnError::ExitedEarly { code, stderr_tail } => {
                write!(f, "controller 提前退出（code={code:?}）：\n{stderr_tail}")
            }
            SpawnError::Timeout { stderr_tail } => {
                write!(f, "controller 就绪超时：\n{stderr_tail}")
            }
            SpawnError::Build(msg) => write!(f, "controller 二进制不可用：{msg}"),
            SpawnError::Io(e) => write!(f, "spawn io 失败：{e}"),
        }
    }
}

impl std::error::Error for SpawnError {}

/// 真 controller 进程句柄。Drop 即优雅停机（清理纪律）。
pub struct ControllerProc {
    child: Child,
    stderr: Arc<Mutex<Vec<String>>>,
    stdout: Arc<Mutex<Vec<String>>>,
    pub sock_path: PathBuf,
    pub proxy_sock: PathBuf,
    pub config_dir: PathBuf,
    pub log_dir: PathBuf,
}

/// 子进程输出 → 行捕获线程（**行式实时入 sink**——stderr 断言必须在
/// controller 运行期可读，read_to_end 缓冲到进程退出才可见是坑；读到
/// EOF 即退，随子进程结束收敛）。
pub(crate) fn pump_lines<R: Read + Send + 'static>(
    stream: Option<R>,
    sink: &Arc<Mutex<Vec<String>>>,
) {
    if let Some(stream) = stream {
        let sink = Arc::clone(sink);
        std::thread::spawn(move || {
            let reader = std::io::BufReader::new(stream);
            for line in reader.lines() {
                match line {
                    Ok(l) => {
                        if let Ok(mut s) = sink.lock() {
                            s.push(l);
                        }
                    }
                    Err(_) => break,
                }
            }
        });
    }
}

impl ControllerProc {
    /// spawn + 等就绪（sock 可连接）。路径全部由 `env` 决定
    /// （`ControllerEnv::full` 从 base 目录族生成；场景用 tempdir）。
    pub fn spawn(env: ControllerEnv, mode: ControllerMode) -> Result<Self, SpawnError> {
        if let Some(dir) = &env.config_dir {
            std::fs::create_dir_all(dir).map_err(SpawnError::Io)?;
        }
        if let Some(dir) = &env.log_dir {
            std::fs::create_dir_all(dir).map_err(SpawnError::Io)?;
        }
        if let Some(sock) = &env.sock_path {
            let _ = std::fs::remove_file(sock);
        }

        let bin = ensure_controller_bin(mode)?;
        let mut cmd = Command::new(&bin);
        // 隔离继承环境：清掉全部 AGENTSANDBOX_* 再显式注入本场景的五个。
        let inherited: Vec<String> = std::env::vars()
            .filter(|(k, _)| k.starts_with("AGENTSANDBOX_"))
            .map(|(k, _)| k)
            .collect();
        for k in inherited {
            cmd.env_remove(&k);
        }
        if let Some(v) = &env.config_dir {
            cmd.env("AGENTSANDBOX_CONFIG_DIR", v);
        }
        if let Some(v) = &env.sock_path {
            cmd.env("AGENTSANDBOX_SOCK_PATH", v);
        }
        if let Some(v) = &env.proxy_sock {
            cmd.env("AGENTSANDBOX_PROXY_SOCK", v);
        }
        if let Some(v) = &env.log_dir {
            cmd.env("AGENTSANDBOX_LOG_DIR", v);
        }
        if let Some(v) = &env.log_level {
            cmd.env("AGENTSANDBOX_LOG_LEVEL", v);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(SpawnError::Io)?;
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let stdout = Arc::new(Mutex::new(Vec::new()));
        pump_lines(child.stderr.take(), &stderr);
        pump_lines(child.stdout.take(), &stdout);

        let mut me = Self {
            child,
            stderr,
            stdout,
            sock_path: env.sock_path.unwrap_or_default(),
            proxy_sock: env.proxy_sock.unwrap_or_default(),
            config_dir: env.config_dir.unwrap_or_default(),
            log_dir: env.log_dir.unwrap_or_default(),
        };
        me.wait_ready(Duration::from_secs(20))?;
        Ok(me)
    }

    /// 就绪 = sock 可连接；期间进程退出 → ExitedEarly；超时 → Timeout。
    fn wait_ready(&mut self, timeout: Duration) -> Result<(), SpawnError> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Ok(Some(exit)) = self.child.try_wait() {
                // stderr 管道竞态兜底：pump 线程收尾后再快照——ExitedEarly
                // 携带的 stderr_tail 是唯一证据面（spawn 返回 Err 后句柄
                // 已 drop，事后无法再取）。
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
            if !self.sock_path.as_os_str().is_empty()
                && self.sock_path.exists()
                && UnixStream::connect(&self.sock_path).is_ok()
            {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn stderr_lines(&self) -> Vec<String> {
        self.stderr.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn stdout_lines(&self) -> Vec<String> {
        self.stdout.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn stderr_contains(&self, pat: &str) -> bool {
        self.stderr_lines().iter().any(|l| l.contains(pat))
    }

    fn stderr_tail(&self) -> String {
        let lines = self.stderr_lines();
        let start = lines.len().saturating_sub(20);
        lines[start..].join("\n")
    }

    /// 该 controller 的注册客户端。
    pub fn registrar(&self) -> Registrar {
        Registrar::new(&self.sock_path)
    }

    /// 优雅停机：SIGTERM（controller 卸载 eBPF 后退出）→ 5s 兜底 SIGKILL。
    pub fn stop(&mut self) {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        let pid = self.child.id() as libc::pid_t;
        unsafe { libc::kill(pid, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(5);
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
        let _ = std::fs::remove_file(&self.sock_path);
    }

    /// 发送任意信号并等待退出（超时兜底 SIGKILL），返回退出状态。
    ///
    /// 进程死亡语义场景（controller/proxy 被杀后 eBPF 与连接的存活性）专用：
    /// SIGTERM 路径断言 `code() == Some(0)`（优雅停机）；SIGKILL 路径
    /// 断言进程确死（code() 为 None，signal 终止）。与 `stop` 的区别：
    /// 信号可指定且**暴露退出状态**——场景要据此断言死亡形态。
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
                let _ = std::fs::remove_file(&self.sock_path);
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

impl Drop for ControllerProc {
    fn drop(&mut self) {
        self.stop();
    }
}

fn workspace_root() -> PathBuf {
    // integration_tests crate 位于 <agentsandbox>/integration_tests → parent 即 workspace 根。
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests crate 必须在 workspace 根下一级")
        .to_path_buf()
}

/// workspace 根路径（harness 其他模块复用——proxyd 的产物定位）。
pub(crate) fn workspace_root_pub() -> PathBuf {
    workspace_root()
}

fn controller_bin_path(mode: ControllerMode) -> PathBuf {
    let rel = match mode {
        ControllerMode::Real => "target/x86_64-unknown-linux-gnu/debug/agentsandbox-controller",
        ControllerMode::Stub => {
            "target-stub/x86_64-unknown-linux-gnu/debug/agentsandbox-controller"
        }
    };
    workspace_root().join(rel)
}

/// 二进制缺失时现场构建（stub：CLANG 指向不存在路径 + 独立 target-dir →
/// 空字节码，机制见文件头契约）。AGENTSANDBOX_TEST_CONTROLLER_BIN 可强制
/// 指定（CI 用）。
fn ensure_controller_bin(mode: ControllerMode) -> Result<PathBuf, SpawnError> {
    if let Ok(p) = std::env::var("AGENTSANDBOX_TEST_CONTROLLER_BIN") {
        let bin = PathBuf::from(p);
        return if bin.exists() {
            Ok(bin)
        } else {
            Err(SpawnError::Build(format!(
                "AGENTSANDBOX_TEST_CONTROLLER_BIN 指定的二进制不存在：{}",
                bin.display()
            )))
        };
    }
    let bin = controller_bin_path(mode);
    if bin.exists() {
        return Ok(bin);
    }
    let ws = workspace_root();
    let mut cmd = Command::new("cargo");
    cmd.args([
        "build",
        "-p",
        "agentsandbox-controller",
        "--bin",
        "agentsandbox-controller",
        "--target",
        "x86_64-unknown-linux-gnu",
    ]);
    if mode == ControllerMode::Stub {
        cmd.env("CLANG", "/nonexistent-agentsandbox-stub-clang");
        cmd.env("CARGO_TARGET_DIR", ws.join("target-stub"));
    }
    let out = cmd.current_dir(&ws).output().map_err(SpawnError::Io)?;
    if !out.status.success() {
        return Err(SpawnError::Build(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    Ok(bin)
}

/// harness 内假 proxy_proc 管理面对端：记录 controller 下发的全部管理帧
/// 并回 ok。与生产对端同契约（messaging.rs：JSON+\n → shutdown(Write) → 应答行）。
pub struct FakeProxy {
    sock_path: PathBuf,
    messages: Arc<Mutex<Vec<String>>>,
    stop_flag: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl FakeProxy {
    /// 先同步 bind 再起 accept 循环线程（UDS connect/bind 竞态纪律）。
    pub fn spawn(sock_path: &Path) -> std::io::Result<Self> {
        let _ = std::fs::remove_file(sock_path);
        let listener = UnixListener::bind(sock_path)?;
        listener.set_nonblocking(true)?;
        let messages = Arc::new(Mutex::new(Vec::new()));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_loop = Arc::clone(&stop_flag);
        let msgs_loop = Arc::clone(&messages);
        let handle = std::thread::spawn(move || {
            loop {
                if stop_loop.load(Ordering::Relaxed) {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        // 每连接一线程：生产 sender 发帧后必 shutdown(Write)，
                        // 连接 EOF 即收尾，不阻塞 accept 循环。
                        let msgs = Arc::clone(&msgs_loop);
                        std::thread::spawn(move || handle_proxy_conn(stream, &msgs));
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            sock_path: sock_path.to_path_buf(),
            messages,
            stop_flag,
            handle: Some(handle),
        })
    }

    /// 已收到的原始帧（每帧一行 JSON）。
    pub fn messages(&self) -> Vec<String> {
        self.messages.lock().map(|m| m.clone()).unwrap_or_default()
    }

    /// 已收到的帧解析为 JSON（解析失败帧被跳过——非 JSON 帧本身即证据，
    /// 用 messages() 取原文）。
    pub fn parsed_messages(&self) -> Vec<Value> {
        self.messages()
            .iter()
            .filter_map(|m| serde_json::from_str(m).ok())
            .collect()
    }

    /// 轮询等待至少 n 帧（注册后等 refresh_policy 的同步点）。
    pub fn wait_at_least(&self, n: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.messages.lock().map(|m| m.len() >= n).unwrap_or(false) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    /// 确定性停机（accept 循环 10ms 内退出；连接线程随 EOF 自然结束）。
    pub fn stop(mut self) {
        self.stop_handle();
    }

    fn stop_handle(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for FakeProxy {
    fn drop(&mut self) {
        self.stop_handle();
    }
}

fn handle_proxy_conn(mut stream: UnixStream, messages: &Arc<Mutex<Vec<String>>>) {
    let mut buf = String::new();
    if stream.read_to_string(&mut buf).is_err() {
        return;
    }
    let line = buf.trim();
    if line.is_empty() {
        return;
    }
    if let Ok(mut m) = messages.lock() {
        m.push(line.to_string());
    }
    let request_id = serde_json::from_str::<Value>(line)
        .ok()
        .and_then(|v| {
            v.get("request_id")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();
    let resp = serde_json::json!({
        "status": "ok",
        "detail": null,
        "request_id": request_id,
    });
    let _ = stream.write_all(format!("{resp}\n").as_bytes());
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentsandbox_controller::messaging::MessageSender;
    use agentsandbox_controller::{ManagementMessage, UnixSocketSender};

    /// 生产 UnixSocketSender ↔ 假 proxy 对端：管理帧契约回环验证（漂移即红）。
    #[test]
    fn fake_proxy_speaks_production_management_protocol() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("proxy.sock");
        let proxy = FakeProxy::spawn(&sock).expect("spawn fake proxy");

        let sender = UnixSocketSender::new(sock.to_str().unwrap());
        let msg = ManagementMessage {
            msg_type: "refresh_policy".to_string(),
            payload: serde_json::json!({
                "container_id": { "cgroup_id": 42 },
                "filter_config": { "default_policy": "allow" }
            }),
            request_id: "rid-e2e-1".to_string(),
        };
        let resp = sender
            .send(&msg)
            .expect("生产 UnixSocketSender 必须能打通假 proxy");
        assert_eq!(resp.status, "ok");
        assert_eq!(resp.request_id, "rid-e2e-1");

        assert!(proxy.wait_at_least(1, Duration::from_secs(2)), "帧未被记录");
        let frames = proxy.parsed_messages();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0]["msg_type"], "refresh_policy");
        assert_eq!(frames[0]["payload"]["container_id"]["cgroup_id"], 42);
        assert_eq!(
            frames[0]["payload"]["filter_config"]["default_policy"],
            "allow"
        );
        assert_eq!(frames[0]["request_id"], "rid-e2e-1");
        proxy.stop();
    }

    /// controller 每次发送都新开连接：多帧须全部留痕且互不串扰。
    #[test]
    fn fake_proxy_records_multiple_sends() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("proxy.sock");
        let proxy = FakeProxy::spawn(&sock).expect("spawn fake proxy");
        let sender = UnixSocketSender::new(sock.to_str().unwrap());
        for i in 0..3 {
            let msg = ManagementMessage {
                msg_type: "remove_container".to_string(),
                payload: serde_json::json!({ "container_id": { "cgroup_id": i } }),
                request_id: format!("rid-{i}"),
            };
            sender.send(&msg).expect("send");
        }
        assert!(proxy.wait_at_least(3, Duration::from_secs(2)));
        assert_eq!(proxy.parsed_messages().len(), 3);
        proxy.stop();
    }
}
