//! 被测工作负载壳：专用 systemd scope cgroup（"自我杀伤"防护的落实：
//! 注册对象永远是 scope 目录的 inode，绝不注册测试自身 cgroup——见下）。
//!
//! 壳 = 一次性 systemd-run --scope 进程树，经 tmpdir 文件握手与测试同步：
//!   alive → curl#1（基线，未注册应通）→ 等 registered → curl#2（被测）
//!   → 等 released → curl#3（清理验证应复通）→ done
//!
//! 注册对象永远是 scope 目录的 inode，绝不注册测试自身 cgroup。

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const WAIT_FILE_TIMEOUT: Duration = Duration::from_secs(60);

/// 专用 scope 内的同步脚本进程。
pub struct ScopeShell {
    pub dir: PathBuf,
    pub unit: String,
    child: std::process::Child,
}

/// 同步脚本：三段探测 + 两处文件信号（参数：$1=dir $2=port）。
/// 被测段用 python3 探针拿精确 errno（本机 curl 文案无法区分 EPERM 与 ECONNREFUSED），
/// curl 仅作真实工具视角辅证。
const SHELL_SCRIPT: &str = r#"
set -u
D="$1"; PORT="$2"
touch "$D/alive"
curl -sS --max-time 3 -o /dev/null "http://127.0.0.1:$PORT/" 2>"$D/err0"; echo $? >"$D/rc0"
for i in $(seq 1200); do [ -e "$D/registered" ] && break; sleep 0.05; done
python3 -c '
import socket, sys
s = socket.socket()
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    print("errno:0")
except OSError as e:
    print("errno:" + str(e.errno))
' "$PORT" >"$D/err1" 2>&1
curl -sS --max-time 3 -o /dev/null "http://127.0.0.1:$PORT/" 2>"$D/err1c"; echo $? >"$D/rc1c"
echo 0 >"$D/rc1"
for i in $(seq 1200); do [ -e "$D/released" ] && break; sleep 0.05; done
curl -sS --max-time 3 -o /dev/null "http://127.0.0.1:$PORT/" 2>"$D/err2"; echo $? >"$D/rc2"
touch "$D/done"
"#;

/// HTTPS 三段探测（参数：$1=dir $2=port $3=注入 CA 的 PEM 路径）。
/// SNI=localhost + --cacert 信任注入 CA（MITM 前提）；`-w %{http_code}`
/// 捕获响应码（000=连 HTTP 响应都没拿到）。
/// 超时预算分两档：被管段（body1）经 proxy，--max-time 40 覆盖其 30s
/// connection_timeout（静默上游的 502 要等满 30s 才来）；直连段
/// （body0/2）不经 proxy、无 30s 可熬，--max-time 6 只分辨秒级成败
/// 与挂死——curl 超时 rc=28 与秒数无关，静默上游 6s 即自证不回话。
const SHELL_HTTPS: &str = r#"
set -u
D="$1"; PORT="$2"; CA="$3"
touch "$D/alive"
curl -sS --max-time 6 -o "$D/body0" -w '%{http_code}' "https://localhost:$PORT/" --cacert "$CA" >"$D/code0" 2>"$D/err0"; echo $? >"$D/rc0"
for i in $(seq 1600); do [ -e "$D/registered" ] && break; sleep 0.05; done
curl -sS --max-time 40 -o "$D/body1" -w '%{http_code}' "https://localhost:$PORT/" --cacert "$CA" >"$D/code1" 2>"$D/err1"; echo $? >"$D/rc1"
for i in $(seq 1600); do [ -e "$D/released" ] && break; sleep 0.05; done
curl -sS --max-time 6 -o "$D/body2" -w '%{http_code}' "https://localhost:$PORT/" --cacert "$CA" >"$D/code2" 2>"$D/err2"; echo $? >"$D/rc2"
touch "$D/done"
"#;

/// 无 SNI 变体：URL 按字面 IP → curl 不发 SNI（MITM 层无 SNI 即拒绝
/// 握手现状）；-k 跳过直连基线的证书校验（chaos 固定证书）。
/// 超时预算同 SHELL_HTTPS：直连段 6s、被管段 40s（覆盖 proxy 30s）。
const SHELL_NOSNI: &str = r#"
set -u
D="$1"; PORT="$2"
touch "$D/alive"
curl -skS --max-time 6 -o "$D/body0" -w '%{http_code}' "https://127.0.0.1:$PORT/" >"$D/code0" 2>"$D/err0"; echo $? >"$D/rc0"
for i in $(seq 1600); do [ -e "$D/registered" ] && break; sleep 0.05; done
curl -skS --max-time 40 -o "$D/body1" -w '%{http_code}' "https://127.0.0.1:$PORT/" >"$D/code1" 2>"$D/err1"; echo $? >"$D/rc1"
for i in $(seq 1600); do [ -e "$D/released" ] && break; sleep 0.05; done
curl -skS --max-time 6 -o "$D/body2" -w '%{http_code}' "https://127.0.0.1:$PORT/" >"$D/code2" 2>"$D/err2"; echo $? >"$D/rc2"
touch "$D/done"
"#;

/// Host 头改写变体：SNI/URL 保持 localhost，Host 头指向
/// localhost:1（无人监听）——钉"上游域名取 SNI、端口取 Host 头"的现状。
/// 超时预算同 SHELL_HTTPS：直连段 6s、被管段 40s（覆盖 proxy 30s）。
const SHELL_HOSTHDR: &str = r#"
set -u
D="$1"; PORT="$2"; CA="$3"
touch "$D/alive"
curl -sS --max-time 6 -o "$D/body0" -w '%{http_code}' -H "Host: localhost:1" "https://localhost:$PORT/" --cacert "$CA" >"$D/code0" 2>"$D/err0"; echo $? >"$D/rc0"
for i in $(seq 1600); do [ -e "$D/registered" ] && break; sleep 0.05; done
curl -sS --max-time 40 -o "$D/body1" -w '%{http_code}' -H "Host: localhost:1" "https://localhost:$PORT/" --cacert "$CA" >"$D/code1" 2>"$D/err1"; echo $? >"$D/rc1"
for i in $(seq 1600); do [ -e "$D/released" ] && break; sleep 0.05; done
curl -sS --max-time 6 -o "$D/body2" -w '%{http_code}' -H "Host: localhost:1" "https://localhost:$PORT/" --cacert "$CA" >"$D/code2" 2>"$D/err2"; echo $? >"$D/rc2"
touch "$D/done"
"#;

/// HTTP 状态码变体（2026-12）：http 目标 + `-w '%{http_code}'`——
/// 被管段断言面为响应码（deny 403 / 放行 200），非仅 errno。
/// 超时预算：直连段 6s、被管段 40s（覆盖 proxy 30s connection_timeout）。
const SHELL_HTTP_CODE: &str = r#"
set -u
D="$1"; PORT="$2"
touch "$D/alive"
curl -sS --max-time 6 -o "$D/body0" -w '%{http_code}' "http://127.0.0.1:$PORT/" >"$D/code0" 2>"$D/err0"; echo $? >"$D/rc0"
for i in $(seq 1600); do [ -e "$D/registered" ] && break; sleep 0.05; done
curl -sS --max-time 40 -o "$D/body1" -w '%{http_code}' "http://127.0.0.1:$PORT/" >"$D/code1" 2>"$D/err1"; echo $? >"$D/rc1"
for i in $(seq 1600); do [ -e "$D/released" ] && break; sleep 0.05; done
curl -sS --max-time 6 -o "$D/body2" -w '%{http_code}' "http://127.0.0.1:$PORT/" >"$D/code2" 2>"$D/err2"; echo $? >"$D/rc2"
touch "$D/done"
"#;

/// 显式 CONNECT 变体（2026-12）：`curl -x` 直连 proxy 端口（不经 eBPF
/// 改道——身份仍由 sockops 流表解析），隧道内端到端 TLS 验上游真证书。
/// 三段全经 proxy（无"直连基线"——构造上连接必经 proxy：未注册段
/// = fail-closed 503 config_not_found）。
/// 参数：$1=dir $2=目标端口 $3=CA $4=proxy 端口。
const SHELL_CONNECT: &str = r#"
set -u
D="$1"; PORT="$2"; CA="$3"; PROXY="$4"
touch "$D/alive"
curl -sS --max-time 10 -o "$D/body0" -w '%{http_code}' -x "http://127.0.0.1:$PROXY" "https://localhost:$PORT/" --cacert "$CA" >"$D/code0" 2>"$D/err0"; echo $? >"$D/rc0"
for i in $(seq 1600); do [ -e "$D/registered" ] && break; sleep 0.05; done
curl -sS --max-time 40 -o "$D/body1" -w '%{http_code}' -x "http://127.0.0.1:$PROXY" "https://localhost:$PORT/" --cacert "$CA" >"$D/code1" 2>"$D/err1"; echo $? >"$D/rc1"
for i in $(seq 1600); do [ -e "$D/released" ] && break; sleep 0.05; done
curl -sS --max-time 10 -o "$D/body2" -w '%{http_code}' -x "http://127.0.0.1:$PROXY" "https://localhost:$PORT/" --cacert "$CA" >"$D/code2" 2>"$D/err2"; echo $? >"$D/rc2"
touch "$D/done"
"#;

impl ScopeShell {
    /// 在专用 scope 中启动壳进程并等待 alive 信号（HTTP 直连变体）。
    pub fn spawn(tag: &str, port: u16) -> io::Result<Self> {
        Self::spawn_with(tag, SHELL_SCRIPT, &[port.to_string()])
    }

    /// 在专用 scope 中启动壳进程（HTTPS 变体：信任注入 CA，三段同型）。
    pub fn spawn_https(tag: &str, port: u16, ca_pem: &Path) -> io::Result<Self> {
        Self::spawn_with(
            tag,
            SHELL_HTTPS,
            &[port.to_string(), ca_pem.to_string_lossy().into_owned()],
        )
    }

    /// 无 SNI 变体：URL 按字面 IP（curl 对 IP 不发 SNI）。
    pub fn spawn_no_sni(tag: &str, port: u16) -> io::Result<Self> {
        Self::spawn_with(tag, SHELL_NOSNI, &[port.to_string()])
    }

    /// Host 头改写变体：Host 指向无人监听端口（SNI 权威性）。
    pub fn spawn_host_override(tag: &str, port: u16, ca_pem: &Path) -> io::Result<Self> {
        Self::spawn_with(
            tag,
            SHELL_HOSTHDR,
            &[port.to_string(), ca_pem.to_string_lossy().into_owned()],
        )
    }

    /// HTTP 状态码变体（2026-12）：http 目标 + 收 `%{http_code}`
    /// （被管段断言面为 403/200——deny 放行语义）。
    pub fn spawn_http_code(tag: &str, port: u16) -> io::Result<Self> {
        Self::spawn_with(tag, SHELL_HTTP_CODE, &[port.to_string()])
    }

    /// 显式 CONNECT 变体（2026-12）：curl -x 直连 proxy（eBPF 流表仍可
    /// 解析 scope 身份）；三段全经 proxy（未注册段 = fail-closed 503）。
    pub fn spawn_connect_form(
        tag: &str,
        target_port: u16,
        ca_pem: &Path,
        proxy_port: u16,
    ) -> io::Result<Self> {
        Self::spawn_with(
            tag,
            SHELL_CONNECT,
            &[
                target_port.to_string(),
                ca_pem.to_string_lossy().into_owned(),
                proxy_port.to_string(),
            ],
        )
    }

    /// 通用装配：scope 内跑给定脚本（参数：$1=同步目录，其后为脚本参数）。
    fn spawn_with(tag: &str, script: &str, args: &[String]) -> io::Result<Self> {
        let dir = sync_dir(tag);
        fs::create_dir_all(&dir)?;
        let unit = format!("agse2e-{tag}-{}", std::process::id());

        let mut cmd = Command::new("systemd-run");
        cmd.args(["--scope", "--quiet", "--unit", &unit])
            .arg("bash")
            .arg("-c")
            .arg(script)
            .arg("_")
            .arg(&dir);
        for a in args {
            cmd.arg(a);
        }
        let mut child = cmd.stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;

        // 等 scope 就绪（目录已被 systemd 创建）。
        let cgroup_path = Self::cgroup_path_for(&unit);
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if cgroup_path.exists() {
                return Ok(Self { dir, unit, child });
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("scope {unit} 未出现（systemd-run 超时）"),
        ))
    }

    /// scope 对应的 cgroup v2 目录。
    pub fn cgroup_path(&self) -> PathBuf {
        Self::cgroup_path_for(&self.unit)
    }

    fn cgroup_path_for(unit: &str) -> PathBuf {
        PathBuf::from("/sys/fs/cgroup/system.slice").join(format!("{unit}.scope"))
    }

    /// scope cgroup 目录 inode ≡ 内核 bpf_get_current_cgroup_id()（与 hook 同源）。
    pub fn cgroup_inode(&self) -> io::Result<u64> {
        Ok(fs::metadata(self.cgroup_path())?.ino())
    }

    /// 发同步信号（registered / released）。
    pub fn signal(&self, name: &str) -> io::Result<()> {
        fs::write(self.dir.join(name), b"1")
    }

    /// 读取第 stage 段 curl 的退出码与 stderr（stage ∈ {0,1,2}）。
    pub fn wait_curl(&self, stage: u8) -> io::Result<(String, String)> {
        let (rc_f, err_f) = (format!("rc{stage}"), format!("err{stage}"));
        let _ = wait_file(&self.dir, &rc_f, WAIT_FILE_TIMEOUT)?;
        let rc = fs::read_to_string(self.dir.join(&rc_f))?.trim().to_string();
        let err = match fs::read_to_string(self.dir.join(&err_f)) {
            Ok(s) => s.trim().to_string(),
            Err(_) => String::new(),
        };
        Ok((rc, err))
    }

    /// 读取辅助同步文件（如 curl 辅证 err1c/rc1c）。
    pub fn read_aux(&self, name: &str) -> io::Result<String> {
        let _ = wait_file(&self.dir, name, WAIT_FILE_TIMEOUT)?;
        Ok(fs::read_to_string(self.dir.join(name))?.trim().to_string())
    }

    /// 等壳进程收尾（done 信号 + 子进程退出），并清理同步目录。
    pub fn finish(mut self) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if self.dir.join("done").exists() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
        Ok(())
    }
}

impl Drop for ScopeShell {
    fn drop(&mut self) {
        // 兜底清理（正常路径走 finish）：杀壳、清目录。
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn sync_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("agse2e-{}-{}", std::process::id(), tag))
}

/// 轮询等待同步文件出现。
pub fn wait_file(dir: &Path, name: &str, timeout: Duration) -> io::Result<PathBuf> {
    let path = dir.join(name);
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            return Ok(path);
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("等待 {path:?} 超时（{timeout:?}）"),
    ))
}

/// 本地无害目标：回 HTTP 200 的最小 listener，供壳内 curl 基线/复通验证。
/// accept 非阻塞轮询 + stop 信号，保证 stop_and_join 必然返回。
pub struct LocalTarget {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LocalTarget {
    /// 停机并回收线程（必然返回，不依赖连接数）。
    pub fn stop_and_join(mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub fn spawn_local_target(max_conns: usize) -> io::Result<(std::net::SocketAddr, LocalTarget)> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = stop.clone();
    let handle = thread::spawn(move || {
        let mut served = 0usize;
        while !stop_flag.load(std::sync::atomic::Ordering::SeqCst) && served < max_conns {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_nonblocking(false);
                    let mut buf = [0u8; 256];
                    let _ = conn.read(&mut buf); // 丢弃请求（curl 发完才关心响应）
                    let _ = conn.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                    served += 1;
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20))
                }
                Err(_) => return,
            }
        }
    });
    Ok((
        addr,
        LocalTarget {
            stop,
            handle: Some(handle),
        },
    ))
}
