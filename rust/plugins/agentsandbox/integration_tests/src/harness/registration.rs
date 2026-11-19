//! UDS 注册客户端：复刻 hook 帧——register/unregister/原始帧探针。
//!
//! 协议契约（controller/src/sock_listener.rs 现状）：
//! - 帧格式：单行 JSON + `\n`，随后 shutdown(Write) 半关写端；controller
//!   read_to_string 读到 EOF 才处理并应答 `{"status":"ok"}\n`。
//! - 畸形帧（坏 JSON / 未知 msg_type / 缺字段）：不回任何字节直接关连接，
//!   客户端读端表现为 EOF 空读——`RawOutcome::Closed`。
//! - cgroup_id = 目标 cgroup 目录 stat inode（与 hook 同源同语义）。
//!
//! 单元测试经 controller 生产解析器 `SockListener::parse_message` 回环验证
//! 帧格式——协议 schema 漂移即红。

use agentsandbox_config::ContainerId;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;

/// 与 hook 的 RegisterResponse 同构：`{"status":"ok"}`。
#[derive(Debug, Deserialize)]
pub struct RegisterResponse {
    pub status: String,
}

/// 原始帧的可观测结果（畸形矩阵与协议契约的断言面）。
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum RawOutcome {
    /// 对端回了响应（原文）。
    Responded(String),
    /// 对端无任何响应即关连接（读端空读 EOF）——畸形帧现状。
    Closed,
}

/// 注册客户端错误。
#[derive(Debug)]
pub enum RegError {
    /// 连接/读写失败（如 controller 未启动：ENOENT / ECONNREFUSED）。
    Io(std::io::Error),
    /// 对端无响应即关连接（畸形帧路径）。
    NoResponse,
    /// 响应无法解析为 `RegisterResponse`。
    BadResponse(String),
    /// 帧序列化失败（理论不可达：字段均为基本类型）。
    Frame(String),
}

impl std::fmt::Display for RegError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegError::Io(e) => write!(f, "UDS 传输失败: {e}"),
            RegError::NoResponse => write!(f, "对端无响应即关连接（畸形帧现状）"),
            RegError::BadResponse(raw) => write!(f, "响应无法解析: {raw}"),
            RegError::Frame(raw) => write!(f, "帧序列化失败: {raw}"),
        }
    }
}

impl std::error::Error for RegError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RegError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for RegError {
    fn from(e: std::io::Error) -> Self {
        RegError::Io(e)
    }
}

/// UDS 注册客户端：每次操作一条独立连接（与 hook 单发语义一致）。
#[derive(Debug, Clone)]
pub struct Registrar {
    sock_path: String,
}

#[derive(Serialize)]
struct RegisterFrame<'a> {
    msg_type: &'a str,
    container_id: ContainerId,
    config_path: &'a str,
}

#[derive(Serialize)]
struct UnregisterFrame {
    msg_type: &'static str,
    container_id: ContainerId,
}

impl Registrar {
    pub fn new(sock_path: &Path) -> Self {
        Self {
            sock_path: sock_path.to_string_lossy().into_owned(),
        }
    }

    pub fn sock_path(&self) -> &str {
        &self.sock_path
    }

    /// register 帧 → 期待 `{"status":"ok"}`。
    ///
    /// 注意（当前行为，语义存疑待 owner 拍板）：注册内部失败时 controller 仍回 ok——本方法只验
    /// 协议不断语义；语义证据走 stderr / security.log 断言。
    pub fn register(
        &self,
        cgroup_id: u64,
        config_path: &str,
    ) -> Result<RegisterResponse, RegError> {
        let frame = RegisterFrame {
            msg_type: "register",
            container_id: ContainerId::new(cgroup_id),
            config_path,
        };
        let line = serde_json::to_string(&frame).map_err(|e| RegError::Frame(e.to_string()))?;
        self.exchange(&line)
    }

    /// unregister 帧 → 期待 ok。
    pub fn unregister(&self, cgroup_id: u64) -> Result<RegisterResponse, RegError> {
        let frame = UnregisterFrame {
            msg_type: "unregister",
            container_id: ContainerId::new(cgroup_id),
        };
        let line = serde_json::to_string(&frame).map_err(|e| RegError::Frame(e.to_string()))?;
        self.exchange(&line)
    }

    /// 发送任意原始行（畸形矩阵 / 协议探针），返回对端可观测行为。
    pub fn raw(&self, line: &str) -> std::io::Result<RawOutcome> {
        let mut stream = UnixStream::connect(&self.sock_path)?;
        stream.write_all(line.as_bytes())?;
        stream.write_all(b"\n")?;
        stream.flush()?;
        stream.shutdown(Shutdown::Write)?;
        let mut buf = String::new();
        if stream.read_to_string(&mut buf)? == 0 {
            Ok(RawOutcome::Closed)
        } else {
            Ok(RawOutcome::Responded(buf))
        }
    }

    /// 发送一帧并解析响应。
    fn exchange(&self, json_line: &str) -> Result<RegisterResponse, RegError> {
        match self.raw(json_line)? {
            RawOutcome::Responded(text) => serde_json::from_str(text.trim())
                .map_err(|e| RegError::BadResponse(format!("{text}: {e}"))),
            RawOutcome::Closed => Err(RegError::NoResponse),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentsandbox_controller::sock_listener::{ContainerAction, SockListener};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::thread;

    /// 单连接一次性服务器：收一行，按 reply 决定应答或静默关连接。
    /// 返回收到的原始行（join 取回）。本测试组每个客户端恰好发一次，
    /// 不存在 join-on-N-connections 挂死风险。
    fn one_shot_server(sock: &Path, reply: Option<&str>) -> thread::JoinHandle<String> {
        // 先同步 bind 再 spawn accept 线程：消除客户端 connect 先于服务器
        // bind 的竞态（UDS 连接不重试，bind 晚于 connect 即 ENOENT）。
        let listener = UnixListener::bind(sock).expect("bind");
        let reply = reply.map(str::to_string);
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = String::new();
            stream.read_to_string(&mut buf).expect("read");
            if let Some(r) = reply {
                stream.write_all(r.as_bytes()).expect("write");
                stream.flush().expect("flush");
            }
            buf
        })
    }

    /// register 帧必须能被 controller 生产解析器解析（schema 漂移即红），
    /// 且响应解析为 ok。
    #[test]
    fn register_frame_round_trips_production_parser() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("ctrl.sock");
        let handle = one_shot_server(&sock, Some("{\"status\":\"ok\"}\n"));

        let resp = Registrar::new(&sock)
            .register(12345, "/tmp/policy.toml")
            .expect("register");

        assert_eq!(resp.status, "ok");
        let line = handle.join().expect("server join");
        let msg = SockListener::parse_message(&line)
            .expect("controller 生产解析器必须认得本客户端的 register 帧");
        assert!(matches!(msg.action, ContainerAction::Register));
        assert_eq!(msg.container_id.cgroup_id, 12345);
        assert_eq!(msg.config_path.as_deref(), Some("/tmp/policy.toml"));
    }

    /// unregister 帧同样经生产解析器回环验证。
    #[test]
    fn unregister_frame_round_trips_production_parser() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("ctrl.sock");
        let handle = one_shot_server(&sock, Some("{\"status\":\"ok\"}\n"));

        let resp = Registrar::new(&sock).unregister(777).expect("unregister");

        assert_eq!(resp.status, "ok");
        let line = handle.join().expect("server join");
        let msg = SockListener::parse_message(&line)
            .expect("controller 生产解析器必须认得本客户端的 unregister 帧");
        assert!(matches!(msg.action, ContainerAction::Unregister));
        assert_eq!(msg.container_id.cgroup_id, 777);
        assert!(msg.config_path.is_none());
    }

    /// 畸形帧矩阵：坏 JSON / 未知 msg_type / register 缺
    /// config_path —— 对端均无响应直接关连接（RawOutcome::Closed）。
    #[test]
    fn malformed_frames_get_no_response() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cases: &[&str] = &[
            "this is not json",
            r#"{"msg_type":"wat","container_id":{"cgroup_id":1}}"#,
            r#"{"msg_type":"register","container_id":{"cgroup_id":1}}"#,
        ];
        for (i, case) in cases.iter().enumerate() {
            let sock = dir.path().join(format!("mal{i}.sock"));
            let handle = one_shot_server(&sock, None);
            let out = Registrar::new(&sock).raw(case).expect("raw send");
            assert_eq!(out, RawOutcome::Closed, "畸形帧[{case}]应无响应即关");
            handle.join().expect("server join");
        }
    }

    /// 有效 register 帧发向"无响应即关"的对端 → RegError::NoResponse。
    #[test]
    fn register_surfaces_no_response_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("silent.sock");
        let handle = one_shot_server(&sock, None);

        let err = Registrar::new(&sock)
            .register(42, "/tmp/p.toml")
            .expect_err("应得 NoResponse");

        assert!(matches!(err, RegError::NoResponse), "实际: {err:?}");
        handle.join().expect("server join");
    }

    /// 响应非 JSON → RegError::BadResponse（保留原文供红灯消息）。
    #[test]
    fn register_surfaces_bad_response_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("garbage.sock");
        let handle = one_shot_server(&sock, Some("not-json\n"));

        let err = Registrar::new(&sock)
            .register(42, "/tmp/p.toml")
            .expect_err("应得 BadResponse");

        assert!(matches!(err, RegError::BadResponse(_)), "实际: {err:?}");
        handle.join().expect("server join");
    }

    /// controller 未启动（socket 不存在）→ RegError::Io。
    #[test]
    fn connect_failure_is_io_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("nonexistent.sock");
        let err = Registrar::new(&sock)
            .register(1, "/tmp/p.toml")
            .expect_err("应得 Io");
        assert!(matches!(err, RegError::Io(_)), "实际: {err:?}");
    }
}
