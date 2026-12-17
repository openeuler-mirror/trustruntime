//! 场景：bind_listener 绑定流（2026-12 职责拆分：proxy_init 只装配、
//! bind_listener 承担端口绑定——真 proxy_proc 二进制走新启动链）。
//!
//! 锁定契约（proxy_proc/src/main.rs + proxy facade 现状）：
//! - proxy_proc 启动链 = proxy_init（推理库装配 + serve 上下文构建存储）
//!   → bind_listener（Fixed 单地址绑定 + 自动 spawn serve）——数据面
//!   端口可连接即整链存活证据（旧链路 proxy_init 直接绑定若被改坏，
//!   本场景红灯）；
//! - 启动日志 `[INFO] proxy_proc started, listening on {addr}`；
//! - 明文 HTTP 请求经监听端口进入完整服务管道 → 无容器配置
//!   fail-closed 503（config_not_found）——证明 bind_listener 的 listener
//!   挂接了 MITM/过滤/审计管道而非空监听。
//!
//! 无 eBPF / root 前置：proxy_proc 的 eBPF resolver 懒重试（cgroup map
//! 未 pin 仅 WARN 不退出），未解析连接 fail-closed 正是本场景断言面。

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use agentsandbox_tests::harness::certlab::LabPki;
use agentsandbox_tests::harness::proxyd::{ProxyEnv, ProxyProc};

/// 预留临时空闲端口（bind :0 → 取端口 → 释放；proxy_proc 随后绑定）。
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind :0 失败")
        .local_addr()
        .expect("local_addr 失败")
        .port()
}

/// ① 新绑定流整链：真 proxy_proc 经 proxy_init→bind_listener 启动，
/// 端口可连接 + 启动日志 + 明文 HTTP 得 503 fail-closed（服务管道活）。
#[test]
fn proxy_proc_binds_via_bind_listener_and_serves() {
    let base = tempfile::tempdir().expect("tempdir");
    let pki = LabPki::generate();
    let (ca_cert, ca_key) = pki.write_ca_files(base.path()).expect("写 CA 文件失败");

    let port = free_port();
    let env = ProxyEnv {
        listen_addr: "127.0.0.1".to_string(),
        listen_port: port,
        sock_path: base.path().join("proxy.sock"),
        ca_cert,
        ca_key,
        decrypt_enabled: None,
        ask_action: None,
    };
    let mut proxy = ProxyProc::spawn(env).expect("proxy_proc spawn 失败（新绑定流红灯）");

    // 启动日志：新形态 "listening on"（bind→init 双段后 proxy_init 拉起
    // serve 时输出——pre-init bind 即端口可连，日志存在 proxy_init 完成前
    // 的时序窗口，轮询等待吸收）。
    let expect = format!("listening on 127.0.0.1:{port}");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if proxy.stderr_lines().iter().any(|l| l.contains(&expect)) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "[bind_flow] 启动日志缺 {:?}，实际 stderr：\n{}",
            expect,
            proxy.stderr_lines().join("\n")
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // 明文 HTTP 请求 → 完整服务管道 fail-closed（无容器配置 → 503）。
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("连接监听端口失败");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("读超时设置失败");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .expect("写请求失败");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).expect("读响应失败");
    let head = String::from_utf8_lossy(&resp);
    assert!(
        head.starts_with("HTTP/1.1 503"),
        "[bind_flow] 无容器配置明文 HTTP 须 503 fail-closed，实际：\n{}",
        &head[..head.len().min(300)]
    );

    proxy.stop();
}

/// ② 负例：监听端口被其他程序占用 → bind_listener AddrInUse →
/// proxy_proc [FATAL] exit(1)（绑定失败拒启——fail-closed 启动语义）。
///
/// 注：`ProxyProc::spawn` 的就绪探测是「端口可连接」——占用者的
/// backlog 也会承接连接（就绪误判），故 spawn 可能返回 Ok；**真实
/// 拒启证据**是 stderr 中的 bind_listener 失败（子进程自行 [FATAL]
/// 退出，stop 兜底清理）。
#[test]
fn proxy_proc_occupied_port_fails_to_start() {
    let base = tempfile::tempdir().expect("tempdir");
    let pki = LabPki::generate();
    let (ca_cert, ca_key) = pki.write_ca_files(base.path()).expect("写 CA 文件失败");

    // 外部占用目标端口（非 proxy 进程）。
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("bind :0 失败");
    let port = occupied.local_addr().expect("local_addr 失败").port();

    let env = ProxyEnv {
        listen_addr: "127.0.0.1".to_string(),
        listen_port: port,
        sock_path: base.path().join("proxy.sock"),
        ca_cert,
        ca_key,
        decrypt_enabled: None,
        ask_action: None,
    };
    let mut proxy = ProxyProc::spawn(env).expect("spawn 编排失败（占用者承接连接）");

    // 拒启证据：stderr 出现 bind_listener 失败（AddrInUse → [FATAL]）。
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let hit = proxy
            .stderr_lines()
            .iter()
            .any(|l| l.contains("bind_listener failed"));
        if hit {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "[bind_flow] 占用端口须 bind_listener 失败 [FATAL]，实际 stderr：\n{}",
            proxy.stderr_lines().join("\n")
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    proxy.stop();
}
