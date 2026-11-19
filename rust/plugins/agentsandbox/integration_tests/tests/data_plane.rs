//! 数据面执法场景族（真 eBPF attach；MITM 部分见 https_chaos.rs）。
//!
//! 编排 = 真 controller（**Real 模式**，env_probe 门控：root/BTF/bpffs/
//! LSM bpf）+ 专用 systemd scope 壳 + 真 eBPF attach。
//!
//! redirect 语义（读码核实）：eBPF 在 cgroup connect4 hook **改写目标
//! 地址**（network.bpf.c:52 `bpf_sock_addr.user_ip6` → 127.0.0.1:8443，
//! controller init set_proxy 硬编码），不是拒绝。因此 MITM 穿透断言不
//! 依赖 proxy_proc 二进制：8443 上起 harness 假监听者即可拿改道的
//! 确定性证据。
//!
//! 场景表：
//! | # | 场景 | 断言面 |
//! |---|---|---|
//! | A | controller 注册链执法 | scope 内 connect EPERM + security.log block 事件 + 反注册复通 |
//! | B | redirect 改道 | 8443 假监听者收到连接（改道铁证）+ 探针 errno:0 |
//! | C | redirect 无对端 | errno:111（ECONNREFUSED：目标实际已变成无人监听的 8443）+ security.log redirect 事件 |
//! | D | controller 被 SIGTERM | 优雅停机 exit 0 + 死后执法消失 + 根 cgroup 无程序残留 |
//! | E | controller 被 SIGKILL | 进程确死（信号终止）+ 死后执法消失 + 根 cgroup 无残留 |
//!
//! 场景 D/E 机制背景（读码核实，aya 0.14 + WSL2 6.6）：
//! - 全部挂接均为 bpf_link 型——connect4/6/sockops 在内核 ≥5.7 走
//!   `bpf_link_create`（cgroup_sock_addr.rs:83），LSM 族同；
//! - link 对象由 Ebpf 持有（`prog.data.links`，attach 仅返回 ID）——
//!   controller 当场丢弃返回 ID 不断链（执法在岗的机制根源）；
//! - SIGTERM：controller 优雅停机 `unload_programs` drop Ebpf 对象 →
//!   aya link Drop → 显式 detach（links.rs define_link_wrapper）；
//! - SIGKILL：无用户态代码运行 → 进程 fd 全关 → 未 pin 的 bpf_link
//!   按内核语义自动 detach；sockops 的 cgroup_lookup_map pin 在 bpffs
//!   属设计残留（固定路径幂等，proxy 读取契约）。
//! 死后清场纪律：无论发现结果，场景 E 结尾"新起 controller（根 cgroup
//! Single 挂接替换语义）+ 优雅停机 detach"确保全局无程序残留，再用
//! bpftool 复验根 cgroup 挂接表为空。
//!
//! eBPF 互斥纪律：attach 为全局态（Single 模式互斥）——
//! 场景间进程内互斥锁串行；跨测试二进制由入口脚本（script/e2e.py）
//! 顺序执行（--test-threads=1 只串行化二进制内用例）。

use agentsandbox_tests::assertion;
use agentsandbox_tests::assertion::security::wait_event;
use agentsandbox_tests::harness::env_probe;
use agentsandbox_tests::harness::orchestrator::{ControllerEnv, ControllerMode, ControllerProc};
use agentsandbox_tests::harness::policy::Policy;
use agentsandbox_tests::harness::workload;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// eBPF attach 全局态互斥（场景天然串行）。
static EBPF_MUTEX: Mutex<()> = Mutex::new(());

fn ebpf_lock() -> MutexGuard<'static, ()> {
    EBPF_MUTEX.lock().unwrap_or_else(|p| p.into_inner())
}

/// env_probe 门控：全绿返回 true，否则打印修复指引并返回 false。
fn env_or_skip(name: &str) -> bool {
    let report = env_probe::probe();
    report.print();
    if !report.all_ok() {
        println!("SKIP {name}：环境不满足（修复指引见上方 [FAIL] 行）");
        return false;
    }
    true
}

/// 场景底座：base tempdir 内写配置 + spawn Real controller。
fn spawn_real_controller(base: &tempfile::TempDir, policy: &Policy, file: &str) -> ControllerProc {
    let config_dir = base.path().join("config");
    std::fs::create_dir_all(&config_dir).expect("mkdir config 失败");
    let config_path = config_dir.join(file);
    policy.write(&config_path).expect("写场景配置失败");
    ControllerProc::spawn(ControllerEnv::full(base.path()), ControllerMode::Real)
        .expect("spawn Real controller 失败（探测全绿却失败=探测项有漏洞，需修探测器）")
}

/// 注册 + 断言协议层 ok（数据面执法在注册返回时已同步生效）。
fn register_ok(ctrl: &ControllerProc, cgroup_id: u64, config_path: &std::path::Path) {
    let resp = ctrl
        .registrar()
        .register(cgroup_id, &config_path.to_string_lossy())
        .expect("注册协议层应 ok");
    assert_eq!(resp.status, "ok");
}

/// 场景 A：first_light 的 controller 链等价物——注册经 UDS 走真
/// controller（非测试进程内直调 EbpfLoader），执法、事件、清理全链。
#[test]
fn block_enforced_via_controller_chain() {
    let _guard = ebpf_lock();
    if !env_or_skip("block") {
        return;
    }

    let (addr, target) = workload::spawn_local_target(8).expect("起本地目标失败");
    let shell = workload::ScopeShell::spawn("p3block", addr.port()).expect("起 scope 失败");

    // 基线：未注册直连成功。
    let (rc0, err0) = shell.wait_curl(0).expect("基线 curl 超时");
    assertion::is_ok(&rc0, &err0).expect("基线应直连成功");

    let inode = shell.cgroup_inode().expect("读 scope inode 失败");
    let base = tempfile::tempdir().expect("tempdir");
    let policy = Policy::block_connect("127.0.0.1", addr.port());
    let config_dir = base.path().join("config");
    std::fs::create_dir_all(&config_dir).expect("mkdir config 失败");
    let config_path = config_dir.join("p3block.toml");
    policy.write(&config_path).expect("写配置失败");

    let ctrl = spawn_real_controller(&base, &policy, "p3block.toml");
    register_ok(&ctrl, inode, &config_path);

    shell.signal("registered").expect("发 registered 失败");
    let (_rc1, err1) = shell.wait_curl(1).expect("被测探针超时");
    assertion::is_eperm(&err1).expect("controller 注册链必须真拦 scope 内 connect");
    println!("执法达成：scope 内 connect errno={err1}（经真 controller 注册链）");

    // security.log 事件断言：eBPF 事件 → controller 100ms 轮询落盘。
    wait_event(
        &ctrl.log_dir,
        &inode.to_string(),
        "block",
        Duration::from_secs(5),
    )
    .expect("security.log 必须有 block 事件（cgroup_id ≡ scope inode）");

    // 反注册 → 复通。
    let resp = ctrl
        .registrar()
        .unregister(inode)
        .expect("反注册协议层应 ok");
    assert_eq!(resp.status, "ok");
    shell.signal("released").expect("发 released 失败");
    let (rc2, err2) = shell.wait_curl(2).expect("复通 curl 超时");
    assertion::is_ok(&rc2, &err2).expect("反注册后应复通");

    shell.finish().expect("壳收尾失败");
    drop(ctrl);
    target.stop_and_join();
    println!("block 全绿：注册链执法（EPERM+事件） → 反注册复通");
}

/// 8443 假监听者：redirect 改道的确定性证据面（生产契约端口）。
/// bind 失败 = 端口被真实例占用 → 场景 SKIP（不与生产实例抢端口）。
struct RedirectEvidenceListener {
    conns: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RedirectEvidenceListener {
    fn bind() -> io::Result<Self> {
        let listener = std::net::TcpListener::bind("127.0.0.1:8443")?;
        listener.set_nonblocking(true)?;
        let conns = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (conns_loop, stop_loop) = (Arc::clone(&conns), Arc::clone(&stop));
        let handle = std::thread::spawn(move || loop {
            if stop_loop.load(Ordering::SeqCst) {
                break;
            }
            match listener.accept() {
                // 只计数不回话：探针 connect 成功即改道证据。
                Ok((_conn, _)) => {
                    conns_loop.fetch_add(1, Ordering::SeqCst);
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        });
        Ok(Self {
            conns,
            stop,
            handle: Some(handle),
        })
    }

    fn conn_count(&self) -> usize {
        self.conns.load(Ordering::SeqCst)
    }

    fn wait_conns(&self, n: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.conns.load(Ordering::SeqCst) >= n {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn stop_and_join(mut self) {
        self.stop_handle();
    }

    fn stop_handle(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RedirectEvidenceListener {
    fn drop(&mut self) {
        self.stop_handle();
    }
}

/// 场景 B：注册 redirect_to_proxy 规则 → scope 内连 127.0.0.1:X 被
/// eBPF 改写为 127.0.0.1:8443 → 假监听者收到连接（MITM 前置的改道
/// 铁证，不依赖 proxy_proc 二进制）。
#[test]
fn redirect_detoured_to_8443_listener() {
    let _guard = ebpf_lock();
    if !env_or_skip("redirect") {
        return;
    }

    let (addr, target) = workload::spawn_local_target(8).expect("起本地目标失败");
    let shell = workload::ScopeShell::spawn("p3redir", addr.port()).expect("起 scope 失败");
    let (rc0, err0) = shell.wait_curl(0).expect("基线 curl 超时");
    assertion::is_ok(&rc0, &err0).expect("基线应直连成功");

    // 8443 独占探测：被真实例占用则 SKIP。
    let fake = match RedirectEvidenceListener::bind() {
        Ok(f) => f,
        Err(e) => {
            println!("SKIP redirect：8443 不可独占（真 proxy 在跑？）：{e}");
            shell.finish().expect("壳收尾失败");
            target.stop_and_join();
            return;
        }
    };

    let inode = shell.cgroup_inode().expect("读 scope inode 失败");
    let base = tempfile::tempdir().expect("tempdir");
    let policy = Policy::redirect_to_proxy("127.0.0.1", addr.port());
    let config_dir = base.path().join("config");
    std::fs::create_dir_all(&config_dir).expect("mkdir config 失败");
    let config_path = config_dir.join("p3redir.toml");
    policy.write(&config_path).expect("写配置失败");

    let ctrl = spawn_real_controller(&base, &policy, "p3redir.toml");
    register_ok(&ctrl, inode, &config_path);

    shell.signal("registered").expect("发 registered 失败");
    let (_rc1, err1) = shell.wait_curl(1).expect("被测探针超时");
    assert_eq!(
        err1, "errno:0",
        "改道后 connect 应成功（127.0.0.1:8443 有假监听者在听）"
    );
    assert!(
        fake.wait_conns(1, Duration::from_secs(3)),
        "8443 假监听者未收到连接：改道未生效（probe 计数={}）",
        fake.conn_count()
    );
    println!(
        "改道铁证：scope 内连 127.0.0.1:{} 的连接被改写并落到 8443",
        addr.port()
    );

    // 反注册 → 复通（直连原目标成功，且不再有改道连接进 8443）。
    let before = fake.conn_count();
    let resp = ctrl
        .registrar()
        .unregister(inode)
        .expect("反注册协议层应 ok");
    assert_eq!(resp.status, "ok");
    shell.signal("released").expect("发 released 失败");
    let (rc2, err2) = shell.wait_curl(2).expect("复通 curl 超时");
    assertion::is_ok(&rc2, &err2).expect("反注册后应直连原目标复通");
    assert_eq!(
        fake.conn_count(),
        before,
        "反注册后不应再有连接被改道到 8443"
    );

    shell.finish().expect("壳收尾失败");
    drop(ctrl);
    fake.stop_and_join();
    target.stop_and_join();
    println!("redirect 全绿：改道（8443 收到连接） → 反注册后改道消失");
}

/// 场景 C：redirect 生效但 8443 无人监听 → 改道后的 connect 得
/// ECONNREFUSED（errno:111）。与场景 B 互为正反证据：未改道时探针连
/// 127.0.0.1:X 会成功（LocalTarget 在听），errno:111 只能来自"目标实际
/// 变成了无人监听的 8443"。
#[test]
fn redirect_to_dead_proxy_gives_econnrefused() {
    let _guard = ebpf_lock();
    if !env_or_skip("redirect_dead") {
        return;
    }

    // 前置：8443 必须无人监听（bind 探测后立即释放）。
    match std::net::TcpListener::bind("127.0.0.1:8443") {
        Ok(l) => drop(l),
        Err(e) => {
            println!("SKIP redirect_dead：8443 被占用（真 proxy 在跑？）：{e}");
            return;
        }
    }

    let (addr, target) = workload::spawn_local_target(8).expect("起本地目标失败");
    let shell = workload::ScopeShell::spawn("p3dead", addr.port()).expect("起 scope 失败");
    let (rc0, err0) = shell.wait_curl(0).expect("基线 curl 超时");
    assertion::is_ok(&rc0, &err0).expect("基线应直连成功");

    let inode = shell.cgroup_inode().expect("读 scope inode 失败");
    let base = tempfile::tempdir().expect("tempdir");
    let policy = Policy::redirect_to_proxy("127.0.0.1", addr.port());
    let config_dir = base.path().join("config");
    std::fs::create_dir_all(&config_dir).expect("mkdir config 失败");
    let config_path = config_dir.join("p3dead.toml");
    policy.write(&config_path).expect("写配置失败");

    let ctrl = spawn_real_controller(&base, &policy, "p3dead.toml");
    register_ok(&ctrl, inode, &config_path);

    shell.signal("registered").expect("发 registered 失败");
    let (_rc1, err1) = shell.wait_curl(1).expect("被测探针超时");
    assert_eq!(
        err1, "errno:111",
        "改道后目标变为无人监听的 8443 → ECONNREFUSED（若为 errno:0 则改道未生效）"
    );
    println!("改道证据（对照）：errno=111 = 连接实际去了无监听的 8443");

    // security.log：redirect 事件（action=redirect，event_type=network）。
    wait_event(
        &ctrl.log_dir,
        &inode.to_string(),
        "redirect",
        Duration::from_secs(5),
    )
    .expect("security.log 必须有 redirect 事件（network.bpf.c 改写时发）");

    let resp = ctrl
        .registrar()
        .unregister(inode)
        .expect("反注册协议层应 ok");
    assert_eq!(resp.status, "ok");
    shell.signal("released").expect("发 released 失败");
    let (rc2, err2) = shell.wait_curl(2).expect("复通 curl 超时");
    assertion::is_ok(&rc2, &err2).expect("反注册后应复通");

    shell.finish().expect("壳收尾失败");
    drop(ctrl);
    target.stop_and_join();
    println!("redirect_dead 全绿：改道+ECONNREFUSED 对照证据 + redirect 事件落盘");
}

/// bpftool 诊断面：根 cgroup 挂接表（进程死后内核态证据，D/E 场景用）。
/// bpftool 不可用 → 返回提示串（含 "handle_" 判据恒 false，诊断降级不误伤；
/// 真实环境 root + bpftool 已由 env_or_skip 门控前置）。
fn bpftool_cgroup_dump() -> String {
    match std::process::Command::new("bpftool")
        .args(["cgroup", "show", "/sys/fs/cgroup"])
        .output()
    {
        Ok(out) => String::from_utf8_lossy(&out.stdout).trim_end().to_string(),
        Err(e) => {
            println!("WARN：bpftool 不可用，内核态诊断降级：{e}");
            String::from("<bpftool 不可用>")
        }
    }
}

/// 场景 D（controller 收 SIGTERM 的死亡形态）：SIGTERM → 优雅停机
/// （await_shutdown → unload_programs：drop Ebpf 对象 → aya link Drop →
/// 显式 detach）→ exit 0 → 死后执法消失、根 cgroup 无程序残留。
///
/// 这是**设计语义**的回归锁定：若本场景红 = "优雅停机卸载 eBPF"的
/// 文档语义与实现不符（重大发现，需上报 owner 重拍设计）。
#[test]
fn controller_sigterm_unloads_ebpf() {
    let _guard = ebpf_lock();
    if !env_or_skip("sigterm") {
        return;
    }

    let (addr, target) = workload::spawn_local_target(8).expect("起本地目标失败");
    let shell = workload::ScopeShell::spawn("p3sigterm", addr.port()).expect("起 scope 失败");

    // 基线：未注册直连成功。
    let (rc0, err0) = shell.wait_curl(0).expect("基线 curl 超时");
    assertion::is_ok(&rc0, &err0).expect("基线应直连成功");

    let inode = shell.cgroup_inode().expect("读 scope inode 失败");
    let base = tempfile::tempdir().expect("tempdir");
    let policy = Policy::block_connect("127.0.0.1", addr.port());
    let config_dir = base.path().join("config");
    std::fs::create_dir_all(&config_dir).expect("mkdir config 失败");
    let config_path = config_dir.join("p3sigterm.toml");
    policy.write(&config_path).expect("写配置失败");

    let mut ctrl = spawn_real_controller(&base, &policy, "p3sigterm.toml");
    register_ok(&ctrl, inode, &config_path);

    // 杀前铁证：执法必须在岗（EPERM + block 事件）——死后消失才有语义。
    shell.signal("registered").expect("发 registered 失败");
    let (_rc1, err1) = shell.wait_curl(1).expect("被测探针超时");
    assertion::is_eperm(&err1).expect("杀前执法必须在岗：scope 内 connect EPERM");
    wait_event(
        &ctrl.log_dir,
        &inode.to_string(),
        "block",
        Duration::from_secs(5),
    )
    .expect("杀前 security.log 必须有 block 事件");

    // SIGTERM → 优雅停机 exit 0。
    let status = ctrl
        .signal_and_wait(libc::SIGTERM, Duration::from_secs(10))
        .expect("发 SIGTERM 失败");
    assert_eq!(
        status.code(),
        Some(0),
        "SIGTERM 应优雅停机 exit 0（非 0 = 停机路径崩溃/卡死，设计语义破裂）"
    );

    // 死后探测：执法必须随进程消失（unload 显式 detach 掉 connect4）。
    shell.signal("released").expect("发 released 失败");
    let (rc2, err2) = shell.wait_curl(2).expect("死后探测超时");
    assertion::is_ok(&rc2, &err2).expect(
        "SIGTERM 后执法必须消失（scope 内 connect 应复通）——\
         若红：\"unload_programs\" 未真正 detach，设计语义与实现不符",
    );
    println!("死后复通铁证：SIGTERM 后 rc={rc2}（执法已随优雅停机卸载）");

    // 内核态复验：根 cgroup 挂接表无本系统程序残留（handle_ 前缀判据）。
    let residue = bpftool_cgroup_dump();
    println!("死后 bpftool 根 cgroup 挂接表：\n{residue}");
    assert!(
        !residue.contains("handle_"),
        "SIGTERM 后根 cgroup 仍有程序挂接残留：\n{residue}"
    );

    shell.finish().expect("壳收尾失败");
    drop(ctrl);
    target.stop_and_join();
    println!("sigterm 场景全绿：优雅停机 exit 0 + 执法消失 + 根 cgroup 无残留");
}

/// 场景 E（controller 被 SIGKILL 的死亡形态）：SIGKILL →
/// 无用户态停机代码运行，内核态存活性全凭 bpf_link 引用规则判决。
///
/// 实测结论（断言锁定的依据）：aya 0.14 下 SIGKILL → fd 全关 →
/// 未 pin 的 bpf_link 自动 detach → **执法随进程死**。若本场景红灯 =
/// 执法残留存活（controller 死后拦截仍在，属于行为变化，上报 owner）。
#[test]
fn controller_sigkill_postmortem_ebpf() {
    let _guard = ebpf_lock();
    if !env_or_skip("sigkill") {
        return;
    }

    let (addr, target) = workload::spawn_local_target(8).expect("起本地目标失败");
    let shell = workload::ScopeShell::spawn("p3sigkill", addr.port()).expect("起 scope 失败");

    // 基线：未注册直连成功。
    let (rc0, err0) = shell.wait_curl(0).expect("基线 curl 超时");
    assertion::is_ok(&rc0, &err0).expect("基线应直连成功");

    let inode = shell.cgroup_inode().expect("读 scope inode 失败");
    let base = tempfile::tempdir().expect("tempdir");
    let policy = Policy::block_connect("127.0.0.1", addr.port());
    let config_dir = base.path().join("config");
    std::fs::create_dir_all(&config_dir).expect("mkdir config 失败");
    let config_path = config_dir.join("p3sigkill.toml");
    policy.write(&config_path).expect("写配置失败");

    let mut ctrl = spawn_real_controller(&base, &policy, "p3sigkill.toml");
    register_ok(&ctrl, inode, &config_path);

    // 杀前铁证：执法必须在岗（EPERM + block 事件）。
    shell.signal("registered").expect("发 registered 失败");
    let (_rc1, err1) = shell.wait_curl(1).expect("被测探针超时");
    assertion::is_eperm(&err1).expect("杀前执法必须在岗：scope 内 connect EPERM");
    wait_event(
        &ctrl.log_dir,
        &inode.to_string(),
        "block",
        Duration::from_secs(5),
    )
    .expect("杀前 security.log 必须有 block 事件");

    // SIGKILL → 进程确死：信号终止（code()=None + signal()=SIGKILL），
    // 不是正常退出（Some(code) 会让"死后探测"的语义含混）。
    let status = ctrl
        .signal_and_wait(libc::SIGKILL, Duration::from_secs(10))
        .expect("发 SIGKILL 失败");
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(
        status.code(),
        None,
        "SIGKILL 应为信号终止（code()=None）；正常退出码 = 杀错了进程"
    );
    assert_eq!(
        status.signal(),
        Some(libc::SIGKILL as i32),
        "终止信号应为 SIGKILL"
    );

    // 【发现面 1】死后功能探测：scope 内 connect 死后形态。
    shell.signal("released").expect("发 released 失败");
    let (rc2, err2) = shell.wait_curl(2).expect("死后探测超时");
    println!("【发现】SIGKILL 后 scope 内 connect：rc={rc2} err={err2}");
    println!(
        "【解读】rc=0 → 执法随进程死（bpf_link 自动 detach 生效）；\
         rc!=0 → 执法残留存活（cgroup 挂接/内核 map 未随进程死）"
    );

    // 【发现面 2】死后内核态：根 cgroup 挂接表。
    let dump = bpftool_cgroup_dump();
    println!("【发现】死后 bpftool 根 cgroup 挂接表：\n{dump}");

    // 断言依据：实测执法随进程死。
    assertion::is_ok(&rc2, &err2).expect(
        "SIGKILL 后执法应随进程死（aya bpf_link fd 全关自动 detach）\
         ——若红：执法残留（残留条目/分裂态），上报 owner",
    );
    assert!(
        !dump.contains("handle_"),
        "SIGKILL 后根 cgroup 不应有程序残留（bpf_link 自动 detach）\
         ——若红：挂接残留（行为变化，上报 owner）：\n{dump}"
    );

    // 死后清场（无论发现结果）：新起 controller——根 cgroup Single 挂接
    // 替换掉任何残留 attach——再优雅停机 detach，保证全局无污染。
    let base2 = tempfile::tempdir().expect("tempdir");
    let mut sweeper = spawn_real_controller(&base2, &policy, "sweep.toml");
    sweeper.stop();
    let residue = bpftool_cgroup_dump();
    println!("清场后 bpftool 根 cgroup 挂接表：\n{residue}");
    assert!(
        !residue.contains("handle_"),
        "清场后根 cgroup 仍有程序残留（Single 替换+优雅停机未生效）：\n{residue}"
    );

    shell.finish().expect("壳收尾失败");
    drop(ctrl);
    target.stop_and_join();
    println!("sigkill 场景全绿：进程确死（SIGKILL 终止）+ 死后执法消失 + 清场复验");
}
