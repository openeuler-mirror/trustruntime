//! 管理面生命周期场景族（Stub 模式：不依赖 root/eBPF）。
//!
//! 编排 = 真 controller 二进制（**Stub 模式**：CLANG 指向不存在路径构建
//! 出的空字节码 → 不加载任何程序但 loaded=true → set_proxy/策略镜像全
//! 走用户态，不依赖 root / bpffs / LSM）+ harness 内 FakeProxy 管理面
//! 对端 + Registrar 注册客户端。唯一环境门槛是 BTF：`load_programs`
//! 对 LSM 程序组无条件解析 /sys/kernel/btf/vmlinux。
//!
//! 场景表（#4/#6 语义存疑：锁定当前行为，取舍待 owner 拍板）：
//! | # | 场景 | 断言面 |
//! |---|---|---|
//! | 1 | 注册链 | refresh_policy 帧到 proxy：container_id + filter_config + request_id 形态 |
//! | 2 | 反注册链 | remove_container 帧 + request_id 形态；security-only 注册不发帧 |
//! | 3 | 热更链 | mtime 轮询（2s）→ 新 filter_config 帧 |
//! | 4 | 热更删 [security] 段 |proxy 链路照发、无 eBPF 刷新输出（sp=None 静默跳过） |
//! | 5 | 畸形帧 | 坏 JSON / 未知 msg_type / 缺 config_path → 无响应即关 + controller 存活 |
//! | 6 | 坏配置路径注册 |协议层恒 ok + "failed to read config" stderr 证据 |
//! | 7 | proxy-down | 无 proxy 对端 + [proxy] 段：恒 ok + "send to proxy failed" + 未 add_watch（热更不触发，行计数断言） |
//! | 8 | 启动失败矩阵 | 五 env 逐一缺失 → ExitedEarly(code=1) + stderr 点名缺失项 |
//!
//! 语义类断言说明：旧 eBPF 策略是否保留（#4）等需要数据面观测的场景
//! 属数据面场景族（data_plane.rs / https_chaos.rs）；本文件只锁定协议与管理面行为。

use agentsandbox_tests::harness::orchestrator::{
    ControllerEnv, ControllerMode, ControllerProc, FakeProxy, SpawnError,
};
use agentsandbox_tests::harness::policy::Policy;
use agentsandbox_tests::harness::registration::RawOutcome;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// stub controller 的唯一环境门槛（load_programs 无条件解析 BTF）。
fn btf_available() -> bool {
    std::path::Path::new("/sys/kernel/btf/vmlinux").exists()
}

fn skip_if_no_btf(test_name: &str) {
    if !btf_available() {
        println!(
            "SKIP {test_name}：stub controller 需 BTF（/sys/kernel/btf/vmlinux），\
             load_programs 对 LSM 程序组无条件解析"
        );
    }
}

/// 轮询等待 stderr 出现至少 n 行含 pat 的行（异步 eprintln 的会合点）。
fn wait_stderr_count(ctrl: &ControllerProc, pat: &str, n: usize, timeout: Duration) -> usize {
    let deadline = Instant::now() + timeout;
    loop {
        let count = ctrl
            .stderr_lines()
            .iter()
            .filter(|l| l.contains(pat))
            .count();
        if count >= n || Instant::now() >= deadline {
            return count;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// 单场景装配：tempdir base + 配置文件 + stub controller + 可选 FakeProxy。
/// Drop 顺序（逆序）：proxy → controller（SIGTERM 优雅停机）→ base 目录。
struct Rig {
    _base: tempfile::TempDir,
    ctrl: ControllerProc,
    proxy: Option<FakeProxy>,
    config_path: PathBuf,
}

impl Rig {
    /// `with_proxy=false` 起无对端形态（#7 proxy-down 场景）。
    fn spawn(policy: &Policy, name: &str, with_proxy: bool) -> Rig {
        let base = tempfile::tempdir().expect("tempdir");
        let config_dir = base.path().join("config");
        std::fs::create_dir_all(&config_dir).expect("mkdir config");
        let config_path = config_dir.join(format!("{name}.toml"));
        policy.write(&config_path).expect("写场景配置失败");

        let proxy = if with_proxy {
            Some(FakeProxy::spawn(&base.path().join("proxy.sock")).expect("FakeProxy bind 失败"))
        } else {
            None
        };
        let env = ControllerEnv::full(base.path());
        let ctrl =
            ControllerProc::spawn(env, ControllerMode::Stub).expect("spawn stub controller 失败");
        Rig {
            _base: base,
            ctrl,
            proxy,
            config_path,
        }
    }

    fn config_path_str(&self) -> String {
        self.config_path.to_string_lossy().into_owned()
    }

    fn frames(&self) -> Vec<serde_json::Value> {
        self.proxy
            .as_ref()
            .expect("本场景未装配 FakeProxy")
            .parsed_messages()
    }

    fn frame_count(&self) -> usize {
        self.proxy
            .as_ref()
            .map(|p| p.parsed_messages().len())
            .unwrap_or(0)
    }

    fn wait_frames(&self, n: usize, timeout: Duration) -> bool {
        self.proxy
            .as_ref()
            .expect("本场景未装配 FakeProxy")
            .wait_at_least(n, timeout)
    }
}

/// #1 注册链：refresh_policy 帧必须携带 container_id + filter_config，
/// request_id 形态 "config-{cid}-{millis}"（management.rs 现状）。
#[test]
fn register_chain_delivers_filter_config_to_proxy() {
    skip_if_no_btf("register_chain");
    if !btf_available() {
        return;
    }
    let rig = Rig::spawn(
        &Policy::allow_direct().with_proxy_default("deny"),
        "register",
        true,
    );
    let resp = rig
        .ctrl
        .registrar()
        .register(12345, &rig.config_path_str())
        .expect("注册协议层应 ok");
    assert_eq!(resp.status, "ok");

    assert!(
        rig.wait_frames(1, Duration::from_secs(5)),
        "refresh_policy 帧未送达 FakeProxy（frames={:?}）",
        rig.frames()
    );
    let frames = rig.frames();
    assert_eq!(frames[0]["msg_type"], "refresh_policy");
    assert_eq!(frames[0]["payload"]["container_id"]["cgroup_id"], 12345);
    assert_eq!(
        frames[0]["payload"]["filter_config"]["default_policy"],
        "deny"
    );
    let rid = frames[0]["request_id"].as_str().unwrap_or("");
    assert!(
        rid.starts_with("config-12345-"),
        "request_id 形态漂移（现状 config-{{cid}}-{{millis}}）：{rid}"
    );
}

/// #2 反注册链：unregister 无条件下发 remove_container 帧；
/// security-only 注册不发任何 proxy 帧（refresh 只在 [proxy] 段在场时发）。
#[test]
fn unregister_chain_sends_remove_container() {
    skip_if_no_btf("unregister_chain");
    if !btf_available() {
        return;
    }
    let rig = Rig::spawn(&Policy::allow_direct(), "unregister", true);
    let registrar = rig.ctrl.registrar();
    let resp = registrar
        .register(777, &rig.config_path_str())
        .expect("注册应 ok");
    assert_eq!(resp.status, "ok");
    // security-only 配置：注册链不应发 proxy 帧（阴性断言，500ms 会合窗口）。
    assert!(
        !rig.wait_frames(1, Duration::from_millis(500)),
        "security-only 注册不应发 proxy 帧（frames={:?}）",
        rig.frames()
    );

    let resp = registrar.unregister(777).expect("反注册协议层应 ok");
    assert_eq!(resp.status, "ok");
    assert!(
        rig.wait_frames(1, Duration::from_secs(5)),
        "remove_container 帧未送达（frames={:?}）",
        rig.frames()
    );
    let frames = rig.frames();
    assert_eq!(frames[0]["msg_type"], "remove_container");
    assert_eq!(frames[0]["payload"]["container_id"]["cgroup_id"], 777);
    let rid = frames[0]["request_id"].as_str().unwrap_or("");
    assert!(
        rid.starts_with("remove-777-"),
        "request_id 形态漂移（现状 remove-{{cid}}-{{millis}}）：{rid}"
    );
}

/// #3 热更链：ConfigMonitor mtime 轮询（2s）探测 hot_rewrite
/// → 新 refresh_policy 帧（default_policy 变化可观测）。
#[test]
fn hot_update_pushes_new_filter_config() {
    skip_if_no_btf("hot_update");
    if !btf_available() {
        return;
    }
    let rig = Rig::spawn(
        &Policy::allow_direct().with_proxy_default("allow"),
        "hot_update",
        true,
    );
    rig.ctrl
        .registrar()
        .register(42, &rig.config_path_str())
        .expect("注册应 ok");
    assert!(rig.wait_frames(1, Duration::from_secs(5)), "初始帧未送达");
    let baseline = rig.frame_count();

    // 热更：allow → deny（hot_rewrite 先 remove 再 write，mtime 必然前进）。
    Policy::allow_direct()
        .with_proxy_default("deny")
        .hot_rewrite(&rig.config_path)
        .expect("热更重写失败");

    assert!(
        rig.wait_frames(baseline + 1, Duration::from_secs(12)),
        "热更帧未送达（mtime 轮询 2s + 应用链，12s 超时；frames={:?}）",
        rig.frames()
    );
    let frames = rig.frames();
    let new_frame = &frames[baseline];
    assert_eq!(new_frame["msg_type"], "refresh_policy");
    assert_eq!(new_frame["payload"]["container_id"]["cgroup_id"], 42);
    assert_eq!(
        new_frame["payload"]["filter_config"]["default_policy"],
        "deny"
    );
}

/// #4（锁定当前行为，语义存疑待 owner 拍板）：热更删 [security] 段——controller 现状为
/// "sp=None → 静默跳过 eBPF 更新"（旧策略保留）；[proxy] 段在场则照发。
/// 断言面：proxy 帧照发（热更链路处理了该文件）+ 无 eBPF 刷新输出 +
/// controller 存活。"旧策略保留"的数据面证据属 data_plane.rs 的场景。
#[test]
fn hot_update_delete_security_keeps_proxy_pipeline() {
    skip_if_no_btf("delete_security");
    if !btf_available() {
        return;
    }
    let initial = Policy::block_connect("127.0.0.1", 9999).with_proxy_default("allow");
    let rig = Rig::spawn(&initial, "delete_security", true);
    rig.ctrl
        .registrar()
        .register(9, &rig.config_path_str())
        .expect("注册应 ok");
    assert!(rig.wait_frames(1, Duration::from_secs(5)), "初始帧未送达");
    let baseline = rig.frame_count();

    // 本场景形态：删 [security] 段，[proxy] 段改为 deny。
    Policy::allow_direct()
        .with_proxy_default("deny")
        .without_security()
        .hot_rewrite(&rig.config_path)
        .expect("热更重写失败");

    assert!(
        rig.wait_frames(baseline + 1, Duration::from_secs(12)),
        "删 security 段后 proxy 帧必须照发（热更链路处理了该文件）：{:?}",
        rig.frames()
    );
    let frames = rig.frames();
    assert_eq!(
        frames[baseline]["payload"]["filter_config"]["default_policy"],
        "deny"
    );

    // sp=None 分支静默跳过（无刷新输出 = 旧 eBPF 策略未被动过）。
    assert!(
        !rig.ctrl.stderr_contains("eBPF refresh failed"),
        "sp=None 应静默跳过 eBPF 更新，不应出现刷新失败输出"
    );
    assert!(!rig.ctrl.stderr_contains("config parse failed"));

    // controller 存活（轻量探针：坏路径注册恒 ok 即 sock listener 在服务）。
    let resp = rig
        .ctrl
        .registrar()
        .register(10, "/nonexistent-config-probe.toml")
        .expect("热更后 controller 必须存活");
    assert_eq!(resp.status, "ok");
}

/// #5 畸形帧矩阵（协议现状）：三类畸形帧均无响应即关连接，
/// 且 controller 必须存活、正常链路恢复。
#[test]
fn malformed_frames_close_without_response() {
    skip_if_no_btf("malformed_frames");
    if !btf_available() {
        return;
    }
    let rig = Rig::spawn(&Policy::allow_direct(), "malformed", true);
    let registrar = rig.ctrl.registrar();
    for case in [
        "this is not json",
        r#"{"msg_type":"wat","container_id":{"cgroup_id":1}}"#,
        r#"{"msg_type":"register","container_id":{"cgroup_id":1}}"#,
    ] {
        let outcome = registrar.raw(case).expect("raw 发送失败");
        assert_eq!(
            outcome,
            RawOutcome::Closed,
            "畸形帧[{case}]现状应为无响应即关连接"
        );
    }

    // 存活 + 正常链路恢复：有效注册仍得 ok。
    let resp = registrar
        .register(11, &rig.config_path_str())
        .expect("畸形矩阵后 controller 必须仍可服务");
    assert_eq!(resp.status, "ok");
}

/// #6（锁定当前行为，语义存疑待 owner 拍板）：注册响应恒 ok——坏配置路径只在 stderr 留证。
/// 注册链在读取失败处早退：不发 proxy 帧、不进注册表。
#[test]
fn bad_config_path_returns_ok_with_stderr_evidence() {
    skip_if_no_btf("bad_config_path");
    if !btf_available() {
        return;
    }
    let rig = Rig::spawn(&Policy::allow_direct(), "bad_config_path", true);
    let resp = rig
        .ctrl
        .registrar()
        .register(12, "/nonexistent-agentsandbox/no-such.toml")
        .expect("协议层应回 ok（注册响应恒 ok）");
    assert_eq!(resp.status, "ok");

    let hits = wait_stderr_count(
        &rig.ctrl,
        "failed to read config",
        1,
        Duration::from_secs(3),
    );
    assert!(
        hits >= 1,
        "证据面：stderr 应有读取失败记录（实际 {hits} 行）"
    );
    // 读取失败早退 → 不发 proxy 帧。
    assert!(
        !rig.wait_frames(1, Duration::from_millis(500)),
        "坏路径注册不应发 proxy 帧（frames={:?}）",
        rig.frames()
    );
}

/// #7 proxy-down：[proxy] 段在场但 proxy_sock 无对端——
/// 注册仍回 ok；eBPF 回滚 + 早退（不 add_watch）。
/// 行计数断言：注册与热更共用 "send to proxy failed" 输出（两者都出自
/// send_filter_config_to_proxy），只有行计数能区分"热更被意外触发"。
#[test]
fn proxy_down_registration_ok_and_hot_update_skipped() {
    skip_if_no_btf("proxy_down");
    if !btf_available() {
        return;
    }
    // 无 FakeProxy：proxy.sock 不存在 → UnixSocketSender connect 失败。
    let policy = Policy::block_connect("127.0.0.1", 9999).with_proxy_default("deny");
    let rig = Rig::spawn(&policy, "proxy_down", false);
    let resp = rig
        .ctrl
        .registrar()
        .register(13, &rig.config_path_str())
        .expect("协议层应回 ok（proxy-down 现状：回滚但恒 ok）");
    assert_eq!(resp.status, "ok");

    let reg_hits = wait_stderr_count(&rig.ctrl, "send to proxy failed", 1, Duration::from_secs(3));
    assert!(
        reg_hits >= 1,
        "回滚证据：注册链 proxy 发送失败应落 stderr（实际 {reg_hits} 行）"
    );

    // 注册在 proxy 发送失败处早退 → 未 add_watch → 热更该文件不触发
    // 任何处理（2 个轮询周期 + 应用余量 = 5s 观测窗）。
    Policy::allow_direct()
        .with_proxy_default("alert")
        .hot_rewrite(&rig.config_path)
        .expect("热更重写失败");
    std::thread::sleep(Duration::from_secs(5));
    let after_hits = rig
        .ctrl
        .stderr_lines()
        .iter()
        .filter(|l| l.contains("send to proxy failed"))
        .count();
    assert_eq!(
        after_hits, reg_hits,
        "proxy-down 注册早退后文件不应被 watch：热更不得触发新的 proxy 发送"
    );
    assert!(
        !rig.ctrl
            .stderr_contains("config change for unregistered path"),
        "未注册路径不应产生任何变更处理输出"
    );

    // controller 存活：反注册仍 ok（发帧失败同样只落 stderr）。
    let resp = rig
        .ctrl
        .registrar()
        .unregister(13)
        .expect("proxy-down 后反注册协议层应 ok");
    assert_eq!(resp.status, "ok");
    assert!(
        rig.ctrl
            .stderr_contains("container unregister: send to proxy failed"),
        "反注册发帧失败应落 stderr"
    );
}

/// #8 启动失败矩阵：五 env 逐一缺失 → 进程立即退出（code=1）+
/// stderr 点名缺失项（main.rs from_env 校验现状）。
#[test]
fn startup_fails_fast_on_missing_env() {
    skip_if_no_btf("startup_matrix");
    if !btf_available() {
        return;
    }
    let keys = [
        "AGENTSANDBOX_CONFIG_DIR",
        "AGENTSANDBOX_SOCK_PATH",
        "AGENTSANDBOX_PROXY_SOCK",
        "AGENTSANDBOX_LOG_DIR",
        "AGENTSANDBOX_LOG_LEVEL",
    ];
    for key in keys {
        let base = tempfile::tempdir().expect("tempdir");
        let env = ControllerEnv::full(base.path()).omit(key);
        match ControllerProc::spawn(env, ControllerMode::Stub) {
            Err(SpawnError::ExitedEarly {
                code: Some(1),
                stderr_tail,
            }) => {
                assert!(
                    stderr_tail.contains(key),
                    "stderr 应点名缺失的 {key}（ExitedEarly 证据面）：\n{stderr_tail}"
                );
            }
            Err(e) => panic!("omit {key}：应 ExitedEarly(code=1)，实际 {e}"),
            Ok(_) => panic!("omit {key}：缺必填 env 竟然 spawn 成功"),
        }
    }
}
