//! HTTPS 混沌场景族——proxy 深水区（真 eBPF + 真 proxy_proc）。
//!
//! 全链拓扑：certlab CA（0600 私钥，proxy_proc 强制校验）→ 真 proxy_proc
//!（数据面 127.0.0.1:8443 = eBPF redirect 目标；CA 双职：MITM 供证 + 客户端
//! `--cacert` 信任）→ 真 controller（Real 模式：加载 eBPF + pin
//! cgroup_lookup_map）→ chaos 上游（127.0.0.1 临时端口）→ 专用 scope 内
//! curl 三段探测（未注册直连 / 注册后被管 / 反注册复通）。
//!
//! 关键契约（读码核实）：
//! - **上游信任锚 = 系统根**（facade rustls_native_roots 固定路径）——
//!   certlab CA 天然不在其中：**一切 lab 证书（含"好"证书）上游验证必
//!   失败** → 502 + target_tls_error。缺陷族的价值 = 验证 rcgen 缺陷
//!   生成器过真实 TLS 栈 + 钉"缺陷种类不改变 proxy 侧归类"。
//! - 上游错误的三类 reason（客户端可见映射）：target_tls_error / connection_
//!   refused / connection_timeout → **502**；过滤 deny → 403；配置缺失
//!   → 503。
//! - **refresh_policy 原子装配置+CA**（从全局 CA 派生）：未配置容器的
//!   透明流量在 MITM 供证阶段即被 ca_error 掐断（TLS 层 drop）——
//!   透明路径 pre-MITM 不可能回 HTTP 503，现状为客户端 TLS 失败。
//! - 上游 host = SNI（域名唯一权威）、端口 = Host 头（resolved_target_
//!   port 优先级）。
//! - 无 SNI（URL 按字面 IP）→ MITM 拒握手（config_not_found 语义），
//!   客户端 TLS 失败、无 HTTP。
//!
//! 场景表：
//! | # | 场景 | 断言 |
//! |---|---|---|
//! | 1-5 | 上游证书矩阵（good/expired/self_signed/wrong_host/bad_key_usage） | 基线缺陷可见（curl 直连拒绝）→ 注册后 502 + target_tls_error |
//! | 6 | 上游拒连 | 502 + connection_refused |
//! | 7 | 上游握手断 | 502 + target_tls_error |
//! | 8 | 上游静默 | 30s connection_timeout → 502 |
//! | 9 | 上游慢速 | 502 + target_tls_error |
//! | 10 | 过滤默认 deny | 403 + deny 审计 |
//! | 11 | 容器未配置（透明路径） | TLS drop + ca_error 证据（pre-MITM 无 503） |
//! | 12 | 无 SNI | MITM 拒握手 → curl TLS 失败 |
//! | 13 | Host 头端口改写 | SNI 定 host、Host 定 port → localhost:1 → connection_refused |
//! | 14 | proxy 运行中被杀 | 存量连接死亡形态（rc≠0/无 HTTP/即时传播）+ 死后新连接 ECONNREFUSED（redirect 与 proxy 生命周期解耦复验） |
//!
//! eBPF 互斥纪律同 data_plane：进程内互斥锁 + 入口脚本（script/e2e.py）串行。
//!
//! CA 纪律：整个 rig 只用**一个** LabPki
//! ——签上游叶子、proxy MITM 供证、curl `--cacert` 三处必须同源。两个
//! LabPki 的 CA 同名（CN 固定）不同钥，curl 按 DN 命中"签发者"后错钥验签，
//! 症状为 rc=35 `asn1 encoding routines::EVP lib`（极具误导性——看似证书
//! 解析失败，实为 CA 错配）。

use agentsandbox_tests::harness::certlab::{DefectKind, LabPki, ServerCert};
use agentsandbox_tests::harness::chaos::Upstream;
use agentsandbox_tests::harness::env_probe;
use agentsandbox_tests::harness::orchestrator::{ControllerEnv, ControllerMode, ControllerProc};
use agentsandbox_tests::harness::policy::Policy;
use agentsandbox_tests::harness::proxyd::{ProxyEnv, ProxyProc};
use agentsandbox_tests::harness::workload::ScopeShell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// eBPF attach 全局态互斥（本测试二进制内串行）。
static EBPF_MUTEX: Mutex<()> = Mutex::new(());

fn ebpf_lock() -> MutexGuard<'static, ()> {
    EBPF_MUTEX.lock().unwrap_or_else(|p| p.into_inner())
}

/// 环境门控：env_probe 全绿 + 8443 可独占（被占=真实例在跑，SKIP）。
fn env_gate(name: &str) -> bool {
    let report = env_probe::probe();
    report.print();
    if !report.all_ok() {
        println!("SKIP {name}：环境不满足（修复指引见上方 [FAIL] 行）");
        return false;
    }
    match std::net::TcpListener::bind("127.0.0.1:8443") {
        Ok(l) => {
            drop(l);
            true
        }
        Err(e) => {
            println!("SKIP {name}：8443 不可独占（真实例在跑？）：{e}");
            false
        }
    }
}

/// 上游形态（chaos 五类 × 证书族经 Tls 变体传入）。
enum UpKind<'a> {
    Tls(&'a ServerCert),
    Refused,
    HandshakeFail,
    Silent,
    SlowTls,
    /// silent 的连接计数变体（proxy 被杀场景专用）：上游计数 ≥1 = proxy 已完成客户端
    /// 侧 MITM 并拨号上游，连接处于"悬空等待"态（proxy 30s 上游预算内）。
    SilentCounting,
}

/// [proxy] 段形态：allow / deny / 缺失（503 场景 = security-only TOML）。
enum ProxySection {
    Allow,
    Deny,
    Absent,
    /// default_policy=ask（2026-12——ask 决议场景）。
    Ask,
}

enum ShellKind {
    Https,
    NoSni,
    HostOverride,
    /// 显式 CONNECT 变体（2026-12）：curl -x 直连 proxy 端口——降级模式
    /// CONNECT 执法点场景专用（身份经 sockops 流表解析）。
    ConnectForm,
}

/// HTTPS 混沌场景底座：一次装配全链（CA → chaos → proxy_proc → controller →
/// scope 壳 → 注册）。teardown 按依赖逆序收敛。
struct HttpsRig {
    _base: tempfile::TempDir,
    rt: tokio::runtime::Runtime,
    upstream: Upstream,
    ctrl: ControllerProc,
    proxy: ProxyProc,
    shell: ScopeShell,
    scope_inode: u64,
    ca_cert: PathBuf,
    chaos_port: u16,
    /// SilentCounting 专用：上游已接受连接计数（其余形态恒 None）。
    upstream_conns: Option<Arc<AtomicUsize>>,
}

impl HttpsRig {
    /// `pki` 必须是**签发上游叶子证书的同一 LabPki**（CA 双职：MITM 供证 +
    /// 客户端 `--cacert` 信任，都从这里写文件）。另起炉灶生成第二个 LabPki
    /// 会造成同 DN 异钥错配——见文件头"CA 纪律"。
    fn spawn(
        tag: &str,
        pki: &LabPki,
        kind: UpKind<'_>,
        proxy_section: ProxySection,
        shell_kind: ShellKind,
    ) -> Self {
        Self::spawn_with_mode(tag, pki, kind, proxy_section, shell_kind, false)
    }

    /// 降级模式变体（2026-12）：AGENTSANDBOX_DECRYPT_ENABLED=false——
    /// 不解密 + 仅 host 维度求值 + 仅处理 CONNECT。
    fn spawn_decrypt_off(
        tag: &str,
        pki: &LabPki,
        kind: UpKind<'_>,
        proxy_section: ProxySection,
        shell_kind: ShellKind,
    ) -> Self {
        Self::spawn_with_mode(tag, pki, kind, proxy_section, shell_kind, true)
    }

    /// 通用装配（decrypt_off：系统级开关注入形态）。
    fn spawn_with_mode(
        tag: &str,
        pki: &LabPki,
        kind: UpKind<'_>,
        proxy_section: ProxySection,
        shell_kind: ShellKind,
        decrypt_off: bool,
    ) -> Self {
        let base = tempfile::tempdir().expect("tempdir");
        let ca_dir = base.path().join("ca");
        std::fs::create_dir_all(&ca_dir).expect("mkdir ca");
        let (ca_cert, ca_key) = pki.write_ca_files(&ca_dir).expect("写 CA 文件失败");

        // chaos 上游（rt 必须存活于 Upstream 整个生命周期——accept 循环
        // 是 rt 上的 tokio 任务）。
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let mut upstream_conns = None;
        let upstream = rt
            .block_on(async {
                match kind {
                    UpKind::Tls(c) => Upstream::spawn_tls(&c.cert_pem, &c.key_pem).await,
                    UpKind::Refused => Upstream::refused().await,
                    UpKind::HandshakeFail => Upstream::handshake_fail().await,
                    UpKind::Silent => Upstream::silent().await,
                    UpKind::SlowTls => Upstream::slow_tls().await,
                    UpKind::SilentCounting => {
                        let (up, conns) = Upstream::silent_counting().await?;
                        upstream_conns = Some(conns);
                        Ok(up)
                    }
                }
            })
            .expect("chaos 上游启动失败");
        let chaos_port = upstream.addr().port();

        // proxy_proc 先起（controller 注册时会经 UDS 下发 refresh_policy；
        // eBPF map pin 顺序无关——proxy 侧懒打开）。
        let proxy_sock = base.path().join("proxy.sock");
        let proxy_env = if decrypt_off {
            ProxyEnv::p4_decrypt_off(&proxy_sock, &ca_cert, &ca_key)
        } else {
            ProxyEnv::p4(&proxy_sock, &ca_cert, &ca_key)
        };
        let proxy = ProxyProc::spawn(proxy_env).expect("spawn proxy_proc 失败");

        // controller Real：加载 eBPF（含 sockops pin cgroup_lookup_map）。
        let ctrl = ControllerProc::spawn(ControllerEnv::full(base.path()), ControllerMode::Real)
            .expect("spawn controller 失败");

        // scope 壳（三段探测脚本；stage0 未注册直连）。
        let shell = match shell_kind {
            ShellKind::Https => ScopeShell::spawn_https(tag, chaos_port, &ca_cert),
            ShellKind::NoSni => ScopeShell::spawn_no_sni(tag, chaos_port),
            ShellKind::HostOverride => ScopeShell::spawn_host_override(tag, chaos_port, &ca_cert),
            ShellKind::ConnectForm => {
                ScopeShell::spawn_connect_form(tag, chaos_port, &ca_cert, 8443)
            }
        }
        .expect("起 scope 壳失败");

        // 等 stage0 完成（未注册直连的基线证据）再注册——redirect 生效
        // 不得打断基线段。
        let _ = shell.read_aux("rc0").expect("等待 stage0 超时");

        let policy = match proxy_section {
            ProxySection::Allow => {
                Policy::redirect_to_proxy("127.0.0.1", chaos_port).with_proxy_default("allow")
            }
            ProxySection::Deny => {
                Policy::redirect_to_proxy("127.0.0.1", chaos_port).with_proxy_default("deny")
            }
            ProxySection::Absent => Policy::redirect_to_proxy("127.0.0.1", chaos_port),
            ProxySection::Ask => {
                Policy::redirect_to_proxy("127.0.0.1", chaos_port).with_proxy_default("ask")
            }
        };
        let config_dir = base.path().join("config");
        std::fs::create_dir_all(&config_dir).expect("mkdir config");
        let config_path = config_dir.join(format!("{tag}.toml"));
        policy.write(&config_path).expect("写场景配置失败");

        let scope_inode = shell.cgroup_inode().expect("读 scope inode");
        let resp = ctrl
            .registrar()
            .register(scope_inode, &config_path.to_string_lossy())
            .expect("注册协议层应 ok");
        assert_eq!(resp.status, "ok");

        Self {
            _base: base,
            rt,
            upstream,
            ctrl,
            proxy,
            shell,
            scope_inode,
            ca_cert,
            chaos_port,
            upstream_conns,
        }
    }

    /// SilentCounting 专用判据：上游已接受连接计数。
    fn upstream_conn_count(&self) -> usize {
        let Some(conns) = &self.upstream_conns else {
            panic!("upstream_conn_count 仅 SilentCounting 形态可用");
        };
        conns.load(Ordering::Acquire)
    }

    /// SilentCounting 专用判据：等待上游收到 ≥n 个连接（杀 proxy 场景的
    /// 确定性时序依据——计数命中 = MITM 链路已建立且悬空等待）。
    fn wait_upstream_conn(&self, n: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.upstream_conn_count() >= n {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// 按依赖逆序收敛：壳收尾 → proxy 停 → controller 停（卸载 eBPF）→
    /// 上游停 → runtime 释放。
    fn teardown(self) {
        let HttpsRig {
            _base,
            rt,
            upstream,
            ctrl,
            proxy,
            shell,
            ..
        } = self;
        let _ = shell.finish();
        drop(proxy);
        drop(ctrl);
        upstream.stop();
        drop(upstream);
        drop(rt);
    }

    /// 注册态探测段（signal + 读 stage）。
    fn probe_redirected(&self) -> Stage {
        self.shell.signal("registered").expect("发 registered 失败");
        read_stage(&self.shell, 1)
    }

    /// 反注册 + 复通段。
    fn probe_released(&self) -> Stage {
        let resp = self
            .ctrl
            .registrar()
            .unregister(self.scope_inode)
            .expect("反注册协议层应 ok");
        assert_eq!(resp.status, "ok");
        self.shell.signal("released").expect("发 released 失败");
        read_stage(&self.shell, 2)
    }
}

/// 一段探测的完整证据。
struct Stage {
    rc: String,
    code: String,
    err: String,
    body: String,
}

fn read_stage(shell: &ScopeShell, n: u8) -> Stage {
    let rc = shell.read_aux(&format!("rc{n}")).expect("等段超时");
    let code = shell.read_aux(&format!("code{n}")).unwrap_or_default();
    let err = shell.read_aux(&format!("err{n}")).unwrap_or_default();
    let body = std::fs::read_to_string(shell.dir.join(format!("body{n}"))).unwrap_or_default();
    Stage {
        rc,
        code,
        err,
        body,
    }
}

/// 上游矩阵公共骨架：基线断言（直连形态）→ 502 + reason → 复通。
fn run_upstream_matrix(
    tag: &str,
    pki: &LabPki,
    kind: UpKind<'_>,
    baseline_ok: bool,
    reasons: &[&str],
    note: &str,
) {
    let _guard = ebpf_lock();
    if !env_gate(tag) {
        return;
    }
    let rig = HttpsRig::spawn(tag, pki, kind, ProxySection::Allow, ShellKind::Https);

    // 基线（未注册直连）：缺陷可见性 = curl 直连即拒绝（缺陷真实在场的
    // 活证）；好证书 = 直连 200。
    let s0 = read_stage(&rig.shell, 0);
    if baseline_ok {
        assert_eq!(
            s0.code, "200",
            "基线应直连 200（rc={} err={}）",
            s0.rc, s0.err
        );
    } else {
        assert_ne!(
            s0.rc, "0",
            "缺陷基线应直连失败（code={} err={})",
            s0.code, s0.err
        );
        assert_eq!(
            s0.code, "000",
            "基线失败应无 HTTP 响应（rc={} err={}）",
            s0.rc, s0.err
        );
    }

    // 被管段：redirect → MITM（lab CA 供证，curl --cacert 信任）→ 过滤
    // allow → 上游连接 → 上游错误 → 502。
    let s1 = rig.probe_redirected();
    assert_eq!(
        s1.code, "502",
        "[proxy] 上游异常应映射 502（{note}）：rc={} err={}",
        s1.rc, s1.err
    );
    rig.proxy
        .stderr_has_reason(reasons)
        .expect("上游审计 reason 缺失");

    // 反注册 → 直连复通（形态回到基线）。
    let s2 = rig.probe_released();
    if baseline_ok {
        assert_eq!(s2.code, "200", "反注册后应直连 200");
    } else {
        assert_ne!(s2.rc, "0", "反注册后直连形态应回到基线失败");
    }

    println!(
        "{tag} 场景全绿：基线({} 直连 rc={}) → 注册后 502 + {} → 反注册复通",
        if baseline_ok { "200" } else { "失败" },
        s0.rc,
        reasons[0]
    );
    rig.teardown();
}

// ---- 上游证书矩阵（#1-5）----

#[test]
fn upstream_good_lab_cert_untrusted_by_proxy() {
    let pki = LabPki::generate();
    let cert = pki.issue_server_cert("localhost");
    // 现状：proxy 上游信任锚 = 系统根，lab CA 不在其中——
    // 连"好"证书也 target_tls_error（502）。
    run_upstream_matrix(
        "goodcert",
        &pki,
        UpKind::Tls(&cert),
        true,
        &["target_tls_error", "TargetTlsError"],
        "lab CA 不在 proxy 系统根信任锚（行为锁定）",
    );
}

#[test]
fn upstream_expired_cert() {
    let pki = LabPki::generate();
    let cert = pki.issue_defect(DefectKind::Expired, "localhost");
    run_upstream_matrix(
        "expired",
        &pki,
        UpKind::Tls(&cert),
        false,
        &["target_tls_error", "TargetTlsError"],
        "过期证书",
    );
}

#[test]
fn upstream_self_signed_cert() {
    let pki = LabPki::generate();
    let cert = pki.issue_defect(DefectKind::SelfSigned, "localhost");
    run_upstream_matrix(
        "selfsigned",
        &pki,
        UpKind::Tls(&cert),
        false,
        &["target_tls_error", "TargetTlsError"],
        "自签证书",
    );
}

#[test]
fn upstream_wrong_host_cert() {
    let pki = LabPki::generate();
    let cert = pki.issue_defect(DefectKind::WrongHost, "localhost");
    run_upstream_matrix(
        "wronghost",
        &pki,
        UpKind::Tls(&cert),
        false,
        &["target_tls_error", "TargetTlsError"],
        "SAN 域名不匹配",
    );
}

#[test]
fn upstream_bad_key_usage_cert() {
    let pki = LabPki::generate();
    let cert = pki.issue_defect(DefectKind::BadKeyUsage, "localhost");
    run_upstream_matrix(
        "badkeyusage",
        &pki,
        UpKind::Tls(&cert),
        false,
        &["target_tls_error", "TargetTlsError"],
        "EKU 缺服务器认证",
    );
}

// ---- 混沌目标族（#6-9）----

#[test]
fn upstream_refused() {
    // 无叶子证书的混沌形态：单一 pki 贯穿（CA 仅供 MITM 供证 + 客户端信任）。
    let pki = LabPki::generate();
    run_upstream_matrix(
        "refused",
        &pki,
        UpKind::Refused,
        false,
        &["connection_refused", "ConnectionRefused"],
        "上游拒连（ECONNREFUSED）",
    );
}

#[test]
fn upstream_handshake_fail() {
    let pki = LabPki::generate();
    run_upstream_matrix(
        "hsfail",
        &pki,
        UpKind::HandshakeFail,
        false,
        &["target_tls_error", "TargetTlsError"],
        "上游握手期断连",
    );
}

/// 上游静默：TCP 通但零字节 → proxy 30s connection_timeout → 502。
/// 本场景三段（6s 基线超时 + 30s proxy 超时 + 6s 复通超时）≈ 45 秒。
#[test]
fn upstream_silent() {
    let pki = LabPki::generate();
    run_upstream_matrix(
        "silent",
        &pki,
        UpKind::Silent,
        false,
        &["connection_timeout", "ConnectionTimeout"],
        "上游静默（30s 超时预算）",
    );
}

#[test]
fn upstream_slow_tls() {
    let pki = LabPki::generate();
    run_upstream_matrix(
        "slowtls",
        &pki,
        UpKind::SlowTls,
        false,
        &["target_tls_error", "TargetTlsError"],
        "上游慢速握手",
    );
}

// ---- 过滤与协议（#10-13）----

/// #10 过滤默认 deny：MITM 完成（refresh 已装配置+CA）→ 请求头求值 →
/// default_policy=deny → 403 阻断页。
#[test]
fn filter_default_deny_403() {
    let _guard = ebpf_lock();
    if !env_gate("deny403") {
        return;
    }
    let pki = LabPki::generate();
    let cert = pki.issue_server_cert("localhost");
    let rig = HttpsRig::spawn(
        "deny403",
        &pki,
        UpKind::Tls(&cert),
        ProxySection::Deny,
        ShellKind::Https,
    );

    let s0 = read_stage(&rig.shell, 0);
    assert_eq!(s0.code, "200", "基线应直连 200");

    let s1 = rig.probe_redirected();
    assert_eq!(
        s1.code, "403",
        "default deny 应 403：rc={} err={} body={}",
        s1.rc, s1.err, s1.body
    );
    rig.proxy
        .stderr_has_reason(&["default_policy", "DefaultPolicy"])
        .expect("deny 审计 reason 缺失");

    let s2 = rig.probe_released();
    assert_eq!(s2.code, "200", "反注册后应直连 200");
    println!("deny403 场景全绿：直连 200 → 注册后 403 → 反注册复通");
    rig.teardown();
}

/// #11 容器未配置（security-only TOML：eBPF redirect 注册、refresh 未
/// 发）：现状——MITM 供证查表 miss（ca_error）→ TLS 层掐断。
/// 透明路径 pre-MITM 不可能回 HTTP 503（TLS 未建立无 HTTP 可言）。
#[test]
fn unconfigured_container_dropped_at_mitm() {
    let _guard = ebpf_lock();
    if !env_gate("noconf") {
        return;
    }
    let pki = LabPki::generate();
    let cert = pki.issue_server_cert("localhost");
    let rig = HttpsRig::spawn(
        "noconf",
        &pki,
        UpKind::Tls(&cert),
        ProxySection::Absent,
        ShellKind::Https,
    );

    let s0 = read_stage(&rig.shell, 0);
    assert_eq!(s0.code, "200", "基线应直连 200");

    let s1 = rig.probe_redirected();
    assert_ne!(s1.rc, "0", "未配置容器应 TLS 层失败而非 HTTP 响应");
    assert_eq!(s1.code, "000", "未配置容器不可能有 HTTP 响应（pre-MITM）");
    rig.proxy
        .stderr_has_reason(&["ca_error", "CaError", "config_not_found", "ConfigNotFound"])
        .expect("ca_error/config_not_found 证据缺失");

    let s2 = rig.probe_released();
    assert_eq!(s2.code, "200", "反注册后应直连 200");
    println!("未配置容器场景全绿：未配置容器 TLS drop（ca_error；现状：透明路径 pre-MITM 无 503）");
    rig.teardown();
}

/// #12 无 SNI（URL 按字面 IP → curl 不发 SNI）：MITM 无 SNI 即拒握手
///（config_not_found 语义），客户端 TLS 失败、无 HTTP 响应。
#[test]
fn no_sni_rejected_by_mitm() {
    let _guard = ebpf_lock();
    if !env_gate("nosni") {
        return;
    }
    let pki = LabPki::generate();
    let cert = pki.issue_server_cert("localhost");
    let rig = HttpsRig::spawn(
        "nosni",
        &pki,
        UpKind::Tls(&cert),
        ProxySection::Allow,
        ShellKind::NoSni,
    );

    let s0 = read_stage(&rig.shell, 0);
    assert_eq!(s0.code, "200", "基线（-k 直连 chaos）应 200");

    let s1 = rig.probe_redirected();
    assert_ne!(s1.rc, "0", "无 SNI 应被 MITM 拒握手（客户端 TLS 失败）");
    assert_eq!(s1.code, "000", "拒握手下不可能有 HTTP 响应");

    let s2 = rig.probe_released();
    assert_eq!(s2.code, "200", "反注册后应直连 200");
    println!("无 SNI 场景全绿：无 SNI → MITM 拒握手（客户端 TLS 失败）");
    rig.teardown();
}

/// #13 Host 头端口改写（SNI 权威性）：URL/SNI=localhost、Host=
/// localhost:1（无人监听）→ 上游 = localhost:1（host 取 SNI、port 取
/// Host 头）→ ECONNREFUSED → 502 + connection_refused。
#[test]
fn host_header_port_steers_upstream() {
    let _guard = ebpf_lock();
    if !env_gate("hosthdr") {
        return;
    }
    let pki = LabPki::generate();
    let cert = pki.issue_server_cert("localhost");
    let rig = HttpsRig::spawn(
        "hosthdr",
        &pki,
        UpKind::Tls(&cert),
        ProxySection::Allow,
        ShellKind::HostOverride,
    );

    let s0 = read_stage(&rig.shell, 0);
    assert_eq!(
        s0.code, "200",
        "基线（直连 chaos，Host 头被上游忽略）应 200"
    );

    let s1 = rig.probe_redirected();
    assert_eq!(
        s1.code, "502",
        "Host 指向 localhost:1 → 上游拒连 → 502：rc={} err={}",
        s1.rc, s1.err
    );
    rig.proxy
        .stderr_has_reason(&["connection_refused", "ConnectionRefused"])
        .expect("connection_refused 证据缺失（Host 端口改写生效的活证）");

    let s2 = rig.probe_released();
    assert_eq!(s2.code, "200", "反注册后应直连 200");
    println!("hosthdr 场景全绿：SNI 定 host + Host 定 port（localhost:1 → refused）");
    rig.teardown();
}

/// #14：proxy 运行中被杀——存量 MITM 连接的
/// 死亡形态 + 死后新连接形态。
///
/// 机制背景（读码核实）：
/// - proxy_proc **无信号处理器**：SIGTERM/SIGKILL 同为裸死，无优雅路径
///   之分——场景取 SIGKILL 为意外死亡规范型（一次测定即覆盖两者）。
/// - eBPF redirect 由 controller 挂接，与 proxy 生命周期完全解耦 →
///   proxy 死后新连接仍被改道到 8443 → 无监听 → ECONNREFUSED
///   （与场景「redirect 后 proxy 缺席 → ECONNREFUSED」互为印证；
///   redirect 在岗与 proxy 存活无关）。
/// - proxy 死亡 → 内核关闭其全部 socket → 客户端已建立的 TLS 连接收到
///   FIN/RST → curl 以非零 rc 结束（**死亡传播时延** = 杀到 rc1 出现的
///   耗时，即时通知则远小于 curl 自身 --max-time 40s）。
///
/// 时序判据（确定性，非竞速）：**stage0 直连同样被上游计数**，故必须
/// 先快照基线再等 +1；+1 = proxy 已完成客户端侧 MITM 并拨号上游，连接
/// 处于"悬空等待"态（proxy 30s 上游预算内）——命中即开杀，无固定
/// sleep 竞速。
///
/// 发现面：stage1 rc/err/code + 死亡传播时延 + proxy stderr
/// 尾行；stage2 保持注册态（released 仅是门控文件名，**不发反注册**）。
#[test]
fn proxy_killed_midflight_existing_connections() {
    let _guard = ebpf_lock();
    if !env_gate("proxykill") {
        return;
    }
    let pki = LabPki::generate();
    let mut rig = HttpsRig::spawn(
        "proxykill",
        &pki,
        UpKind::SilentCounting,
        ProxySection::Allow,
        ShellKind::Https,
    );

    // 基线：直连 silent 上游 = 超时（rc=28、code=000）——上游确实
    // 永不回话的活证（与 upstream_silent 同构）。
    let s0 = read_stage(&rig.shell, 0);
    assert_ne!(s0.rc, "0", "silent 基线应直连失败（上游永不回话）");
    assert_eq!(s0.code, "000", "silent 基线应无 HTTP 响应");

    // 被管段起手：MITM 建链 → proxy 拨上游 → 上游计数 +1。
    //
    // 计数基线快照：**stage0 的直连同样被上游计数**——不做快照直接等
    // ≥1 会被基线喂饱，SIGKILL 落在 stage1 curl 起跑前（stage1 将得到
    // rc=7 = 连接时 proxy 已死的 ECONNREFUSED 形态，而非存量连接
    // 死亡形态——假绿灯）。
    // 快照后等 +1：唯一可能的 +1 = stage1 经 proxy 的上游拨号。
    let conns_before = rig.upstream_conn_count();
    rig.shell.signal("registered").expect("发 registered 失败");
    assert!(
        rig.wait_upstream_conn(conns_before + 1, Duration::from_secs(15)),
        "15s 内上游应收到 stage1 经 proxy 的拨号（MITM 建链完成）——\
         未命中 = redirect/MITM 未生效，先修环境再看本场景"
    );

    // SIGKILL proxy → 进程确死（信号终止而非退出码）。
    let status = rig
        .proxy
        .signal_and_wait(libc::SIGKILL, Duration::from_secs(5))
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

    // 【发现面 1】存量连接死亡形态 + 死亡传播时延。
    // curl 自身 --max-time 40s：若内核未通知（FIN/RST 缺席），rc1 要到
    // 40s 才出现——时延 <10s 即为"内核即时通知"的断言面。
    let t_kill = Instant::now();
    let s1 = read_stage(&rig.shell, 1);
    let death_latency = t_kill.elapsed();
    println!(
        "【发现】存量连接死亡形态：rc={} code={} err={}",
        s1.rc, s1.code, s1.err
    );
    println!("【发现】死亡传播时延：{death_latency:?}（<10s = 内核 FIN/RST 即时通知客户端）");
    let proxy_tail = {
        let lines = rig.proxy.stderr_lines();
        let start = lines.len().saturating_sub(15);
        lines[start..].join("\n")
    };
    println!("【发现】proxy stderr 尾行（在途死亡无上游归类是预期）：\n{proxy_tail}");

    // 断言语义：存量连接必须死（非挂死）、无 HTTP 响应（502/403 是
    // proxy 活着才有的归类）、死亡即时传播（若 ≈40s = 挂死到 curl
    // max-time，内核未通知，属发现需上报）。
    assert_ne!(
        s1.rc, "0",
        "存量连接应随 proxy 死亡而终结（rc={} err={}）",
        s1.rc, s1.err
    );
    assert_eq!(
        s1.code, "000",
        "存量连接死亡不应产生 HTTP 响应（502/403 是 proxy 活着才有的归类）"
    );
    assert!(
        death_latency < Duration::from_secs(10),
        "死亡应即时传播到客户端（实测 {death_latency:?}；若 ≈40s = \
         挂死到 curl max-time，内核未通知，属发现需上报）"
    );

    // 【发现面 2】死后新连接形态：保持注册态（不发反注册——released
    // 仅是 shell stage2 的门控文件名），eBPF redirect 仍在岗 → 改道到
    // 8443 → 无监听 → ECONNREFUSED（curl rc=7）。
    rig.shell.signal("released").expect("发 released 失败");
    let s2 = read_stage(&rig.shell, 2);
    println!(
        "【发现】死后新连接（注册态未变）：rc={} code={} err={}",
        s2.rc, s2.code, s2.err
    );
    assert_eq!(
        s2.rc, "7",
        "死后新连接应 ECONNREFUSED（redirect 仍在岗、8443 无监听）——\
         若非 7 = redirect 随 proxy 死亡失效（与已锁定的两条证据矛盾：\
         data_plane.rs 场景 C「redirect 后 proxy 缺席 → 新连接 ECONNREFUSED」\
         和本文件 #14 机制注释「redirect 由 controller 挂接，与 proxy 生命\
         周期解耦」，属发现）"
    );
    assert_eq!(s2.code, "000", "死后新连接不应有 HTTP 响应");

    // 收敛：反注册（协议层 ok）→ teardown（壳收尾 → proxy 已死 stop 幂等
    // → controller 优雅停机卸载 eBPF → 上游停）。
    let resp = rig
        .ctrl
        .registrar()
        .unregister(rig.scope_inode)
        .expect("反注册协议层应 ok");
    assert_eq!(resp.status, "ok");
    rig.teardown();
    println!(
        "proxykill 场景全绿：存量连接死亡（rc={} 即时）+ 死后新连接 ECONNREFUSED + redirect 解耦复验",
        s1.rc
    );
}

// ---- 降级模式（2026-12，decrypt_enabled=false 经 proxy_proc env 注入）----

/// 场景 #15：降级模式透明 TLS **纯盲**——deny 策略经真链下发但不得执法
/// （非 CONNECT 全放过）。
///
/// 拨号语义（透明改道形态）：降级盲隧道按 **SNI:443** 拨号——原目标端口经
/// eBPF 改道后不可知（无 Host 可解密——生产 https=443 语义）。本机 443 若
/// 有既有服务（非 LabPki 证书）→ curl 拒绝（rc≠0）；443 空置 → ECONNREFUSED。
/// 两形态均**非 403**（deny 未执法）且**非 MITM**（MITM 则 curl 信任 LabPki
/// 动态证书 + Deny 给 403）——断言按此设计（环境容错）。端到端隧道连通性
/// 由场景 #16（CONNECT 形态——authority 携带端口）正面覆盖。
#[test]
fn decrypt_off_https_blind_tunnel() {
    let _guard = ebpf_lock();
    if !env_gate("decoff-tls") {
        return;
    }
    let pki = LabPki::generate();
    let cert = pki.issue_server_cert("localhost");
    let rig = HttpsRig::spawn_decrypt_off(
        "decoff-tls",
        &pki,
        UpKind::Tls(&cert),
        ProxySection::Deny,
        ShellKind::Https,
    );

    // 基线（未注册直连）：好证书 200。
    let s0 = read_stage(&rig.shell, 0);
    assert_eq!(
        s0.code, "200",
        "基线应直连 200（rc={} err={}）",
        s0.rc, s0.err
    );

    // 被测段：redirect → 降级模式透明 TLS 纯盲——SNI 仅路由，不解密、
    // 不求值、不审计。断言三面：
    //   1. 非 403（deny 未执法——全模式下 Deny 段必 403）；
    //   2. rc≠0（未被 MITM——MITM 则 curl 验 LabPki 动态证书成功）；
    //   3. proxy 证据（bypass 日志 + deny 审计缺席）。
    let s1 = rig.probe_redirected();
    assert_ne!(
        s1.code, "403",
        "降级模式 deny 不得执法（透明 TLS 不求值）；rc={} err={}",
        s1.rc, s1.err
    );
    assert_ne!(
        s1.rc, "0",
        "透明 TLS 不应被 MITM（MITM 则 curl 信任 LabPki 证书——实际纯盲隧道拨 SNI:443）；rc={} err={}",
        s1.rc,
        s1.err
    );

    // proxy 证据：bypass 运行日志在岗 + 零 deny 审计（纯盲不审计）。
    let lines = rig.proxy.stderr_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("bypass tunnel (decrypt disabled)")),
        "proxy stderr 应含纯盲隧道运行日志，实际尾部：\n{}",
        lines
            .iter()
            .rev()
            .take(25)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        !lines.iter().any(|l| l.contains("\"action\":\"deny\"")),
        "降级模式透明 TLS 不得产出 deny 审计（非 CONNECT 不求值不审计）"
    );

    // 反注册 → 直连复通。
    let s2 = rig.probe_released();
    assert_eq!(s2.code, "200", "反注册后应直连 200");
    rig.teardown();
    println!(
        "decoff-tls 全绿：deny 不执法（code={} rc={}）+ 非 MITM + 零审计 + bypass 日志",
        s1.code, s1.rc
    );
}

/// 场景 #16：降级模式 **CONNECT 唯一执法点**——curl -x 显式代理形态：
/// - deny 策略 → CONNECT host 维度求值 → **403 + deny 审计**；
/// - allow 策略 → 200 + 隧道内非 CONNECT 纯盲（端到端 TLS 直通 + 内部
///   零审计 + `connect tunnel blind` 日志）。
#[test]
fn connect_enforced_under_decrypt_off() {
    let _guard = ebpf_lock();
    if !env_gate("decoff-conn") {
        return;
    }
    let pki = LabPki::generate();
    let cert = pki.issue_server_cert("localhost");

    // ---- deny 段：CONNECT 执法在岗（403 + deny 审计）----
    let rig = HttpsRig::spawn_decrypt_off(
        "decoff-conn-deny",
        &pki,
        UpKind::Tls(&cert),
        ProxySection::Deny,
        ShellKind::ConnectForm,
    );
    // 未注册基线：CONNECT 经 proxy 构造上必经——fail-closed 503
    // （CONNECT 被拒时 curl 的 %{http_code}=000，响应码在错误文本——
    // 断言面为 err 含 "response 503"）。
    let s0 = read_stage(&rig.shell, 0);
    assert!(
        s0.err.contains("response 503"),
        "未注册 CONNECT 应 fail-closed 503（rc={} err={}）",
        s0.rc,
        s0.err
    );
    // 被测段：CONNECT 唯一执法点——host 维度求值 deny → 403。
    let s1 = rig.probe_redirected();
    assert!(
        s1.err.contains("response 403"),
        "降级模式 CONNECT 必须执法（host 维度求值 deny）；rc={} err={}",
        s1.rc,
        s1.err
    );
    let deny_lines = rig.proxy.stderr_lines();
    assert!(
        deny_lines.iter().any(|l| l.contains("\"action\":\"deny\"")),
        "CONNECT 执法应产出 deny 审计"
    );
    rig.teardown();

    // ---- allow 段：CONNECT 放行 + 隧道内部非 CONNECT 纯盲 ----
    let rig = HttpsRig::spawn_decrypt_off(
        "decoff-conn-allow",
        &pki,
        UpKind::Tls(&cert),
        ProxySection::Allow,
        ShellKind::ConnectForm,
    );
    let s1 = rig.probe_redirected();
    assert_eq!(
        s1.code, "200",
        "CONNECT allow 后隧道应端到端 TLS 直通；rc={} err={}",
        s1.rc, s1.err
    );
    let lines = rig.proxy.stderr_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("connect tunnel blind (decrypt disabled)")),
        "proxy stderr 应含隧道纯盲运行日志，实际尾部：\n{}",
        lines
            .iter()
            .rev()
            .take(25)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    // 审计面：CONNECT allow 审计在场（status=200）——**仅 CONNECT 层一条**
    // （隧道内部请求零审计）；stage0 未注册段的 503 deny 审计
    //（config_not_found）为合法 fail-closed 证据，不在本断言排除面。
    assert!(
        lines
            .iter()
            .any(|l| l.contains("\"method\":\"CONNECT\"") && l.contains("\"action\":\"allow\"")),
        "CONNECT allow 应产出一条 allow 审计（200），实际尾部：\n{}",
        lines
            .iter()
            .rev()
            .take(25)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    rig.teardown();
    println!("decoff-conn 全绿：CONNECT 执法（deny 403 + 审计）+ 放行隧道纯盲（200 + 内部零审计）");
}

/// 场景 #17（2026-12）：ask 经 **CONNECT 形态触发（全模式）**——
/// default=ask + curl -x：CONNECT 层 ask（放行 → 200）+ 隧道内 MITM 完整
/// 管道 → **内部 GET 再次触发 ask**（放行 → 转发上游）→ 上游 LabPki 证书
/// 不在 proxy 系统根信任锚（既有 goodcert 语义）→ 502 + target_tls_error。
/// 断言面：502 + **双 ask 决策日志**（method=CONNECT 与 method=GET）+
/// CONNECT 层 ask allow 审计 + 内部 target_tls_error 审计。
#[test]
fn ask_on_connect_full_mode() {
    let _guard = ebpf_lock();
    if !env_gate("ask-conn") {
        return;
    }
    let pki = LabPki::generate();
    let cert = pki.issue_server_cert("localhost");
    let rig = HttpsRig::spawn(
        "ask-conn",
        &pki,
        UpKind::Tls(&cert),
        ProxySection::Ask,
        ShellKind::ConnectForm,
    );

    // 未注册基线：CONNECT 经 proxy 构造上必经——fail-closed 503。
    let s0 = read_stage(&rig.shell, 0);
    assert!(
        s0.err.contains("response 503"),
        "未注册 CONNECT 应 fail-closed 503（rc={} err={}）",
        s0.rc,
        s0.err
    );

    // 被测段：CONNECT ask 放行 → 隧道 MITM → 内部 GET ask 放行 → 转发上游
    // → 上游证书不被系统根信任 → 502。
    let s1 = rig.probe_redirected();
    assert_eq!(
        s1.code, "502",
        "CONNECT 放行后内部请求经 MITM 管道转发上游——LabPki 证书不在系统根（goodcert 同语义）；rc={} err={}",
        s1.rc,
        s1.err
    );

    // 决策日志：双 ask 触发（CONNECT 层 + MITM 内部 GET）。
    let lines = rig.proxy.stderr_lines();
    let ask_connect = lines
        .iter()
        .any(|l| l.contains("ask decision:") && l.contains("method=CONNECT"));
    let ask_get = lines
        .iter()
        .any(|l| l.contains("ask decision:") && l.contains("method=GET"));
    assert!(
        ask_connect && ask_get,
        "应双 ask 决策（CONNECT 层 + 内部 GET），实际尾部：\n{}",
        lines
            .iter()
            .rev()
            .take(25)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );

    // 审计：CONNECT 层 ask allow（200）+ 内部转发失败 target_tls_error。
    assert!(
        lines
            .iter()
            .any(|l| l.contains("\"method\":\"CONNECT\"") && l.contains("\"reason\":\"ask\"")),
        "CONNECT 层应产出 ask allow 审计"
    );
    assert!(
        lines.iter().any(|l| l.contains("target_tls_error")),
        "内部转发失败应产出 target_tls_error 审计"
    );

    rig.teardown();
    println!("ask-conn 全绿：CONNECT 层 ask + 内部 GET ask（双触发）+ 502 + 双审计");
}

/// 场景 #18（2026-12）：**降级 × ask 交叉**——decrypt off + default=ask +
/// CONNECT 形态：ask 触发于降级模式唯一执法点（host 维度求值未命中）→
/// 放行 → 200 + 隧道纯盲端到端 TLS + CONNECT 层 ask allow 审计 +
/// 决策日志 method=CONNECT。
#[test]
fn decrypt_off_ask_connect() {
    let _guard = ebpf_lock();
    if !env_gate("decoff-ask") {
        return;
    }
    let pki = LabPki::generate();
    let cert = pki.issue_server_cert("localhost");
    let rig = HttpsRig::spawn_decrypt_off(
        "decoff-ask",
        &pki,
        UpKind::Tls(&cert),
        ProxySection::Ask,
        ShellKind::ConnectForm,
    );

    // 未注册基线：CONNECT fail-closed 503。
    let s0 = read_stage(&rig.shell, 0);
    assert!(
        s0.err.contains("response 503"),
        "未注册 CONNECT 应 fail-closed 503（rc={} err={}）",
        s0.rc,
        s0.err
    );

    // 被测段：CONNECT → host 维度求值未命中 → default ask → handler 放行
    // → 200 → 隧道纯盲（端到端 TLS——curl 验真上游 LabPki 证书）。
    let s1 = rig.probe_redirected();
    assert_eq!(
        s1.code, "200",
        "降级模式唯一执法点上的 ask 放行后应端到端直通 200；rc={} err={}",
        s1.rc,
        s1.err
    );

    // 决策日志：ask 触发于 CONNECT（唯一执法点）。
    let lines = rig.proxy.stderr_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("ask decision:") && l.contains("method=CONNECT")),
        "ask 决策日志应在 CONNECT 层触发，实际尾部：\n{}",
        lines
            .iter()
            .rev()
            .take(25)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );

    // 审计：CONNECT 层 ask allow（200）——隧道内部零审计（纯盲）。
    assert!(
        lines
            .iter()
            .any(|l| l.contains("\"method\":\"CONNECT\"")
                && l.contains("\"reason\":\"ask\"")
                && l.contains("\"action\":\"allow\"")),
        "CONNECT 层应产出 ask allow 审计（200）"
    );
    // 隧道内部纯盲：无内部请求审计（无 method=GET 条目）。
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("\"method\":\"GET\"") && l.contains("[AUDIT]")),
        "隧道内部请求不得产出审计（纯盲）"
    );

    rig.teardown();
    println!("decoff-ask 全绿：降级×ask 交叉（CONNECT 唯一执法点 ask 放行 + 200 + 纯盲零内部审计）");
}
