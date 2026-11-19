//! 可执行环境探测。
//!
//! 每项失败自带修复指引；探测本身不红灯——由场景层决定 skip 还是失败。
//! `probe().print()` 输出 ok/FAIL 矩阵，`all_ok()` 是数据面场景的门控。

use std::fs;
use std::path::Path;
use std::process::Command;

/// 单项探测结果。
pub struct ProbeItem {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
    /// 失败时的修复指引（自带可执行命令）。
    pub fix_hint: &'static str,
}

/// 探测报告。
pub struct ProbeReport {
    pub items: Vec<ProbeItem>,
}

impl ProbeReport {
    pub fn all_ok(&self) -> bool {
        self.items.iter().all(|i| i.ok)
    }

    pub fn failed(&self) -> impl Iterator<Item = &ProbeItem> {
        self.items.iter().filter(|i| !i.ok)
    }

    /// 打印 ok/FAIL 矩阵（含修复指引），供 `--show-output` 下人类/AI 直读。
    pub fn print(&self) {
        println!("== env probe ==");
        for i in &self.items {
            let mark = if i.ok { "ok  " } else { "FAIL" };
            println!(
                "  [{mark}] {name}: {detail}",
                name = i.name,
                detail = i.detail
            );
            if !i.ok {
                println!("         fix: {fix}", fix = i.fix_hint);
            }
        }
        println!(
            "== env probe: {n_ok}/{n} ok ==",
            n_ok = self.items.iter().filter(|i| i.ok).count(),
            n = self.items.len()
        );
    }
}

/// 运行全部探测项（不 panic）。
pub fn probe() -> ProbeReport {
    ProbeReport {
        items: vec![
            probe_root(),
            probe_lsm_bpf(),
            probe_btf(),
            probe_cgroup_v2(),
            probe_bpffs(),
            probe_systemd_run(),
            probe_curl(),
            probe_python3(),
            probe_clang(),
        ],
    }
}

fn probe_python3() -> ProbeItem {
    tool_version("python3", "python3 缺失：工作负载壳的 errno 精确探针依赖它")
}

fn probe_root() -> ProbeItem {
    let uid = unsafe { libc::getuid() };
    ProbeItem {
        name: "root",
        ok: uid == 0,
        detail: format!("uid={uid}"),
        fix_hint: "数据面场景需要 root（加载 eBPF）：sudo -i 后重跑",
    }
}

fn probe_lsm_bpf() -> ProbeItem {
    // securityfs 默认不挂载：root 下先尝试挂载，失败不视为错误。
    let _ = Command::new("mount")
        .args(["-t", "securityfs", "securityfs", "/sys/kernel/security"])
        .status();
    match fs::read_to_string("/sys/kernel/security/lsm") {
        Ok(list) => {
            let has = list.split(',').any(|t| t.trim() == "bpf");
            ProbeItem {
                name: "lsm-bpf",
                ok: has,
                detail: list.trim().to_string(),
                fix_hint: "bpf 不在激活 LSM 列表：Windows 侧 .wslconfig 加 kernelCommandLine = \
lsm=capability,landlock,yama,safesetid,selinux,bpf 后 wsl --shutdown",
            }
        }
        Err(e) => ProbeItem {
            name: "lsm-bpf",
            ok: false,
            detail: format!("无法读 /sys/kernel/security/lsm: {e}"),
            fix_hint:
                "mount -t securityfs securityfs /sys/kernel/security 后重试",
        },
    }
}

fn probe_btf() -> ProbeItem {
    let p = "/sys/kernel/btf/vmlinux";
    let ok = Path::new(p).exists();
    ProbeItem {
        name: "btf",
        ok,
        detail: if ok { p.to_string() } else { "缺失".to_string() },
        fix_hint: "BTF 缺失：security crate 的 LSM attach 会失败（无 BTF 环境下加载即报错）",
    }
}

fn probe_cgroup_v2() -> ProbeItem {
    let mut st = unsafe { std::mem::zeroed::<libc::statfs>() };
    let rc = unsafe { libc::statfs(c"/sys/fs/cgroup".as_ptr(), &mut st) };
    // CGROUP2_SUPER_MAGIC
    let ok = rc == 0 && st.f_type == 0x6367_7270;
    ProbeItem {
        name: "cgroup-v2",
        ok,
        detail: format!("f_type={:#x}", st.f_type),
        fix_hint: "cgroup v2 统一层级是 eBPF attach 的前提（ROOT_CGROUP_PATH）",
    }
}

fn probe_bpffs() -> ProbeItem {
    let mut st = unsafe { std::mem::zeroed::<libc::statfs>() };
    let rc = unsafe { libc::statfs(c"/sys/fs/bpf".as_ptr(), &mut st) };
    // BPF_FS_MAGIC
    let ok = rc == 0 && st.f_type == 0xcafe_4a11;
    ProbeItem {
        name: "bpffs",
        ok,
        detail: format!("f_type={:#x}", st.f_type),
        fix_hint: "mount -t bpf bpf /sys/fs/bpf（controller 会 pin cgroup_lookup_map 到此处）",
    }
}

fn tool_version(name: &'static str, hint: &'static str) -> ProbeItem {
    let out = Command::new(name).arg("--version").output();
    let (ok, detail) = match out {
        Ok(o) if o.status.success() => {
            let first = String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            (true, first)
        }
        Ok(o) => (false, format!("exit={}", o.status)),
        Err(e) => (false, format!("exec 失败: {e}")),
    };
    ProbeItem {
        name,
        ok,
        detail,
        fix_hint: hint,
    }
}

fn probe_systemd_run() -> ProbeItem {
    tool_version(
        "systemd-run",
        "systemd-run 缺失：专用 scope cgroup 创建依赖它（PID1 须为 systemd）",
    )
}

fn probe_curl() -> ProbeItem {
    tool_version("curl", "curl 缺失：工作负载壳的流量驱动依赖它")
}

fn probe_clang() -> ProbeItem {
    let clang = tool_version(
        "clang",
        "clang 缺失：security build.rs 会静默降级 stub（空字节码），数据面全部失真",
    );
    let bpftool = Command::new("bpftool").arg("version").output();
    let bpftool_ok = matches!(&bpftool, Ok(o) if o.status.success());
    let mut item = clang;
    if !bpftool_ok {
        item.ok = false;
        item.detail = format!("{}; bpftool 缺失", item.detail);
        item.fix_hint = "clang/bpftool 任一缺失都会让 build.rs 生成空 stub：安装 clang 与 bpftool";
    }
    item
}
