//! 场景：环境探测报告（不测业务：探测本机能否满足 eBPF 测试前置）。
//!
//! 永远运行、永不红灯——探测失败只打印（修复指引附后）；
//! 环境门控由数据面场景（first_light 等）消费 `all_ok()` 决定 skip。

use agentsandbox_tests::harness::env_probe;

#[test]
fn env_probe_report() {
    let report = env_probe::probe();
    report.print();

    // 探测器自身健康：全部 9 项必须被探测到（缺项=探测器腐烂，红灯）。
    assert_eq!(
        report.items.len(),
        9,
        "探测器必须覆盖全部 9 项（root/lsm-bpf/btf/cgroup-v2/bpffs/systemd-run/curl/python3/clang）"
    );

    if !report.all_ok() {
        println!("\nNOTE: 环境不满足，数据面场景将 SKIP。失败项修复指引见上方 [FAIL] 行。\n");
    }
}
