#!/usr/bin/env python3
"""AgentSandbox E2E 测试防护网入口（分层薄封装；架构与纪律见
integration_tests/README.md）。

用法（分层递进，后者包含前者；红绿灯即结论，环境不满足时测试自身
打印 SKIP + 修复指引，不是代码坏了）：

    ./script/e2e.py             # = probe：编译门禁 + 环境探测 + eBPF 拦截验证 + 日志失败注入（~15s）
    ./script/e2e.py probe       # 同上
    ./script/e2e.py gate        # 日常门禁：+ harness 单测 + 管理面场景（~30s）
    ./script/e2e.py full        # nightly 全量：+ 数据面真 eBPF + HTTPS 混沌
                                #   （真 proxy_proc，~5 分钟）
    ./script/e2e.py --list      # 打印各层构成后退出

编译门禁：前两步为全 workspace 构建——
    1. cargo build --workspace（debug + x86_64）：覆盖全部业务 crate 的
       lib+bin（含 hook/inference——不在测试依赖树上的两个盲区），且
       cargo 自身的增量检查保证 target/ 下 controller/proxy_proc 等
       二进制必然新鲜，堵死 harness ensure_*_bin"存在即用"的缓存短路
       （改坏代码但旧二进制在 → 测试照绿的假门禁）；
    2. stub controller 构建（CLANG stub + target-stub/，与
       orchestrator.rs ensure_controller_bin 同参数）：为管理面 Stub 场景
       保鲜 target-stub/ 下的二进制（workspace 构建不触碰该目录）。
    上库门禁因此闭环：编译不过 → 第一步红灯即停，测试不再执行。

与 script/build.sh 的分工（有意不一致）：build.sh 是生产装配
（release + aarch64 交叉默认 + script/out/ 收集），e2e.py 是本机防护网
（debug + x86_64 原生 + 编译门禁 + 场景）。release/aarch64 维度（交叉
链接器、平台条件编译差异）不属本机防护网职责，仍归 build.sh。

输出形态（AI 上下文友好，默认安静——安静成功、喧闹失败）：
    默认（安静）模式每步仅一行进展（ok/SKIP 数），全绿输出只有
    步骤行 + 汇总表（实测 full 从 563 行压到 ~15 行）；SKIP 时附加
    [FAIL]/修复指引行（黄灯自愈信息保留）；失败时完整 dump 该步
    stdout+stderr（证据面零裁剪）。--verbose 恢复逐步全量透传。
结尾输出汇总表（每步 结果/耗时/用例 过/败/跳 + 合计行）+ 失败用例
清单（若有）+ 总结论一行。用例计数解析自 cargo 权威行
"test result: ... N passed; M failed"；失败用例名取自 "test <名> ... FAILED"
行；"跳过" 为场景级环境 SKIP（cargo 计为通过，属成功子集）。

退出码（红黄绿灯即结论）：
    0   绿灯——全部通过且无场景被跳过
    3   黄灯——全部通过，但有场景因环境不满足被 SKIP（修复指引在上方
        [FAIL] 行；修好环境后重跑）
    其他 红灯——cargo 失败的原始退出码（汇总表标出失败步）

选项：
    --target <triple>   覆盖默认 x86_64-unknown-linux-gnu

本脚本吸收的环境细节（详见 integration_tests/README.md 硬纪律节）：
    1. 显式 --target：仓内 .cargo/config.toml 默认 aarch64 交叉编译，
       本机防护网必须跑 x86_64 原生 target；
    2. --test-threads=1：eBPF attach 为全局态（Single 模式互斥），数据面
       场景天然串行；
    3. root/bpffs/BTF/LSM-bpf 等前置由 env_probe 自动探测（含 bpffs 重挂
       指引），本脚本不做二次判断——只统计 SKIP 并汇成黄灯。
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

PKG = "agentsandbox-tests"
DEFAULT_TARGET = "x86_64-unknown-linux-gnu"
HARNESS_ARGS = ["--test-threads=1", "--show-output"]
EXIT_YELLOW = 3  # 全绿但有 SKIP（环境未满足）

# workspace 根（脚本在 <ws>/script/ 下）；cargo 与相对路径都锚定于此，
# 从任意目录调用本脚本均成立。
WORKSPACE = Path(__file__).resolve().parent.parent

# stub controller 构建参数——与 orchestrator.rs ensure_controller_bin
# (Stub) 完全同源（CLANG 指向不存在路径 → security build.rs 产出空字节码；
# CARGO_TARGET_DIR 隔离 → target-stub/）。改一处必须同步另一处。
STUB_CLANG = "/nonexistent-agentsandbox-stub-clang"
STUB_TARGET_DIR = "target-stub"

# 分层递进：gate 包含 probe，full 包含 gate；列表顺序即执行顺序，
# 任一步红即停（后续层不再执行）。
# 每步 = (名称, cargo 参数[以子命令开头，--target 统一注入], 环境覆盖)。
# test 子命令自动追加 "--" + HARNESS_ARGS；build 类不追加。
PROBE_STEPS = [
    (
        "probe: 编译门禁（workspace 全构建）",
        ["build", "--workspace"],
        {},
    ),
    (
        "probe: 编译门禁（stub controller 构建）",
        ["build", "-p", "agentsandbox-controller", "--bin", "agentsandbox-controller"],
        {"CLANG": STUB_CLANG, "CARGO_TARGET_DIR": STUB_TARGET_DIR},
    ),
    ("probe: 环境探测", ["test", "-p", PKG, "--test", "env_probe"], {}),
    ("probe: eBPF 拦截验证", ["test", "-p", PKG, "--test", "first_light"], {}),
    ("probe: 日志注入契约", ["test", "-p", PKG, "--test", "log_injection"], {}),
]
GATE_STEPS = [
    ("gate: harness 单测", ["test", "-p", PKG, "--lib"], {}),
    (
        "gate: 管理面（Stub 模式真 controller）",
        ["test", "-p", PKG, "--test", "management_lifecycle"],
        {},
    ),
    (
        "gate: bind_listener 绑定流（真 proxy_proc，无 eBPF 前置）",
        ["test", "-p", PKG, "--test", "bind_listener_scenario"],
        {},
    ),
    (
        "gate: bind_listener 契约（Fixed/Range/覆盖重绑）",
        ["test", "-p", "agentsandbox-proxy", "--test", "bind_listener_contract"],
        {},
    ),
    (
        "gate: bind_listener 多端口数据面（bind→init 启动契约）",
        ["test", "-p", "agentsandbox-proxy", "--test", "bind_listener_multiport_e2e"],
        {},
    ),
    (
        "gate: bind_listener 上游 env 交接（init 拉起 serve）",
        ["test", "-p", "agentsandbox-proxy", "--test", "bind_listener_init_ctx_e2e"],
        {},
    ),
]
FULL_STEPS = [
    ("full: 数据面（真 eBPF）", ["test", "-p", PKG, "--test", "data_plane"], {}),
    ("full: HTTPS 混沌（真 proxy_proc）", ["test", "-p", PKG, "--test", "https_chaos"], {}),
]
LAYERS = {"probe": PROBE_STEPS, "gate": GATE_STEPS, "full": FULL_STEPS}


def expand(layer: str):
    """层级展开：probe → probe；gate → probe+gate；full → 全部。"""
    return PROBE_STEPS + (GATE_STEPS if layer in ("gate", "full") else []) + (
        FULL_STEPS if layer == "full" else []
    )


def disp_len(s: str) -> int:
    """终端显示宽度：CJK 等宽字符按 2 计（粗略，够对齐用）。"""
    return sum(2 if ord(c) >= 0x2E80 else 1 for c in s)


def pad(s: str, width: int) -> str:
    """按显示宽度右补空格。"""
    return s + " " * max(0, width - disp_len(s))


def run_step(name: str, extra: list, env_overrides: dict, target: str, verbose: bool):
    """执行一步。返回 (exit_code, skips, seconds, passed, failed, failed_names)。

    安静模式（默认）：缓冲全部输出——成功只打一行进展；SKIP 附加
    指引行（含 SKIP/[FAIL]/fix: 的行）；失败完整 dump stdout+stderr。
    verbose 模式：逐步实时透传 stdout（证据面），stderr 仍捕获仅红灯展示。

    用例计数解析自 cargo 权威行 "test result: ... N passed; M failed;"；
    失败用例名取自运行清单行 "test <名> ... FAILED"（build 步骤两者皆 0）。
    """
    cmd = ["cargo", *extra, "--target", target]
    if extra[0] == "test":
        cmd += ["--", *HARNESS_ARGS]
    if verbose:
        print(f"\n===== {name} =====")
        print("$ " + " ".join(cmd))
    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=WORKSPACE,
        env={**os.environ, **env_overrides},
    )
    # stderr 后台线程收集（防管道写满阻塞），不混入正常输出。
    stderr_lines: list = []

    def drain_stderr():
        for line in proc.stderr:
            stderr_lines.append(line)

    stderr_thread = threading.Thread(target=drain_stderr)
    stderr_thread.start()
    skips = passed = failed = 0
    failed_names: list = []
    out_lines: list = []
    for line in proc.stdout:
        if "SKIP" in line:
            skips += 1
        m = re.match(r"test result: \w+\. (\d+) passed; (\d+) failed;", line)
        if m:
            passed += int(m.group(1))
            failed += int(m.group(2))
        m = re.match(r"test (\S+) \.\.\. FAILED", line)
        if m:
            failed_names.append(m.group(1))
        out_lines.append(line)
        if verbose:
            print(line, end="")
    rc = proc.wait()
    stderr_thread.join()

    if verbose and rc != 0 and stderr_lines:
        print(f"----- {name} 的 stderr -----")
        for line in stderr_lines:
            print(line, end="")

    if not verbose:
        if rc != 0:
            # 失败：完整 dump（命令 + stdout + stderr），证据面零裁剪。
            print(f"\n===== {name}（失败，完整输出）=====")
            print("$ " + " ".join(cmd))
            for line in out_lines:
                print(line, end="")
            if stderr_lines:
                print(f"----- {name} 的 stderr -----")
                for line in stderr_lines:
                    print(line, end="")
        elif skips:
            # 成功但有 SKIP：一行进展 + 修复指引相关行（黄灯自愈信息）。
            print(f"  ok  {name}（{time.monotonic() - t0:.0f}s，SKIP {skips}）")
            for line in out_lines:
                if "SKIP" in line or "[FAIL]" in line or "fix:" in line:
                    print("  " + line.rstrip())
        else:
            print(f"  ok  {name}（{time.monotonic() - t0:.0f}s）")
    return rc, skips, time.monotonic() - t0, passed, failed, failed_names


def verdict_of(rc: int, skips: int) -> str:
    if rc != 0:
        return f"红(exit {rc})"
    return f"黄({skips})" if skips else "绿"


def print_summary(layer: str, rows: list, total_secs: float, conclusion: str):
    """结尾汇总表：每步 结果/耗时/用例 过/败/跳 + 合计行 + 失败用例清单。"""
    title = f" 汇总（{layer}，{len(rows)} 步，{total_secs:.0f}s） "
    print("\n" + "=" * 8 + title + "=" * 8)
    name_w = max(disp_len(name) for name, *_ in rows)
    verdict_w = max(10, max(disp_len(verdict) for _, verdict, *_ in rows) + 2)
    head = ("步骤", "结果", "耗时", "用例", "过", "败", "跳")
    print("  " + pad(head[0], name_w + 2) + pad(head[1], verdict_w) + pad(head[2], 6)
          + pad(head[3], 5) + pad(head[4], 4) + pad(head[5], 4) + head[6])
    tot_cases = tot_pass = tot_fail = tot_skip = 0
    failed_cases = []
    for name, verdict, secs, skips, passed, failed, failed_names in rows:
        print("  " + pad(name, name_w + 2) + pad(verdict, verdict_w) + pad(f"{secs:.0f}s", 6)
              + pad(str(passed + failed), 5) + pad(str(passed), 4) + pad(str(failed), 4)
              + str(skips))
        tot_cases += passed + failed
        tot_pass += passed
        tot_fail += failed
        tot_skip += skips
        failed_cases += [(name, n) for n in failed_names]
    print("  " + pad("合计", name_w + 2) + pad("", verdict_w) + pad(f"{total_secs:.0f}s", 6)
          + pad(str(tot_cases), 5) + pad(str(tot_pass), 4) + pad(str(tot_fail), 4)
          + str(tot_skip))
    if failed_cases:
        print("\n失败用例：")
        for step, case in failed_cases:
            print(f"  · {step} → {case}")
    if tot_skip:
        print("\n注：跳过 = 场景因环境不满足 SKIP（cargo 计为通过）；修复指引见上方 [FAIL] 行。")
    print(f"\n结论：{conclusion}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="AgentSandbox E2E 测试防护网入口（probe/gate/full 分层；"
                    "编译门禁前置；默认安静模式（全绿仅步骤行+汇总表），"
                    "--verbose 全量透传；绿=0 / 黄=3 有 SKIP / 红=cargo rc）",
    )
    parser.add_argument(
        "layer", nargs="?", default="probe", choices=sorted(LAYERS),
        help="执行层级（默认 probe；gate/full 逐级包含）",
    )
    parser.add_argument(
        "--target", default=DEFAULT_TARGET,
        help=f"cargo target triple（默认 {DEFAULT_TARGET}）",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="全量透传 cargo 输出（默认安静：成功一行/步，失败才完整 dump）",
    )
    parser.add_argument("--list", action="store_true", help="打印各层构成后退出")
    args = parser.parse_args()

    if args.list:
        for layer in ("probe", "gate", "full"):
            print(f"{layer}:")
            for name, _, _ in expand(layer):
                print(f"  - {name}")
        return 0

    if shutil.which("cargo") is None:
        print("错误：找不到 cargo。WSL 内先 `source ~/.cargo/env` 再运行本脚本。", file=sys.stderr)
        return 2

    os.chdir(WORKSPACE)
    steps = expand(args.layer)
    t0 = time.monotonic()
    rows = []
    total_skips = 0
    for name, extra, env_overrides in steps:
        rc, skips, secs, passed, failed, failed_names = run_step(
            name, extra, env_overrides, args.target, args.verbose
        )
        total_skips += skips
        rows.append((name, verdict_of(rc, skips), secs, skips, passed, failed, failed_names))
        if rc != 0:
            remaining = len(steps) - len(rows)
            conclusion = (
                f"红灯——在「{name}」步失败（exit {rc}），"
                f"后续 {remaining} 步未执行。失败用例与修复指引见上方输出"
                "（SKIP 不是代码坏了）。"
            )
            print_summary(args.layer, rows, time.monotonic() - t0, conclusion)
            return rc

    if total_skips:
        conclusion = (
            f"黄灯——{len(steps)} 步全部通过，但 {total_skips} 处场景被环境 "
            f"SKIP（exit {EXIT_YELLOW}）。修复指引见上方 [FAIL] 行；修好环境后重跑。"
        )
        print_summary(args.layer, rows, time.monotonic() - t0, conclusion)
        return EXIT_YELLOW
    conclusion = f"绿灯——{len(steps)} 步全部通过、无跳过（exit 0）。"
    print_summary(args.layer, rows, time.monotonic() - t0, conclusion)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n中断。", file=sys.stderr)
        sys.exit(130)
