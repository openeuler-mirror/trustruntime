# AgentSandbox 开发指引（AI 会话开工必读）

本目录是 agentsandbox 插件 workspace，共 9 个 crate：config / inference / log / controller / hook / proxy / proxy_proc / security / integration_tests。

本插件给装进 cgroup 的容器工作负载提供网络执法链：controller 按容器注册策略 → eBPF 在内核态拦截/改道其对外连接 → proxy_proc 以 MITM 形式解析 HTTPS 并落审计日志。

## 开发铁律

- **新增功能必须补集成测试**：业务 crate 的对外行为变化（新能力/新
  动作/新配置项）必须同步在 integration_tests/ 补场景，把新行为钉进
  防护网——没进防护网的功能不算完成。写法见下文"加新场景"与
  integration_tests/README.md。
- **提交前必须跑通命令：`python3 script/e2e.py full`**。

## E2E 测试防护网开发

- **先读**：[integration_tests/README.md](./integration_tests/README.md)（怎么新增用例 / 三层架构 / 同构模板 / 硬纪律）+ `script/e2e.py` 头部 docstring（分层入口与退出码语义）。
- **验证命令**：`python3 script/e2e.py probe`（编译门禁 + 环境探测 + eBPF 拦截验证 + 日志注入契约，~15s）→ `python3 script/e2e.py gate`（日常门禁，~30s）→ `python3 script/e2e.py full`（nightly 全量，真 eBPF + 真 proxy_proc，~5 分钟）。红绿灯即结论；环境不满足显示 SKIP+修复指引，不是代码坏了；**黄灯（exit 3）= 全部通过但有场景被 SKIP**，失败项的 fix 行给出可直接执行的修复命令。
- **cargo 注意**：仓内 `.cargo/config.toml` 默认 aarch64 交叉编译，本机必须 `--target x86_64-unknown-linux-gnu`（script/e2e.py 已吸收，直接跑 cargo 时勿忘）。
- **数据面测试前置**：root + bpf 在 lsm 列表 + BTF + bpffs 挂载（重启 WSL 后 bpffs 需重挂：`mount -t bpf bpf /sys/fs/bpf`）；`script/e2e.py probe` 的 env_probe 自动检查并给修复指引。
- **eBPF 场景天然串行**（Single attach 互斥）：测试一律 `--test-threads=1`（script/e2e.py 已吸收）。
- **加新场景**：按 integration_tests/README.md 配方走。关键陷阱：**新建测试二进制必须同步 `script/e2e.py` 的 PROBE/GATE/FULL_STEPS 层级表**，否则入口永远跑不到它。
- **语义存疑的场景**：测试先锁定当前行为，注释就地写明疑点；语义取舍上报 owner 拍板后再改。
