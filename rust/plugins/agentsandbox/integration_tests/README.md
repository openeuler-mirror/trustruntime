# AgentSandbox E2E 测试防护网（integration_tests）

一句话：本 crate 用**真进程**（真 controller、真 eBPF、真 proxy_proc）端到端验证
AgentSandbox 安全执法链路——进程级编排，不是 mock 测试。另含三个
bind_listener **进程内**门禁二进制（直调 proxy 库 API + test-util 捕获缝，
不需 root/eBPF，2026-12 自 proxy/tests 迁入）。

## 快速开始

```bash
python3 script/e2e.py          # probe：全量编译 + 环境探测 + eBPF 拦截验证 + 日志失败注入（~15s）
python3 script/e2e.py gate     # 日常门禁：+ harness 单测 + 管理面场景（~30s）
python3 script/e2e.py full     # 全量：+ 数据面真 eBPF + HTTPS 混沌（~5 分钟）
python3 script/e2e.py --list   # 看各层构成
```

- **退出码即结论**：0 绿 / 3 黄（全部通过但部分场景因环境不满足跳过——不是代码坏了，修复命令在输出里）/ 红 = cargo 退出码原样透传（编译或测试失败，典型 101）。
- 默认安静模式（全绿只输出步骤行 + 汇总表，失败才完整 dump）；`-v/--verbose` 全量透传。
- 直接跑 cargo 也行，但必须 `--target x86_64-unknown-linux-gnu -- --test-threads=1`（原因见下"硬纪律"）。**e2e.py 已吸收这些细节。**

## 怎么新增用例

**在 tests/*.rs 里写代码，代码即用例**：加一个 `#[test] fn` 就多一个用例，
e2e.py 自动跑到，无需任何注册。现有场景族：

| 文件 | 场景族（给定条件 → 验证什么） |
|---|---|
| `env_probe.rs` | 环境探测：root/BTF/bpffs/LSM-bpf/工具链逐项检查（不测业务），失败项带可执行修复命令 |
| `first_light.rs` | 最小闭环：注册一条 block 策略 → 真实进程发起连接 → 断言被 eBPF 拦截（整条执法链生效的证据；环境不满足时同样 SKIP，门控内联在用例里） |
| `log_injection.rs` | 日志失败注入：log_dir 指向不可写位置 → 审计写入错误必须显式返回（不吞错、不静默、不 panic）。不起任何进程、不需要 root——直接调 log crate 的写日志函数 |
| `management_lifecycle.rs` | 管理面协议（8 个用例）：注册/反注册/配置热更/畸形帧/启动环境校验/proxy 缺席（Stub 模式，不需要 root/eBPF） |
| `data_plane.rs` | 数据面执法：block 拦截、redirect 改道、controller 被 SIGTERM/SIGKILL 后执法与内核态存续性、清场复验（真 eBPF） |
| `https_chaos.rs` | HTTPS 全链混沌：坏上游矩阵（拒连/握手失败/静默/慢速/证书缺陷）× MITM 供证 × 审计断言，含 proxy 运行中被杀的连接死亡形态（真 eBPF + 真 proxy_proc） |
| `bind_listener_contract.rs` | bind_listener 绑定契约（进程内）：Fixed/Range 归一、覆盖重绑、端口占用/校验错误面（直调库 API，无需 root） |
| `bind_listener_multiport_e2e.rs` | bind_listener 多端口数据面（进程内）：bind→proxy_init 启动契约、双端口身份分流、多端口集重绑（install_capture 审计断言，无需 root） |
| `bind_listener_init_ctx_e2e.rs` | bind_listener 上游 env 交接（进程内）：proxy_init 上下文（上游代理 env）被绑定 serve 采用——init 拉起 serve 链路（无需 root） |

**唯一陷阱**：新建 tests/xxx.rs（= 新测试二进制）必须同步 `script/e2e.py`
的层级表（PROBE/GATE/FULL_STEPS），否则入口永远跑不到它；往现有文件
加用例无此顾虑。层级表每行一个元组，照抄一行、改二进制名即可：

```python
("full: 一句话描述", ["test", "-p", "agentsandbox-tests", "--test", "xxx"], {})
```

## 三层架构

```
tests/*.rs（场景层）      —— given/when/then 场景行，入口在此
   │ 依赖单向 ↓
src/harness/（基建层）     —— 唯一知道"怎么搭环境"的地方
src/assertion/（断言层）   —— 唯一知道"怎么读证据"的地方
```

harness 模块一览（全部已实现）：

| 模块 | 职责 |
|---|---|
| `env_probe` | 环境前置探测（root/BTF/bpffs/LSM-bpf/工具链），每项带可执行修复指引 |
| `workload` | systemd scope 壳 + 三段探针脚本（基线/被测/复通；复通 = 撤注册后恢复直连） |
| `orchestrator` | controller 进程编排（spawn/就绪/信号/优雅停机；Stub 与 Real 两模式） |
| `registration` | UDS 注册协议客户端（与 controller 生产协议同帧格式） |
| `policy` | 场景策略 TOML builder（block/redirect/deny 等） |
| `proxyd` | proxy_proc 进程编排（spawn/审计 stderr 捕获/信号） |
| `certlab` | PKI 实验室（CA + 缺陷证书矩阵：过期/自签/域名不符/密钥用途错） |
| `chaos` | TLS 上游混沌目标（拒连/握手中断/静默/慢速/计数静默） |

**Stub vs Real**（controller 的两种测试形态，`orchestrator.rs`）：Stub =
构建时 `CLANG` 指向不存在路径 → eBPF 字节码为空 → controller 不 attach
（纯管理面协议测试，不需要 root/eBPF 环境，management_lifecycle 用）；
Real = 真字节码真 attach（数据面执法测试，需要完整环境前置，
data_plane / https_chaos 用）。

## 场景怎么写（同构模板）

1. **先仿同类场景**：管理面协议 → `tests/management_lifecycle.rs`；
   数据面执法 → `tests/data_plane.rs`；HTTPS 全链 → `tests/https_chaos.rs`
   （`HttpsRig` 一次装配全链：CA → 混沌上游 → proxy_proc → controller →
   scope 壳 → 注册）。
2. **结构纪律**（所有场景同构）：
   ```rust
   let _guard = ebpf_lock();            // eBPF attach 全局态互斥（必须第一步）
   if !env_or_skip("名字") { return; }  // 环境门控 + SKIP
   //（env_gate = env_or_skip 再加 8443 独占探测，https_chaos 用）
   // …装配 rig…
   // 基线断言（变异前的形态，让"变化"有对照）
   // 变异（注册/热更/杀进程…）
   // 被测断言（errno/HTTP code/审计事件/内核态 dump）
   // 收敛：teardown 按依赖逆序（壳 → proxy → controller → 上游）
   ```
3. **复用 helper**：`spawn_real_controller` / `register_ok` / `read_stage`
   （HTTPS 三段探测读值）/ `assertion::is_eperm` / `wait_event`
   （security.log 事件等待）。
4. **语义存疑时**：断言先按读码预测写 → 跑一次读实测值（单场景直跑：
   `cargo test -p agentsandbox-tests --test <文件名> --target
   x86_64-unknown-linux-gnu -- --exact <用例名> --test-threads=1`）→
   预测与实测不符则修断言锁实测值；语义取舍（该锁定现状还是改行为）
   上报 owner，不要擅自定语义。
5. **自验**：`python3 script/e2e.py gate`（管理面）或 `full`（数据面）。

## 硬纪律（违反必翻车）

1. **eBPF 串行**：attach 是全局单例（Single 模式互斥）——测试一律
   `--test-threads=1`（e2e.py 已吸收），场景内先 `ebpf_lock()`。
2. **target**：仓内 `.cargo/config.toml` 默认 aarch64 交叉编译（目标形态是
   deploy/vm 的 aarch64 VM 镜像），本机跑必须
   `--target x86_64-unknown-linux-gnu`（e2e.py 已吸收）。
3. **8443 独占**：8443 是 proxy_proc 的数据面监听口（eBPF redirect 的
   改道目标）。数据面场景先 bind 探测，被真实例占用 → SKIP（不与生产
   实例抢端口）。
4. **单 CA 纪律**：一个 rig 只用一个 LabPki（双职：MITM 供证 + curl
   信任锚）。两个 CA 同名（CN 固定）异钥 → curl rc=35 验签错误，极具误导性。
5. **配置热更**：改 TOML 必须 remove 再 write（mtime 必须前进，controller
   靠 mtime 轮询发现变化）。
6. **env 隔离**：spawn 受控进程前清空继承的 `AGENTSANDBOX_*` 环境变量
   （orchestrator/proxyd 已做），否则测试进程自身的 env 会泄漏进被测进程。
7. **超时预算链**：被管段 harness 等文件 60s > curl `--max-time` 40s >
   proxy connection_timeout 30s——上层预算必须大于下层，否则读到的是
   自己的超时。直连段（基线/复通）不经 proxy，curl 只给 6s：秒级成败
   之外只剩挂死，curl 超时 rc=28 与秒数无关，无需陪绑 40s。
8. **数据面前置**：root + lsm 列表含 bpf + BTF + bpffs 挂载（WSL 重启后
   bpffs 需重挂：`mount -t bpf bpf /sys/fs/bpf`）。`e2e.py probe` 自动检查。
   注意：**gate 层（管理面 Stub 场景）也需要 BTF**——stub controller 虽不
   attach，但 `load_programs` 仍无条件解析 BTF；无 BTF 机器上管理面八个
   场景会全 SKIP（测试自身打印原因，属预期而非故障）。

## 与"所有场景同构"的一个例外

`tests/first_light.rs` 是唯一 attach eBPF 但**不取 `ebpf_lock()`** 的
场景——probe 层单测试二进制、单用例，无并发对象，锁可省。新场景若无
此特殊性，一律按模板取锁。

## 常见问题

- **场景 SKIP 了**：环境不满足，看输出里的 `[FAIL]` 行和 fix 命令，修完重跑。
- **红灯证据在哪**：e2e.py 安静模式只在失败时 dump 该步完整 stdout+stderr；
  汇总表尾有失败用例清单。
- **被测二进制哪来**：harness `ensure_controller_bin`/`ensure_proxy_proc_bin`
  缺失时现场构建（x86_64 debug）；`AGENTSANDBOX_TEST_CONTROLLER_BIN`/
  `AGENTSANDBOX_TEST_PROXY_PROC_BIN` 可强制指定——CI 故意指向坏二进制
  让门禁变红，用来验证防护网真的会红（防假绿）。
- **e2e.py 为什么先构建再测试**：编译门禁——全 workspace 构建保证
  任何 crate 改坏都红灯，堵死"旧二进制缓存导致测旧代码"的假门禁。
