//! 场景：最小闭环——注册一条 block 策略 → 真实进程发起连接 → 被真拦截（证明整条执法链生效）。
//!
//! 三态验证（同一 scope cgroup 内）：
//!   ① 未注册 → 直连成功（eBPF 不管未注册流量）
//!   ② 注册 block 规则 → connect -EPERM + eBPF 事件 cgroup_id ≡ scope inode
//!   ③ remove_policy → 复通（清理生效）
//! 另有对照组：测试进程自身（不在 scope）直连应始终成功。

use agentsandbox_config::{NetworkRule, SecurityPolicy};
use agentsandbox_security::EbpfLoader;
use agentsandbox_tests::assertion;
use agentsandbox_tests::harness::{env_probe, workload};

#[test]
fn first_light_register_block_enforces_real_connect() {
    let report = env_probe::probe();
    report.print();
    if !report.all_ok() {
        println!("SKIP first_light：环境不满足（修复指引见上方 [FAIL] 行）");
        return;
    }

    // given：本地无害目标（block 作用对象，不碰外网）。
    let (addr, target) = workload::spawn_local_target(8).expect("起本地目标失败");
    let port = addr.port().to_string();

    // when：专用 scope 壳（自我杀伤规则：绝不注册测试自身 cgroup）。
    let shell = workload::ScopeShell::spawn("firstlight", addr.port()).expect("起 scope 失败");

    // ① 基线：未注册 → 直连成功。
    let (rc0, err0) = shell.wait_curl(0).expect("等待基线 curl 超时");
    assertion::is_ok(&rc0, &err0).expect("基线应直连成功");
    let inode = shell.cgroup_inode().expect("读取 scope inode 失败");
    println!("scope inode = {inode}（≡ bpf_get_current_cgroup_id()）");

    // 加载 eBPF（controller 启动路径：load_programs 全量加载 4 组程序）。
    let loader = EbpfLoader::new();
    loader
        .load_programs(None)
        .expect("eBPF 加载失败（探测全绿却失败=环境项探测有漏洞，需修探测器）");

    // ② 注册 block 规则 → 真拦一笔。
    let policy = SecurityPolicy {
        enforcement_mode: "block".to_string(),
        default_action: "allow".to_string(),
        privilege_escalation_rules: vec![],
        filesystem_access_rules: vec![],
        network_rules: vec![NetworkRule {
            operation: "connect".to_string(),
            target: "127.0.0.1".to_string(),
            port: port.clone(),
            protocol: "tcp".to_string(),
            action: "block".to_string(),
        }],
    };
    loader
        .update_from_security_policy(inode, &policy, 0)
        .expect("注册策略失败");
    shell.signal("registered").expect("发 registered 失败");

    let (rc1, err1) = shell.wait_curl(1).expect("等待被测探针超时");
    assertion::is_eperm(&err1).expect("注册后应真拦（EPERM）");
    let err1c = shell.read_aux("err1c").expect("读 curl 辅证失败");
    println!("拦截生效：scope 内 connect 被拒 errno={err1}；curl 辅证 rc={rc1} {err1c}");

    // 对照组：测试进程自身（不在 scope）直连应始终成功。
    // 连接后立即 drop 发 FIN，否则 listener 线程会阻塞在本连接的 read 上。
    let direct = std::net::TcpStream::connect(addr);
    assert!(
        direct.is_ok(),
        "eBPF 不应影响 scope 外进程（连测试自身都拦=注册对象错了）"
    );
    drop(direct);

    // 证据闭环：eBPF 事件 cgroup_id ≡ scope inode。
    let events = loader.poll_events().expect("poll_events 失败");
    let hit = events.iter().find(|e| {
        e.event_type == "network" && e.action == "block" && e.cgroup_id == inode.to_string()
    });
    assert!(
        hit.is_some(),
        "eBPF 事件缺失：期望 network/block/cgroup_id={inode}，实际共 {} 条事件：{:?}",
        events.len(),
        events
            .iter()
            .map(|e| (&e.event_type, &e.action, &e.cgroup_id))
            .collect::<Vec<_>>()
    );
    println!("事件比对通过：内核侧 cgroup_id ≡ 用户态 stat inode");

    // ③ 清理 → 复通。
    loader.remove_policy(inode).expect("remove_policy 失败");
    shell.signal("released").expect("发 released 失败");
    let (rc2, err2) = shell.wait_curl(2).expect("等待清理验证 curl 超时");
    assertion::is_ok(&rc2, &err2).expect("remove_policy 后应复通");

    // 收尾：卸载 eBPF + 壳进程退出 + 目标线程回收。
    loader.unload_programs().expect("unload_programs 失败");
    shell.finish().expect("壳收尾失败");
    target.stop_and_join();

    println!("first_light 全绿：未注册不管 → 注册即拦（EPERM+事件inode比对） → 清理复通");
}
