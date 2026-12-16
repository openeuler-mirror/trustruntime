/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Global Trust Authority is licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
 * PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

//! bind_listener 契约测试（2026-12 职责拆分：proxy_init 绑定职能抽取为
//! 独立公开 API——ListenSpec Fixed/Range 两模式 + 覆盖旧绑定语义）。
//!
//! 覆盖矩阵：
//! - Fixed：全量绑定（端口升序返回）/ 外部占用回滚（AddrInUse）/
//!   结构校验 fail-fast（空列表 / 端口 0 / 重复——InvalidAddr）；
//! - Range：跳过占用凑满 max_bind / 范围耗尽回滚（InsufficientPorts）/
//!   结构校验（start>end / max_bind 越界——InvalidAddr）；
//! - 覆盖语义：重绑关闭旧监听（旧端口 connect 拒绝）、同端口重绑让位、
//!   失败重绑保留非重叠旧端口 / 重叠旧端口让位不恢复；
//! - 默认上下文：proxy_init 未调用时独立绑定（惰性装配）。
//!
//! BINDING/SERVE_CTX 为进程级全局态——经 SERIAL 锁全量串行执行
//!（防并行测试互相覆盖绑定集）。

use std::net::{IpAddr, SocketAddr};
use std::sync::MutexGuard;

use agentsandbox_proxy::model::ListenSpec;
use agentsandbox_proxy::{bind_listener, BindError};

fn serial() -> MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    // 毒化免疫：前序测试 panic 不应级联锁死后续测试（锁的串行语义
    // 在毒化后依然有效）。
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port)
}

/// 预留临时空闲端口（bind :0 → 取端口 → 释放；测试随后绑定）。
fn free_port() -> u16 {
    std::net::TcpListener::bind(localhost(0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// connect 成功（listener 在内核 backlog 即完成——无需 accept）。
fn connect_ok(addr: SocketAddr) -> bool {
    std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(500)).is_ok()
}

/// connect 被拒绝（listener 已关闭；重试吸收 abort 生效前的微窗口）。
fn connect_refused(addr: SocketAddr) -> bool {
    for _ in 0..50 {
        match std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(200)) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return true,
            Ok(_) => {
                // 占位连接会由 serve 任务 accept/close——重试等待关闭生效。
            }
            Err(_) => {}
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    false
}

/// 外部占用端口（guard 存续期间持有 listener）。
fn occupy(addr: SocketAddr) -> std::net::TcpListener {
    std::net::TcpListener::bind(addr).unwrap()
}

// ---- Fixed 模式 ----

// 全量绑定 + 端口升序返回（输入乱序）+ 端口可连。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixed_binds_all_sorted_and_serving() {
    let _s = serial();
    let (p1, p2, p3) = (free_port(), free_port(), free_port());
    // 乱序输入。
    let spec = ListenSpec::Fixed(vec![localhost(p3), localhost(p1), localhost(p2)]);
    let bound = bind_listener(spec).unwrap();
    // 期望值 = 集合排序（free_port 为随机临时端口，无单调性）。
    let mut expected = vec![localhost(p1), localhost(p2), localhost(p3)];
    expected.sort_by_key(|a| a.port());
    assert_eq!(bound, expected, "返回须按端口升序");
    for addr in &bound {
        assert!(connect_ok(*addr), "port {} connectable", addr.port());
    }
}

// 外部占用 → AddrInUse + 回滚已 bind 端口（被回滚端口外部可再绑）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixed_addr_in_use_rolls_back() {
    let _s = serial();
    let (p1, p2) = (free_port(), free_port());
    let _occupied = occupy(localhost(p2)); // 外部程序占用 p2。
    let spec = ListenSpec::Fixed(vec![localhost(p1), localhost(p2)]);
    assert_eq!(
        bind_listener(spec),
        Err(BindError::AddrInUse),
        "p1 先绑成功、p2 失败 → AddrInUse"
    );
    // 回滚断言：p1 已释放（外部 bind 成功）。
    drop(occupy(localhost(p1)));
}

// 结构校验 fail-fast：空列表 / 端口 0 / 重复地址 → InvalidAddr。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixed_invalid_specs_rejected() {
    let _s = serial();
    let p = free_port();
    assert_eq!(
        bind_listener(ListenSpec::Fixed(vec![])),
        Err(BindError::InvalidAddr),
        "空列表"
    );
    assert_eq!(
        bind_listener(ListenSpec::Fixed(vec![localhost(0)])),
        Err(BindError::InvalidAddr),
        "端口 0"
    );
    assert_eq!(
        bind_listener(ListenSpec::Fixed(vec![localhost(p), localhost(p)])),
        Err(BindError::InvalidAddr),
        "重复地址（否则自我 EADDRINUSE 误报外部占用）"
    );
}

// ---- Range 模式 ----

// 跳过被占用端口凑满 max_bind；升序返回。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn range_skips_occupied_binds_max() {
    let _s = serial();
    let start = free_port();
    let p_occ = start + 1;
    let _occupied = occupy(localhost(p_occ)); // 范围中段一个端口被占。
    let spec = ListenSpec::Range {
        ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        port_start: start,
        port_end: start + 3,
        max_bind: 3,
    };
    let bound = bind_listener(spec).unwrap();
    assert_eq!(bound.len(), 3, "凑满 max_bind");
    assert!(!bound.contains(&localhost(p_occ)), "跳过被占用端口");
    assert_eq!(
        bound,
        {
            let mut v = bound.clone();
            v.sort_by_key(|a| a.port());
            v
        },
        "升序返回"
    );
    for addr in &bound {
        assert!(connect_ok(*addr));
    }
}

// 范围内可用端口不足 max_bind → InsufficientPorts + 回滚（已 bind 端口
// 释放，外部可再绑）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn range_insufficient_ports_rolls_back() {
    let _s = serial();
    let start = free_port();
    let g1 = occupy(localhost(start));
    let g2 = occupy(localhost(start + 1));
    let spec = ListenSpec::Range {
        ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        port_start: start,
        port_end: start + 1,
        max_bind: 2,
    };
    assert_eq!(bind_listener(spec), Err(BindError::InsufficientPorts));
    drop(g1);
    drop(g2);
    // 范围内端口本就全被外部占用——rollback 无残留可断言，主断言为
    // InsufficientPorts 语义（见下例：部分绑定后耗尽 → 回滚释放）。
}

// 部分绑定后耗尽 → InsufficientPorts + 本次已 bind 端口回滚。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn range_exhausted_after_partial_bind_rolls_back() {
    let _s = serial();
    let start = free_port();
    let _occupied = occupy(localhost(start)); // 仅首个端口被占。
    let spec = ListenSpec::Range {
        ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        port_start: start,
        port_end: start + 1,
        max_bind: 2, // 可用仅 1（start+1）→ 耗尽。
    };
    assert_eq!(
        bind_listener(spec),
        Err(BindError::InsufficientPorts),
        "范围内可用端口不足 max_bind"
    );
    // 回滚断言：start+1 已释放（外部 bind 成功）。
    drop(occupy(localhost(start + 1)));
}

// Range 结构校验 fail-fast：start>end / max_bind 0 / max_bind 越界 /
// 端口 0 → InvalidAddr。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn range_invalid_specs_rejected() {
    let _s = serial();
    let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    assert_eq!(
        bind_listener(ListenSpec::Range {
            ip,
            port_start: 100,
            port_end: 99,
            max_bind: 1,
        }),
        Err(BindError::InvalidAddr),
        "port_start > port_end"
    );
    assert_eq!(
        bind_listener(ListenSpec::Range {
            ip,
            port_start: 100,
            port_end: 101,
            max_bind: 0,
        }),
        Err(BindError::InvalidAddr),
        "max_bind = 0"
    );
    assert_eq!(
        bind_listener(ListenSpec::Range {
            ip,
            port_start: 100,
            port_end: 102,
            max_bind: 4,
        }),
        Err(BindError::InvalidAddr),
        "max_bind > 范围长度"
    );
    assert_eq!(
        bind_listener(ListenSpec::Range {
            ip,
            port_start: 0,
            port_end: 5,
            max_bind: 1,
        }),
        Err(BindError::InvalidAddr),
        "port_start = 0"
    );
}

// ---- 覆盖语义 ----

// 重绑覆盖旧绑定：旧端口关闭（connect 拒绝、停止 accept），新端口服务。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rebind_overrides_old_binding() {
    let _s = serial();
    let (p1, p2) = (free_port(), free_port());
    bind_listener(ListenSpec::Fixed(vec![localhost(p1)])).unwrap();
    assert!(connect_ok(localhost(p1)), "旧端口先可连");
    bind_listener(ListenSpec::Fixed(vec![localhost(p2)])).unwrap();
    assert!(
        connect_refused(localhost(p1)),
        "重绑后旧 listener 关闭（覆盖语义——非重叠旧端口整体关闭）"
    );
    assert!(connect_ok(localhost(p2)), "新端口可连");
}

// 同端口重绑：旧绑定让位后重绑成功（本 proxy 占用不算外部冲突）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rebind_same_port_takes_over() {
    let _s = serial();
    let p = free_port();
    bind_listener(ListenSpec::Fixed(vec![localhost(p)])).unwrap();
    let bound = bind_listener(ListenSpec::Fixed(vec![localhost(p)])).unwrap();
    assert_eq!(bound, vec![localhost(p)]);
    assert!(connect_ok(localhost(p)));
}

// 失败重绑保留非重叠旧端口（本次新 bind 全回滚，旧端口继续服务）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_rebind_keeps_nonoverlapping_old() {
    let _s = serial();
    let (p1, p2, p3) = (free_port(), free_port(), free_port());
    bind_listener(ListenSpec::Fixed(vec![localhost(p1)])).unwrap();
    let _occupied = occupy(localhost(p3));
    let spec = ListenSpec::Fixed(vec![localhost(p2), localhost(p3)]); // p2 新绑、p3 失败。
    assert_eq!(bind_listener(spec), Err(BindError::AddrInUse));
    assert!(
        connect_ok(localhost(p1)),
        "非重叠旧端口在失败重绑后继续服务"
    );
    drop(occupy(localhost(p2))); // p2 回滚释放断言。
}

// 失败重绑保留旧绑定集（重叠端口复用不重建——原任务持续运行）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_rebind_keeps_overlapping_old() {
    let _s = serial();
    let (p1, p2) = (free_port(), free_port());
    bind_listener(ListenSpec::Fixed(vec![localhost(p1)])).unwrap();
    let _occupied = occupy(localhost(p2));
    // p1 与旧绑定重叠（复用），p2 外部占用失败 → 回滚。
    let spec = ListenSpec::Fixed(vec![localhost(p1), localhost(p2)]);
    assert_eq!(bind_listener(spec), Err(BindError::AddrInUse));
    assert!(
        connect_ok(localhost(p1)),
        "失败重绑后旧绑定集原样保留（重叠端口复用——服务连续）"
    );
}

// ---- 默认上下文（proxy_init 未调用）----

// proxy_init 未调用时 bind_listener 独立可用（惰性装配默认上下文，
// 不依赖 proxy_init——BindError 错误空间无「未初始化」项）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binds_without_proxy_init_default_ctx() {
    let _s = serial();
    let p = free_port();
    let bound = bind_listener(ListenSpec::Fixed(vec![localhost(p)])).unwrap();
    assert_eq!(bound, vec![localhost(p)]);
    assert!(connect_ok(localhost(p)));
}

// ---- 非占用类 io 错误（InvalidAddr 的 bind 失败路径）----

// Fixed 绑定主机未配置 IP（203.0.113.1 = TEST-NET-1，任何环境恒未
// 配置）→ bind EADDRNOTAVAIL → InvalidAddr（区别于 AddrInUse 分支）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixed_unassigned_ip_returns_invalid_addr() {
    let _s = serial();
    let addr: std::net::SocketAddr = "203.0.113.1:19443".parse().unwrap();
    assert_eq!(
        bind_listener(ListenSpec::Fixed(vec![addr])),
        Err(BindError::InvalidAddr),
        "非占用类 bind 错误 → InvalidAddr"
    );
}

// Range 用未配置 IP → 首个候选即非占用类错误 → InvalidAddr（**不是**
// InsufficientPorts——逐端口错误与范围耗尽两分支的区分）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn range_unassigned_ip_returns_invalid_addr() {
    let _s = serial();
    let ip: IpAddr = "203.0.113.1".parse().unwrap();
    assert_eq!(
        bind_listener(ListenSpec::Range {
            ip,
            port_start: 9000,
            port_end: 9002,
            max_bind: 2,
        }),
        Err(BindError::InvalidAddr),
        "Range 非占用类 bind 错误 → InvalidAddr（非 InsufficientPorts）"
    );
}

// ---- 复用分支补齐（Range+复用 / Fixed 复用+新绑混合）----

// Range 扫描遇本 proxy 已绑端口 → 复用计数（非跳过），凑满 max_bind；
// 复用端口服务连续。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn range_counts_own_bound_ports_as_reused() {
    let _s = serial();
    let p = free_port();
    bind_listener(ListenSpec::Fixed(vec![localhost(p)])).unwrap();
    let bound = bind_listener(ListenSpec::Range {
        ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        port_start: p,
        port_end: p + 2,
        max_bind: 3,
    })
    .unwrap();
    assert_eq!(bound.len(), 3, "复用计数后须凑满 max_bind");
    assert!(bound.contains(&localhost(p)), "本 proxy 旧端口复用纳入新集");
    for addr in &bound {
        assert!(connect_ok(*addr), "port {} connectable", addr.port());
    }
}

// Fixed 混合：部分端口来自旧集复用、部分新绑——全部服务且复用端口
// 无 accept 间隙。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixed_mixed_reuse_and_fresh() {
    let _s = serial();
    let (a, b) = (free_port(), free_port());
    bind_listener(ListenSpec::Fixed(vec![localhost(a)])).unwrap();
    let bound = bind_listener(ListenSpec::Fixed(vec![localhost(a), localhost(b)])).unwrap();
    assert_eq!(bound.len(), 2);
    assert!(connect_ok(localhost(a)), "复用端口服务连续（无间隙）");
    assert!(connect_ok(localhost(b)), "新绑端口服务");
}
