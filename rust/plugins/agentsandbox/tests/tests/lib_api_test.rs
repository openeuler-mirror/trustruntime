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

//! lib API 契约测试（新 proxy API 重写版）：容器端点模型全链——
//! 日志回调 / 容器 CA / 容器配置 / proxy_init 初始化 + 转发请求求值。
//!
//! 旧 `ProxyLib` 实例化形态已退役——新 API 为模块级函数 + 全局运行态
//! （proxy_init 一次性初始化）。本测试经 test-util 注入缝隔离全局态。

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use agentsandbox_proxy::facade::testing;
use agentsandbox_proxy::logging::{LogEvent, LogKind, LogLevel, LogSinkError};
use agentsandbox_proxy::model::{
    CaCert, ContainerEndpoint, FilterConfig, HostRule, HostType, Policy, ProxyConfig, RuleAction,
    RuleSet, TargetRule,
};
use agentsandbox_proxy::{
    set_container_ca, set_container_config, Action, Reason,
};

/// 生成测试 CA 材料（cert+key 双 PEM——经 rcgen 自签 + proxy 生产解析路径）。
fn test_ca_material() -> (Vec<u8>, Vec<u8>) {
    let key = rcgen::KeyPair::generate().expect("generate key pair");
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, "Lib API Test CA");
    let mut params = rcgen::CertificateParams::new(vec!["lib-api-ca.local".to_string()]).unwrap();
    params.distinguished_name = dn;
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let cert = params.self_signed(&key).unwrap();
    (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
}

fn sample_fc(domain: &str) -> FilterConfig {
    FilterConfig {
        default_policy: Policy::Deny,
        rule_list: vec![RuleSet {
            name: "allow".to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some(domain.to_string()),
                prio: 100,
            },
            targetrules: vec![TargetRule {
                method: "*".to_string(),
                path: "*".to_string(),
                action: RuleAction::Allow,
            }],
            binaryrules: vec![],
            port: None,
        }],
    }
}

fn mk_endpoint(port: u16) -> ContainerEndpoint {
    ContainerEndpoint {
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port,
    }
}

#[test]
fn test_lib_api_ca_and_config_delegation() {
    let (cert_pem, key_pem) = test_ca_material();
    // 容器 CA：双 PEM 结构体（非法材料拒绝）。
    assert!(set_container_ca("c-lib", CaCert { cert_pem, key_pem }).is_ok());
    assert!(set_container_ca("c-lib", CaCert {
        cert_pem: b"garbage".to_vec(),
        key_pem: b"garbage".to_vec(),
    })
    .is_err());

    // 容器配置：同 id 覆盖 / 空 id 拒绝。
    assert!(set_container_config("c-lib", sample_fc("test.com")).is_ok());
    assert!(set_container_config("c-lib", sample_fc("other.com")).is_ok());
    assert!(set_container_config("", sample_fc("a.com")).is_err());
}

// 日志回调契约：审计事件 fail-closed（Err 传播）+ 运行日志 fire-and-forget。
#[test]
fn test_lib_api_log_sink_contract() {
    let _guard = testing::install_fake_noop();
    let audit_calls = Arc::new(AtomicUsize::new(0));
    let run_calls = Arc::new(AtomicUsize::new(0));
    let (a, r) = (audit_calls.clone(), run_calls.clone());

    agentsandbox_proxy::register_log_sink(Arc::new(move |event: &LogEvent| {
        match event.kind {
            LogKind::Audit => {
                a.fetch_add(1, Ordering::SeqCst);
                Err(LogSinkError::Sink) // 模拟集成方审计处理失败。
            }
            _ => {
                r.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }
    }));

    // 审计 Err 必须传播（fail-closed：无未审计流量通过）。
    let entry = sample_audit_entry();
    assert!(agentsandbox_proxy::logging::audit(&entry).is_err());
    assert_eq!(audit_calls.load(Ordering::SeqCst), 1);

    // 运行日志 fire-and-forget（不 panic、不返回错误）。
    agentsandbox_proxy::logging::warn("lib-api-test", "run warn".to_string());
    assert_eq!(run_calls.load(Ordering::SeqCst), 1);

    // LogEvent 形态断言：四级 level + subsystem。
    let levels_seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let ls = levels_seen.clone();
    agentsandbox_proxy::register_log_sink(Arc::new(move |e: &LogEvent| {
        if e.kind == LogKind::Run {
            ls.lock().unwrap().push(e.level);
        }
        Ok(())
    }));
    agentsandbox_proxy::logging::debug("t", "d".into());
    agentsandbox_proxy::logging::info("t", "i".into());
    agentsandbox_proxy::logging::warn("t", "w".into());
    agentsandbox_proxy::logging::error("t", "e".into());
    let levels = levels_seen.lock().unwrap().clone();
    assert_eq!(
        levels,
        vec![LogLevel::Debug, LogLevel::Info, LogLevel::Warn, LogLevel::Error]
    );
}

// proxy_init 参数校验（端口 0 拒绝；成功路径含真实端口归 e2e 层）。
#[tokio::test]
async fn test_lib_api_proxy_init_validation() {
    // 端口 0。
    let cfg = ProxyConfig {
        forwarding: mk_endpoint(0),
        inference_routes: vec![],
    };
    assert!(matches!(
        agentsandbox_proxy::proxy_init(&cfg),
        Err(agentsandbox_proxy::ProxyInitError::InvalidEndpoint)
    ));
}

fn sample_audit_entry() -> agentsandbox_proxy::model::AuditLogEntry {
    use agentsandbox_proxy::model::{AuditLogEntry};
    AuditLogEntry {
        timestamp: "2026-09-01T00:00:00Z".to_string(),
        container_id: "c-lib".to_string(),
        scenario: "lib".to_string(),
        domain: "api.example.com".to_string(),
        url_path: "/v1/chat".to_string(),
        method: "POST".to_string(),
        status_code: 0,
        action: Action::Deny,
        reason: Reason::BlacklistMatch,
        source_ip: None,
        target_ip: None,
        entry_type: agentsandbox_proxy::model::AuditEntryType::Audit,
    }
}
