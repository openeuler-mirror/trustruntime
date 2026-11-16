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

//! proxy_init 推理路由初始化测试（AR-005：ProxyConfig.router_config_dir）。
//!
//! - 坏目录 → `Err(InferenceInit)`（发生于一次性 guard 之前——修正后可重调）；
//! - `None` → 内嵌默认配置初始化（`init_default`）→ `is_initialized` +
//!   facade `set_api_key` 本地分支全链（默认模型集 + 加密落状态目录）。
//!
//! 一次性 guard 与全局状态进程级——单测试函数内顺序执行；状态目录经
//! env `AGENT_ROUTER_STATE_DIR` 指向 tempdir 隔离。

use agentsandbox_proxy::facade::set_api_key;
use agentsandbox_proxy::model::{ContainerEndpoint, ProxyConfig};
use agentsandbox_proxy::{proxy_init, ProxyInitError};

const ENCRYPTION_KEY: &str = "X43uDpE8Q/tC0NGIUY81vCS7CalCk405XxxQ/3hR/NQ=";

fn endpoint(port: u16) -> ContainerEndpoint {
    ContainerEndpoint {
        ip: "127.0.0.1".parse().unwrap(),
        port,
    }
}

/// 预留一个临时空闲端口（bind :0 → 取端口 → 释放；proxy_init 随后绑定）。
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[tokio::test]
async fn proxy_init_initializes_inference_router() {
    // 本地分支前提：UDS 远程模式关闭（本测试二进制内恒未设，防御性清除）。
    std::env::remove_var(agentsandbox_proxy::inference_uds::ROUTE_ENV_VAR);

    // ---- (a) 坏目录 → Err(InferenceInit)，guard 未消耗 ----
    //（init 先于 bind——合法端口不会真正绑定；init 先于 guard——可重调。）
    let bad = ProxyConfig {
        forwarding: endpoint(18345),
        inference_routes: vec![],
        router_config_dir: Some("/nonexistent/agent/router/dir".to_string()),
    };
    assert!(matches!(
        proxy_init(&bad),
        Err(ProxyInitError::InferenceInit)
    ));

    // ---- (b) None → 内嵌默认配置初始化 → Ok + is_initialized ----
    std::env::set_var("CONFIG_ENCRYPTION_KEY", ENCRYPTION_KEY);
    let state = tempfile::tempdir().unwrap();
    std::env::set_var("AGENT_ROUTER_STATE_DIR", state.path());
    let cfg = ProxyConfig {
        forwarding: endpoint(free_port()),
        inference_routes: vec![],
        router_config_dir: None,
    };
    proxy_init(&cfg).unwrap();
    assert!(agentsandbox_inference::is_initialized());

    // ---- (c) 一次性 guard：二次调用 → AlreadyInitialized ----
    assert!(matches!(
        proxy_init(&cfg),
        Err(ProxyInitError::AlreadyInitialized)
    ));

    // ---- (d) key 全链：本地分支 → 默认模型集加密落状态目录 ----
    set_api_key(agentsandbox_proxy::ApiKeyRequest {
        action: agentsandbox_proxy::ApiKeyAction::Set,
        items: vec![agentsandbox_proxy::ApiKeyItem {
            model_id: "qwen36-35b-vl".to_string(),
            api_key: "sk-proxy-init".to_string(),
        }],
    })
    .unwrap();
    assert_eq!(
        agentsandbox_inference::api_key_for("qwen36-35b-vl").as_deref(),
        Some("sk-proxy-init")
    );

    // 状态目录落盘验证。
    let persisted = std::fs::read_to_string(state.path().join("api_keys.json")).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&persisted).unwrap();
    assert!(doc["api_keys"]["qwen36-35b-vl"]
        .as_str()
        .is_some_and(|v| !v.is_empty()));

    std::env::remove_var("CONFIG_ENCRYPTION_KEY");
    std::env::remove_var("AGENT_ROUTER_STATE_DIR");
}
