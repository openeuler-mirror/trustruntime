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

//! 推理路由配置：路由列表注入与配置目录存储（仅配置数据，业务流程见
//! [`crate::forward::inference_uds`]）。

use std::sync::{OnceLock, RwLock};

use serde::{Deserialize, Serialize};

/// 推理路由条目（`{host, url}`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferenceRoute {
    pub host: String,
    pub url: String,
}

/// 推理路由列表单例。
static INFERENCE_ROUTES: OnceLock<std::sync::Mutex<Vec<InferenceRoute>>> = OnceLock::new();

/// 推理路由真实库配置目录单例。
static ROUTER_CONFIG_DIR: RwLock<Option<String>> = RwLock::new(None);

/// 取推理路由列表单例。
pub fn production_inference_routes() -> Vec<InferenceRoute> {
    let lock = INFERENCE_ROUTES.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    crate::utils::lock::recovered(lock.lock(), "inference routes").clone()
}

/// 取推理路由真实库配置目录（proxy_init 消费）。
pub fn router_config_dir() -> Option<String> {
    crate::utils::lock::recovered(ROUTER_CONFIG_DIR.read(), "router_config_dir").clone()
}

/// 设置推理路由配置（proxy_init 前调用）。
pub fn set_inference_routes(routes: Vec<InferenceRoute>, router_config_dir: Option<String>) {
    let valid: Vec<InferenceRoute> = routes
        .into_iter()
        .filter(|r| {
            let ok = !r.host.is_empty() && !r.url.is_empty();
            if !ok {
                crate::log_warn!("registry", "inference route entry rejected: empty host/url");
            }
            ok
        })
        .collect();
    let lock = INFERENCE_ROUTES.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    *crate::utils::lock::recovered(lock.lock(), "inference routes") = valid;
    *crate::utils::lock::recovered(ROUTER_CONFIG_DIR.write(), "router_config_dir") =
        router_config_dir;
}
