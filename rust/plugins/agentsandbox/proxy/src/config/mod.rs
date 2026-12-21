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

//! 配置与运行态层：全局配置类型 + 运行态注册面（global_config）、过滤
//! 策略（policy）、证书处理与管理（cert）、回调注册（streams_handler）、
//! 推理路由配置（inference）、上游代理环境变量（upstream_env）。

pub mod cert;
pub mod global_config;
pub mod inference;
pub mod policy;
pub mod streams_handler;
pub mod upstream_env;
