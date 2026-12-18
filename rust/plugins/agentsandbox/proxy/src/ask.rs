/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Global Trust Authority is licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2.
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
 * PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

//! ask 异步询问契约（2026-12，`default_policy=ask` 决议通道）。
//!
//! 集成方经 [`crate::config::global_config::register_ask_handler`] 注册
//! [`ActionAskHandler`]；当求值落到 `default_policy=ask`（全部规则集
//! 未命中）时，proxy 不立即决策，转而调用 handler 异步询问——集成方
//! 可在 handler 内部发起异步操作（查询外部服务、人工审批等），确认后
//! 返回最终动作。等待期间 proxy 保持 TCP 连接不关闭（流量保活），
//! 等待上限为 [`crate::config::global_config::SystemConfig::ask_timeout_ms`]。
//!
//! 失败语义（fail-closed）：
//! - 未注册 handler / handler 任务失败（panic）→ deny（`ask_handler_missing`）；
//! - 等待超时 → deny（`ask_timeout`）。

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::config::global_config::Protocol;

/// Tcp 层流量信息（连接四元组摘要——ask 询问请求的第一分组）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionInfo {
    /// 发起方地址（连接对端）。
    pub source: SocketAddr,
    /// 本地监听地址（流量到达的端点）。
    pub target: SocketAddr,
    /// 连接协议（当前统一 TCP）。
    pub protocol: Protocol,
}

/// http/https 协议层信息（ask 询问请求的第二分组）。
///
/// `method`/`url_path`：明文与 MITM 解密路径为真实值；不可见场景
/// （如降级模式下的隧道流量）为空串。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestInfo {
    /// 请求域名（TLS=SNI / 明文=Host 头）。
    pub domain: String,
    /// HTTP 方法（不可见时为空串）。
    pub method: String,
    /// 请求路径，不含 query（不可见时为空串）。
    pub url_path: String,
}

/// ask 询问请求（Tcp 层流量信息 + HTTP/HTTPS 协议层信息 + 策略键）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionAskRequest {
    /// Tcp 层流量信息。
    pub connection: ConnectionInfo,
    /// http/https 协议层信息。
    pub request: RequestInfo,
    /// 策略键（连接级 resolver 解析；配置/CA 查表键）。
    pub policy_key: String,
}

/// ask 询问响应动作（专用枚举——ask 响应不允许再产生询问）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AskAction {
    /// 放行。
    Allow,
    /// 拒绝。
    Deny,
}

/// ask 询问响应。
///
/// serde 形态（与集成方交付约定一致）：
/// `{"action":"allow","reason":"user_approved"}`。
///
/// `reason`：集成方自由文本（决策依据说明）——仅进 proxy 运行日志
/// （info 级），审计条目 reason 统一为 `ask`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionAskResponse {
    /// 最终动作。
    pub action: AskAction,
    /// 决策原因（自由文本）。
    pub reason: String,
}

/// ask 异步询问回调（集成方注册；重复注册覆盖）。
///
/// 调用语义：每个落入 `default_policy=ask` 的请求调用一次；handler
/// 可长时间异步等待（人工审批），等待期间 proxy 保持 TCP 连接不关闭；
/// 受 `SystemConfig.ask_timeout_ms` 约束（超时 fail-closed deny）。
#[async_trait::async_trait]
pub trait ActionAskHandler: Send + Sync {
    /// 异步询问：确认后返回最终动作。
    async fn ask(&self, req: ActionAskRequest) -> ActionAskResponse;
}

#[cfg(test)]
mod tests {
    use super::*;

    // serde 形态锁定：请求（分组嵌套形态）/响应 JSON 与集成方约定一致
    //（响应形态即需求文档示例 {"action":"allow","reason":"user_approved"}）。
    #[test]
    fn ask_serde_shapes() {
        let resp = ActionAskResponse {
            action: AskAction::Allow,
            reason: "user_approved".to_string(),
        };
        assert_eq!(
            serde_json::to_string(&resp).unwrap(),
            r#"{"action":"allow","reason":"user_approved"}"#
        );
        let back: ActionAskResponse =
            serde_json::from_str(r#"{"action":"deny","reason":"policy_block"}"#).unwrap();
        assert_eq!(back.action, AskAction::Deny);
        assert_eq!(back.reason, "policy_block");

        let req = ActionAskRequest {
            connection: ConnectionInfo {
                source: "10.0.0.5:40000".parse().unwrap(),
                target: "127.0.0.1:19443".parse().unwrap(),
                protocol: Protocol::Tcp,
            },
            request: RequestInfo {
                domain: "api.example.com".to_string(),
                method: "POST".to_string(),
                url_path: "/v1/chat".to_string(),
            },
            policy_key: "c-1".to_string(),
        };
        // 分组嵌套形态锁定。
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains(r#""connection":{"source":"10.0.0.5:40000""#));
        assert!(json.contains(r#""protocol":"tcp""#));
        assert!(json.contains(r#""request":{"domain":"api.example.com""#));
        assert!(json.contains(r#""url_path":"/v1/chat""#));
        let back: ActionAskRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
        // 旧扁平形态不再接受（分组契约——本变更集内无外部消费者）。
        assert!(serde_json::from_str::<ActionAskRequest>(
            r#"{"source":"10.0.0.5:1","target":"10.0.0.6:2","protocol":"tcp","domain":"a.com","method":"GET","url_path":"/","policy_key":"c"}"#
        )
        .is_err());
    }
}
