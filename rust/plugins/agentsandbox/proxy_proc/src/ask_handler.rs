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

//! ask 决议 handler（2026-12，`default_policy=ask` 的 proxy_proc 侧决策面）。
//!
//! 决策来源：环境变量 `AGENTSANDBOX_ASK_ACTION`（`allow` | `deny`，
//! 默认 **allow——决策放行**；非法值启动 FATAL——与 AGENTSANDBOX_API_KEY
//! 校验风格一致）。每次询问打一行运行日志（domain/method/policy_key →
//! 决策）供集成测试断言；handler 返回的自由文本 reason 仅进运行日志，
//! 审计条目 reason 统一为 `ask`（proxy 库语义）。

use agentsandbox_proxy::ask::{ActionAskHandler, ActionAskRequest, ActionAskResponse, AskAction};

/// proxy_proc 内置 ask 决策 handler。
pub struct ProcAskHandler {
    action: AskAction,
}

impl ProcAskHandler {
    /// 从 `AGENTSANDBOX_ASK_ACTION` 解析决策（未设/空 → allow；
    /// 非法值 → Err——启动 FATAL）。
    pub fn from_env() -> anyhow::Result<Self> {
        let raw = std::env::var("AGENTSANDBOX_ASK_ACTION").unwrap_or_default();
        Ok(Self {
            action: parse_ask_action(if raw.trim().is_empty() {
                None
            } else {
                Some(raw.trim())
            })?,
        })
    }

    /// 当前决策动作（观测/测试用）。
    pub fn action(&self) -> AskAction {
        self.action
    }
}

/// 决策值解析（纯函数——便于单测）：None → allow（默认放行）。
fn parse_ask_action(raw: Option<&str>) -> anyhow::Result<AskAction> {
    match raw {
        None | Some("allow") => Ok(AskAction::Allow),
        Some("deny") => Ok(AskAction::Deny),
        Some(other) => anyhow::bail!(
            "AGENTSANDBOX_ASK_ACTION must be \"allow\" or \"deny\", got: {}",
            other
        ),
    }
}

#[async_trait::async_trait]
impl ActionAskHandler for ProcAskHandler {
    async fn ask(&self, req: ActionAskRequest) -> ActionAskResponse {
        eprintln!(
            "[INFO] proxy_proc: ask decision: domain={} method={} policy_key={} -> {:?}",
            req.request.domain, req.request.method, req.policy_key, self.action
        );
        ActionAskResponse {
            action: self.action,
            reason: "proxy_proc_auto".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 决策值解析三态：未设 → allow（默认放行）；合法值；非法值 FATAL。
    #[test]
    fn ask_action_parsing() {
        assert_eq!(parse_ask_action(None).unwrap(), AskAction::Allow);
        assert_eq!(parse_ask_action(Some("allow")).unwrap(), AskAction::Allow);
        assert_eq!(parse_ask_action(Some("deny")).unwrap(), AskAction::Deny);
        assert!(parse_ask_action(Some("maybe")).is_err());
        assert!(parse_ask_action(Some("")).is_err());
    }
}
