//! AgentSandbox E2E 防护网。
//!
//! 三层架构：
//! - `harness`：基建层，唯一知道"怎么搭环境"的地方（探测/scope 壳/进程编排/注册客户端）。
//! - `assertion`：断言库，唯一知道"怎么读证据"的地方。
//! - 集成测试入口（crate `tests/` 目录）＝场景层：given/when/then 场景行。
//!
//! 依赖单向：场景层 → (harness + assertion)；harness 不知道场景存在。

pub mod assertion;
pub mod harness;
