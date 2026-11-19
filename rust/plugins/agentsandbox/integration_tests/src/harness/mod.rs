//! 基建层：唯一知道"怎么搭环境"的地方。
//!
//! 模块一览（全部已实现）：env_probe（环境探测门控）、workload（专用
//! scope 壳 + 三段探针）、orchestrator（controller 进程编排）、
//! registration（UDS 注册协议客户端）、policy（策略 TOML builder）、
//! proxyd（proxy_proc 进程编排）、certlab（PKI 实验室）、chaos（TLS
//! 上游混沌目标）。职责明细见各模块头注释与 integration_tests/README.md。

pub mod certlab;
pub mod chaos;
pub mod env_probe;
pub mod orchestrator;
pub mod policy;
pub mod proxyd;
pub mod registration;
pub mod workload;
