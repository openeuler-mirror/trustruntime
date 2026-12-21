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

//! 调试日志（四级运行日志函数与宏）+ 日志测试注入缝。
//!
//! 运行日志 fire-and-forget：回调未注册/失败均丢弃，不影响业务流
//! （审计路径的 fail-closed 语义见 [`super::audit`]）。

use super::LogKind;
use super::LogLevel;

/// 输出运行日志（内部统一入口；fire-and-forget——回调未注册/失败均
/// 丢弃，不影响业务流）。`pub`：运行日志宏在调用方 crate 展开，需经
/// 公共路径 `$crate::response::debug::run` 可达（不视为契约面——语义化
/// 入口为 [`debug`]/[`info`]/[`warn`]/[`error`] 四函数与对应宏）。
///
/// `message` 文本被包装为 JSON 对象 `{"message":"..."}`，与审计事件的
/// JSON 形态一致——集成方回调统一输出 JSON 行。
#[doc(hidden)]
pub fn run(level: LogLevel, subsystem: &str, message: String) {
    let json = serde_json::json!({ "message": message }).to_string();
    let _ = super::emit(LogKind::Debug, level, subsystem, json);
}

/// 输出 Debug 级运行日志。
pub fn debug(subsystem: &str, message: String) {
    run(LogLevel::Debug, subsystem, message);
}

/// 输出 Info 级运行日志。
pub fn info(subsystem: &str, message: String) {
    run(LogLevel::Info, subsystem, message);
}

/// 输出 Warn 级运行日志。
pub fn warn(subsystem: &str, message: String) {
    run(LogLevel::Warn, subsystem, message);
}

/// 输出 Error 级运行日志。
pub fn error(subsystem: &str, message: String) {
    run(LogLevel::Error, subsystem, message);
}

/// 运行日志宏（带接收方检查的惰性格式化；回调未注册时零格式化开销）。
///
/// ```text
/// crate::log_info!("server", "serve started on port {port}");
/// crate::log_warn!("forward", "audit delivery failed: {e}");
/// crate::log_error!("registry", "invariant broken: {e}");
/// ```
#[macro_export]
macro_rules! log_run {
    ($level:expr, $subsys:expr, $($arg:tt)+) => {
        if $crate::response::run_enabled() {
            $crate::response::debug::run($level, $subsys, format!($($arg)+));
        }
    };
    // 语句位置调用（含尾分号）——吸收分号保持语句形态。
    ($level:expr, $subsys:expr, $($arg:tt)+ ;) => {
        if $crate::response::run_enabled() {
            $crate::response::debug::run($level, $subsys, format!($($arg)+));
        }
    };
}

/// Debug 级运行日志宏。
///
/// ```text
/// crate::log_debug!("forward", "deny: domain={} reason={:?}", domain, reason);
/// ```
#[macro_export]
macro_rules! log_debug {
    ($subsys:expr, $($arg:tt)+) => {
        $crate::log_run!($crate::response::LogLevel::Debug, $subsys, $($arg)+)
    };
}

/// Info 级运行日志宏。
///
/// ```text
/// crate::log_info!("server", "mitm established: sni={sni}");
/// ```
#[macro_export]
macro_rules! log_info {
    ($subsys:expr, $($arg:tt)+) => {
        $crate::log_run!($crate::response::LogLevel::Info, $subsys, $($arg)+)
    };
}

/// Warn 级运行日志宏。
///
/// ```text
/// crate::log_warn!("server", "accept failed: {e}");
/// ```
#[macro_export]
macro_rules! log_warn {
    ($subsys:expr, $($arg:tt)+) => {
        $crate::log_run!($crate::response::LogLevel::Warn, $subsys, $($arg)+)
    };
}

/// Error 级运行日志宏。
///
/// ```text
/// crate::log_error!("server", "audit delivery failed: {e}");
/// ```
#[macro_export]
macro_rules! log_error {
    ($subsys:expr, $($arg:tt)+) => {
        $crate::log_run!($crate::response::LogLevel::Error, $subsys, $($arg)+)
    };
}

/// 测试捕获缝（集成测试断言日志事件；**仅测试构建可达**——`test-util`
/// feature 门禁，与 `config::global_config::testing` 同一自引用
/// dev-dependency 机制启用）。
///
/// guard 持有期间独占回调槽与捕获锁（测试间串行化），丢弃时恢复先前回调。
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub mod testing {
    use std::sync::{Arc, Mutex};

    use super::super::LogEvent;
    use super::super::LogHandler;

    /// 捕获缝互斥锁（防并行测试交叉污染回调槽）。
    static CAPTURE_LOCK: Mutex<()> = Mutex::new(());

    /// 捕获 guard（Drop 恢复先前回调并释放锁；`events()` 读取已捕获事件）。
    pub struct CaptureGuard {
        events: Arc<Mutex<Vec<LogEvent>>>,
        _lock: std::sync::MutexGuard<'static, ()>,
        previous: Option<LogHandler>,
    }

    impl CaptureGuard {
        /// 已捕获事件快照（含审计/运行日志全部类别）。
        pub fn events(&self) -> Vec<LogEvent> {
            self.events.lock().expect("capture events lock").clone()
        }
    }

    impl Drop for CaptureGuard {
        fn drop(&mut self) {
            *super::super::CALLBACK
                .write()
                .expect("logging callback lock poisoned") = self.previous.take();
        }
    }

    /// 安装捕获回调（记录全部日志事件；恢复于 guard 丢弃）。
    pub fn install_capture() -> CaptureGuard {
        let lock = CAPTURE_LOCK.lock().expect("capture lock");
        let events: Arc<Mutex<Vec<LogEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_events = events.clone();
        let sink: LogHandler = Arc::new(move |event: &LogEvent| {
            sink_events
                .lock()
                .expect("capture events lock")
                .push(event.clone());
            Ok(())
        });
        let previous = super::super::CALLBACK
            .write()
            .expect("logging callback lock poisoned")
            .replace(sink);
        CaptureGuard {
            events,
            _lock: lock,
            previous,
        }
    }

    /// 全局日志测试串行锁（**跨模块共享**：单元测试与运行态测试凡触碰
    /// 全局回调槽或发出日志事件者必须持有——防并行交叉污染计数/事件
    /// 断言）。
    static SERIAL: Mutex<()> = Mutex::new(());

    /// 获取测试串行 guard（持有期间其他日志相关测试被排除）。
    pub fn serial_guard() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|p| p.into_inner())
    }
}
