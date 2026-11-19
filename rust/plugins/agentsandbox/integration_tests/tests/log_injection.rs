//! 场景：日志写入失败注入（log_dir 不可写 → 错误必须显式返回，不吞错不 panic）。
//!
//! 锁定接缝契约：`LogConfig.log_dir` 指向不可写位置即注入**真实生产写失败
//! 路径**（file.rs 的 create_dir_all/open 错误路径），无需任何人造开关。
//! log crate 若改变该行为（吞错/静默/panic），本场景红灯。

use agentsandbox_log::{write_audit_log, AuditLogEntry, LogConfig, LogError};
use agentsandbox_tests::assertion;

/// 最小合法审计条目（12 字段）。
fn sample_entry() -> AuditLogEntry {
    AuditLogEntry {
        timestamp: "1765000000".to_string(),
        group_id: "agse2e-g1".to_string(),
        scenario: "agse2e-p1-log-inject".to_string(),
        protocol: "tcp".to_string(),
        domain: "example.com".to_string(),
        url_path: "/".to_string(),
        method: "GET".to_string(),
        status_code: 200,
        action: "allow".to_string(),
        reason: "default".to_string(),
        source_ip: Some("127.0.0.1".to_string()),
        target_ip: None,
    }
}

/// ① 失败注入：log_dir 不可写（/proc 下 mkdir 对任何用户必败）→ 必须返回
/// Err(WriteError)——不静默、不 panic。
#[test]
fn log_dir_unwritable_returns_write_error() {
    let cfg = LogConfig {
        log_dir: "/proc/agse2e-h1-inject".to_string(),
        debug_level: "INFO".to_string(),
    };
    let res = write_audit_log(&sample_entry(), &cfg);
    assert!(
        matches!(res, Err(LogError::WriteError)),
        "[log] log_dir 不可写须 Err(WriteError)，实际 {res:?}"
    );
}

/// ② 对照：可写目录 → 写入成功，audit.log 落盘为合法 JSON 行且字段不丢。
#[test]
fn log_dir_writable_writes_valid_json_line() {
    let dir = std::env::temp_dir().join(format!("agse2e-log-ok-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("建临时目录失败");
    let cfg = LogConfig {
        log_dir: dir.to_string_lossy().into_owned(),
        debug_level: "INFO".to_string(),
    };
    write_audit_log(&sample_entry(), &cfg).expect("[log] 可写目录写入应成功");

    let lines = assertion::audit::read_audit_lines(&dir).expect("读回 audit.log 失败");
    assert!(
        lines
            .iter()
            .any(|v| v["scenario"] == "agse2e-p1-log-inject"),
        "[log] 字段丢失：期望 scenario=agse2e-p1-log-inject，实际 {lines:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
