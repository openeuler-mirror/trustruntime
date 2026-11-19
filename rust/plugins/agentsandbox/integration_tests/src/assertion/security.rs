//! security.log 证据读回：eBPF 执行事件经 controller 100ms
//! 轮询线程落盘（management.rs start_event_poller → write_security_log，
//! `{log_dir}/security.log` JSON 行，log/src/file.rs 现状）。
//!
//! 落盘是异步的（100ms 轮询 + flock 写文件），断言必须带超时窗口轮询。

use crate::assertion::evidence;
use serde_json::Value;
use std::path::Path;
use std::time::{Duration, Instant};

/// 单行事件是否匹配（cgroup_id + action；event_type 可选收紧）。
fn line_matches(line: &str, cgroup_id: &str, action: &str, event_type: Option<&str>) -> bool {
    let v: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return false,
    };
    if v["cgroup_id"].as_str() != Some(cgroup_id) {
        return false;
    }
    if v["action"].as_str() != Some(action) {
        return false;
    }
    match event_type {
        Some(t) => v["event_type"].as_str() == Some(t),
        None => true,
    }
}

/// 轮询等待 security.log 出现匹配事件（cgroup_id + action）。
/// 红灯消息带层归属与现场上下文（红灯输出契约）。
pub fn wait_event(
    log_dir: &Path,
    cgroup_id: &str,
    action: &str,
    timeout: Duration,
) -> Result<(), String> {
    let path = log_dir.join("security.log");
    let deadline = Instant::now() + timeout;
    let mut last_line = String::from("(security.log 尚不存在)");
    loop {
        if let Ok(content) = std::fs::read_to_string(&path) {
            for line in content.lines() {
                if line_matches(line, cgroup_id, action, None) {
                    return Ok(());
                }
            }
            last_line = content.lines().last().unwrap_or("(空文件)").to_string();
        }
        if Instant::now() >= deadline {
            return Err(evidence(
                "security.log",
                &format!("cgroup_id={cgroup_id} 的 {action} 事件（100ms 轮询落盘）"),
                "事件出现",
                &format!("{timeout:?} 内未出现；末行现场：{last_line}"),
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// 轮询等待带 event_type 收紧的事件（如 network/redirect 组合）。
pub fn wait_typed_event(
    log_dir: &Path,
    cgroup_id: &str,
    action: &str,
    event_type: &str,
    timeout: Duration,
) -> Result<(), String> {
    let path = log_dir.join("security.log");
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(content) = std::fs::read_to_string(&path) {
            if content
                .lines()
                .any(|l| line_matches(l, cgroup_id, action, Some(event_type)))
            {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            return Err(evidence(
                "security.log",
                &format!("cgroup_id={cgroup_id} 的 {event_type}/{action} 事件"),
                "事件出现",
                &format!("{timeout:?} 内未出现"),
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_event_is_found() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("security.log"),
            concat!(
                r#"{"cgroup_id":"123","action":"block","event_type":"network"}"#,
                "\n",
                r#"{"cgroup_id":"999","action":"allow","event_type":"network"}"#,
                "\n",
            ),
        )
        .expect("write");
        wait_event(dir.path(), "123", "block", Duration::from_secs(1)).expect("在场事件必须命中");
        wait_typed_event(
            dir.path(),
            "123",
            "block",
            "network",
            Duration::from_secs(1),
        )
        .expect("event_type 收紧后仍应命中");
    }

    #[test]
    fn mismatched_event_times_out() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("security.log"),
            r#"{"cgroup_id":"999","action":"block","event_type":"network"}"#,
        )
        .expect("write");
        let err = wait_event(dir.path(), "123", "block", Duration::from_millis(150))
            .expect_err("cgroup_id 不匹配应超时");
        assert!(err.contains("security.log"), "红灯消息应带层归属：{err}");
    }

    #[test]
    fn missing_file_times_out() {
        let dir = tempfile::tempdir().expect("tempdir");
        let err = wait_event(dir.path(), "1", "block", Duration::from_millis(120))
            .expect_err("文件缺失应超时而非 panic");
        assert!(err.contains("尚不存在"), "红灯消息应带现场上下文：{err}");
    }
}
