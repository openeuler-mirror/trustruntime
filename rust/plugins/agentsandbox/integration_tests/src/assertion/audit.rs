//! audit.log 证据断言（log_injection 场景起步；数据面场景的审计断言在此扩展）。
//!
//! 断言库纪律：只有这里知道怎么读审计日志证据；场景层只调这里。

use std::path::Path;

/// 读取 {log_dir}/audit.log 并逐行解析为 JSON 值（空行跳过）。
/// 红灯消息带层归属 + 期望 + 实际（红灯输出契约）。
pub fn read_audit_lines(log_dir: &Path) -> Result<Vec<serde_json::Value>, String> {
    let path = log_dir.join("audit.log");
    let content = std::fs::read_to_string(&path).map_err(|e| {
        super::evidence("log", "读 audit.log 失败", "文件存在且可读", &e.to_string())
    })?;
    content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str(l).map_err(|e| {
                super::evidence(
                    "log",
                    "audit.log 须为 JSON 行",
                    "合法 JSON",
                    &format!("{l}: {e}"),
                )
            })
        })
        .collect()
}
