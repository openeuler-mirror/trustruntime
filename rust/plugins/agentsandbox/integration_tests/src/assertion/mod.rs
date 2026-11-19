//! 断言库：唯一知道"怎么读证据"的地方。
//!
//! 已有：outcome（退出码/EPERM/期望判据）、audit（audit.log 读回，log_injection 场景起步）。
//! 证据断言的红灯消息必须带"层归属 + 缺的证据 + 期望 vs 实际"（红灯输出契约）。

pub mod audit;
pub mod security;

/// 断言失败消息组装：层 + 证据 + 期望 + 实际。
pub fn evidence(layer: &str, what: &str, expect: &str, actual: &str) -> String {
    format!("[{layer}] {what}: 期望 {expect}，实际 {actual}")
}

/// connect 被 eBPF 以 EPERM 拒绝的判据：python 探针 errno=1（EPERM）。
/// （本机 curl 8.4 对 EPERM 与 ECONNREFUSED 的文案相同，不可作判据。）
pub fn is_eperm(errno_line: &str) -> Result<(), String> {
    let errno = errno_line
        .trim()
        .strip_prefix("errno:")
        .unwrap_or_else(|| "");
    match errno {
        "1" => Ok(()),
        "0" => Err(evidence(
            "eBPF",
            "connect 应被 -EPERM 拒绝",
            "errno:1",
            "errno:0（连接成功，未拦截）",
        )),
        other => Err(evidence(
            "eBPF",
            "connect 失败但 errno 非 EPERM（可能是 ECONNREFUSED=111：目标挂了而未拦截）",
            "errno:1",
            &format!("errno:{other}"),
        )),
    }
}

/// curl 直连成功的判据。
pub fn is_ok(rc: &str, stderr: &str) -> Result<(), String> {
    if rc != "0" {
        return Err(evidence(
            "eBPF",
            "未被管控的连接应直连成功",
            "rc=0",
            &format!("rc={rc}: {stderr}"),
        ));
    }
    Ok(())
}
