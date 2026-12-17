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

//! 上游代理环境变量解析与存储。
//!
//! 从 `http_proxy` / `https_proxy` 环境变量解析上游代理端点（仅支持
//! http scheme——`socks5://` 等显式拒绝），进程级单例存储，使用方通过
//! [`upstream_http`] / [`upstream_https`] 获取。

/// 上游转发代理端点（`{host, port}`——出站目标连接经上游 HTTP 代理
/// CONNECT 隧道转发；host 可为 IP 字符串或域名）。
///
/// 来源为进程环境变量 `http_proxy`（明文路径）/ `https_proxy`（TLS
/// 路径），`proxy_init` 期解析注入（未设 = 直连——不改变现状行为）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamEndpoint {
    /// 上游代理主机（IP 字符串或域名）。
    pub host: String,
    /// 上游代理端口（1-65535）。
    pub port: u16,
}

/// 上游代理 env 变量（标准转发代理语义——小写优先，大写兜底；
/// 值形态 `[http://]host:port`，未设/空 = 直连）。
const ENV_HTTP_PROXY: &str = "http_proxy";
const ENV_HTTP_PROXY_UPPER: &str = "HTTP_PROXY";
const ENV_HTTPS_PROXY: &str = "https_proxy";
const ENV_HTTPS_PROXY_UPPER: &str = "HTTPS_PROXY";

/// 上游代理 env 错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid upstream proxy env")]
pub struct InvalidUpstreamProxy;

/// 从环境变量解析上游代理端点（小写优先，大写兜底；空值视为未设）。
///
/// 非法值返回 [`InvalidUpstreamProxy`]（fail-closed 拒启——不静默降级
/// 直连）。
fn read_upstream_env(
    name: &str,
    upper: &str,
) -> Result<Option<UpstreamEndpoint>, InvalidUpstreamProxy> {
    let raw = std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var(upper).ok().filter(|v| !v.is_empty()));
    match raw {
        None => Ok(None),
        Some(v) => parse_upstream(&v).map(Some),
    }
}

/// 解析上游代理地址：`[http://]host:port`。
///
/// 仅支持 http scheme（`socks5://` 等显式拒绝）；host 支持域名、IPv4
/// 与 `[IPv6]:port` 形态；端口 0 或解析失败拒绝。
fn parse_upstream(raw: &str) -> Result<UpstreamEndpoint, InvalidUpstreamProxy> {
    let rest = if let Some(r) = raw.strip_prefix("http://") {
        r
    } else if raw.contains("://") {
        return Err(InvalidUpstreamProxy);
    } else {
        raw
    };
    // host:port 拆分（IPv6 `[addr]:port` 形态优先）。
    let (host, port_str) = if let Some(stripped) = rest.strip_prefix('[') {
        let Some((h, tail)) = stripped.split_once(']') else {
            return Err(InvalidUpstreamProxy);
        };
        let Some(p) = tail.strip_prefix(':') else {
            return Err(InvalidUpstreamProxy);
        };
        (h, p)
    } else {
        let Some((h, p)) = rest.rsplit_once(':') else {
            return Err(InvalidUpstreamProxy);
        };
        (h, p)
    };
    let port: u16 = port_str.parse().map_err(|_| InvalidUpstreamProxy)?;
    if host.is_empty() || port == 0 {
        return Err(InvalidUpstreamProxy);
    }
    Ok(UpstreamEndpoint {
        host: host.to_string(),
        port,
    })
}

/// 进程级单例存储（可更新——测试注入用）。
static HTTP: std::sync::RwLock<Option<UpstreamEndpoint>> = std::sync::RwLock::new(None);
static HTTPS: std::sync::RwLock<Option<UpstreamEndpoint>> = std::sync::RwLock::new(None);

/// 从环境变量初始化上游代理端点（proxy_init 期调用，guard 之前——
/// 修正 env 后可重调）。
pub fn init_from_env() -> Result<(), InvalidUpstreamProxy> {
    let http = read_upstream_env(ENV_HTTP_PROXY, ENV_HTTP_PROXY_UPPER)?;
    let https = read_upstream_env(ENV_HTTPS_PROXY, ENV_HTTPS_PROXY_UPPER)?;
    *crate::utils::lock::recovered(HTTP.write(), "upstream_http") = http;
    *crate::utils::lock::recovered(HTTPS.write(), "upstream_https") = https;
    Ok(())
}

/// 设置上游 HTTP 代理端点（测试注入用——None = 直连）。
pub fn set_upstream_http(endpoint: Option<UpstreamEndpoint>) {
    *crate::utils::lock::recovered(HTTP.write(), "upstream_http") = endpoint;
}

/// 设置上游 HTTPS 代理端点（测试注入用——None = 直连）。
pub fn set_upstream_https(endpoint: Option<UpstreamEndpoint>) {
    *crate::utils::lock::recovered(HTTPS.write(), "upstream_https") = endpoint;
}

/// 获取上游 HTTP 代理端点（明文路径；None = 直连——出站 TCP 经上游
/// CONNECT 隧道，目标 DNS 由上游解析）。
pub fn upstream_http() -> Option<UpstreamEndpoint> {
    crate::utils::lock::recovered(HTTP.read(), "upstream_http").clone()
}

/// 获取上游 HTTPS 代理端点（TLS 路径；None = 直连——CONNECT 隧道内
/// 与真实目标 TLS 握手，SNI/ALPN/MITM 语义保留）。
pub fn upstream_https() -> Option<UpstreamEndpoint> {
    crate::utils::lock::recovered(HTTPS.read(), "upstream_https").clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    // 上游代理地址解析：`[http://]host:port` 全形态 + 非法拒绝。
    //（2026-10 上游代理转发——env 值形态契约。）
    #[test]
    fn upstream_addr_parse() {
        let ep = |h: &str, p: u16| UpstreamEndpoint {
            host: h.to_string(),
            port: p,
        };

        // 裸 host:port / http:// 前缀。
        assert_eq!(
            parse_upstream("90.255.90.235:7777").unwrap(),
            ep("90.255.90.235", 7777)
        );
        assert_eq!(
            parse_upstream("http://90.255.90.235:7777").unwrap(),
            ep("90.255.90.235", 7777)
        );
        // 域名 host。
        assert_eq!(
            parse_upstream("proxy.corp.local:3128").unwrap(),
            ep("proxy.corp.local", 3128)
        );
        // IPv6 [addr]:port。
        assert_eq!(parse_upstream("[::1]:7777").unwrap(), ep("::1", 7777));

        // 非法：非 http scheme / 无端口 / 端口 0 / 端口非数字 / host 空 /
        // IPv6 括号残缺。
        let invalid = |v: &str| matches!(parse_upstream(v), Err(InvalidUpstreamProxy));
        assert!(invalid("socks5://1.2.3.4:1080"));
        assert!(invalid("1.2.3.4"));
        assert!(invalid("1.2.3.4:0"));
        assert!(invalid("1.2.3.4:port"));
        assert!(invalid(":7777"));
        assert!(invalid("[::1"));
        // 尾部杂散字符（`host:port/`）拒绝——严格形态。
        assert!(invalid("1.2.3.4:7777/"));
    }

    // 上游代理 env 读取：未设 → None；小写优先于大写；空值视为未设。
    //（env 全局态——串行锁防并行测试交叉。）
    #[test]
    fn upstream_env_read_precedence() {
        let _serial = crate::response::debug::testing::serial_guard();
        // 唯一测试专用变量名（避免与其他测试的 http_proxy 语义耦合）。
        const LO: &str = "up_test_lo";
        const UP: &str = "UP_TEST_LO";

        // 均未设 → None。
        std::env::remove_var(LO);
        std::env::remove_var(UP);
        assert!(read_upstream_env(LO, UP).unwrap().is_none());

        // 仅大写 → 大写生效。
        std::env::set_var(UP, "10.1.1.1:1111");
        let got = read_upstream_env(LO, UP).unwrap().unwrap();
        assert_eq!((got.host.as_str(), got.port), ("10.1.1.1", 1111));

        // 小写优先。
        std::env::set_var(LO, "10.2.2.2:2222");
        let got = read_upstream_env(LO, UP).unwrap().unwrap();
        assert_eq!((got.host.as_str(), got.port), ("10.2.2.2", 2222));

        // 空值视为未设（大写兜底生效）。
        std::env::set_var(LO, "");
        let got = read_upstream_env(LO, UP).unwrap().unwrap();
        assert_eq!((got.host.as_str(), got.port), ("10.1.1.1", 1111));

        // 非法值 → InvalidUpstreamProxy（fail-closed）。
        std::env::set_var(LO, "socks5://x:1");
        assert!(matches!(
            read_upstream_env(LO, UP),
            Err(InvalidUpstreamProxy)
        ));

        std::env::remove_var(LO);
        std::env::remove_var(UP);
    }
}
