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

//! WebSocket Upgrade 协议（h1 升级握手透传 + 双向隧道）。
//!
//! 无 websocket 专属协议处理——流量按通用 HTTP/1.1 Upgrade 机制承载：
//! 升级判定 → 手工透传原始升级请求 → 读目标 101 响应头原样回传 →
//! 双侧原始流纯隧道（`relay_with_idle_timeout`）。

use std::sync::Arc;
use std::time::Duration;

use http::{Method, Request, Response, Uri};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;

use crate::forward::context::ConnContext;
use crate::forward::{
    connect_plain_tcp, connect_upstream_plain, relay_with_idle_timeout, AsyncReadWrite,
    TargetConnectError,
};
use crate::proto::http::{block_response, box_body, B};
use crate::proto::TargetStream;
use crate::response::audit::{build_entry, ProtocolFields};
use crate::response::{Action, Reason};

/// Upgrade 请求判定（h1：GET + 非空 Upgrade 头——隧道分支判别器）。
pub fn is_upgrade_request(req: &Request<Incoming>) -> bool {
    req.method() == Method::GET
        && req
            .headers()
            .get(http::header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| !v.trim().is_empty())
}

/// h1 Upgrade 处理：升级握手透传 + 双侧原始流纯隧道。
///
/// 流程（避免依赖 hyper client 的 upgrade 语义）：
/// 1. 经 [`TargetConnector`] 建目标 TLS 连接（K9 三类错误 → 502）；
/// 2. **手工写出**原始升级请求头（客户端原文，不经过 hyper client 改写）；
/// 3. 读取目标 101 响应头并原样回传发起方；
/// 4. 审计（status=101，先于 101 回传——fail-closed 排序）；
/// 5. 双侧原始流（发起方经 hyper `on_upgrade()`，目标即该 TLS 流）交
///    [`relay_with_idle_timeout`]（连接级空闲超时 + 半关闭传播）。
///
/// Upgrade 求值已在 handle_request 上游完成（基于初始请求元数据，4.3.2）。
/// `audit`（2026-12）：false = 降级模式的放过路径（不求值不审计——
/// 跳过步骤 4）。
#[allow(clippy::too_many_arguments)] // 升级管道上下文（同 forward_request）。
pub async fn handle_upgrade(
    req: Request<Incoming>,
    conn: Arc<ConnContext>,
    domain: String,
    policy_key: String,
    reason: Reason,
    alert: bool,
    rule_id: Option<&str>,
    host_port: Option<u16>,
    target_ip_str: Option<String>,
    audit: bool,
) -> Result<Response<B>, std::convert::Infallible> {
    let timeout = crate::forward::production_connector().timeout();
    // 元数据先行提取（on_upgrade 消耗原始请求——升级 receiver 在其
    // extensions 中，重建实例无效）。
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers: Vec<(http::HeaderName, http::HeaderValue)> = req
        .headers()
        .iter()
        .map(|(n, v)| (n.clone(), v.clone()))
        .collect();
    let client_upgrade = hyper::upgrade::on(req);
    let up_port = host_port.unwrap_or(if conn.is_plaintext() { 80 } else { 443 });
    let up_host = &domain.to_string();

    // 1. 目标连接（协议分流：TLS→rustls 流；明文→纯 TCP；K9 → 502）。
    let mut target = match connect_upgrade_target(&conn, &domain, host_port, timeout).await {
        Ok(t) => t,
        Err(e) => {
            crate::log_warn!(
                "server",
                "upgrade target connect failed: host={} port={} reason={:?} policy_key={}",
                up_host,
                up_port,
                e.reason(),
                policy_key
            );
            let entry = build_entry(
                &policy_key,
                Action::Deny,
                e.reason(),
                None,
                target_ip_str.as_deref(),
                rule_id,
                ProtocolFields::Http {
                    domain: domain.to_string(),
                    method: method.to_string(),
                    url_path: uri.to_string(),
                    status_code: 0,
                    is_tls: !conn.is_plaintext(),
                },
            );
            if let Err(audit_e) = crate::response::audit::audit(&entry) {
                crate::log_error!("server", "audit delivery failed: {audit_e}");
            }
            return Ok(box_body(block_response(e.reason())));
        }
    };

    // 2. 手工写出原始升级请求 → 3. 读目标响应头。
    if write_upgrade_request(&mut target, &method, &uri, &headers)
        .await
        .is_err()
    {
        crate::log_warn!(
            "server",
            "upgrade target write failed: host={} port={} policy_key={}",
            up_host,
            up_port,
            policy_key
        );
        return Ok(box_body(block_response(Reason::TargetTlsError)));
    }
    let resp_buf = match read_target_head(&mut target, timeout).await {
        Ok(buf) => buf,
        Err(_) => {
            crate::log_warn!(
                "server",
                "upgrade target read failed: host={} port={} policy_key={}",
                up_host,
                up_port,
                policy_key
            );
            return Ok(box_body(block_response(Reason::TargetTlsError)));
        }
    };
    let status = parse_status_line(&resp_buf);

    // 4. 审计（升级连接 status；先于 101 回传发起方——fail-closed；
    //    放过模式跳过——decrypt_enabled=false 的放过升级）。
    if audit {
        let entry = build_entry(
            &policy_key,
            if alert { Action::Alert } else { Action::Allow },
            reason,
            Some(&conn.peer.ip().to_string()),
            target_ip_str.as_deref(),
            rule_id,
            ProtocolFields::Http {
                domain: domain.to_string(),
                method: method.to_string(),
                url_path: uri.to_string(),
                status_code: status,
                is_tls: !conn.is_plaintext(),
            },
        );
        match crate::response::audit::audit(&entry) {
            Ok(()) => {}
            Err(e) => {
                crate::log_error!("server", "audit delivery failed: {e}");
                return Ok(box_body(block_response(Reason::LogWriteError)));
            }
        }
    }

    // 5. 隧道：发起方升级流 ↔ 目标 TLS 流（残留字节先行写出）。
    spawn_upgrade_tunnel(client_upgrade, target, split_leftover(&resp_buf), timeout);

    // 6. 回传 101 响应（原状态码 + 原升级响应头）。
    Ok(build_upgrade_response(&resp_buf, status))
}

/// 建立 Upgrade 目标原始流（协议分流：TLS→rustls 流 :443；明文→纯
/// TCP :80——同协议透传；配置上游代理时经 CONNECT 隧道；复用
/// [`TargetStream`] 双形态；K9 映射复用）。
async fn connect_upgrade_target(
    conn: &ConnContext,
    domain: &str,
    host_port: Option<u16>,
    timeout: Duration,
) -> Result<TargetStream, TargetConnectError> {
    if conn.is_plaintext() {
        let port = host_port.unwrap_or(if conn.is_plaintext() { 80 } else { 443 });
        let host: String = domain.to_string();
        let tcp = match crate::config::upstream_env::upstream_http() {
            Some(upstream) => {
                connect_upstream_plain(&upstream, host.as_ref(), port, timeout).await?
            }
            None => connect_plain_tcp(host.as_ref(), port, timeout).await?,
        };
        Ok(TargetStream::Plain(tcp))
    } else {
        // TLS：端口优先级见 resolved_target_port。
        let port = host_port.unwrap_or(if conn.is_plaintext() { 80 } else { 443 });
        let host: String = domain.to_string();
        let connector = crate::forward::production_connector();
        let tls = match crate::config::upstream_env::upstream_https() {
            Some(upstream) => {
                connector
                    .connect_via(
                        &upstream,
                        host.as_ref(),
                        port,
                        domain,
                        &["http/1.1".to_string()],
                    )
                    .await?
            }
            None => {
                connector
                    .connect(host.as_ref(), port, domain, &["http/1.1".to_string()])
                    .await?
            }
        };
        Ok(TargetStream::Tls(Box::new(tls)))
    }
}

/// 手工写出原始升级请求（请求行 + 头部原文；Upgrade 请求无 body——
/// 客户端尚未发送升级后帧）。
async fn write_upgrade_request<T>(
    target: &mut T,
    method: &Method,
    uri: &Uri,
    headers: &[(http::HeaderName, http::HeaderValue)],
) -> Result<(), std::io::Error>
where
    T: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt as _;
    let mut raw = Vec::new();
    raw.extend_from_slice(format!("{} {} HTTP/1.1\r\n", method, uri).as_bytes());
    for (name, value) in headers {
        raw.extend_from_slice(format!("{name}: ").as_bytes());
        raw.extend_from_slice(value.as_bytes());
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    target.write_all(&raw).await
}

/// 读取目标响应头（至 `\r\n\r\n` 终结符；16KB 上限防异常目标；
/// 超时/EOF/超限统一 Err）。
async fn read_target_head<T>(target: &mut T, timeout: Duration) -> Result<Vec<u8>, ()>
where
    T: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        let n = tokio::time::timeout(timeout, target.read(&mut chunk))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
        if buf.len() > 16 * 1024 {
            return Err(());
        }
    }
}

/// 解析目标响应状态行（"HTTP/1.1 101 ..." → 101；失败归 502）。
fn parse_status_line(buf: &[u8]) -> u16 {
    String::from_utf8_lossy(buf)
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502)
}

/// 切分 101 头后的残留字节（读头时同批到达的隧道首包，不丢弃）。
fn split_leftover(buf: &[u8]) -> Vec<u8> {
    let head_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(buf.len());
    buf[head_end..].to_vec()
}

/// 启动升级隧道任务：发起方 hyper 升级流 ↔ 目标 TLS 流（残留字节先行
/// 写出后交 [`relay_with_idle_timeout`]——连接级空闲超时 + 半关闭传播）。
fn spawn_upgrade_tunnel<T>(
    client_upgrade: hyper::upgrade::OnUpgrade,
    target: T,
    leftover: Vec<u8>,
    idle: Duration,
) where
    T: AsyncReadWrite + Send + 'static,
{
    use tokio::io::AsyncWriteExt as _;
    tokio::spawn(async move {
        if let Ok(client_upgraded) = client_upgrade.await {
            let mut client_io = TokioIo::new(client_upgraded);
            // 首包残留写出（目标已收到的隧道字节不丢）。
            if !leftover.is_empty() && client_io.write_all(&leftover).await.is_err() {
                return;
            }
            relay_with_idle_timeout(client_io, target, idle).await;
        }
    });
}

/// 101 升级响应重建（原状态码 + 目标响应头逐行透传，跳过状态行；空 body）。
fn build_upgrade_response(buf: &[u8], status: u16) -> Response<B> {
    let text = String::from_utf8_lossy(buf);
    let code = http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::SWITCHING_PROTOCOLS);
    let mut outbound = Response::builder().status(code);
    for line in text.lines().skip(1) {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            outbound = outbound.header(name.trim(), value.trim());
        }
    }
    match outbound.body(Full::new(bytes::Bytes::new())) {
        Ok(r) => box_body(r),
        Err(_) => box_body(block_response(Reason::TargetTlsError)),
    }
}
