//! 混沌上游：五类 TLS 目标（正常 / 拒连 / 握手失败 / 静默 / 慢速）。
//!
//! 纯用户态：不 attach eBPF、不需要 root、监听 `127.0.0.1` 临时端口，
//! **严禁**占用生产契约端口 8443/9090。每实例一个 tokio 接受任务 + 独立临时端口。
//!
//! ## 运行时上下文
//! 所有 `spawn_*` / `refused` / `handshake_fail` / `silent` / `slow_tls` 均为
//! `async fn`，**必须在 tokio 运行时上下文中调用**（内部 `TcpListener::bind().await`
//! 与 `tokio::spawn`）。测试用 `#[tokio::test]` 即可。
//!
//! ## 停机纪律
//! 接受循环用 `tokio::select!` 在 `listener.accept()` 与 50ms 轮询 `stop_flag`
//! 之间二选一（**非阻塞轮询**，严禁 join-on-N-connections 模式）。
//! [`Upstream::stop`] 通过置 `stop_flag` + `abort()` 接受任务实现确定性快速停机；
//! [`Drop`] 兜底调用 `stop`，防泄漏。

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// 单连接处理函数：接受 `TcpStream`，返回一个 `Send` future。
type ConnHandler =
    Arc<dyn Fn(tokio::net::TcpStream) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// 混沌上游目标：每实例一个 tokio 接受任务 + 独立临时端口。
///
/// 停机：调用 [`Upstream::stop`]（或 drop 时自动调用）。
pub struct Upstream {
    addr: SocketAddr,
    task: Option<JoinHandle<()>>,
    /// 停机信号：接受循环与静默连接处理共享。`stop` 置位 + `abort` 接受任务。
    stop_flag: Arc<AtomicBool>,
}

impl Upstream {
    /// 上游监听地址（`127.0.0.1:临时端口`）。
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// 确定性停机：置 `stop_flag` + `abort()` 接受任务。非阻塞，必然快速返回。
    /// 重复调用幂等；`Drop` 兜底调用。
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(task) = &self.task {
            task.abort();
        }
    }

    /// 通用 TLS 上游：任意 HTTP/1.1 请求回最小 200 响应（body 固定 `"ok"`）。
    ///
    /// **必须在 tokio 运行时上下文中调用。**
    pub async fn spawn_tls(cert_pem: &str, key_pem: &str) -> std::io::Result<Upstream> {
        let cfg = build_server_config(cert_pem, key_pem)?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let handler: ConnHandler = Arc::new(move |sock| {
            let cfg = cfg.clone();
            Box::pin(async move {
                let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
                if let Ok(mut tls) = acceptor.accept(sock).await {
                    // 读请求（任一 HTTP/1.1，内容无关），写最小 200 响应后关闭。
                    let mut buf = [0u8; 1024];
                    let _ = tls.read(&mut buf).await;
                    let resp =
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    let _ = tls.write_all(resp).await;
                    let _ = tls.shutdown().await;
                }
            })
        });
        let (addr, task) = spawn_accept_loop(stop_flag.clone(), handler).await?;
        Ok(Upstream {
            addr,
            task: Some(task),
            stop_flag,
        })
    }

    /// 便捷构造：以 [`crate::harness::certlab::ServerCert`] 包装 `spawn_tls`。
    ///
    /// **必须在 tokio 运行时上下文中调用。**
    pub async fn spawn_tls_ok(
        cert: &crate::harness::certlab::ServerCert,
    ) -> std::io::Result<Upstream> {
        Upstream::spawn_tls(&cert.cert_pem, &cert.key_pem).await
    }

    /// 拒连上游：保证 `connect` 必得 `ECONNREFUSED`。
    ///
    /// 实现：bind 临时端口拿 port 后立即 `drop`，**构造时自验一次 connect 确为
    /// `ECONNREFUSED`**（防御端口复用竞态——其他测试/进程恰好抢同端口）；
    /// 自验不符则换端口重试（上限 8 次）。
    ///
    /// **必须在 tokio 运行时上下文中调用**（自验用 `TcpStream::connect().await`）。
    pub async fn refused() -> std::io::Result<Upstream> {
        for _ in 0..8 {
            let l = TcpListener::bind("127.0.0.1:0").await?;
            let addr = l.local_addr()?;
            drop(l);
            match tokio::net::TcpStream::connect(addr).await {
                // 期望：端口已释放 → ECONNREFUSED。
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    return Ok(Upstream {
                        addr,
                        task: None,
                        stop_flag: Arc::new(AtomicBool::new(false)),
                    });
                }
                // 端口被抢（Ok）或其它错误：换端口重试。
                _ => continue,
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "refused: 8 次自验均未得 ECONNREFUSED（端口复用竞态）",
        ))
    }

    /// 握手失败上游：接受 TCP 但收到首字节即关闭（不给任何 TLS 响应），
    /// 客户端 TLS 握手必失败。
    ///
    /// **必须在 tokio 运行时上下文中调用。**
    pub async fn handshake_fail() -> std::io::Result<Upstream> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let handler: ConnHandler = Arc::new(move |mut sock| {
            Box::pin(async move {
                // 收到首字节即关闭（不给任何 TLS 响应）。
                let mut buf = [0u8; 1];
                let _ = sock.read(&mut buf).await;
                drop(sock);
            })
        });
        let (addr, task) = spawn_accept_loop(stop_flag.clone(), handler).await?;
        Ok(Upstream {
            addr,
            task: Some(task),
            stop_flag,
        })
    }

    /// 静默上游：接受 TCP 后吞数据不回任何字节直到 `stop`。
    /// 客户端 read 必超时（短超时断言）。
    ///
    /// **必须在 tokio 运行时上下文中调用。**
    pub async fn silent() -> std::io::Result<Upstream> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let conn_stop = stop_flag.clone();
        let handler: ConnHandler = Arc::new(move |mut sock| {
            let stop = conn_stop.clone();
            Box::pin(async move {
                let mut buf = vec![0u8; 1024];
                loop {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    // 100ms 轮询读 + stop 双检，吞数据不回。
                    match tokio::time::timeout(Duration::from_millis(100), sock.read(&mut buf))
                        .await
                    {
                        Ok(Ok(0)) | Ok(Err(_)) => break,
                        Ok(Ok(_)) => continue,
                        Err(_) => continue,
                    }
                }
            })
        });
        let (addr, task) = spawn_accept_loop(stop_flag.clone(), handler).await?;
        Ok(Upstream {
            addr,
            task: Some(task),
            stop_flag,
        })
    }

    /// 慢速 TLS 上游：接受连接后人为延迟 600ms 才开始 TLS 握手，
    /// 制造客户端握手超时类场景。内部自签证书（证书内容与场景无关，
    /// 仅需 TCP+TLS 握手慢）。
    ///
    /// **必须在 tokio 运行时上下文中调用。**
    pub async fn slow_tls() -> std::io::Result<Upstream> {
        let pki = crate::harness::certlab::LabPki::generate();
        let cert = pki.issue_server_cert("slowtls.example.com");
        let cfg = build_server_config(&cert.cert_pem, &cert.key_pem)?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let handler: ConnHandler = Arc::new(move |sock| {
            let cfg = cfg.clone();
            Box::pin(async move {
                // ≥500ms 延迟才开始 TLS 握手（逐字节慢发等价于整体延迟握手）。
                tokio::time::sleep(Duration::from_millis(600)).await;
                let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
                let _ = acceptor.accept(sock).await;
            })
        });
        let (addr, task) = spawn_accept_loop(stop_flag.clone(), handler).await?;
        Ok(Upstream {
            addr,
            task: Some(task),
            stop_flag,
        })
    }

    /// `silent` 的连接计数变体：行为与 [`Upstream::silent`] 完全一致
    /// （接受 TCP 后吞数据不回），额外对每个已接受的连接计数。
    ///
    /// 返回 `(Upstream, 计数句柄)`——计数 ≥1 = 有连接已被上游接受。
    /// proxy 中途被杀（存量连接死亡形态）场景的确定性判据：
    /// proxy 完成客户端侧 MITM 并拨号上游后，该连接即处于"悬空等待"态，
    /// 计数命中即可安全开杀。
    ///
    /// **必须在 tokio 运行时上下文中调用。**
    pub async fn silent_counting() -> std::io::Result<(Upstream, Arc<AtomicUsize>)> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let conn_stop = stop_flag.clone();
        let counter = Arc::new(AtomicUsize::new(0));
        let conn_counter = counter.clone();
        let handler: ConnHandler = Arc::new(move |mut sock| {
            let stop = conn_stop.clone();
            let count = conn_counter.clone();
            Box::pin(async move {
                count.fetch_add(1, Ordering::Release);
                let mut buf = vec![0u8; 1024];
                loop {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    // 100ms 轮询读 + stop 双检，吞数据不回。
                    match tokio::time::timeout(Duration::from_millis(100), sock.read(&mut buf))
                        .await
                    {
                        Ok(Ok(0)) | Ok(Err(_)) => break,
                        Ok(Ok(_)) => continue,
                        Err(_) => continue,
                    }
                }
            })
        });
        let (addr, task) = spawn_accept_loop(stop_flag.clone(), handler).await?;
        Ok((
            Upstream {
                addr,
                task: Some(task),
                stop_flag,
            },
            counter,
        ))
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 构建单证书 TLS 服务端配置（`rustls::ServerConfig`，ring provider 默认）。
fn build_server_config(
    cert_pem: &str,
    key_pem: &str,
) -> std::io::Result<Arc<rustls::ServerConfig>> {
    let cert = CertificateDer::from_pem_slice(cert_pem.as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Arc::new(config))
}

/// 通用接受循环：`select!` 在 `listener.accept()` 与 50ms 轮询 `stop_flag` 之间
/// 二选一（非阻塞轮询，严禁 join-on-N-connections）。每连接独立 `tokio::spawn`。
async fn spawn_accept_loop(
    stop_flag: Arc<AtomicBool>,
    handler: ConnHandler,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            if stop_flag.load(Ordering::Acquire) {
                break;
            }
            tokio::select! {
                res = listener.accept() => {
                    match res {
                        Ok((sock, _)) => {
                            let h = handler.clone();
                            tokio::spawn(h(sock));
                        }
                        Err(_) => break,
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
    });
    Ok((addr, handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::certlab::LabPki;
    use rustls::pki_types::ServerName;
    use std::time::Instant;
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    /// 信任该 CA 的客户端连上 `spawn_tls_ok` 后应读到最小 200 响应。
    #[tokio::test]
    async fn spawn_tls_ok_serves_200_to_ca_trusting_client() {
        let pki = LabPki::generate();
        let server_cert = pki.issue_server_cert("api.example.com");
        let upstream = Upstream::spawn_tls_ok(&server_cert)
            .await
            .expect("spawn_tls_ok 不应失败");

        // 客户端信任该 CA。
        let mut roots = rustls::RootCertStore::empty();
        let ca: CertificateDer<'static> =
            CertificateDer::from_pem_slice(pki.ca_cert_pem().as_bytes()).unwrap();
        roots.add(ca).unwrap();
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let domain = ServerName::try_from("api.example.com").unwrap();

        let sock = TcpStream::connect(upstream.addr())
            .await
            .expect("应可连上 spawn_tls_ok");
        let mut tls = connector
            .connect(domain, sock)
            .await
            .expect("TLS 握手应成功（CA 信任 + 证书有效）");
        tls.write_all(b"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), tls.read_to_end(&mut resp))
            .await
            .expect("应在 2s 内读到完整响应")
            .expect("read_to_end 不应失败");
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK"),
            "响应应以 200 开头，实际: {resp_str}"
        );
        assert!(resp_str.ends_with("ok"), "响应 body 应为 ok");

        // stop() 在 1s 内返回。
        let t = Instant::now();
        upstream.stop();
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "stop() 应在 1s 内返回"
        );
    }

    /// `refused` 上游：connect 必得 `ECONNREFUSED`。
    #[tokio::test]
    async fn refused_returns_econnrefused() {
        let upstream = Upstream::refused().await.expect("refused 不应失败");
        match TcpStream::connect(upstream.addr()).await {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => { /* 期望 */ }
            other => panic!("期望 ECONNREFUSED，实际: {other:?}"),
        }
        let t = Instant::now();
        upstream.stop();
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "stop() 应在 1s 内返回"
        );
    }

    /// `handshake_fail` 上游：客户端 TLS 握手必失败（服务端首字节后即关闭）。
    /// 客户端证书为 CA 信任且有效，故失败原因只能是中途断开。
    #[tokio::test]
    async fn handshake_fail_client_handshake_errors() {
        let upstream = Upstream::handshake_fail()
            .await
            .expect("handshake_fail 不应失败");
        let pki = LabPki::generate();
        let mut roots = rustls::RootCertStore::empty();
        let ca: CertificateDer<'static> =
            CertificateDer::from_pem_slice(pki.ca_cert_pem().as_bytes()).unwrap();
        roots.add(ca).unwrap();
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let domain = ServerName::try_from("handshake.example.com").unwrap();

        let sock = TcpStream::connect(upstream.addr())
            .await
            .expect("应可连上 handshake_fail（先 TCP 后断）");
        let result = connector.connect(domain, sock).await;
        assert!(
            result.is_err(),
            "握手应失败（服务端首字节后即关闭），实际: {result:?}"
        );
        let t = Instant::now();
        upstream.stop();
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "stop() 应在 1s 内返回"
        );
    }

    /// `silent` 上游：客户端 read 在短超时内不收到任何数据。
    #[tokio::test]
    async fn silent_client_read_times_out() {
        let upstream = Upstream::silent().await.expect("silent 不应失败");
        let mut sock = TcpStream::connect(upstream.addr())
            .await
            .expect("应可连上 silent");
        // silent 不回任何字节；300ms 短超时断言 read 未收到数据。
        let mut buf = [0u8; 16];
        let result = tokio::time::timeout(Duration::from_millis(300), sock.read(&mut buf)).await;
        assert!(
            result.is_err(),
            "silent 上游不应回数据，read 应超时，实际: {result:?}"
        );
        let t = Instant::now();
        upstream.stop();
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "stop() 应在 1s 内返回"
        );
    }

    /// `silent_counting` 上游：连接接受即计数，行为与 silent 一致。
    #[tokio::test]
    async fn silent_counting_counts_accepted_connections() {
        let (upstream, conns) = Upstream::silent_counting()
            .await
            .expect("silent_counting 不应失败");
        assert_eq!(
            conns.load(std::sync::atomic::Ordering::Acquire),
            0,
            "未连接时计数应为 0"
        );
        let mut sock = TcpStream::connect(upstream.addr())
            .await
            .expect("应可连上 silent_counting");
        // 计数轮询等待（接受循环异步 spawn，非同步计数）。
        let deadline = Instant::now() + Duration::from_secs(2);
        while conns.load(std::sync::atomic::Ordering::Acquire) < 1 {
            assert!(
                Instant::now() < deadline,
                "连接接受后 2s 内计数应 ≥1"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // 行为与 silent 一致：不回数据，read 超时。
        let mut buf = [0u8; 16];
        let result = tokio::time::timeout(Duration::from_millis(300), sock.read(&mut buf)).await;
        assert!(
            result.is_err(),
            "silent_counting 不应回数据，read 应超时，实际: {result:?}"
        );
        upstream.stop();
    }

    /// `slow_tls` 上游：限定 300ms 内握手未完成（服务端延迟 600ms 才开始握手）。
    #[tokio::test]
    async fn slow_tls_handshake_not_complete_within_limit() {
        let upstream = Upstream::slow_tls().await.expect("slow_tls 不应失败");
        let pki = LabPki::generate();
        let mut roots = rustls::RootCertStore::empty();
        let ca: CertificateDer<'static> =
            CertificateDer::from_pem_slice(pki.ca_cert_pem().as_bytes()).unwrap();
        roots.add(ca).unwrap();
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let domain = ServerName::try_from("slowtls.example.com").unwrap();

        let sock = TcpStream::connect(upstream.addr())
            .await
            .expect("应可连上 slow_tls");
        // 服务端 600ms 才开始握手；限定 300ms 内未完成。
        let result =
            tokio::time::timeout(Duration::from_millis(300), connector.connect(domain, sock)).await;
        assert!(
            result.is_err(),
            "slow_tls 应在 300ms 内未完成握手（服务端延迟 600ms），实际: {result:?}"
        );
        let t = Instant::now();
        upstream.stop();
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "stop() 应在 1s 内返回"
        );
    }

    /// 所有种类的 `stop()` 均在 1s 内返回（确定性快速停机）。
    #[tokio::test]
    async fn stop_returns_within_1s_for_all_kinds() {
        let pki = LabPki::generate();

        let cert = pki.issue_server_cert("stop-ok.example.com");
        let u = Upstream::spawn_tls_ok(&cert)
            .await
            .expect("spawn_tls_ok 不应失败");
        let t = Instant::now();
        u.stop();
        assert!(t.elapsed() < Duration::from_secs(1));
        drop(u);

        let u = Upstream::refused().await.expect("refused 不应失败");
        let t = Instant::now();
        u.stop();
        assert!(t.elapsed() < Duration::from_secs(1));
        drop(u);

        let u = Upstream::handshake_fail()
            .await
            .expect("handshake_fail 不应失败");
        let t = Instant::now();
        u.stop();
        assert!(t.elapsed() < Duration::from_secs(1));
        drop(u);

        let u = Upstream::silent().await.expect("silent 不应失败");
        let t = Instant::now();
        u.stop();
        assert!(t.elapsed() < Duration::from_secs(1));
        drop(u);

        let u = Upstream::slow_tls().await.expect("slow_tls 不应失败");
        let t = Instant::now();
        u.stop();
        assert!(t.elapsed() < Duration::from_secs(1));
        drop(u);
    }
}
