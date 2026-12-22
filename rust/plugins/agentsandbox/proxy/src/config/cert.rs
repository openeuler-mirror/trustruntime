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

//! 动态证书签发与缓存（透明代理管道 T2，契约 K1/设计 D4）。
//!
//! 职责：用注入 CA 为每个 SNI 域名签发动态证书；cert_cache 内存 LRU；
//! CA 覆盖注入时清空缓存；CA 私钥仅内存（设计第 9 章安全检查点）。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use rcgen::{Certificate, CertificateParams, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use thiserror::Error;

/// CA 注入错误（K1）。
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum CaError {
    /// CA 格式非法（非合法 PEM/X.509/PKCS#8），fail-closed。
    #[error("ca_invalid")]
    Invalid,
}

/// 容器 CA 材料（[`set_ca`] 入参；双 PEM 结构体）。
#[derive(Debug, Clone)]
pub struct CaCert {
    /// PEM 编码 X.509 CA 证书。
    pub cert_pem: Vec<u8>,
    /// PEM 编码 PKCS#8 私钥。
    pub key_pem: Vec<u8>,
}

/// 签发失败错误（审计 reason 映射 cert_error）。
#[derive(Debug, Error, PartialEq, Eq)]
#[error("cert_error")]
pub struct CertError;

impl From<CertError> for CaError {
    fn from(_: CertError) -> Self {
        CaError::Invalid
    }
}

// ===== CA 解析 =====

/// CA 材料（经解析的内存态）。
#[derive(Clone)]
pub(crate) struct ParsedCa {
    cert: Arc<Certificate>,
    key: Arc<KeyPair>,
    original_der: CertificateDer<'static>,
}

/// 解析 PEM 形态的 CA 材料（rustls-pemfile + rcgen 重建签发参数）。
pub(crate) fn parse_ca(cert_pem: &[u8], key_pem: &[u8]) -> Result<ParsedCa, CaError> {
    let cert_der = rustls_pemfile::certs(&mut std::io::Cursor::new(cert_pem.to_vec()))
        .next()
        .and_then(Result::ok)
        .ok_or(CaError::Invalid)?;
    let key_der = rustls_pemfile::private_key(&mut std::io::Cursor::new(key_pem.to_vec()))
        .map_err(|_| CaError::Invalid)?
        .ok_or(CaError::Invalid)?;
    let pkcs8 = match key_der {
        rustls::pki_types::PrivateKeyDer::Pkcs8(der) => der,
        _ => return Err(CaError::Invalid),
    };
    let key = parse_pkcs8_key(&pkcs8)?;
    let params = CertificateParams::from_ca_cert_der(&cert_der).map_err(|_| CaError::Invalid)?;
    let signer_cert = params.self_signed(&key).map_err(|_| CaError::Invalid)?;
    let (_, x509) =
        x509_parser::parse_x509_certificate(cert_der.as_ref()).map_err(|_| CaError::Invalid)?;
    if x509.public_key().raw != key.public_key_der() {
        return Err(CaError::Invalid);
    }
    Ok(ParsedCa {
        cert: Arc::new(signer_cert),
        key: Arc::new(key),
        original_der: cert_der,
    })
}

fn parse_pkcs8_key(pkcs8: &rustls::pki_types::PrivatePkcs8KeyDer<'_>) -> Result<KeyPair, CaError> {
    for algo in [&rcgen::PKCS_ECDSA_P256_SHA256, &rcgen::PKCS_RSA_SHA256] {
        if let Ok(key) = KeyPair::from_pkcs8_der_and_sign_algo(pkcs8, algo) {
            return Ok(key);
        }
    }
    Err(CaError::Invalid)
}

// ===== 签发结果 =====

/// 动态证书签发结果（经 Arc 共享）。
pub(crate) struct IssuedCert {
    pub(crate) chain: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
}

// ===== 证书服务（CA 持有 + 签发 + LRU 缓存，单层）=====

/// 证书服务：CA 持有 + 域名签发 + LRU 缓存。
///
/// 进程级单份，经 [`set_ca`] 注入 CA，经 [`service`] 取引用消费。
pub(crate) struct CertService {
    state: Mutex<CertState>,
}

struct CertState {
    /// 已解析 CA（未注入时 None——TLS 流量 fail-closed）。
    ca: Option<ParsedCa>,
    /// CA 注入代次：set_ca 递增；签发回填前校验，防在途旧 CA 证书污染新缓存。
    ca_generation: u64,
    /// 域名 → 已签发证书的 LRU 缓存。
    cache: HashMap<String, Arc<IssuedCert>>,
    cache_order: Vec<String>,
    cache_capacity: usize,
}

impl CertService {
    /// 构造证书服务（LRU 容量参数化；0 按 1 兜底）。
    pub(crate) fn new(cache_capacity: usize) -> Self {
        Self {
            state: Mutex::new(CertState {
                ca: None,
                ca_generation: 0,
                cache: HashMap::new(),
                cache_order: Vec::new(),
                cache_capacity: cache_capacity.max(1),
            }),
        }
    }

    /// 注入/覆盖 CA（清空缓存，契约 K1）。
    pub(crate) fn set_ca(&self, ca: ParsedCa) {
        let mut st = crate::utils::lock::recovered(self.state.lock(), "cert service");
        st.ca = Some(ca);
        st.ca_generation += 1;
        st.cache.clear();
        st.cache_order.clear();
    }

    /// CA 是否已注入。
    pub(crate) fn has_ca(&self) -> bool {
        crate::utils::lock::recovered(self.state.lock(), "cert service")
            .ca
            .is_some()
    }

    /// 取域名证书：缓存命中复用；未命中签发并回填（代次校验防竞态污染）。
    pub(crate) fn certificate_for(&self, domain: &str) -> Result<Arc<IssuedCert>, CertError> {
        // 域名格式校验（SR §5.3）：非空且不含路径分隔符/空白。
        if domain.is_empty() || domain.contains('/') || domain.contains(char::is_whitespace) {
            return Err(CertError);
        }
        // 1. 缓存命中（锁内）。
        {
            let mut st = crate::utils::lock::recovered(self.state.lock(), "cert service");
            if let Some(hit) = st.cache.get(domain).cloned() {
                if let Some(pos) = st.cache_order.iter().position(|d| d == domain) {
                    let d = st.cache_order.remove(pos);
                    st.cache_order.push(d);
                }
                return Ok(hit);
            }
        }
        // 2. 锁外签发。
        let (ca, generation) = {
            let st = crate::utils::lock::recovered(self.state.lock(), "cert service");
            match &st.ca {
                Some(ca) => (ca.clone(), st.ca_generation),
                None => return Err(CertError),
            }
        };
        let leaf_key = KeyPair::generate().map_err(|_| CertError)?;
        let mut params = CertificateParams::new(vec![domain.to_string()]).map_err(|_| CertError)?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        let leaf = params
            .signed_by(&leaf_key, &ca.cert, &ca.key)
            .map_err(|_| CertError)?;
        let cert = Arc::new(IssuedCert {
            chain: vec![leaf.der().clone(), ca.original_der.clone()],
            key: PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        });
        // 3. 回填（代次校验）。
        {
            let mut st = crate::utils::lock::recovered(self.state.lock(), "cert service");
            if st.ca_generation == generation {
                if st.cache.contains_key(domain) {
                    if let Some(pos) = st.cache_order.iter().position(|d| d == domain) {
                        st.cache_order.remove(pos);
                    }
                }
                while st.cache_order.len() >= st.cache_capacity {
                    let oldest = st.cache_order.remove(0);
                    st.cache.remove(&oldest);
                }
                st.cache_order.push(domain.to_string());
                st.cache.insert(domain.to_string(), cert.clone());
            }
        }
        Ok(cert)
    }

    /// 缓存条目数（观测用）。
    #[cfg_attr(not(test), allow(dead_code))] // 测试观测缝——仅测试构建消费。
    pub(crate) fn cache_len(&self) -> usize {
        crate::utils::lock::recovered(self.state.lock(), "cert service")
            .cache
            .len()
    }
}

// ===== 进程级单例 + 公共 API =====

static CERT_SERVICE: OnceLock<CertService> = OnceLock::new();

fn cert_service() -> &'static CertService {
    CERT_SERVICE.get_or_init(|| CertService::new(1024))
}

/// 设置 CA 证书（SR §4.1 契约）。
///
/// - 入参：`ca_cert`（PEM X.509 CA 根证书）、`ca_key`（PKCS#8 PEM 私钥）；
/// - 返回 `Result<(), CertError>`——成功覆盖旧 CA 并清空缓存，失败保持旧 CA。
pub fn set_ca(ca_cert: &[u8], ca_key: &[u8]) -> Result<(), CertError> {
    let parsed = parse_ca(ca_cert, ca_key).map_err(|_| CertError)?;
    cert_service().set_ca(parsed);
    Ok(())
}

/// CA 是否已注入（未注入时 TLS 流量 fail-closed）。
pub(crate) fn has_ca() -> bool {
    cert_service().has_ca()
}

/// 取证书服务引用（供 MITM 侧签发动态证书）。
pub(crate) fn service() -> &'static CertService {
    cert_service()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ca_pem() -> (Vec<u8>, Vec<u8>) {
        let key = KeyPair::generate().unwrap();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "Test CA");
        let mut params = CertificateParams::new(vec!["test-ca.local".to_string()]).unwrap();
        params.distinguished_name = dn;
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    }

    fn test_ca_parsed() -> ParsedCa {
        let (cert_pem, key_pem) = test_ca_pem();
        parse_ca(&cert_pem, &key_pem).expect("test CA parseable")
    }

    #[test]
    fn parse_ca_accepts_valid_pem() {
        let (cert_pem, key_pem) = test_ca_pem();
        assert!(parse_ca(&cert_pem, &key_pem).is_ok());
    }

    #[test]
    fn parse_ca_rejects_garbage_and_mismatch() {
        assert!(parse_ca(b"garbage", b"garbage").is_err());
        let (cert_pem, _) = test_ca_pem();
        let (_, other_key_pem) = test_ca_pem();
        assert!(parse_ca(&cert_pem, &other_key_pem).is_err());
    }

    #[test]
    fn tc3_cache_hit_no_reissue() {
        let svc = CertService::new(16);
        svc.set_ca(test_ca_parsed());
        let first = svc.certificate_for("a.example.com").unwrap();
        let second = svc.certificate_for("a.example.com").unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(svc.cache_len(), 1);
    }

    #[test]
    fn tc14_ca_override_clears_cache() {
        let svc = CertService::new(16);
        svc.set_ca(test_ca_parsed());
        let first = svc.certificate_for("a.example.com").unwrap();
        svc.set_ca(test_ca_parsed());
        assert_eq!(svc.cache_len(), 0);
        let second = svc.certificate_for("a.example.com").unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn tc6_no_ca_fails() {
        let svc = CertService::new(16);
        assert!(svc.certificate_for("a.example.com").is_err());
        assert!(!svc.has_ca());
    }

    #[test]
    fn f2_generation_guard_on_in_flight_issue() {
        let svc = CertService::new(16);
        svc.set_ca(test_ca_parsed());
        let first = svc.certificate_for("race.example.com").unwrap();
        svc.set_ca(test_ca_parsed());
        let second = svc.certificate_for("race.example.com").unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(svc.cache_len(), 1);
    }

    #[test]
    fn tc7_issue_failure_isolated() {
        let svc = CertService::new(16);
        svc.set_ca(test_ca_parsed());
        assert!(svc.certificate_for("").is_err());
        assert!(svc.certificate_for("a/b.example.com").is_err());
        assert!(svc.certificate_for("a example.com").is_err());
        assert!(svc.certificate_for("good.example.com").is_ok());
    }
    #[test]
    fn d4_lru_eviction() {
        let svc = CertService::new(2);
        svc.set_ca(test_ca_parsed());
        for d in ["a.com", "b.com", "c.com"] {
            svc.certificate_for(d).unwrap();
        }
        assert_eq!(svc.cache_len(), 2);
    }

    #[test]
    fn f1_chain_anchored_to_injected_ca() {
        let (cert_pem, key_pem) = test_ca_pem();
        let injected_der = rustls_pemfile::certs(&mut std::io::Cursor::new(cert_pem.clone()))
            .next()
            .and_then(Result::ok)
            .unwrap();
        let svc = CertService::new(16);
        svc.set_ca(parse_ca(&cert_pem, &key_pem).unwrap());
        let cert = svc.certificate_for("anchored.example.com").unwrap();
        assert_eq!(cert.chain[1], injected_der);
    }

    #[test]
    fn issue_chain_structure() {
        let svc = CertService::new(16);
        svc.set_ca(test_ca_parsed());
        let cert = svc.certificate_for("x.example.com").unwrap();
        assert_eq!(cert.chain.len(), 2);
        assert!(!cert.chain[0].as_ref().is_empty());
        assert!(!cert.key.secret_der().is_empty());
    }

    #[test]
    fn zero_capacity_clamped() {
        let svc = CertService::new(0);
        svc.set_ca(test_ca_parsed());
        svc.certificate_for("a.com").unwrap();
        assert_eq!(svc.cache_len(), 1);
    }

    #[test]
    fn ca_set_and_has_ca() {
        assert!(!has_ca());
        let (cert_pem, key_pem) = test_ca_pem();
        set_ca(&cert_pem, &key_pem).unwrap();
        assert!(has_ca());
        set_ca(&cert_pem, &key_pem).unwrap();
        assert!(has_ca());
    }

    #[test]
    fn invalid_ca_rejected() {
        assert_eq!(set_ca(b"garbage", b"garbage"), Err(CertError));
    }
}
