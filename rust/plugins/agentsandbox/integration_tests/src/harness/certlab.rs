//! PKI 实验室：rcgen 自签 CA + 服务端证书签发 + 缺陷族生成器。
//!
//! 纯 rcgen + rustls，不依赖任何业务 crate。提供：
//! - [`LabPki`]：自签 CA（有效期 10 年）+ 服务端证书签发；
//! - [`ServerCert`]：一张服务端证书（cert PEM + key PEM）；
//! - [`DefectKind`]：四类缺陷证书（过期 / 自签 / 错主机 / 错误密钥用途）。
//!
//! 所有证书均为 ECDSA P-256（rcgen 0.13 `KeyPair::generate()` 默认
//! `PKCS_ECDSA_P256_SHA256`，openssl 与 curl(OpenSSL) 均可解析验证），
//! 客户端侧 rustls（`ring` provider）原生支持。
//!
//! **单 pki 纪律**：`generate()` 每次调用都是新 CA（CN 固定、密钥不同）。
//! 多 CA 共存的场景必须让签发叶子的 pki 与写 `--cacert`/proxy CA 文件的
//! pki **同一实例**——同 DN 异钥错配的症状极具误导性（curl rc=35
//! `asn1 encoding routines::EVP lib`，看似解析失败实为错钥验签）。
//!
//! 设计选型与 `proxy/tests/common/mod.rs::TestPki` 同构（自签 CA → 签发叶子），
//! 但本模块不依赖任何业务 crate，纯基建。

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// PKI 实验室：rcgen 自签 CA + 服务端证书签发器。
///
/// 持有 CA 证书与 CA 私钥（rcgen 对象），用于签发叶子服务端证书。
/// CA 有效期 10 年，覆盖任意 E2E 场景窗口。
pub struct LabPki {
    /// CA 证书对象（签发叶子时作为 issuer 引用）。
    ca_cert: rcgen::Certificate,
    /// CA 私钥（签发叶子时作为 issuer_key）。
    ca_key: rcgen::KeyPair,
    /// CA 证书 PEM（缓存，避免重复序列化）。
    ca_cert_pem: String,
    /// CA 私钥 PEM（缓存）。
    ca_key_pem: String,
}

impl LabPki {
    /// 生成自签 CA（CA 证书 + CA 私钥），有效期 10 年。
    ///
    /// CA 具备 `BasicConstraints(CA, unconstrained)` 与 `KeyCertSign` 密钥用途，
    /// 满足 rustls/webpki 对签发链的 CA 约束校验。
    pub fn generate() -> Self {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .expect("构造 CA params 不应失败（空 SAN）");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        // 有效期设长（10 年），避免场景窗口内 CA 失效引入无关失败。
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2036, 1, 1);
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "AgentSandbox E2E Test CA");
        params.distinguished_name = dn;

        let ca_key = rcgen::KeyPair::generate().expect("生成 CA KeyPair 不应失败");
        let ca_cert = params.self_signed(&ca_key).expect("CA 自签不应失败");
        let ca_cert_pem = ca_cert.pem();
        let ca_key_pem = ca_key.serialize_pem();
        Self {
            ca_cert,
            ca_key,
            ca_cert_pem,
            ca_key_pem,
        }
    }

    /// CA 证书 PEM（用于注入目标侧信任锚 / `RootCertStore`）。
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// CA 私钥 PEM（仅实验室内部使用，不应出现在生产配置路径）。
    pub fn ca_key_pem(&self) -> &str {
        &self.ca_key_pem
    }

    /// 写 CA 证书 + CA 私钥两个 PEM 文件到 `dir`；**私钥文件权限 0600**
    /// （proxy_proc 启动时硬校验：组/其他可读即拒启，见
    /// `proxy_proc/src/main.rs` 的 mode 校验段）。
    ///
    /// 返回 `(cert_path, key_path)`，文件名固定为 `ca.crt` / `ca.key`。
    pub fn write_ca_files(&self, dir: &Path) -> std::io::Result<(PathBuf, PathBuf)> {
        let cert_path = dir.join("ca.crt");
        let key_path = dir.join("ca.key");
        fs::write(&cert_path, &self.ca_cert_pem)?;
        fs::write(&key_path, &self.ca_key_pem)?;
        // 私钥文件权限收紧到 0600（生产侧 cert 加载校验要求）。
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
        Ok((cert_path, key_path))
    }

    /// 签发有效服务端证书：SAN DNS=`domain`，EKU=`ServerAuth`，由本 CA 签发，
    /// 沿用 rcgen 默认长有效窗口（1975 → 4096）。
    pub fn issue_server_cert(&self, domain: &str) -> ServerCert {
        let params = leaf_params(domain, domain);
        let leaf_key = rcgen::KeyPair::generate().expect("生成叶子 KeyPair 不应失败");
        let cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .expect("签发叶子证书不应失败");
        ServerCert {
            cert_pem: cert.pem(),
            key_pem: leaf_key.serialize_pem(),
        }
    }

    /// 签发缺陷证书（四类，见 [`DefectKind`]）。
    ///
    /// `SelfSigned` 不经 CA、叶子自身自签；其余三类由 CA 签发，仅 params 被缺陷化，
    /// 以隔离单一缺陷变量（与正常叶子共享签名路径，便于场景层归因）。
    pub fn issue_defect(&self, kind: DefectKind, domain: &str) -> ServerCert {
        match kind {
            // 自签：不经 CA，叶子自身自签。信任本 CA 的客户端校验失败（UnknownIssuer）。
            DefectKind::SelfSigned => {
                let params = leaf_params(domain, domain);
                let leaf_key = rcgen::KeyPair::generate().expect("生成叶子 KeyPair 不应失败");
                let cert = params.self_signed(&leaf_key).expect("自签叶子证书不应失败");
                ServerCert {
                    cert_pem: cert.pem(),
                    key_pem: leaf_key.serialize_pem(),
                }
            }
            // Expired / WrongHost / BadKeyUsage：CA 签发的缺陷叶子。
            _ => {
                let params = defect_params(kind, domain);
                let leaf_key = rcgen::KeyPair::generate().expect("生成叶子 KeyPair 不应失败");
                let cert = params
                    .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
                    .expect("签发缺陷叶子证书不应失败");
                ServerCert {
                    cert_pem: cert.pem(),
                    key_pem: leaf_key.serialize_pem(),
                }
            }
        }
    }
}

/// 一张服务端证书：`cert_pem`（叶子证书 PEM）+ `key_pem`（对应私钥 PEM）。
pub struct ServerCert {
    /// 叶子证书 PEM（`-----BEGIN CERTIFICATE-----`）。
    pub cert_pem: String,
    /// 叶子私钥 PEM（PKCS#8，`-----BEGIN PRIVATE KEY-----`）。
    pub key_pem: String,
}

/// 缺陷族种类（四类）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefectKind {
    /// 过期：`not_before`=2000-01-01、`not_after`=2001-01-01，整段有效期落于历史。
    /// 信任本 CA 的客户端在当前时间校验失败（Expired）。
    Expired,
    /// 自签：不经 CA，叶子自身自签（SAN/EKU 仍为正常服务端形态）。
    /// 信任本 CA 的客户端校验失败（UnknownIssuer：签发链不在信任锚内）。
    SelfSigned,
    /// 错主机：SAN DNS 置为固定 `wronghost.invalid`，与请求 `domain` 不符
    /// （CN 仍为 `domain`，模拟"CN 对、SAN 错"的真实错配形态）。
    /// 信任本 CA 的客户端校验失败（CertNotValidForName）。
    WrongHost,
    /// 错误密钥用途：扩展密钥用途（EKU）仅 `ClientAuth`，不含 `ServerAuth`。
    /// 严格 EKU 校验的客户端拒绝该证书用于服务端认证。
    BadKeyUsage,
}

/// 叶子证书 params 基线：SAN=`san`，CN=`cn`，EKU=`ServerAuth`，非 CA，
/// 沿用 rcgen 默认长有效窗口。供正常签发与缺陷签发复用。
fn leaf_params(san: &str, cn: &str) -> rcgen::CertificateParams {
    let mut params =
        rcgen::CertificateParams::new(vec![san.to_string()]).expect("构造叶子 params 不应失败");
    params.is_ca = rcgen::IsCa::NoCa;
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, cn);
    params.distinguished_name = dn;
    params
}

/// 构造指定缺陷的叶子 params（`SelfSigned` 不经此路径，其签名方式在
/// `issue_defect` 中直接 `self_signed`）。
fn defect_params(kind: DefectKind, domain: &str) -> rcgen::CertificateParams {
    match kind {
        DefectKind::Expired => {
            let mut params = leaf_params(domain, domain);
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
            params
        }
        DefectKind::WrongHost => {
            // SAN 置为与 domain 不符的主机名（固定 wronghost.invalid）；
            // CN 仍为 domain，模拟"CN 对、SAN 错"的错配。
            leaf_params("wronghost.invalid", domain)
        }
        DefectKind::BadKeyUsage => {
            // EKU 仅 ClientAuth，不含 ServerAuth。
            let mut params = leaf_params(domain, domain);
            params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
            params
        }
        DefectKind::SelfSigned => {
            // 不经此路径；issue_defect 直接 self_signed。占位返回基线 params。
            leaf_params(domain, domain)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use tempfile::tempdir;

    /// CA 私钥文件权限必须 0600（生产侧 cert 加载校验硬性要求）。
    #[test]
    fn ca_key_file_permissions_are_0600() {
        let pki = LabPki::generate();
        let dir = tempdir().expect("tempdir 不应失败");
        let (cert_path, key_path) = pki
            .write_ca_files(dir.path())
            .expect("write_ca_files 不应失败");

        // 证书文件存在且非空。
        let cert_meta = fs::metadata(&cert_path).expect("证书文件应存在");
        assert!(cert_meta.len() > 0);

        // 私钥文件权限 == 0600。
        let key_meta = fs::metadata(&key_path).expect("私钥文件应存在");
        let mode = key_meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "CA 私钥文件权限应为 0600，实际 {mode:#o}");
    }

    /// CA 证书与私钥 PEM 可被 rustls 解析（`PemObject`）。
    #[test]
    fn ca_pem_parseable_by_rustls() {
        let pki = LabPki::generate();
        let cert: CertificateDer<'static> =
            CertificateDer::from_pem_slice(pki.ca_cert_pem().as_bytes())
                .expect("CA 证书 PEM 应可被 rustls 解析");
        assert!(!cert.as_ref().is_empty());
        let key: PrivateKeyDer<'static> =
            PrivateKeyDer::from_pem_slice(pki.ca_key_pem().as_bytes())
                .expect("CA 私钥 PEM 应可被 rustls 解析");
        assert!(!key.secret_der().is_empty());
    }

    /// `issue_server_cert` 产出的证书与私钥 PEM 可被 rustls 解析。
    #[test]
    fn issue_server_cert_parseable() {
        let pki = LabPki::generate();
        let cert = pki.issue_server_cert("api.example.com");
        let _: CertificateDer<'static> = CertificateDer::from_pem_slice(cert.cert_pem.as_bytes())
            .expect("叶子证书 PEM 应可被 rustls 解析");
        let _: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(cert.key_pem.as_bytes())
            .expect("叶子私钥 PEM 应可被 rustls 解析");
    }

    /// Expired 缺陷：`not_after` 确实落在过去（直接读 params 字段，强断言）。
    /// 另断言公共 API 产出的 PEM 可被 rustls 解析（构造成功 + 合法证书）。
    /// 时间窗精确校验留给场景层在握手中再验（无 x509-parser 直接依赖）。
    #[test]
    fn expired_defect_not_after_is_in_past() {
        let pki = LabPki::generate();
        let params = defect_params(DefectKind::Expired, "expired.example.com");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("系统时间不应早于 UNIX_EPOCH")
            .as_secs() as i64;
        assert!(
            params.not_after.unix_timestamp() < now,
            "Expired not_after 应在过去，实际 unix_ts={}, now={}",
            params.not_after.unix_timestamp(),
            now
        );
        assert!(
            params.not_before.unix_timestamp() < now,
            "Expired not_before 应在过去"
        );

        // 公共 API：构造成功 + PEM 可解析。
        let cert = pki.issue_defect(DefectKind::Expired, "expired.example.com");
        assert!(cert.cert_pem.contains("-----BEGIN CERTIFICATE-----"));
        let _: CertificateDer<'static> = CertificateDer::from_pem_slice(cert.cert_pem.as_bytes())
            .expect("Expired 缺陷证书 PEM 应可被 rustls 解析");
    }

    /// WrongHost 缺陷：SAN 不含请求 domain，含 wronghost.invalid。
    #[test]
    fn wronghost_defect_san_differs_from_domain() {
        let params = defect_params(DefectKind::WrongHost, "target.example.com");
        let has_target = params.subject_alt_names.iter().any(
            |san| matches!(san, rcgen::SanType::DnsName(n) if n.as_ref() == "target.example.com"),
        );
        assert!(!has_target, "WrongHost 缺陷的 SAN 不应等于请求 domain");
        let has_wrong = params.subject_alt_names.iter().any(
            |san| matches!(san, rcgen::SanType::DnsName(n) if n.as_ref() == "wronghost.invalid"),
        );
        assert!(has_wrong, "WrongHost 缺陷的 SAN 应为 wronghost.invalid");

        // 公共 API：构造成功 + PEM 可解析。
        let pki = LabPki::generate();
        let cert = pki.issue_defect(DefectKind::WrongHost, "target.example.com");
        assert!(cert.cert_pem.contains("-----BEGIN CERTIFICATE-----"));
        let _: CertificateDer<'static> = CertificateDer::from_pem_slice(cert.cert_pem.as_bytes())
            .expect("WrongHost 缺陷证书 PEM 应可被 rustls 解析");
    }

    /// BadKeyUsage 缺陷：EKU 仅 ClientAuth，不含 ServerAuth。
    #[test]
    fn bad_key_usage_defect_excludes_server_auth() {
        let params = defect_params(DefectKind::BadKeyUsage, "badku.example.com");
        assert_eq!(
            params.extended_key_usages,
            vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth]
        );
        assert!(
            !params
                .extended_key_usages
                .contains(&rcgen::ExtendedKeyUsagePurpose::ServerAuth),
            "BadKeyUsage 缺陷的 EKU 不应含 ServerAuth"
        );

        // 公共 API：构造成功 + PEM 可解析。
        let pki = LabPki::generate();
        let cert = pki.issue_defect(DefectKind::BadKeyUsage, "badku.example.com");
        assert!(cert.cert_pem.contains("-----BEGIN CERTIFICATE-----"));
        let _: CertificateDer<'static> = CertificateDer::from_pem_slice(cert.cert_pem.as_bytes())
            .expect("BadKeyUsage 缺陷证书 PEM 应可被 rustls 解析");
    }

    /// SelfSigned 缺陷：不经 CA、自身自签；PEM 可被 rustls 解析。
    #[test]
    fn self_signed_defect_parseable() {
        let pki = LabPki::generate();
        let cert = pki.issue_defect(DefectKind::SelfSigned, "self.example.com");
        assert!(cert.cert_pem.contains("-----BEGIN CERTIFICATE-----"));
        let _: CertificateDer<'static> = CertificateDer::from_pem_slice(cert.cert_pem.as_bytes())
            .expect("SelfSigned 缺陷证书 PEM 应可被 rustls 解析");
        // 私钥也应可解析。
        let _: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(cert.key_pem.as_bytes())
            .expect("SelfSigned 缺陷私钥 PEM 应可被 rustls 解析");
    }
}
