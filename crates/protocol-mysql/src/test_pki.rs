//! FAZ H test-only PKI generation (rcgen). NOT compiled outside `cfg(test)`.
//! Integration tests duplicate the same pattern in tests/ (they cannot see
//! crate-internal modules) - keep both in sync conceptually.

#![cfg(test)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};

// Fixture generates the full FAZ H leaf set; each test crate reads only the paths its scenario needs.
#[allow(dead_code)]
pub struct TestPki {
    pub dir: PathBuf,
    pub ca_cert: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
    pub sni_cert: PathBuf,
    pub sni_key: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    /// Client leaf signed by a DIFFERENT (untrusted) CA - mTLS reject case.
    pub client_untrusted_cert: PathBuf,
    pub client_untrusted_key: PathBuf,
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("protocol-mysql-{tag}-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).expect("create pki temp dir");
    dir
}

fn write(path: &PathBuf, content: &str) {
    fs::write(path, content).expect("write pem file");
}

/// Returns the CA certificate PEM and the Issuer for signing leafs.
/// `Issuer::new` consumes both the params and the key pair, so the CA cert
/// is serialized to PEM here before consumption.
fn new_ca(name: &str) -> (String, Issuer<'static, KeyPair>) {
    let mut params =
        CertificateParams::new(Vec::default()).expect("empty subject alt names are valid for CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    params.key_usages.push(KeyUsagePurpose::CrlSign);
    params.not_before = time_yesterday();
    params.not_after = time_tomorrow();
    let key_pair = KeyPair::generate().expect("generate CA key");
    let ca_pem = params.self_signed(&key_pair).expect("self sign CA").pem();
    (ca_pem, Issuer::new(params, key_pair))
}

fn new_leaf(
    issuer: &Issuer<'static, KeyPair>,
    cn: &str,
    eku: ExtendedKeyUsagePurpose,
    ip_san: Option<Ipv4Addr>,
) -> (String, String) {
    let mut params = CertificateParams::new(Vec::new()).expect("leaf params");
    params.distinguished_name.push(DnType::CommonName, cn);
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params.key_usages.push(KeyUsagePurpose::KeyEncipherment);
    params.extended_key_usages.push(eku);
    params.not_before = time_yesterday();
    params.not_after = time_tomorrow();
    if let Some(ip) = ip_san {
        params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(ip)));
    } else {
        params
            .subject_alt_names
            .push(SanType::DnsName(cn.try_into().expect("dns name")));
    }
    let key = KeyPair::generate().expect("generate leaf key");
    let cert = params.signed_by(&key, issuer).expect("sign leaf");
    (cert.pem(), key.serialize_pem())
}

fn time_yesterday() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc() - time::Duration::days(1)
}

fn time_tomorrow() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc() + time::Duration::days(1)
}

impl TestPki {
    pub fn generate() -> Result<Self, Box<dyn std::error::Error>> {
        let dir = unique_temp_dir("pki");
        let (ca_pem, issuer) = new_ca("protocol-mysql-test-ca");

        let (server_cert, server_key) = new_leaf(
            &issuer,
            "127.0.0.1",
            ExtendedKeyUsagePurpose::ServerAuth,
            Some(Ipv4Addr::LOCALHOST),
        );
        let (sni_cert, sni_key) = new_leaf(
            &issuer,
            "alt-name.example",
            ExtendedKeyUsagePurpose::ServerAuth,
            None,
        );
        let (client_cert, client_key) = new_leaf(
            &issuer,
            "axis-client",
            ExtendedKeyUsagePurpose::ClientAuth,
            None,
        );
        let (_untrusted_ca_pem, untrusted_issuer) = new_ca("untrusted-ca");
        let (client_untrusted_cert, client_untrusted_key) = new_leaf(
            &untrusted_issuer,
            "axis-client-untrusted",
            ExtendedKeyUsagePurpose::ClientAuth,
            None,
        );

        let ca_cert = dir.join("ca.pem");
        let server_cert_path = dir.join("server.pem");
        let server_key_path = dir.join("server.key");
        let sni_cert_path = dir.join("sni.pem");
        let sni_key_path = dir.join("sni.key");
        let client_cert_path = dir.join("client.pem");
        let client_key_path = dir.join("client.key");
        let client_untrusted_cert_path = dir.join("client_untrusted.pem");
        let client_untrusted_key_path = dir.join("client_untrusted.key");

        write(&ca_cert, &ca_pem);
        write(&server_cert_path, &server_cert);
        write(&server_key_path, &server_key);
        write(&sni_cert_path, &sni_cert);
        write(&sni_key_path, &sni_key);
        write(&client_cert_path, &client_cert);
        write(&client_key_path, &client_key);
        write(&client_untrusted_cert_path, &client_untrusted_cert);
        write(&client_untrusted_key_path, &client_untrusted_key);

        Ok(Self {
            dir,
            ca_cert,
            server_cert: server_cert_path,
            server_key: server_key_path,
            sni_cert: sni_cert_path,
            sni_key: sni_key_path,
            client_cert: client_cert_path,
            client_key: client_key_path,
            client_untrusted_cert: client_untrusted_cert_path,
            client_untrusted_key: client_untrusted_key_path,
        })
    }
}
