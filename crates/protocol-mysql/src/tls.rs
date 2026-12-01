//! FAZ H (O-G1-TLS) - Real TLS termination config for the MySQL tap.
//!
//! Design decisions (see PHASE_H_TLS_REPORT.md):
//! - K1: PEM loading / rustls config building is DUPLICATED here instead of
//!   path-depending on axis-core (`varux-db-guard`): depending on the root
//!   package would pull axum / pg_query (libclang build tooling) into this
//!   wire-protocol crate. The helpers mirror axis-core `src/security/tls.rs`
//!   (Faz 9 Step 4) including its error vocabulary, and pin the same rustls
//!   0.23 + ring stack.
//! - Fail-closed: `TapTlsConfig::load` validates and pre-builds BOTH rustls
//!   configs (downstream server + upstream client) up front. A missing or
//!   unparseable certificate is a hard error - there is NO code path in this
//!   crate that falls back to a plaintext relay after a TLS config failure
//!   (the G.1 "silent downgrade" class of bug is forbidden).
//! - Certificate rotation: none (same known limitation as axis-core - certs
//!   are read once at startup; reload requires a restart). Disclosed in the
//!   report, not hidden.
//!
//! Version policy: TLS 1.2 minimum, TLS 1.3 preferred. TLS 1.0/1.1 are
//! excluded because they are deprecated (RFC 8996) and lack AEAD-only cipher
//! support; the ring provider's default suites for 1.2/1.3 are all AEAD
//! (ECDHE+AES-GCM / CHACHA20POLY1305) - no CBC, no RC4, no static RSA.

use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::{ClientHello, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use thiserror::Error;

use tokio_rustls::TlsConnector;

static INSTALL_RUSTLS_PROVIDER: Once = Once::new();

/// Install the ring crypto provider exactly once (same pattern as
/// axis-core's `ensure_rustls_provider`; harmless when already installed).
pub fn ensure_rustls_provider() {
    INSTALL_RUSTLS_PROVIDER.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[derive(Debug, Error)]
pub enum TlsConfigError {
    #[error("tls_certificate_unavailable: failed to open {config_key} at {path}: {source}")]
    CertOpen {
        config_key: &'static str,
        path: String,
        source: std::io::Error,
    },
    #[error("tls_certificate_invalid: failed to parse {config_key} at {path}: {source}")]
    CertParse {
        config_key: &'static str,
        path: String,
        source: rustls::pki_types::pem::Error,
    },
    #[error("tls_certificate_invalid: {config_key} at {path} contained no PEM certificates")]
    CertEmpty {
        config_key: &'static str,
        path: String,
    },
    #[error("tls_private_key_unavailable: failed to open {config_key} at {path}: {source}")]
    KeyOpen {
        config_key: &'static str,
        path: String,
        source: std::io::Error,
    },
    #[error("tls_private_key_invalid: failed to parse {config_key} at {path}: {source}")]
    KeyParse {
        config_key: &'static str,
        path: String,
        source: rustls::pki_types::pem::Error,
    },
    #[error(
        "tls_ca_bundle_invalid: {config_key} at {path} did not contain a usable CA certificate"
    )]
    CaBundle {
        config_key: &'static str,
        path: String,
    },
    #[error("tls_client_ca_invalid: failed to build client certificate verifier: {detail}")]
    ClientVerifier { detail: String },
    #[error("tls_server_identity_invalid: server certificate/key pair is invalid: {detail}")]
    ServerIdentity { detail: String },
    #[error(
        "tls_sni_identity_invalid: SNI certificate/key pair for '{name}' is invalid: {detail}"
    )]
    SniIdentity { name: String, detail: String },
    #[error(
        "tls_upstream_server_name_invalid: '{0}' is neither a DNS name nor an IP address usable as upstream TLS server name"
    )]
    UpstreamServerName(String),
}

/// File-based TLS configuration intent for the tap. Loaded via
/// [`TapTlsConfig::load`], which pre-builds the rustls configs (fail-closed).
#[derive(Debug, Clone, Default)]
pub struct TapTlsSpec {
    /// Default downstream server certificate (PEM chain). Used when the
    /// client sends no SNI or an SNI name without a dedicated entry.
    pub server_cert_path: PathBuf,
    /// Default downstream server private key (PEM).
    pub server_key_path: PathBuf,
    /// Optional per-SNI server certificates (O-G1-TLS SNI note).
    pub sni_certs: Vec<SniCertSpec>,
    /// When set, downstream mTLS is ENFORCED: the rustls server config uses a
    /// WebPkiClientVerifier over this CA bundle, so missing/invalid client
    /// certificates fail the TLS handshake itself. This is the NEW Faz H
    /// mTLS mechanism; the pre-existing `TapConfig::require_client_cert`
    /// (plaintext-handshake rejection) keeps its old semantics untouched.
    pub client_ca_bundle_path: Option<PathBuf>,
    /// Trust anchor for the upstream MySQL TLS leg. REQUIRED: there is no
    /// silent skip-verification mode - an unverifiable upstream is a hard
    /// config error (fail-closed).
    pub upstream_ca_bundle_path: PathBuf,
    /// DNS name / IP the tap verifies the upstream MySQL certificate against
    /// (also used as SNI). REQUIRED.
    pub upstream_server_name: String,
}

#[derive(Debug, Clone)]
pub struct SniCertSpec {
    pub server_name: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

/// Pre-built, validated TLS configuration. Cloneable via Arc handles; the
/// expensive rustls setup happens exactly once in [`TapTlsConfig::load`].
pub struct TapTlsConfig {
    server_config: Arc<ServerConfig>,
    upstream_connector: TlsConnector,
    upstream_server_name: ServerName<'static>,
    /// true when a client CA bundle was configured (downstream mTLS enforced).
    pub require_client_mtls: bool,
    /// SNI names with dedicated certificates (evidence/reporting).
    pub sni_names: Vec<String>,
}

impl std::fmt::Debug for TapTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TapTlsConfig")
            .field("require_client_mtls", &self.require_client_mtls)
            .field("upstream_server_name", &self.upstream_server_name.to_str())
            .field("sni_names", &self.sni_names)
            .finish_non_exhaustive()
    }
}

impl TapTlsConfig {
    /// Validate and pre-build both rustls configs. Any failure is a hard
    /// error (fail-closed): the caller must not start the tap.
    pub fn load(spec: &TapTlsSpec) -> Result<Self, TlsConfigError> {
        ensure_rustls_provider();

        // ---- downstream server identity (default cert) ----
        let default_chain = load_cert_chain(&spec.server_cert_path, "TAP_TLS_SERVER_CERT")?;
        let default_key = load_private_key(&spec.server_key_path, "TAP_TLS_SERVER_KEY")?;
        let default_signing = rustls::crypto::ring::sign::any_supported_type(&default_key)
            .map_err(|e| TlsConfigError::ServerIdentity {
                detail: format!("unsupported private key: {e}"),
            })?;
        let default_certified = CertifiedKey::new(default_chain, default_signing);

        // ---- optional SNI certificates ----
        let mut by_sni: HashMap<String, Arc<CertifiedKey>> = HashMap::new();
        let mut sni_names = Vec::new();
        for s in &spec.sni_certs {
            let chain = load_cert_chain(&s.cert_path, "TAP_TLS_SNI_CERT")?;
            let key = load_private_key(&s.key_path, "TAP_TLS_SNI_KEY")?;
            let signing = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|e| {
                TlsConfigError::SniIdentity {
                    name: s.server_name.clone(),
                    detail: format!("unsupported private key: {e}"),
                }
            })?;
            let name = s.server_name.to_ascii_lowercase();
            sni_names.push(name.clone());
            by_sni.insert(name, Arc::new(CertifiedKey::new(chain, signing)));
        }

        // ---- optional downstream mTLS (client certificate verification) ----
        let builder = ServerConfig::builder_with_protocol_versions(&[
            &rustls::version::TLS13,
            &rustls::version::TLS12,
        ]);
        let (builder, require_client_mtls) = match &spec.client_ca_bundle_path {
            Some(ca_path) => {
                let roots = load_root_store(ca_path, "TAP_TLS_CLIENT_CA_BUNDLE")?;
                let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
                    .build()
                    .map_err(|e| TlsConfigError::ClientVerifier {
                        detail: e.to_string(),
                    })?;
                (builder.with_client_cert_verifier(verifier), true)
            }
            None => (builder.with_no_client_auth(), false),
        };
        let mut server_config = builder.with_cert_resolver(Arc::new(TapCertResolver {
            default: Arc::new(default_certified),
            by_sni,
        }));
        server_config.alpn_protocols = Vec::new(); // MySQL wire has no ALPN

        // ---- upstream client config (re-encryption leg, K2) ----
        let upstream_roots =
            load_root_store(&spec.upstream_ca_bundle_path, "TAP_TLS_UPSTREAM_CA_BUNDLE")?;
        let client_config = ClientConfig::builder()
            .with_root_certificates(upstream_roots)
            .with_no_client_auth();
        let upstream_server_name = ServerName::try_from(spec.upstream_server_name.clone())
            .map_err(|_| TlsConfigError::UpstreamServerName(spec.upstream_server_name.clone()))?;

        Ok(Self {
            server_config: Arc::new(server_config),
            upstream_connector: TlsConnector::from(Arc::new(client_config)),
            upstream_server_name,
            require_client_mtls,
            sni_names,
        })
    }

    /// Downstream TLS acceptor (client-facing leg).
    pub fn tls_acceptor(&self) -> tokio_rustls::TlsAcceptor {
        tokio_rustls::TlsAcceptor::from(self.server_config.clone())
    }

    /// Upstream TLS connector (tap -> MySQL leg).
    pub fn upstream_connector(&self) -> &TlsConnector {
        &self.upstream_connector
    }

    /// Name used to verify the upstream MySQL certificate (and SNI).
    pub fn upstream_server_name(&self) -> &ServerName<'static> {
        &self.upstream_server_name
    }
}

/// SNI-aware server certificate resolver: exact match on the client's SNI
/// name first, then the default certificate. Never returns None for a
/// resolvable hello - an unmatched SNI still gets the default identity
/// instead of a handshake failure.
struct TapCertResolver {
    default: Arc<CertifiedKey>,
    by_sni: HashMap<String, Arc<CertifiedKey>>,
}

impl std::fmt::Debug for TapCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TapCertResolver")
            .field("sni_names", &self.by_sni.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl rustls::server::ResolvesServerCert for TapCertResolver {
    fn resolve(&self, client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        if let Some(name) = client_hello.server_name() {
            if let Some(key) = self.by_sni.get(&name.to_ascii_lowercase()) {
                return Some(key.clone());
            }
        }
        Some(self.default.clone())
    }
}

// ---- PEM loading helpers (duplicated from axis-core src/security/tls.rs) ----

fn load_cert_chain(
    path: &Path,
    config_key: &'static str,
) -> Result<Vec<CertificateDer<'static>>, TlsConfigError> {
    let file = File::open(path).map_err(|source| TlsConfigError::CertOpen {
        config_key,
        path: path.display().to_string(),
        source,
    })?;
    let certs = CertificateDer::pem_reader_iter(file)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| TlsConfigError::CertParse {
            config_key,
            path: path.display().to_string(),
            source,
        })?;
    if certs.is_empty() {
        return Err(TlsConfigError::CertEmpty {
            config_key,
            path: path.display().to_string(),
        });
    }
    Ok(certs)
}

fn load_private_key(
    path: &Path,
    config_key: &'static str,
) -> Result<PrivateKeyDer<'static>, TlsConfigError> {
    let file = File::open(path).map_err(|source| TlsConfigError::KeyOpen {
        config_key,
        path: path.display().to_string(),
        source,
    })?;
    PrivateKeyDer::from_pem_reader(file).map_err(|source| TlsConfigError::KeyParse {
        config_key,
        path: path.display().to_string(),
        source,
    })
}

fn load_root_store(path: &Path, config_key: &'static str) -> Result<RootCertStore, TlsConfigError> {
    let certs = load_cert_chain(path, config_key)?;
    let mut roots = RootCertStore::empty();
    let (added, ignored) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(TlsConfigError::CaBundle {
            config_key,
            path: path.display().to_string(),
        });
    }
    if ignored > 0 {
        tracing::warn!(
            config_key,
            ignored,
            "TLS CA bundle contained ignored certificate entries"
        );
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::TestPki;

    fn spec_from(pki: &TestPki) -> TapTlsSpec {
        TapTlsSpec {
            server_cert_path: pki.server_cert.clone(),
            server_key_path: pki.server_key.clone(),
            sni_certs: Vec::new(),
            client_ca_bundle_path: None,
            upstream_ca_bundle_path: pki.ca_cert.clone(),
            upstream_server_name: "127.0.0.1".to_string(),
        }
    }

    #[test]
    fn load_ok_and_accessors() {
        let pki = TestPki::generate().unwrap();
        let cfg = TapTlsConfig::load(&spec_from(&pki)).unwrap();
        assert!(!cfg.require_client_mtls);
        assert!(cfg.sni_names.is_empty());
        assert!(!cfg.upstream_server_name().to_str().is_empty());
    }

    #[test]
    fn load_fails_closed_on_missing_server_cert() {
        let pki = TestPki::generate().unwrap();
        let mut spec = spec_from(&pki);
        spec.server_cert_path = pki.dir.join("does_not_exist.pem");
        let err = TapTlsConfig::load(&spec).unwrap_err();
        assert!(err.to_string().contains("tls_certificate_unavailable"));
    }

    #[test]
    fn load_fails_closed_on_garbage_key() {
        let pki = TestPki::generate().unwrap();
        let mut spec = spec_from(&pki);
        let junk = pki.dir.join("junk_key.pem");
        std::fs::write(&junk, b"not a pem key at all\n").unwrap();
        spec.server_key_path = junk;
        let err = TapTlsConfig::load(&spec).unwrap_err();
        assert!(err.to_string().contains("tls_private_key_invalid"));
    }

    #[test]
    fn load_fails_closed_on_missing_upstream_ca() {
        let pki = TestPki::generate().unwrap();
        let mut spec = spec_from(&pki);
        spec.upstream_ca_bundle_path = pki.dir.join("no_ca.pem");
        let err = TapTlsConfig::load(&spec).unwrap_err();
        assert!(err.to_string().contains("tls_certificate_unavailable"));
    }

    #[test]
    fn load_fails_closed_on_bad_upstream_server_name() {
        let pki = TestPki::generate().unwrap();
        let mut spec = spec_from(&pki);
        spec.upstream_server_name = "not a valid dns name!!".to_string();
        let err = TapTlsConfig::load(&spec).unwrap_err();
        assert!(err.to_string().contains("tls_upstream_server_name_invalid"));
    }

    #[test]
    fn load_mtls_enforcement_flag() {
        let pki = TestPki::generate().unwrap();
        let mut spec = spec_from(&pki);
        spec.client_ca_bundle_path = Some(pki.ca_cert.clone());
        let cfg = TapTlsConfig::load(&spec).unwrap();
        assert!(cfg.require_client_mtls);
    }

    #[test]
    fn load_sni_certs_registered() {
        let pki = TestPki::generate().unwrap();
        let mut spec = spec_from(&pki);
        spec.sni_certs.push(SniCertSpec {
            server_name: "Alt-Name.Example".to_string(),
            cert_path: pki.sni_cert.clone(),
            key_path: pki.sni_key.clone(),
        });
        let cfg = TapTlsConfig::load(&spec).unwrap();
        assert_eq!(cfg.sni_names, vec!["alt-name.example".to_string()]);
    }
}
