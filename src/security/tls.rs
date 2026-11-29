use std::fs::File;
use std::path::Path;
use std::sync::{Arc, Once};

use anyhow::{anyhow, bail, Context};
use rustls::client::ClientConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::config::TlsConfig;

static INSTALL_RUSTLS_PROVIDER: Once = Once::new();

pub fn ensure_rustls_provider() {
    INSTALL_RUSTLS_PROVIDER.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub fn build_pgwire_server_config(config: &TlsConfig) -> anyhow::Result<Option<Arc<ServerConfig>>> {
    if !config.require_client_cert {
        return Ok(None);
    }
    ensure_rustls_provider();

    let ca_path = config.client_ca_bundle_path.as_deref().ok_or_else(|| {
        anyhow!("AXIS_TLS_CLIENT_CA_BUNDLE_PATH is required when client certificates are enforced")
    })?;
    let cert_path = config.server_cert_path.as_deref().ok_or_else(|| {
        anyhow!("AXIS_TLS_SERVER_CERT_PATH is required when client certificates are enforced")
    })?;
    let key_path = config.server_key_path.as_deref().ok_or_else(|| {
        anyhow!("AXIS_TLS_SERVER_KEY_PATH is required when client certificates are enforced")
    })?;

    let client_roots = load_root_store(ca_path, "AXIS_TLS_CLIENT_CA_BUNDLE_PATH")?;
    let client_verifier = WebPkiClientVerifier::builder(Arc::new(client_roots))
        .build()
        .context("tls_client_ca_invalid: failed to build client certificate verifier")?;
    let server_config = ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(
            load_cert_chain(cert_path, "AXIS_TLS_SERVER_CERT_PATH")?,
            load_private_key(key_path, "AXIS_TLS_SERVER_KEY_PATH")?,
        )
        .context("tls_server_identity_invalid: server certificate/key pair is invalid")?;

    Ok(Some(Arc::new(server_config)))
}

pub fn build_upstream_tls_connector(
    config: &TlsConfig,
) -> anyhow::Result<Option<MakeRustlsConnect>> {
    Ok(build_upstream_rustls_client_config(config)?.map(MakeRustlsConnect::new))
}

pub fn build_upstream_rustls_client_config(
    config: &TlsConfig,
) -> anyhow::Result<Option<ClientConfig>> {
    if !config.upstream_client_auth_configured() && config.upstream_ca_bundle_path.is_none() {
        return Ok(None);
    }
    ensure_rustls_provider();

    let mut roots = RootCertStore::empty();
    if let Some(path) = config.upstream_ca_bundle_path.as_deref() {
        roots = load_root_store(path, "AXIS_TLS_UPSTREAM_CA_BUNDLE_PATH")?;
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let builder = ClientConfig::builder().with_root_certificates(roots);
    let client_config = if config.upstream_client_auth_configured() {
        let cert_path = config
            .upstream_client_cert_path
            .as_deref()
            .ok_or_else(|| anyhow!("AXIS_TLS_UPSTREAM_CLIENT_CERT_PATH is required when AXIS_TLS_UPSTREAM_CLIENT_KEY_PATH is set"))?;
        let key_path = config
            .upstream_client_key_path
            .as_deref()
            .ok_or_else(|| anyhow!("AXIS_TLS_UPSTREAM_CLIENT_KEY_PATH is required when AXIS_TLS_UPSTREAM_CLIENT_CERT_PATH is set"))?;
        builder
            .with_client_auth_cert(
                load_cert_chain(cert_path, "AXIS_TLS_UPSTREAM_CLIENT_CERT_PATH")?,
                load_private_key(key_path, "AXIS_TLS_UPSTREAM_CLIENT_KEY_PATH")?,
            )
            .context("tls_upstream_client_identity_invalid: upstream client certificate/key pair is invalid")?
    } else {
        builder.with_no_client_auth()
    };

    Ok(Some(client_config))
}

pub fn load_cert_chain(
    path: &Path,
    config_key: &'static str,
) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path)
        .with_context(|| format!("tls_certificate_unavailable: failed to open {config_key}"))?;
    let certs = CertificateDer::pem_reader_iter(file)
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("tls_certificate_invalid: failed to parse {config_key}"))?;
    if certs.is_empty() {
        bail!("tls_certificate_invalid: {config_key} did not contain any PEM certificates");
    }
    Ok(certs)
}

pub fn load_private_key(
    path: &Path,
    config_key: &'static str,
) -> anyhow::Result<PrivateKeyDer<'static>> {
    let file = File::open(path)
        .with_context(|| format!("tls_private_key_unavailable: failed to open {config_key}"))?;
    let key = PrivateKeyDer::from_pem_reader(file).with_context(|| {
        format!("tls_private_key_invalid: failed to parse {config_key} or no PEM private key found")
    })?;
    Ok(key)
}

pub fn load_root_store(path: &Path, config_key: &'static str) -> anyhow::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let certs = load_cert_chain(path, config_key)?;
    let (added, ignored) = roots.add_parsable_certificates(certs);
    if added == 0 {
        bail!("tls_ca_bundle_invalid: {config_key} did not contain a usable CA certificate");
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
