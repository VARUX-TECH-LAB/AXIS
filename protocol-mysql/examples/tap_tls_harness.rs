//! FAZ H (O-G1-TLS) evidence harness: a TLS-terminating MySQL tap.
//!
//! Runs the tap as a standalone listener with real TLS termination (downstream
//! rustls server + upstream re-encryption). Configuration is env-driven and
//! FAIL-CLOSED: any missing/invalid TLS material aborts startup with a clear
//! error and exit code 1 - there is NO silent plaintext fallback path.
//!
//! Usage (see verification-tools/phase-h-tls-evidence/):
//!   TAP_LISTEN=127.0.0.1:13308
//!   TAP_UPSTREAM=127.0.0.1:3308
//!   TAP_TLS_SERVER_CERT=<pki>/server.pem   (required)
//!   TAP_TLS_SERVER_KEY=<pki>/server.key    (required)
//!   TAP_TLS_CLIENT_CA=<pki>/ca.pem         (optional -> downstream mTLS)
//!   TAP_TLS_SNI_NAME / TAP_TLS_SNI_CERT / TAP_TLS_SNI_KEY (optional, triple)
//!   TAP_TLS_UPSTREAM_CA=<pki>/ca.pem       (required)
//!   TAP_TLS_UPSTREAM_SERVER_NAME=127.0.0.1 (required)
//!   RUST_LOG=info
//!
//! Audit + observed events are emitted through tracing (`target: axis_mysql_audit`
//! and the relay's info logs); run with --nocapture-equivalent stdout capture.

use std::path::PathBuf;
use std::sync::Arc;

use tracing::info;

use protocol_mysql::tap::{MySqlTapListener, TapConfig};
use protocol_mysql::tls::{SniCertSpec, TapTlsConfig, TapTlsSpec, TlsConfigError};

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var(name).ok().map(PathBuf::from)
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let listen = std::env::var("TAP_LISTEN").unwrap_or_else(|_| "127.0.0.1:13308".to_string());
    let upstream = std::env::var("TAP_UPSTREAM").unwrap_or_else(|_| "127.0.0.1:3308".to_string());

    // ---- fail-closed TLS config loading ----
    // Missing/invalid material is a HARD error: the tap must never fall back
    // to plaintext silently (the G.1 bug class this phase forbids).
    let spec = TapTlsSpec {
        server_cert_path: match env_path("TAP_TLS_SERVER_CERT") {
            Some(p) => p,
            None => {
                eprintln!(
                    "FAIL-CLOSED: TAP_TLS_SERVER_CERT is required for TLS termination; refusing to start a plaintext fallback tap"
                );
                std::process::exit(1);
            }
        },
        server_key_path: match env_path("TAP_TLS_SERVER_KEY") {
            Some(p) => p,
            None => {
                eprintln!(
                    "FAIL-CLOSED: TAP_TLS_SERVER_KEY is required for TLS termination; refusing to start a plaintext fallback tap"
                );
                std::process::exit(1);
            }
        },
        sni_certs: match (
            std::env::var("TAP_TLS_SNI_NAME"),
            env_path("TAP_TLS_SNI_CERT"),
            env_path("TAP_TLS_SNI_KEY"),
        ) {
            (Ok(name), Some(cert), Some(key)) => vec![SniCertSpec {
                server_name: name,
                cert_path: cert,
                key_path: key,
            }],
            (Err(_), None, None) => Vec::new(),
            _ => {
                eprintln!("FAIL-CLOSED: TAP_TLS_SNI_NAME/CERT/KEY must be set together");
                std::process::exit(1);
            }
        },
        client_ca_bundle_path: env_path("TAP_TLS_CLIENT_CA"),
        upstream_ca_bundle_path: match env_path("TAP_TLS_UPSTREAM_CA") {
            Some(p) => p,
            None => {
                eprintln!(
                    "FAIL-CLOSED: TAP_TLS_UPSTREAM_CA is required (no silent skip-verify of the upstream)"
                );
                std::process::exit(1);
            }
        },
        upstream_server_name: match std::env::var("TAP_TLS_UPSTREAM_SERVER_NAME") {
            Ok(n) => n,
            Err(_) => {
                eprintln!(
                    "FAIL-CLOSED: TAP_TLS_UPSTREAM_SERVER_NAME is required for upstream certificate verification"
                );
                std::process::exit(1);
            }
        },
    };

    let tls = match TapTlsConfig::load(&spec) {
        Ok(t) => t,
        Err(e @ TlsConfigError::CertOpen { .. })
        | Err(e @ TlsConfigError::CertParse { .. })
        | Err(e @ TlsConfigError::CertEmpty { .. })
        | Err(e @ TlsConfigError::KeyOpen { .. })
        | Err(e @ TlsConfigError::KeyParse { .. })
        | Err(e @ TlsConfigError::CaBundle { .. })
        | Err(e @ TlsConfigError::ClientVerifier { .. })
        | Err(e @ TlsConfigError::ServerIdentity { .. })
        | Err(e @ TlsConfigError::SniIdentity { .. })
        | Err(e @ TlsConfigError::UpstreamServerName(_)) => {
            eprintln!("FAIL-CLOSED: TLS configuration rejected: {e}");
            std::process::exit(1);
        }
    };

    info!(
        listen = %listen,
        upstream = %upstream,
        mtls = tls.require_client_mtls,
        sni = ?tls.sni_names,
        upstream_server_name = %spec.upstream_server_name,
        "FAZ H evidence harness: TLS-terminating MySQL tap starting"
    );

    let config = TapConfig {
        log_events: true,
        tls: Some(Arc::new(tls)),
        // Test-policy affordance (Faz E pattern): a comma-separated table
        // list flips the default write BLOCK to ALLOW for those tables so
        // the CRUD evidence can run through a permissive allow-rule policy.
        test_allow_write_tables: std::env::var("TAP_ALLOW_WRITE_TABLES")
            .map(|s| {
                s.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
        ..TapConfig::default()
    };

    let listener = MySqlTapListener::new(listen.clone(), upstream, config.clone());
    let (tx, _rx) = tokio::sync::mpsc::channel(config.event_channel_capacity);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    if let Err(e) = rt.block_on(listener.run(tx)) {
        eprintln!("FAIL-CLOSED: tap listener error: {e}");
        std::process::exit(1);
    }
}

// tracing_subscriber is only used by the harness binary; keep the dev-dep.
#[allow(unused_imports)]
use tracing_subscriber as _;
