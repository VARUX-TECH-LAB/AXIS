use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::RwLock;
use std::time::Duration;

use rcgen::DnValue::PrintableString;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use varux_db_guard::approval::store::ApprovalStore;
use varux_db_guard::audit::logger::AuditLogger;
use varux_db_guard::config::{OperatingMode, PgwireConfig, PgwireUpstreamTlsMode, TlsConfig};
use varux_db_guard::pgwire::cancel::{build_cancel_request, CancelKey, CancelRegistry};
use varux_db_guard::pgwire::listener::prepare_listener;
use varux_db_guard::pgwire::session::{PgwireSession, PgwireSessionConfig};
use varux_db_guard::pgwire::upstream::PgwireUpstreamConnector;
use varux_db_guard::pgwire::PgwireServices;
use varux_db_guard::policy::loader::{Policy, PolicyDefaults};
use varux_db_guard::policy::manifest::{ActivePolicy, ActivePolicyMetadata};
use varux_db_guard::policy::types::Decision;
use varux_db_guard::security::tls::{
    build_pgwire_server_config, build_upstream_tls_connector, ensure_rustls_provider,
    load_cert_chain, load_private_key, load_root_store,
};

#[tokio::test]
async fn client_to_proxy_mtls_rejects_missing_expired_and_untrusted_then_accepts_valid() {
    let bundle = CertBundle::new();

    assert!(!attempt_handshake(&bundle, ClientIdentity::None)
        .await
        .expect("missing cert attempt"));
    assert!(!attempt_handshake(&bundle, ClientIdentity::Expired)
        .await
        .expect("expired cert attempt"));
    assert!(!attempt_handshake(&bundle, ClientIdentity::Untrusted)
        .await
        .expect("untrusted cert attempt"));
    assert!(attempt_handshake(&bundle, ClientIdentity::Valid)
        .await
        .expect("valid cert attempt"));

    let _ = fs::remove_dir_all(&bundle.dir);
}

#[tokio::test]
async fn real_session_rejects_plaintext_startup_until_tls_handshake_completes() -> anyhow::Result<()>
{
    let bundle = CertBundle::new();
    let tls_config = TlsConfig {
        require_client_cert: true,
        client_ca_bundle_path: Some(bundle.ca_cert.clone()),
        server_cert_path: Some(bundle.server_cert.clone()),
        server_key_path: Some(bundle.server_key.clone()),
        upstream_client_cert_path: None,
        upstream_client_key_path: None,
        upstream_ca_bundle_path: None,
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(
        build_pgwire_server_config(&tls_config)?.expect("server TLS config"),
    );
    let services = test_pgwire_services(&bundle.dir);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let backend_probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let unused_backend = backend_probe.local_addr()?;
    drop(backend_probe);

    let server = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await?;
        PgwireSession::run(
            stream,
            peer,
            PgwireSessionConfig {
                upstream_connector: plaintext_upstream_connector(&unused_backend.to_string()),
                lab_mode: true,
                tls_acceptor: Some(acceptor),
            },
            services,
        )
        .await
    });

    let mut client = TcpStream::connect(address).await?;
    client.write_all(&[0, 0, 0, 8, 4, 210, 22, 47]).await?;
    let mut ssl_reply = [0u8; 1];
    client.read_exact(&mut ssl_reply).await?;
    assert_eq!(&ssl_reply, b"S");
    client.write_all(&plaintext_startup_message()).await?;

    let mut response = [0u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(3), client.read(&mut response))
        .await
        .expect("session must reject the non-TLS bytes promptly")?;
    assert!(read > 0, "rustls should emit a fatal alert before closing");
    assert_ne!(
        response[0], b'R',
        "PostgreSQL authentication was processed before TLS"
    );
    assert_ne!(
        response[0], b'E',
        "PostgreSQL startup was processed before TLS"
    );
    assert_eq!(response[0], 0x15, "expected a TLS alert record");

    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .expect("session task completion")??;
    let _ = fs::remove_dir_all(&bundle.dir);
    Ok(())
}

#[tokio::test]
async fn real_session_rejects_direct_plaintext_startup_when_mtls_is_configured(
) -> anyhow::Result<()> {
    let bundle = CertBundle::new();
    let acceptor = required_client_tls_acceptor(&bundle)?;
    let services = test_pgwire_services(&bundle.dir);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let backend_address = backend.local_addr()?;

    let server = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await?;
        PgwireSession::run(
            stream,
            peer,
            PgwireSessionConfig {
                upstream_connector: plaintext_upstream_connector(&backend_address.to_string()),
                lab_mode: false,
                tls_acceptor: Some(acceptor),
            },
            services,
        )
        .await
    });

    let mut client = TcpStream::connect(address).await?;
    client.write_all(&plaintext_startup_message()).await?;
    let mut response = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(3), client.read(&mut response))
        .await
        .expect("plaintext StartupMessage must be rejected promptly")?;
    assert_eq!(read, 0, "plaintext StartupMessage must close the session");

    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .expect("session task completion")??;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), backend.accept())
            .await
            .is_err(),
        "plaintext StartupMessage must not open an upstream connection"
    );

    let _ = fs::remove_dir_all(&bundle.dir);
    Ok(())
}

#[tokio::test]
async fn real_session_rejects_direct_plaintext_cancel_request_when_mtls_is_configured(
) -> anyhow::Result<()> {
    let bundle = CertBundle::new();
    let acceptor = required_client_tls_acceptor(&bundle)?;
    let services = test_pgwire_services(&bundle.dir);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let backend_address = backend.local_addr()?;
    let registration = services.cancel_registry.register(
        CancelKey {
            process_id: 1234,
            secret_key: 5678,
        },
        backend_address.to_string(),
        "mtls-plaintext-cancel-test".to_string(),
    )?;

    let server = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await?;
        PgwireSession::run(
            stream,
            peer,
            PgwireSessionConfig {
                upstream_connector: plaintext_upstream_connector(&backend_address.to_string()),
                lab_mode: false,
                tls_acceptor: Some(acceptor),
            },
            services,
        )
        .await
    });

    let mut client = TcpStream::connect(address).await?;
    client
        .write_all(&build_cancel_request(registration.proxy_key))
        .await?;
    let mut response = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(3), client.read(&mut response))
        .await
        .expect("plaintext CancelRequest must be rejected promptly")?;
    assert_eq!(read, 0, "CancelRequest must close without a response");

    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .expect("session task completion")??;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), backend.accept())
            .await
            .is_err(),
        "plaintext CancelRequest must not open an upstream connection"
    );

    let _ = fs::remove_dir_all(&bundle.dir);
    Ok(())
}

#[tokio::test]
async fn pgwire_listener_preparation_rejects_missing_and_unreadable_frontend_pki(
) -> anyhow::Result<()> {
    let bundle = CertBundle::new();
    let valid = server_tls_config(&bundle, ServerIdentity::Valid);
    let unreadable = bundle.dir.join("frontend-pki-does-not-exist.pem");

    let cases = [
        (
            "missing client CA",
            TlsConfig {
                client_ca_bundle_path: None,
                ..valid.clone()
            },
            "AXIS_TLS_CLIENT_CA_BUNDLE_PATH",
        ),
        (
            "missing server certificate",
            TlsConfig {
                server_cert_path: None,
                ..valid.clone()
            },
            "AXIS_TLS_SERVER_CERT_PATH",
        ),
        (
            "missing server key",
            TlsConfig {
                server_key_path: None,
                ..valid.clone()
            },
            "AXIS_TLS_SERVER_KEY_PATH",
        ),
        (
            "unreadable client CA",
            TlsConfig {
                client_ca_bundle_path: Some(unreadable.clone()),
                ..valid.clone()
            },
            "AXIS_TLS_CLIENT_CA_BUNDLE_PATH",
        ),
        (
            "unreadable server certificate",
            TlsConfig {
                server_cert_path: Some(unreadable.clone()),
                ..valid.clone()
            },
            "AXIS_TLS_SERVER_CERT_PATH",
        ),
        (
            "unreadable server key",
            TlsConfig {
                server_key_path: Some(unreadable.clone()),
                ..valid.clone()
            },
            "AXIS_TLS_SERVER_KEY_PATH",
        ),
    ];

    for (case, tls, expected_key) in cases {
        let result = prepare_listener(
            required_native_pgwire_config("127.0.0.1:1".to_string()),
            &tls,
        )
        .await;
        let error = match result {
            Ok(_) => panic!("{case} must fail listener preparation"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains(expected_key),
            "{case} returned unexpected error: {error}"
        );
    }

    let _ = fs::remove_dir_all(&bundle.dir);
    Ok(())
}

#[tokio::test]
async fn pgwire_listener_preparation_accepts_valid_frontend_pki() -> anyhow::Result<()> {
    let bundle = CertBundle::new();
    let prepared = prepare_listener(
        required_native_pgwire_config("127.0.0.1:1".to_string()),
        &server_tls_config(&bundle, ServerIdentity::Valid),
    )
    .await?;
    drop(prepared);

    let _ = fs::remove_dir_all(&bundle.dir);
    Ok(())
}

#[tokio::test]
async fn proxy_to_db_upstream_mtls_presents_configured_client_certificate() {
    let bundle = CertBundle::new();

    assert!(
        attempt_upstream_postgres_tls(&bundle, ServerIdentity::Valid, ClientIdentity::Valid)
            .await
            .expect("valid upstream attempt")
    );
    assert!(
        !attempt_upstream_postgres_tls(&bundle, ServerIdentity::Valid, ClientIdentity::None)
            .await
            .expect("missing upstream client cert attempt")
    );

    let _ = fs::remove_dir_all(&bundle.dir);
}

#[tokio::test]
async fn dbpool_rustls_connector_rejects_untrusted_server_certificate() {
    let bundle = CertBundle::new();
    assert!(!attempt_upstream_postgres_tls(
        &bundle,
        ServerIdentity::Untrusted,
        ClientIdentity::Valid,
    )
    .await
    .expect("untrusted server attempt"));
    let _ = fs::remove_dir_all(&bundle.dir);
}

#[tokio::test]
async fn dbpool_rustls_connector_rejects_hostname_mismatch() {
    let bundle = CertBundle::new();
    assert!(!attempt_upstream_postgres_tls(
        &bundle,
        ServerIdentity::WrongHostname,
        ClientIdentity::Valid,
    )
    .await
    .expect("hostname mismatch attempt"));
    let _ = fs::remove_dir_all(&bundle.dir);
}

#[tokio::test]
async fn native_upstream_tls_accepts_trusted_mutual_identity() {
    let bundle = CertBundle::new();
    assert!(
        attempt_native_upstream_tls(&bundle, ServerIdentity::Valid, ClientIdentity::Valid)
            .await
            .expect("trusted native upstream attempt")
    );
    let _ = fs::remove_dir_all(&bundle.dir);
}

#[tokio::test]
async fn native_upstream_tls_rejects_untrusted_server_certificate() {
    let bundle = CertBundle::new();
    assert!(!attempt_native_upstream_tls(
        &bundle,
        ServerIdentity::Untrusted,
        ClientIdentity::Valid,
    )
    .await
    .expect("untrusted native server attempt"));
    let _ = fs::remove_dir_all(&bundle.dir);
}

#[tokio::test]
async fn native_upstream_tls_rejects_hostname_mismatch() {
    let bundle = CertBundle::new();
    assert!(!attempt_native_upstream_tls(
        &bundle,
        ServerIdentity::WrongHostname,
        ClientIdentity::Valid,
    )
    .await
    .expect("native hostname mismatch attempt"));
    let _ = fs::remove_dir_all(&bundle.dir);
}

#[tokio::test]
async fn native_upstream_tls_rejects_untrusted_client_certificate() {
    let bundle = CertBundle::new();
    assert!(!attempt_native_upstream_tls(
        &bundle,
        ServerIdentity::Valid,
        ClientIdentity::Untrusted,
    )
    .await
    .expect("untrusted native client attempt"));
    let _ = fs::remove_dir_all(&bundle.dir);
}

#[tokio::test]
async fn native_upstream_tls_requires_client_identity_before_dial() -> anyhow::Result<()> {
    let bundle = CertBundle::new();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let config = required_native_pgwire_config(listener.local_addr()?.to_string());
    let tls = upstream_tls_config(&bundle, ClientIdentity::None);

    let error = PgwireUpstreamConnector::from_config(&config, &tls)
        .expect_err("missing client identity must fail before dial");
    assert!(error.to_string().contains("pgwire_upstream_mtls_required"));
    assert!(
        tokio::time::timeout(Duration::from_millis(150), listener.accept())
            .await
            .is_err(),
        "connector validation must fail before opening a backend socket"
    );
    let _ = fs::remove_dir_all(&bundle.dir);
    Ok(())
}

#[test]
fn native_upstream_tls_rejects_mismatched_client_key_before_dial() {
    let bundle = CertBundle::new();
    let config = required_native_pgwire_config("127.0.0.1:1".to_string());
    let mut tls = upstream_tls_config(&bundle, ClientIdentity::Valid);
    tls.upstream_client_key_path = Some(bundle.expired_client_key.clone());
    let error = PgwireUpstreamConnector::from_config(&config, &tls)
        .expect_err("mismatched client certificate/key must fail");
    assert!(error
        .to_string()
        .contains("tls_upstream_client_identity_invalid"));
    let _ = fs::remove_dir_all(&bundle.dir);
}

#[tokio::test]
async fn native_default_require_never_forwards_startup_to_plaintext_backend() -> anyhow::Result<()>
{
    let bundle = CertBundle::new();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let config = required_native_pgwire_config(listener.local_addr()?.to_string());
    let connector = PgwireUpstreamConnector::from_config(
        &config,
        &upstream_tls_config(&bundle, ClientIdentity::Valid),
    )?;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut request = [0u8; 8];
        stream.read_exact(&mut request).await?;
        assert_eq!(request, [0, 0, 0, 8, 4, 210, 22, 47]);
        stream.write_all(b"N").await?;
        let mut extra = [0u8; 128];
        let read = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut extra)).await;
        anyhow::Ok(matches!(read, Ok(Ok(0))))
    });

    assert!(connector.connect().await.is_err());
    assert!(
        server.await??,
        "no PostgreSQL StartupMessage may follow TLS rejection"
    );
    let _ = fs::remove_dir_all(&bundle.dir);
    Ok(())
}

async fn attempt_handshake(bundle: &CertBundle, identity: ClientIdentity) -> anyhow::Result<bool> {
    let tls_config = TlsConfig {
        require_client_cert: true,
        client_ca_bundle_path: Some(bundle.ca_cert.clone()),
        server_cert_path: Some(bundle.server_cert.clone()),
        server_key_path: Some(bundle.server_key.clone()),
        upstream_client_cert_path: None,
        upstream_client_key_path: None,
        upstream_ca_bundle_path: None,
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(
        build_pgwire_server_config(&tls_config)?.expect("server TLS config must be present"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        let mut stream = acceptor.accept(stream).await?;
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await?;
        stream.write_all(&byte).await?;
        anyhow::Ok(())
    });

    let client = tokio::spawn({
        let bundle = bundle.clone_paths();
        async move {
            let stream = tokio::net::TcpStream::connect(addr).await?;
            let connector = TlsConnector::from(Arc::new(client_config(&bundle, identity)?));
            let server_name = ServerName::try_from("localhost")?;
            let mut stream = connector.connect(server_name, stream).await?;
            stream.write_all(&[7]).await?;
            let mut echoed = [0u8; 1];
            stream.read_exact(&mut echoed).await?;
            anyhow::Ok(echoed == [7])
        }
    });

    let client_ok = match tokio::time::timeout(Duration::from_secs(5), client).await {
        Ok(Ok(Ok(value))) => value,
        Ok(Ok(Err(_))) | Ok(Err(_)) | Err(_) => false,
    };
    let server_ok = match tokio::time::timeout(Duration::from_secs(5), server).await {
        Ok(Ok(Ok(()))) => true,
        Ok(Ok(Err(_))) | Ok(Err(_)) | Err(_) => false,
    };
    Ok(client_ok && server_ok)
}

async fn attempt_upstream_postgres_tls(
    bundle: &CertBundle,
    server_identity: ServerIdentity,
    identity: ClientIdentity,
) -> anyhow::Result<bool> {
    let server_tls_config = server_tls_config(bundle, server_identity);
    let acceptor = tokio_rustls::TlsAcceptor::from(
        build_pgwire_server_config(&server_tls_config)?.expect("server TLS config"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut ssl_request = [0u8; 8];
        stream.read_exact(&mut ssl_request).await?;
        stream.write_all(b"S").await?;
        let _tls = acceptor.accept(stream).await?;
        anyhow::Ok(())
    });

    let client_config = upstream_tls_config(bundle, identity);
    let connect_string = format!(
        "host=localhost port={} user=postgres dbname=postgres sslmode=require connect_timeout=1",
        addr.port()
    );
    let client = tokio::spawn(async move {
        let Some(tls) = build_upstream_tls_connector(&client_config)? else {
            anyhow::bail!("upstream TLS connector was not configured");
        };
        let _ = tokio_postgres::connect(&connect_string, tls).await;
        anyhow::Ok(())
    });

    let server_ok = match tokio::time::timeout(Duration::from_secs(5), server).await {
        Ok(Ok(Ok(()))) => true,
        Ok(Ok(Err(_))) | Ok(Err(_)) | Err(_) => false,
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), client).await;
    Ok(server_ok)
}

async fn attempt_native_upstream_tls(
    bundle: &CertBundle,
    server_identity: ServerIdentity,
    client_identity: ClientIdentity,
) -> anyhow::Result<bool> {
    let acceptor = tokio_rustls::TlsAcceptor::from(
        build_pgwire_server_config(&server_tls_config(bundle, server_identity))?
            .expect("server TLS config"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let config = required_native_pgwire_config(listener.local_addr()?.to_string());
    let connector = PgwireUpstreamConnector::from_config(
        &config,
        &upstream_tls_config(bundle, client_identity),
    )?;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut ssl_request = [0u8; 8];
        stream.read_exact(&mut ssl_request).await?;
        if ssl_request != [0, 0, 0, 8, 4, 210, 22, 47] {
            anyhow::bail!("unexpected PostgreSQL SSLRequest");
        }
        stream.write_all(b"S").await?;
        let _tls = acceptor.accept(stream).await?;
        anyhow::Ok(())
    });

    let client_ok = connector.connect().await.is_ok();
    let server_ok = matches!(
        tokio::time::timeout(Duration::from_secs(5), server).await,
        Ok(Ok(Ok(())))
    );
    Ok(client_ok && server_ok)
}

fn required_native_pgwire_config(backend_addr: String) -> PgwireConfig {
    PgwireConfig {
        enabled: true,
        listen_addr: "127.0.0.1:0".parse().expect("test listen address"),
        backend_addr,
        lab_mode: true,
        unsupported_fail_closed: true,
        max_batch_items: 64,
        upstream_tls_mode: PgwireUpstreamTlsMode::Require,
        upstream_server_name: Some("localhost".to_string()),
    }
}

fn server_tls_config(bundle: &CertBundle, identity: ServerIdentity) -> TlsConfig {
    let (cert, key) = match identity {
        ServerIdentity::Valid => (&bundle.server_cert, &bundle.server_key),
        ServerIdentity::Untrusted => (&bundle.untrusted_server_cert, &bundle.untrusted_server_key),
        ServerIdentity::WrongHostname => (
            &bundle.wrong_hostname_server_cert,
            &bundle.wrong_hostname_server_key,
        ),
    };
    TlsConfig {
        require_client_cert: true,
        client_ca_bundle_path: Some(bundle.ca_cert.clone()),
        server_cert_path: Some(cert.clone()),
        server_key_path: Some(key.clone()),
        upstream_client_cert_path: None,
        upstream_client_key_path: None,
        upstream_ca_bundle_path: None,
    }
}

fn upstream_tls_config(bundle: &CertBundle, identity: ClientIdentity) -> TlsConfig {
    let (cert, key) = match identity {
        ClientIdentity::None => (None, None),
        ClientIdentity::Valid => (
            Some(bundle.client_cert.clone()),
            Some(bundle.client_key.clone()),
        ),
        ClientIdentity::Expired => (
            Some(bundle.expired_client_cert.clone()),
            Some(bundle.expired_client_key.clone()),
        ),
        ClientIdentity::Untrusted => (
            Some(bundle.untrusted_client_cert.clone()),
            Some(bundle.untrusted_client_key.clone()),
        ),
    };

    TlsConfig {
        require_client_cert: false,
        client_ca_bundle_path: None,
        server_cert_path: None,
        server_key_path: None,
        upstream_client_cert_path: cert,
        upstream_client_key_path: key,
        upstream_ca_bundle_path: Some(bundle.ca_cert.clone()),
    }
}

fn client_config(bundle: &CertPaths, identity: ClientIdentity) -> anyhow::Result<ClientConfig> {
    ensure_rustls_provider();
    let roots = load_root_store(&bundle.ca_cert, "test_ca")?;
    let builder = ClientConfig::builder().with_root_certificates(roots);
    let config = match identity {
        ClientIdentity::None => builder.with_no_client_auth(),
        ClientIdentity::Valid => builder.with_client_auth_cert(
            load_cert_chain(&bundle.client_cert, "test_client_cert")?,
            load_private_key(&bundle.client_key, "test_client_key")?,
        )?,
        ClientIdentity::Expired => builder.with_client_auth_cert(
            load_cert_chain(&bundle.expired_client_cert, "test_expired_client_cert")?,
            load_private_key(&bundle.expired_client_key, "test_expired_client_key")?,
        )?,
        ClientIdentity::Untrusted => builder.with_client_auth_cert(
            load_cert_chain(&bundle.untrusted_client_cert, "test_untrusted_client_cert")?,
            load_private_key(&bundle.untrusted_client_key, "test_untrusted_client_key")?,
        )?,
    };
    Ok(config)
}

#[derive(Debug, Clone, Copy)]
enum ClientIdentity {
    None,
    Valid,
    Expired,
    Untrusted,
}

#[derive(Debug, Clone, Copy)]
enum ServerIdentity {
    Valid,
    Untrusted,
    WrongHostname,
}

struct CertBundle {
    dir: PathBuf,
    ca_cert: PathBuf,
    server_cert: PathBuf,
    server_key: PathBuf,
    untrusted_server_cert: PathBuf,
    untrusted_server_key: PathBuf,
    wrong_hostname_server_cert: PathBuf,
    wrong_hostname_server_key: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
    expired_client_cert: PathBuf,
    expired_client_key: PathBuf,
    untrusted_client_cert: PathBuf,
    untrusted_client_key: PathBuf,
}

#[derive(Clone)]
struct CertPaths {
    ca_cert: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
    expired_client_cert: PathBuf,
    expired_client_key: PathBuf,
    untrusted_client_cert: PathBuf,
    untrusted_client_key: PathBuf,
}

impl CertBundle {
    fn new() -> Self {
        let dir = unique_temp_dir("axis-mtls");
        fs::create_dir_all(&dir).expect("create cert dir");
        let (ca, issuer) = new_ca("trusted-axis-test-ca");
        let (_untrusted_ca, untrusted_issuer) = new_ca("untrusted-axis-test-ca");
        let server = new_leaf(
            &issuer,
            "localhost",
            ExtendedKeyUsagePurpose::ServerAuth,
            false,
        );
        let untrusted_server = new_leaf(
            &untrusted_issuer,
            "localhost",
            ExtendedKeyUsagePurpose::ServerAuth,
            false,
        );
        let wrong_hostname_server = new_leaf(
            &issuer,
            "wrong-hostname.invalid",
            ExtendedKeyUsagePurpose::ServerAuth,
            false,
        );
        let client = new_leaf(
            &issuer,
            "axis-client",
            ExtendedKeyUsagePurpose::ClientAuth,
            false,
        );
        let expired = new_leaf(
            &issuer,
            "axis-client-expired",
            ExtendedKeyUsagePurpose::ClientAuth,
            true,
        );
        let untrusted = new_leaf(
            &untrusted_issuer,
            "axis-client-untrusted",
            ExtendedKeyUsagePurpose::ClientAuth,
            false,
        );

        let ca_cert = dir.join("ca.pem");
        let server_cert = dir.join("server.pem");
        let server_key = dir.join("server.key");
        let untrusted_server_cert = dir.join("server-untrusted.pem");
        let untrusted_server_key = dir.join("server-untrusted.key");
        let wrong_hostname_server_cert = dir.join("server-wrong-hostname.pem");
        let wrong_hostname_server_key = dir.join("server-wrong-hostname.key");
        let client_cert = dir.join("client.pem");
        let client_key = dir.join("client.key");
        let expired_client_cert = dir.join("client-expired.pem");
        let expired_client_key = dir.join("client-expired.key");
        let untrusted_client_cert = dir.join("client-untrusted.pem");
        let untrusted_client_key = dir.join("client-untrusted.key");
        write_cert(&ca_cert, ca.pem());
        write_cert(&server_cert, server.cert.pem());
        write_cert(&server_key, server.key.serialize_pem());
        write_cert(&untrusted_server_cert, untrusted_server.cert.pem());
        write_cert(&untrusted_server_key, untrusted_server.key.serialize_pem());
        write_cert(
            &wrong_hostname_server_cert,
            wrong_hostname_server.cert.pem(),
        );
        write_cert(
            &wrong_hostname_server_key,
            wrong_hostname_server.key.serialize_pem(),
        );
        write_cert(&client_cert, client.cert.pem());
        write_cert(&client_key, client.key.serialize_pem());
        write_cert(&expired_client_cert, expired.cert.pem());
        write_cert(&expired_client_key, expired.key.serialize_pem());
        write_cert(&untrusted_client_cert, untrusted.cert.pem());
        write_cert(&untrusted_client_key, untrusted.key.serialize_pem());

        Self {
            dir,
            ca_cert,
            server_cert,
            server_key,
            untrusted_server_cert,
            untrusted_server_key,
            wrong_hostname_server_cert,
            wrong_hostname_server_key,
            client_cert,
            client_key,
            expired_client_cert,
            expired_client_key,
            untrusted_client_cert,
            untrusted_client_key,
        }
    }

    fn clone_paths(&self) -> CertPaths {
        CertPaths {
            ca_cert: self.ca_cert.clone(),
            client_cert: self.client_cert.clone(),
            client_key: self.client_key.clone(),
            expired_client_cert: self.expired_client_cert.clone(),
            expired_client_key: self.expired_client_key.clone(),
            untrusted_client_cert: self.untrusted_client_cert.clone(),
            untrusted_client_key: self.untrusted_client_key.clone(),
        }
    }
}

struct LeafCert {
    cert: Certificate,
    key: KeyPair,
}

fn new_ca(name: &str) -> (Certificate, Issuer<'static, KeyPair>) {
    let mut params =
        CertificateParams::new(Vec::default()).expect("empty subject alt names are valid for CA");
    let (yesterday, tomorrow) = validity_window(false);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(
        DnType::CountryName,
        PrintableString("US".try_into().unwrap()),
    );
    params.distinguished_name.push(DnType::CommonName, name);
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    params.key_usages.push(KeyUsagePurpose::CrlSign);
    params.not_before = yesterday;
    params.not_after = tomorrow;

    let key_pair = KeyPair::generate().expect("generate CA key");
    let cert = params.self_signed(&key_pair).expect("self sign CA");
    (cert, Issuer::new(params, key_pair))
}

fn new_leaf(
    issuer: &Issuer<'static, KeyPair>,
    name: &str,
    eku: ExtendedKeyUsagePurpose,
    expired: bool,
) -> LeafCert {
    let mut params = CertificateParams::new(vec![name.to_string()]).expect("leaf params");
    let (not_before, not_after) = validity_window(expired);
    params.distinguished_name.push(DnType::CommonName, name);
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params.extended_key_usages.push(eku);
    params.not_before = not_before;
    params.not_after = not_after;
    let key = KeyPair::generate().expect("generate leaf key");
    let cert = params.signed_by(&key, issuer).expect("sign leaf");
    LeafCert { cert, key }
}

fn validity_window(expired: bool) -> (OffsetDateTime, OffsetDateTime) {
    let now = OffsetDateTime::now_utc();
    if expired {
        (
            now.checked_sub(TimeDuration::days(3)).unwrap(),
            now.checked_sub(TimeDuration::days(1)).unwrap(),
        )
    } else {
        (
            now.checked_sub(TimeDuration::days(1)).unwrap(),
            now.checked_add(TimeDuration::days(1)).unwrap(),
        )
    }
}

fn unique_temp_dir(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("{}-{}", prefix, uuid::Uuid::new_v4()))
}

fn write_cert(path: &Path, contents: String) {
    fs::write(path, contents).expect("write cert material");
}

fn plaintext_startup_message() -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&196_608u32.to_be_bytes());
    payload.extend_from_slice(b"user\0mtls-probe\0database\0prod_main\0\0");
    let mut message = Vec::new();
    message.extend_from_slice(&((payload.len() + 4) as u32).to_be_bytes());
    message.extend_from_slice(&payload);
    message
}

fn required_client_tls_acceptor(bundle: &CertBundle) -> anyhow::Result<tokio_rustls::TlsAcceptor> {
    let tls_config = TlsConfig {
        require_client_cert: true,
        client_ca_bundle_path: Some(bundle.ca_cert.clone()),
        server_cert_path: Some(bundle.server_cert.clone()),
        server_key_path: Some(bundle.server_key.clone()),
        upstream_client_cert_path: None,
        upstream_client_key_path: None,
        upstream_ca_bundle_path: None,
    };
    Ok(tokio_rustls::TlsAcceptor::from(
        build_pgwire_server_config(&tls_config)?.expect("server TLS config"),
    ))
}

fn plaintext_upstream_connector(addr: &str) -> Arc<PgwireUpstreamConnector> {
    let config = PgwireConfig {
        enabled: true,
        listen_addr: "127.0.0.1:0".parse().expect("test listen address"),
        backend_addr: addr.to_string(),
        lab_mode: true,
        unsupported_fail_closed: true,
        max_batch_items: 64,
        upstream_tls_mode: PgwireUpstreamTlsMode::Disable,
        upstream_server_name: None,
    };
    let tls = TlsConfig {
        require_client_cert: false,
        client_ca_bundle_path: None,
        server_cert_path: None,
        server_key_path: None,
        upstream_client_cert_path: None,
        upstream_client_key_path: None,
        upstream_ca_bundle_path: None,
    };
    Arc::new(PgwireUpstreamConnector::from_config(&config, &tls).expect("test connector"))
}

fn test_pgwire_services(dir: &Path) -> PgwireServices {
    let policy = Policy {
        schema_version: "1.0".to_string(),
        policy_version: "mtls-session-test-v1".to_string(),
        defaults: PolicyDefaults {
            read: Some(Decision::Allow),
            write: Decision::Block,
            ddl: Decision::Block,
        },
        write_rules: Vec::new(),
        risk_tags: Vec::new(),
    };
    let active = Arc::new(ActivePolicy::new(
        policy,
        ActivePolicyMetadata {
            manifest_version: 1,
            policy_id: "mtls-session-test".to_string(),
            policy_version: "mtls-session-test-v1".to_string(),
            policy_path: dir.join("policy.json"),
            policy_sha256: "0".repeat(64),
            loaded_at: chrono::Utc::now(),
            loaded_from_manifest: dir.join("policy_manifest.json"),
            environment: Some("test".to_string()),
            previous_policy_version: None,
            rollback_policy: None,
            rollback_sha256: None,
        },
    ));
    PgwireServices {
        policy: Arc::new(RwLock::new(active)),
        audit_logger: Arc::new(AuditLogger::new(&dir.join("session-audit.wal")).unwrap()),
        approval_store: Arc::new(ApprovalStore::new(&dir.join("approvals.sqlite")).unwrap()),
        operating_mode: OperatingMode::Enforce,
        pg_catalog: None,
        default_db: "prod_main".to_string(),
        max_sql_bytes: 262_144,
        max_batch_items: 64,
        cancel_registry: Arc::new(CancelRegistry::new()),
    }
}
