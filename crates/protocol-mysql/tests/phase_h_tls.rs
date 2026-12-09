//! FAZ H (O-G1-TLS) — Real TLS termination integration tests.
//!
//! Proven here against a mock TLS-capable upstream (the REAL MySQL 8.4.11 +
//! PyMySQL evidence lives in PHASE_H_TLS_EVIDENCE/, driven by
//! verification-tools/phase-h-tls-evidence/):
//! - the full SSLRequest -> dual TLS upgrade -> auth -> COM_QUERY flow,
//! - the decrypted classifier chain: a BLOCK decision still fires over TLS
//!   (zero tolerance for "encrypted data blinded the classifier"),
//! - mTLS: missing / untrusted client certificate -> handshake fails,
//!   connection closes, no plaintext fallback,
//! - upstream TLS failure -> ERR 1047 to the client over the ESTABLISHED
//!   downstream TLS (fail-closed, never a plaintext relay),
//! - default (tls=None) profile regression: SSLRequest still denied
//!   unconditionally, CLIENT_SSL still stripped (G.1 behavior preserved).
//!
//! Every step is wrapped in an explicit timeout so a protocol stall fails
//! the test with a clear message instead of hanging the suite.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{make_greeting_payload, make_ssl_request_payload, TestPki};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use protocol_mysql::framing::encode_packet;
use protocol_mysql::security::CLIENT_SSL;
use protocol_mysql::tap::{relay_session_linked, TapConfig, TapSessionLinks};
use protocol_mysql::tls::{TapTlsConfig, TapTlsSpec};

const STEP: Duration = Duration::from_secs(10);

/// Show the tap's internal tracing logs during these integration tests
/// (run with --nocapture and RUST_LOG=info to see the relay decisions).
static LOG_INIT: std::sync::Once = std::sync::Once::new();
fn init_test_logging() {
    LOG_INIT.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .try_init();
    });
}

async fn read_packet_with_header(stream: &mut TcpStream) -> Vec<u8> {
    let mut header = [0u8; 4];
    timeout(STEP, stream.read_exact(&mut header))
        .await
        .expect("timeout: packet header")
        .expect("packet header");
    let len = (header[0] as usize) | ((header[1] as usize) << 8) | ((header[2] as usize) << 16);
    let mut payload = vec![0u8; len];
    timeout(STEP, stream.read_exact(&mut payload))
        .await
        .expect("timeout: packet payload")
        .expect("packet payload");
    let mut out = header.to_vec();
    out.extend_from_slice(&payload);
    out
}

/// Read one framed packet from any async stream. Returns (seq, payload).
async fn read_packet_tls<S>(stream: &mut S) -> (u8, Vec<u8>)
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut header = [0u8; 4];
    timeout(STEP, stream.read_exact(&mut header))
        .await
        .expect("timeout: tls packet header")
        .expect("tls packet header");
    let len = (header[0] as usize) | ((header[1] as usize) << 8) | ((header[2] as usize) << 16);
    let mut payload = vec![0u8; len];
    timeout(STEP, stream.read_exact(&mut payload))
        .await
        .expect("timeout: tls packet payload")
        .expect("tls packet payload");
    (header[3], payload)
}

async fn write_packet_tls<S>(stream: &mut S, payload: &[u8], seq: u8)
where
    S: tokio::io::AsyncWrite + Unpin,
{
    timeout(STEP, stream.write_all(&encode_packet(payload, seq)))
        .await
        .expect("timeout: tls write")
        .expect("tls write");
    timeout(STEP, stream.flush())
        .await
        .expect("timeout: tls flush")
        .expect("tls flush");
}

/// Extract the capability flags from a HandshakeV10 greeting payload.
fn parse_greeting_caps(payload: &[u8]) -> u32 {
    assert_eq!(payload[0], 0x0A);
    let mut pos = 1usize;
    let nul = payload[pos..].iter().position(|&b| b == 0).unwrap();
    pos += nul + 1;
    let lower_off = pos + 4 + 8 + 1;
    let upper_off = lower_off + 2 + 1 + 2;
    let lower = (payload[lower_off] as u32) | ((payload[lower_off + 1] as u32) << 8);
    let upper = (payload[upper_off] as u32) | ((payload[upper_off + 1] as u32) << 8);
    lower | (upper << 16)
}

fn pki_spec(pki: &TestPki) -> TapTlsSpec {
    TapTlsSpec {
        server_cert_path: pki.server_cert.clone(),
        server_key_path: pki.server_key.clone(),
        sni_certs: Vec::new(),
        client_ca_bundle_path: None,
        upstream_ca_bundle_path: pki.ca_cert.clone(),
        upstream_server_name: "127.0.0.1".to_string(),
    }
}

fn tls_config(pki: &TestPki) -> TapConfig {
    TapConfig {
        log_events: false,
        tls: Some(Arc::new(
            TapTlsConfig::load(&pki_spec(pki)).expect("tls config"),
        )),
        ..TapConfig::default()
    }
}

/// Build a rustls client config trusting the test CA, optionally WITH a
/// client certificate (mTLS scenario).
fn rustls_client_config(
    pki: &TestPki,
    client_cert: Option<(&std::path::Path, &std::path::Path)>,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    let ca_file = std::fs::File::open(&pki.ca_cert).expect("open ca");
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(ca_file)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let (added, _ignored) = roots.add_parsable_certificates(certs);
    assert!(added > 0, "test CA must be loadable");
    let builder = ClientConfig::builder().with_root_certificates(roots);
    match client_cert {
        Some((cert_path, key_path)) => {
            let cert_file = std::fs::File::open(cert_path).expect("open client cert");
            let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(cert_file)
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let key_file = std::fs::File::open(key_path).expect("open client key");
            let key = PrivateKeyDer::from_pem_reader(key_file).unwrap();
            Arc::new(
                builder
                    .with_client_auth_cert(chain, key)
                    .expect("client cert pair"),
            )
        }
        None => Arc::new(builder.with_no_client_auth()),
    }
}

fn mock_tls_server_config(pki: &TestPki) -> Arc<ServerConfig> {
    let cert_file = std::fs::File::open(&pki.server_cert).expect("open server cert");
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(cert_file)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key_file = std::fs::File::open(&pki.server_key).expect("open server key");
    let key = PrivateKeyDer::from_pem_reader(key_file).unwrap();
    Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("mock server identity"),
    )
}

const OK_AUTH_PAYLOAD: &[u8] = &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];

/// Mock upstream that serves the plaintext greeting, receives the SSLRequest,
/// upgrades itself to TLS, completes auth with an OK packet and then answers
/// exactly one command-phase COM_QUERY with an OK packet (like `SELECT 1`).
async fn mock_tls_upstream(pki: TestPki, listener: TcpListener) {
    let (mut sock, _) = timeout(STEP, listener.accept())
        .await
        .expect("timeout: mock accept")
        .expect("mock accept");
    // 1. greeting (seq 0): LOCAL + SSL advertised
    let greeting = make_greeting_payload(0x0000_0000);
    timeout(STEP, sock.write_all(&encode_packet(&greeting, 0)))
        .await
        .expect("timeout: mock greeting write")
        .expect("mock greeting write");
    timeout(STEP, sock.flush())
        .await
        .expect("timeout: mock greeting flush")
        .expect("mock flush");
    // 2. SSLRequest (seq 1) — exactly 32 payload bytes
    let mut header = [0u8; 4];
    timeout(STEP, sock.read_exact(&mut header))
        .await
        .expect("timeout: mock SSLRequest header")
        .expect("sslrequest header");
    let len = (header[0] as usize) | ((header[1] as usize) << 8) | ((header[2] as usize) << 16);
    assert_eq!(len, 32, "upstream must receive a 32-byte SSLRequest");
    let mut sslreq = vec![0u8; 32];
    timeout(STEP, sock.read_exact(&mut sslreq))
        .await
        .expect("timeout: mock SSLRequest payload")
        .expect("sslrequest payload");
    // 3. TLS accept (the tap acts as TLS client)
    let acceptor = TlsAcceptor::from(mock_tls_server_config(&pki));
    let mut tls_sock = match timeout(STEP, acceptor.accept(sock)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => panic!("mock TLS accept: {e:?}"),
        Err(_) => panic!("timeout: mock TLS accept"),
    };
    // 4. HandshakeResponse (seq 2) over TLS
    let (hr_seq, hr_payload) = read_packet_tls(&mut tls_sock).await;
    assert_eq!(hr_seq, 2, "HandshakeResponse must arrive at seq 2 over TLS");
    assert!(
        hr_payload.len() > 32,
        "HR payload must be larger than an SSLRequest"
    );
    // 5. auth success OK (seq 3)
    write_packet_tls(&mut tls_sock, OK_AUTH_PAYLOAD, 3).await;
    // 6. one command-phase exchange: COM_QUERY (seq 0) -> OK (seq 1)
    let (cmd_seq, cmd_payload) = read_packet_tls(&mut tls_sock).await;
    assert_eq!(cmd_seq, 0, "command phase must reset seq to 0");
    assert_eq!(cmd_payload[0], 0x03, "expected COM_QUERY");
    assert!(
        String::from_utf8_lossy(&cmd_payload[1..]).contains("SELECT 1"),
        "mock expected the decrypted SELECT 1, got: {}",
        String::from_utf8_lossy(&cmd_payload[1..])
    );
    write_packet_tls(&mut tls_sock, OK_AUTH_PAYLOAD, 1).await;
    // DO NOT close here: the tap synthesizes the BLOCK ERR for the next
    // statement LOCALLY (nothing more will arrive), so closing now would
    // kill the session before the ERR reaches the client. Instead wait
    // until the tap closes us (EOF after the client drops its stream).
    let mut sink = [0u8; 64];
    let _ = timeout(Duration::from_secs(30), tls_sock.read(&mut sink)).await;
}

/// Client leg helper: connects to the tap, reads the greeting, asserts
/// CLIENT_SSL is advertised, sends SSLRequest, performs the TLS handshake and
/// returns the TLS stream ready for the HandshakeResponse.
async fn client_upgrade_to_tls(
    tap_addr: &str,
    client_cfg: Arc<ClientConfig>,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut sock = TcpStream::connect(tap_addr).await.expect("connect tap");
    // greeting (plaintext, stripped of LOCAL, KEEPING SSL)
    let greet = read_packet_with_header(&mut sock).await;
    let caps = parse_greeting_caps(&greet[4..]);
    assert_eq!(
        caps & CLIENT_SSL,
        CLIENT_SSL,
        "FAZ H: CLIENT_SSL must stay advertised when TLS termination is configured"
    );
    // SSLRequest (seq 1)
    timeout(
        STEP,
        sock.write_all(&encode_packet(&make_ssl_request_payload(), 1)),
    )
    .await
    .expect("timeout: sslrequest write")
    .expect("sslrequest write");
    timeout(STEP, sock.flush())
        .await
        .expect("timeout: sslrequest flush")
        .expect("flush");
    // TLS handshake
    let connector = TlsConnector::from(client_cfg);
    let name = ServerName::try_from("127.0.0.1".to_string()).expect("server name");
    timeout(STEP, connector.connect(name, sock))
        .await
        .expect("timeout: client TLS handshake")
        .expect("client TLS handshake")
}

/// HandshakeResponse payload (NOT 32 bytes so it is not an SSLRequest),
/// with CLIENT_SSL set (the client believes it is on TLS - which it now is).
fn make_handshake_response_payload() -> Vec<u8> {
    use protocol_mysql::security::CLIENT_SSL;
    let mut p = vec![0u8; 32];
    p[0..4].copy_from_slice(
        &(CLIENT_SSL
            | 0x0200 // PROTOCOL_41
            | 0x0000_8000 // SECURE_CONNECTION
            | 0x0008_0000)
            .to_le_bytes(), // PLUGIN_AUTH
    );
    // A real HandshakeResponse must select a supported collation. Zero is
    // intentionally refused by the parse-state charset gate.
    p[8] = 45; // utf8mb4_general_ci
    p.extend_from_slice(b"testuser\x00"); // username
    p.push(0x00); // empty auth response
    p
}

/// Prove mTLS rejection from the CLIENT side. The client handshake may fail
/// outright (server alert during handshake) OR complete before the server's
/// failure alert is processed; in the latter case the session must still be
/// unusable (the tap kills it - no auth OK ever arrives).
async fn assert_mtls_rejected(
    pki: &TestPki,
    tap_addr: &str,
    cert: Option<(&std::path::Path, &std::path::Path)>,
    what: &str,
) {
    let mut sock = TcpStream::connect(tap_addr).await.expect("connect tap");
    let _greet = read_packet_with_header(&mut sock).await;
    timeout(
        STEP,
        sock.write_all(&encode_packet(&make_ssl_request_payload(), 1)),
    )
    .await
    .expect("timeout: sslrequest write")
    .expect("sslrequest write");
    timeout(STEP, sock.flush())
        .await
        .expect("timeout: sslrequest flush")
        .expect("flush");
    let connector = TlsConnector::from(rustls_client_config(pki, cert));
    let name = ServerName::try_from("127.0.0.1".to_string()).unwrap();
    match timeout(STEP, connector.connect(name, sock)).await {
        Err(_) => panic!("{what}: unexpected timeout during handshake"),
        Ok(Err(_)) => { /* handshake rejected outright - fail-closed proven */ }
        Ok(Ok(mut stream)) => {
            // Try to complete auth: the tap must never answer with an auth OK.
            let hr = encode_packet(&make_handshake_response_payload(), 2);
            let _ = timeout(STEP, stream.write_all(&hr)).await;
            let _ = timeout(STEP, stream.flush()).await;
            let mut sink = vec![0u8; 256];
            match timeout(STEP, stream.read(&mut sink)).await {
                Err(_) => panic!("{what}: connection stayed alive for 10s - mTLS did not fire"),
                Ok(Err(_)) => { /* connection killed (alert/reset/EOF) - fail-closed */ }
                Ok(Ok(n)) => {
                    if n > 0 {
                        // An alert record (first byte 0x15) is the expected
                        // rejection; a MySQL auth OK (0x00) would be a bug.
                        assert_ne!(
                            sink[0], 0x00,
                            "{what}: mTLS client without valid certificate received an auth OK"
                        );
                    }
                    // n == 0: clean EOF from the tap - fail-closed.
                }
            }
        }
    }
}

/// Spawn a tap session task (accept + upstream connect INSIDE the task, the
/// proven e2e pattern) and return (tap_addr, relay_handle).
async fn spawn_tap(
    tap_listener: TcpListener,
    upstream_addr: String,
    mut config: TapConfig,
) -> (String, tokio::task::JoinHandle<std::io::Result<()>>) {
    struct NeutralParseState;
    impl protocol_mysql::engine_metadata::ParseStateClient for NeutralParseState {
        fn fetch(&self) -> Option<(String, Option<String>)> {
            Some(("STRICT_TRANS_TABLES".into(), Some(String::new())))
        }
    }
    // TLS fixtures have a mock upstream, not a catalog server. Preserve the
    // enabled startup gate and provide raw parse-neutral introspection facts.
    config.engine_safety.introspection_user = Some("fixture_meta".into());
    config.engine_safety.introspection_password = Some("fixture_password".into());
    let tap_addr = tap_listener.local_addr().unwrap().to_string();
    let handle = tokio::spawn(async move {
        let (client, _) = tap_listener.accept().await.expect("tap accept");
        let upstream = TcpStream::connect(&upstream_addr)
            .await
            .expect("tap upstream connect");
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        let resolver =
            protocol_mysql::engine_metadata::EngineMetadataResolver::with_parse_state_client(
                "fixture.invalid".into(),
                3306,
                &config.engine_safety,
                Arc::new(NeutralParseState),
            );
        let links = config.engine_safety.enabled.then(|| TapSessionLinks {
            resolver,
            gate: Arc::new(protocol_mysql::approval::ApprovalGate::new(8)),
            upstream_forward_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            audit_tx: None,
            audit_sink: None,
            approval_writer: None,
            config: config.engine_safety.clone(),
        });
        relay_session_linked(client, upstream, config, tx, links).await
    });
    (tap_addr, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_full_flow_and_classifier_block_over_tls() {
    init_test_logging();
    let pki = TestPki::generate().expect("pki");
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap().to_string();
    // IMPORTANT: the mock uses the SAME PKI as the tap - the tap's upstream
    // trust anchor is pki.ca_cert, so the mock's server certificate must be
    // signed by that same CA (separate TestPki::generate() -> BadSignature).
    let mock_task = tokio::spawn(mock_tls_upstream(pki.clone(), mock_listener));

    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = tls_config(&pki);
    // This TLS/classifier fixture has no catalog or approval worker.
    config.engine_safety.enabled = false;
    let (tap_addr, relay) = spawn_tap(tap_listener, mock_addr, config).await;

    let mut tls_client = client_upgrade_to_tls(&tap_addr, rustls_client_config(&pki, None)).await;

    // HandshakeResponse (seq 2) over TLS
    write_packet_tls(&mut tls_client, &make_handshake_response_payload(), 2).await;
    // auth OK (seq 3) relayed back through the TLS tunnel
    let (ok_seq, ok_payload) = read_packet_tls(&mut tls_client).await;
    assert_eq!(ok_seq, 3, "auth OK must arrive at seq 3");
    assert_eq!(ok_payload[0], 0x00, "auth success");

    // Command phase: SELECT 1 over TLS -> relayed -> mock OK comes back.
    write_packet_tls(&mut tls_client, b"SELECT 1", 0).await;
    let (r_seq, r_payload) = read_packet_tls(&mut tls_client).await;
    assert_eq!(r_seq, 1);
    assert_eq!(
        r_payload[0], 0x00,
        "SELECT 1 must succeed through the TLS tap"
    );

    // CLASSIFIER DECRYPT PROOF (zero tolerance): policy decisions must still
    // fire on statements sent INSIDE the TLS tunnel - the tap saw the
    // DECRYPTED COM_QUERY and synthesized the ERR without ever forwarding it.
    // (1) Hard BLOCK: SELECT ... INTO OUTFILE is FileIo -> BLOCK by default.
    write_packet_tls(
        &mut tls_client,
        b"SELECT * FROM axis_t INTO OUTFILE '/tmp/x'",
        0,
    )
    .await;
    let (err_seq, err_payload) = read_packet_tls(&mut tls_client).await;
    assert_eq!(err_seq, 1, "BLOCK ERR must arrive at seq 1");
    assert_eq!(err_payload[0], 0xFF, "expected an ERR packet");
    let err_text = String::from_utf8_lossy(&err_payload);
    assert!(
        err_text.contains("BLOCKED by AXIS"),
        "classifier hard BLOCK must fire over TLS, got: {err_text}"
    );
    // (2) Policy decision: DROP TABLE is DDL -> REQUIRE_APPROVAL by the
    // default policy (no approval channel attached -> deny ERR).
    write_packet_tls(&mut tls_client, b"DROP TABLE axis_blocked_t", 0).await;
    let (err_seq2, err_payload2) = read_packet_tls(&mut tls_client).await;
    assert_eq!(
        err_seq2, 1,
        "REQUIRE_APPROVAL deny ERR must arrive at seq 1"
    );
    assert_eq!(err_payload2[0], 0xFF, "expected an ERR packet");
    let err_text2 = String::from_utf8_lossy(&err_payload2);
    assert!(
        err_text2.contains("ddl_requires_approval"),
        "policy decision must fire over TLS, got: {err_text2}"
    );

    // Wrap up: the client drops the TLS stream, the tap sees EOF and both
    // tasks finish.
    drop(tls_client);
    let relay_res = timeout(STEP, relay).await.expect("timeout: relay task");
    assert!(relay_res.is_ok(), "relay finished cleanly");
    let _ = timeout(STEP, mock_task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_rejects_client_without_certificate() {
    init_test_logging();
    let pki = TestPki::generate().expect("pki");
    // Greeting-only upstream: serves the greeting, then waits; the mTLS
    // handshake fails downstream so nothing else ever reaches us.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = dead_listener.accept().await {
            let greeting = make_greeting_payload(0x0000_0000);
            let _ = sock.write_all(&encode_packet(&greeting, 0)).await;
            let _ = sock.flush().await;
            let mut sink = [0u8; 64];
            // Read until EOF (tap closes when the mTLS handshake fails).
            let _ = timeout(Duration::from_secs(30), sock.read(&mut sink)).await;
        }
    });

    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut spec = pki_spec(&pki);
    spec.client_ca_bundle_path = Some(pki.ca_cert.clone()); // mTLS ENFORCED
    let config = TapConfig {
        log_events: false,
        tls: Some(Arc::new(TapTlsConfig::load(&spec).expect("tls config"))),
        ..TapConfig::default()
    };
    let (tap_addr, relay) = spawn_tap(tap_listener, dead_addr, config).await;

    // NO client certificate: the rustls WebPkiClientVerifier must fail the
    // handshake -> the tap closes the connection (fail-closed; no ERR over a
    // non-existent TLS channel, no plaintext fallback).
    assert_mtls_rejected(&pki, &tap_addr, None, "mTLS certless").await;
    // The tap must finish the session promptly after the failed handshake.
    let relay_res = timeout(STEP, relay).await.expect("timeout: relay task");
    assert!(
        relay_res.is_ok(),
        "relay finished cleanly after mTLS failure"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_rejects_untrusted_client_certificate() {
    init_test_logging();
    let pki = TestPki::generate().expect("pki");
    // Greeting-only upstream (same as the certless mTLS test).
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = dead_listener.accept().await {
            let greeting = make_greeting_payload(0x0000_0000);
            let _ = sock.write_all(&encode_packet(&greeting, 0)).await;
            let _ = sock.flush().await;
            let mut sink = [0u8; 64];
            let _ = timeout(Duration::from_secs(30), sock.read(&mut sink)).await;
        }
    });

    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut spec = pki_spec(&pki);
    spec.client_ca_bundle_path = Some(pki.ca_cert.clone());
    let config = TapConfig {
        log_events: false,
        tls: Some(Arc::new(TapTlsConfig::load(&spec).expect("tls config"))),
        ..TapConfig::default()
    };
    let (tap_addr, relay) = spawn_tap(tap_listener, dead_addr, config).await;

    // Client certificate signed by a DIFFERENT CA: must fail the handshake.
    assert_mtls_rejected(
        &pki,
        &tap_addr,
        Some((&pki.client_untrusted_cert, &pki.client_untrusted_key)),
        "mTLS untrusted",
    )
    .await;
    let relay_res = timeout(STEP, relay).await.expect("timeout: relay task");
    assert!(
        relay_res.is_ok(),
        "relay finished cleanly after mTLS failure"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_tls_failure_is_fail_closed_with_err_over_tls() {
    init_test_logging();
    let pki = TestPki::generate().expect("pki");
    // Plaintext-only upstream: serves the greeting, receives the SSLRequest,
    // then CLOSES (no TLS support). The tap must deny the session - never
    // fall back to plaintext relay - and answer with ERR 1047 over the
    // ESTABLISHED downstream TLS.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = timeout(STEP, listener.accept())
            .await
            .expect("timeout: mock accept")
        {
            let greeting = make_greeting_payload(0x0000_0000);
            let _ = sock.write_all(&encode_packet(&greeting, 0)).await;
            let _ = sock.flush().await;
            let mut header = [0u8; 4];
            if timeout(STEP, sock.read_exact(&mut header))
                .await
                .expect("timeout: mock SSLRequest header")
                .is_ok()
            {
                let len = (header[0] as usize)
                    | ((header[1] as usize) << 8)
                    | ((header[2] as usize) << 16);
                let mut body = vec![0u8; len];
                let _ = sock.read_exact(&mut body).await;
                // Refuse TLS: close immediately.
                let _ = sock.shutdown().await;
            }
        }
    });

    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (tap_addr, relay) = spawn_tap(tap_listener, addr, tls_config(&pki)).await;

    let mut tls_client = client_upgrade_to_tls(&tap_addr, rustls_client_config(&pki, None)).await;
    // Send HR over TLS (the tap will fail the upstream leg).
    write_packet_tls(&mut tls_client, &make_handshake_response_payload(), 2).await;
    // Expect the fail-closed ERR over the established TLS channel.
    let (err_seq, err_payload) = read_packet_tls(&mut tls_client).await;
    assert_eq!(err_seq, 2, "handshake-phase ERR must be at seq 2");
    assert_eq!(err_payload[0], 0xFF, "expected ERR packet");
    let err_text = String::from_utf8_lossy(&err_payload);
    assert!(
        err_text.contains("upstream TLS upgrade failed"),
        "fail-closed upstream TLS error must reach the client, got: {err_text}"
    );
    drop(tls_client);
    let relay_res = timeout(STEP, relay).await.expect("timeout: relay task");
    assert!(relay_res.is_ok(), "relay finished cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_profile_regression_ssl_request_still_denied() {
    init_test_logging();
    // tls = None: the G.1 behavior must be preserved byte-for-byte:
    // - greeting strips CLIENT_SSL (and CLIENT_LOCAL_FILES),
    // - an SSLRequest is denied unconditionally with ERR 1047 + close,
    // - 0 bytes reach upstream.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = timeout(STEP, listener.accept())
            .await
            .expect("timeout: mock accept")
        {
            // We are the upstream server: the greeting comes FROM us.
            let greeting = make_greeting_payload(0x0000_0000);
            timeout(STEP, sock.write_all(&encode_packet(&greeting, 0)))
                .await
                .expect("timeout: mock greeting write")
                .expect("mock greeting write");
            timeout(STEP, sock.flush())
                .await
                .expect("mock flush")
                .expect("mock flush");
            // Then NOTHING must arrive (the SSLRequest never reaches upstream):
            // read until EOF.
            let mut sink = [0u8; 64];
            let n = timeout(STEP, sock.read(&mut sink))
                .await
                .unwrap_or(Ok(0))
                .unwrap_or(0);
            assert_eq!(
                n, 0,
                "default profile: SSLRequest must never reach upstream"
            );
            let _ = sock.shutdown().await;
        }
    });

    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = TapConfig {
        log_events: false,
        ..TapConfig::default()
    };
    let (tap_addr, relay) = spawn_tap(tap_listener, addr, config).await;

    let mut sock = TcpStream::connect(&tap_addr).await.unwrap();
    let greet = read_packet_with_header(&mut sock).await;
    let caps = parse_greeting_caps(&greet[4..]);
    assert_eq!(
        caps & CLIENT_SSL,
        0,
        "default profile: CLIENT_SSL must be stripped downstream"
    );
    // Send SSLRequest anyway -> ERR 1047 (handshake-phase, seq 2).
    timeout(
        STEP,
        sock.write_all(&encode_packet(&make_ssl_request_payload(), 1)),
    )
    .await
    .expect("timeout: sslrequest write")
    .expect("sslrequest write");
    timeout(STEP, sock.flush())
        .await
        .expect("timeout: sslrequest flush")
        .expect("flush");
    let (err_seq, err_payload) = read_packet_tls(&mut sock).await;
    assert_eq!(err_seq, 2);
    assert_eq!(err_payload[0], 0xFF);
    let err_text = String::from_utf8_lossy(&err_payload);
    assert!(
        err_text.contains("TLS upgrade denied"),
        "default profile: SSLRequest deny message preserved, got: {err_text}"
    );
    // Client closes -> tap sees EOF -> relay and mock finish.
    drop(sock);
    let relay_res = timeout(STEP, relay).await.expect("timeout: relay task");
    assert!(relay_res.is_ok(), "relay finished cleanly");
}

/// Force the TLS ClientHello to follow SSLRequest in the same socket write.
/// The relay may already have read it before switching from MySQL framing to TLS.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_pipelined_client_hello_completes_without_another_client_write() {
    init_test_logging();
    let pki = TestPki::generate().unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap().to_string();
    let mock = tokio::spawn(mock_tls_upstream(pki.clone(), upstream));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (address, relay) = spawn_tap(listener, upstream_addr, tls_config(&pki)).await;
    let mut socket = TcpStream::connect(address).await.unwrap();
    read_packet_with_header(&mut socket).await;

    let (client_io, mut forwarding_io) = tokio::io::duplex(16384);
    let client_config = rustls_client_config(&pki, None);
    let handshake = tokio::spawn(async move {
        let connector = TlsConnector::from(client_config);
        connector
            .connect(
                ServerName::try_from("127.0.0.1".to_string()).unwrap(),
                client_io,
            )
            .await
    });
    // Test-only duplex relay onto a locally-accepted socket, not the guarded upstream connection.
    #[allow(clippy::disallowed_methods)]
    let forwarding = tokio::spawn(async move {
        let mut header = [0u8; 5];
        timeout(STEP, forwarding_io.read_exact(&mut header))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(header[0], 22, "expected a TLS handshake record");
        let length = u16::from_be_bytes([header[3], header[4]]) as usize;
        let mut hello = vec![0; length];
        forwarding_io.read_exact(&mut hello).await.unwrap();
        let mut combined = encode_packet(&make_ssl_request_payload(), 1);
        combined.extend_from_slice(&header);
        combined.extend_from_slice(&hello);
        socket.write_all(&combined).await.unwrap();
        tokio::io::copy_bidirectional(&mut forwarding_io, &mut socket).await
    });

    let mut client = timeout(STEP, handshake)
        .await
        .expect("pipelined ClientHello must complete without waiting for more client data")
        .unwrap()
        .unwrap();
    write_packet_tls(&mut client, &make_handshake_response_payload(), 2).await;
    assert_eq!(read_packet_tls(&mut client).await.1[0], 0);
    write_packet_tls(&mut client, b"\x03SELECT 1", 0).await;
    assert_eq!(read_packet_tls(&mut client).await.1[0], 0);
    drop(client);
    forwarding.abort();
    relay.abort();
    mock.abort();
}
