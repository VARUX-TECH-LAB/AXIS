//! Actual MySQL/PyMySQL + actual signed AuditLogger. Faults are real queue pressure
//! and filesystem permissions, not hand-written audit records or mock acknowledgements.
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axis_identity::{mint_operator_identity_proof_for_test, OperatorIdentityProofError};
use protocol_mysql::approval::{ApprovalGate, ApprovalOutcome, ApprovalReview};
use protocol_mysql::audit_transport::{MysqlAuditRecord, MysqlAuditSink};
use protocol_mysql::engine_metadata::EngineMetadataResolver;
use protocol_mysql::tap::{relay_session_linked, TapConfig, TapSessionLinks};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use uuid::Uuid;
use varux_db_guard::audit::evidence_package::write_evidence_keypair_files;
use varux_db_guard::audit::logger::AuditLogger;
use varux_db_guard::audit::mysql_transport::{new_signed_audit, MysqlSignedAudit};
use varux_db_guard::audit::signing::epoch_log_path_for_wal;
use varux_db_guard::audit::verifier::verify_audit_log_with_epochs;
use varux_db_guard::security::operator_identity::verify_operator_identity_proof;

const STEP: Duration = Duration::from_secs(15);
const SUBJECT: &str = "fixture.operator";
const SECRET: &str = "phase6-fixture-identity-secret-not-production";
const CLIENT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/phase6_mysql_client.py"
);

/// Counts actual failed submissions for this real client; forwards original
/// events to the actual signed transport without fabrication or acknowledgement.
#[derive(Debug)]
struct SessionSink {
    signed: Arc<MysqlSignedAudit>,
    lost: AtomicU64,
}

impl MysqlAuditSink for SessionSink {
    fn observe(&self, event: MysqlAuditRecord) -> Result<(), String> {
        let result = self.signed.observe(event);
        if result.is_err() {
            self.lost.fetch_add(1, Ordering::Relaxed);
        }
        result
    }
}

#[derive(Clone)]
struct SessionHandles {
    counter: Arc<AtomicU64>,
    audit: Arc<SessionSink>,
    resolver: Arc<EngineMetadataResolver>,
}

struct Client {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    port: u16,
}

impl Client {
    async fn open(port: u16) -> Self {
        let mut child = Command::new("python3")
            .arg(CLIENT)
            .arg(port.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut client = Self {
            child,
            input,
            output,
            port: 0,
        };
        let ready = client.read().await;
        assert_eq!(ready["ready"], true);
        client.port = ready["client_port"].as_u64().unwrap() as u16;
        client
    }

    async fn read(&mut self) -> Value {
        let mut line = String::new();
        assert!(
            timeout(STEP, self.output.read_line(&mut line))
                .await
                .unwrap()
                .unwrap()
                > 0
        );
        println!("PYMYSQL_RAW {line}");
        serde_json::from_str(&line).unwrap()
    }

    async fn send(&mut self, sql: &str) {
        self.input
            .write_all(format!("{}\n", json!({"sql":sql})).as_bytes())
            .await
            .unwrap();
    }

    async fn query(&mut self, sql: &str) -> Value {
        self.send(sql).await;
        self.read().await
    }

    async fn close(self) {
        let Self {
            mut child,
            input,
            output,
            ..
        } = self;
        drop(input);
        drop(output);
        assert!(timeout(STEP, child.wait())
            .await
            .unwrap()
            .unwrap()
            .success());
    }
}

async fn flush(audit: &MysqlSignedAudit) {
    timeout(STEP, async {
        loop {
            if audit.flush().await.is_ok() {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

async fn resolve(review: &ApprovalReview, outcome: ApprovalOutcome) -> bool {
    let now = chrono::Utc::now().timestamp();
    let audience = review.identity_audience();
    let jwt = mint_operator_identity_proof_for_test(SUBJECT, &audience, now + 60, SECRET);
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.set_audience(&[&audience]);
    let original = jsonwebtoken::decode::<Value>(
        &jwt,
        &jsonwebtoken::DecodingKey::from_secret(SECRET.as_bytes()),
        &validation,
    )
    .unwrap()
    .claims;
    let verified =
        verify_operator_identity_proof(Some(&jwt), Some(SECRET), &audience, now).unwrap();
    assert_eq!(verified.identity(), original["sub"].as_str().unwrap());
    assert_eq!(verified.jti(), original["jti"].as_str().unwrap());
    assert_ne!(verified.jti(), audience);
    assert_eq!(
        axis_identity::verify_operator_identity_proof(Some(&jwt), Some(SECRET), &audience, now),
        Err(OperatorIdentityProofError::Replayed)
    );
    println!(
        "RESOLVER_BOUNDARY {}",
        json!({"identity":verified.identity(), "jti":verified.jti(), "audience":verified.approval_id(), "signed_claims_match":true, "replay_rejected":true, "issuer":"explicit test issuer using existing HS256 mechanism"})
    );
    review
        .resolve(&review.payload.token(), outcome, SUBJECT, verified)
        .await
}

fn mutate_one_byte(wal: &Path, epochs: &Path, dir: &Path, signature: bool) {
    let source = fs::read(wal).unwrap();
    let needle: &[u8] = if signature {
        b"\"signature\":\""
    } else {
        b"mysql-relay"
    };
    let offset = source
        .windows(needle.len())
        .position(|part| part == needle)
        .unwrap()
        + if signature { needle.len() } else { 0 };
    let mut changed = source.clone();
    changed[offset] = if source[offset] == b'A' { b'B' } else { b'A' };
    assert_eq!(
        source.iter().zip(&changed).filter(|(a, b)| a != b).count(),
        1
    );
    let name = if signature {
        "signature-one-byte.wal"
    } else {
        "actor-one-byte.wal"
    };
    let path = dir.join(name);
    fs::write(&path, changed).unwrap();
    let report = verify_audit_log_with_epochs(path, epochs).unwrap();
    let expected = if signature {
        "signature_verification_failed"
    } else {
        "event_hash_mismatch"
    };
    assert!(!report.ok);
    assert_eq!(report.error_code.as_deref(), Some(expected));
    println!("LIVE_ONE_BYTE_REJECTED offset={offset} code={expected}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires existing MySQL 8.4.11 at 3307 and pinned PyMySQL; stores real signed evidence"]
async fn real_mysql_signed_transport_asymmetric_failure_and_recovery() {
    let _ = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .try_init();
    let directory = std::env::var_os("AXIS_PHASE6_EVIDENCE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!("axis-phase6-live-{}", Uuid::new_v4()))
        });
    fs::create_dir(&directory).expect("new evidence directory; never overwrite an earlier run");
    let wal = directory.join("audit.wal");
    let key_dir = std::env::temp_dir().join(format!("axis-phase6-test-key-{}", Uuid::new_v4()));
    let keys = write_evidence_keypair_files(&key_dir, false).unwrap();
    let logger = Arc::new(
        AuditLogger::with_projection_and_signing_key_path(&wal, None, &keys.private_key_path)
            .unwrap(),
    );
    let audit = new_signed_audit(logger, 1, Duration::from_secs(2));
    let (reviews, mut review_rx) = mpsc::channel::<ApprovalReview>(128);
    let mut config = TapConfig {
        audit_sink: Some(audit.clone()),
        approval_writer: Some(audit.clone()),
        approval_review_tx: Some(reviews),
        log_events: false,
        ..Default::default()
    };
    // Isolate audit transport failures from engine/catalog breaker escalation.
    config.engine_safety.enabled = false;
    config.engine_safety.approval_timeout = Duration::from_millis(800);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let counters = Arc::new(Mutex::new(HashMap::<u16, SessionHandles>::new()));
    let accepted = counters.clone();
    let signed = audit.clone();
    let server = tokio::spawn(async move {
        loop {
            let (client, peer) = listener.accept().await.unwrap();
            let upstream = TcpStream::connect(("127.0.0.1", 3307)).await.unwrap();
            let counter = Arc::new(AtomicU64::new(0));
            let session_sink = Arc::new(SessionSink {
                signed: signed.clone(),
                lost: AtomicU64::new(0),
            });
            let resolver =
                EngineMetadataResolver::new("127.0.0.1".into(), 3307, &config.engine_safety);
            accepted.lock().unwrap().insert(
                peer.port(),
                SessionHandles {
                    counter: counter.clone(),
                    audit: session_sink.clone(),
                    resolver: resolver.clone(),
                },
            );
            let mut config = config.clone();
            config.audit_sink = Some(session_sink);
            let links = TapSessionLinks {
                resolver,
                gate: Arc::new(ApprovalGate::new(8)),
                upstream_forward_bytes: counter,
                audit_tx: None,
                audit_sink: config.audit_sink.clone(),
                approval_writer: config.approval_writer.clone(),
                config: config.engine_safety.clone(),
            };
            let (observed, _rx) = mpsc::channel(1);
            tokio::spawn(async move {
                relay_session_linked(client, upstream, config, observed, Some(links))
                    .await
                    .unwrap();
            });
        }
    });
    let mut client = Client::open(port).await;
    let handles = counters.lock().unwrap().get(&client.port).unwrap().clone();
    let counter = handles.counter;
    let client_audit = handles.audit;
    let initial_breaker = handles.resolver.breaker_state();
    assert_eq!(client.query("SELECT 1").await["ok"], true);
    assert_eq!(
        client
            .query("SELECT 1 INTO OUTFILE '/tmp/axis_phase6_never_written'")
            .await["ok"],
        false
    );
    flush(&audit).await;

    let stop = directory.join("load.stop");
    let full_before_load = audit.snapshot().full_observations;
    let mut load = Command::new("python3")
        .arg(CLIENT)
        .arg(port.to_string())
        .arg(&stop)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    timeout(STEP, async {
        while audit.snapshot().full_observations <= full_before_load + 10 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let client_lost_before = client_audit.lost.load(Ordering::Relaxed);
    for _ in 0..40 {
        assert_eq!(client.query("SELECT 1").await["ok"], true);
        if client_audit.lost.load(Ordering::Relaxed) > client_lost_before {
            break;
        }
    }
    assert!(client_audit.lost.load(Ordering::Relaxed) > client_lost_before);
    println!(
        "QUEUE_FULL_OBSERVATION_QUERY_SUCCEEDED same_client_lost_delta={} {}",
        client_audit.lost.load(Ordering::Relaxed) - client_lost_before,
        serde_json::to_string(&audit.snapshot()).unwrap()
    );
    let mut saw_denied = false;
    let mut cleanup = Vec::new();
    for index in 0..40 {
        let table = format!("phase6_queue_{}_{index}", std::process::id());
        let before = counter.load(Ordering::SeqCst);
        client.send(&format!("CREATE TABLE {table} (id INT)")).await;
        let review = timeout(STEP, review_rx.recv()).await.unwrap().unwrap();
        let full_before = audit.snapshot().full_approvals;
        let committed = resolve(&review, ApprovalOutcome::Approved).await;
        let result = client.read().await;
        if !committed {
            assert!(audit.snapshot().full_approvals > full_before);
            assert_eq!(result["ok"], false);
            assert!(result["error"]
                .as_str()
                .unwrap()
                .contains("audit commit unavailable"));
            assert_eq!(counter.load(Ordering::SeqCst), before);
            println!("QUEUE_FULL_APPROVAL_UNCOMPLETED upstream_command_bytes=0 resolver_result=false sql={table}");
            saw_denied = true;
            break;
        }
        assert_eq!(result["ok"], true);
        cleanup.push(table);
    }
    assert!(
        saw_denied,
        "actual queue pressure must deny an approval, not a fabricated event"
    );
    fs::write(&stop, b"stop").unwrap();
    assert!(timeout(STEP, load.wait()).await.unwrap().unwrap().success());
    let mut load_output = String::new();
    use tokio::io::AsyncReadExt;
    load.stdout
        .take()
        .unwrap()
        .read_to_string(&mut load_output)
        .await
        .unwrap();
    println!("PYMYSQL_LOAD_RAW {load_output}");
    flush(&audit).await;

    fs::set_permissions(&wal, fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(client.query("SELECT 1").await["ok"], true);
    sleep(Duration::from_millis(150)).await;
    println!(
        "WRITER_UNAVAILABLE_OBSERVATION_QUERY_SUCCEEDED {}",
        serde_json::to_string(&audit.snapshot()).unwrap()
    );
    for (index, outcome) in [ApprovalOutcome::Approved, ApprovalOutcome::Rejected]
        .into_iter()
        .enumerate()
    {
        let before = counter.load(Ordering::SeqCst);
        client
            .send(&format!(
                "CREATE TABLE phase6_unwritten_{}_{index} (id INT)",
                std::process::id()
            ))
            .await;
        let review = timeout(STEP, review_rx.recv()).await.unwrap().unwrap();
        assert!(!resolve(&review, outcome).await);
        assert_eq!(client.read().await["ok"], false);
        assert_eq!(counter.load(Ordering::SeqCst), before);
        println!(
            "WRITER_UNAVAILABLE_RESOLUTION {outcome:?} completed=false upstream_command_bytes=0"
        );
    }
    let before = counter.load(Ordering::SeqCst);
    client
        .send(&format!(
            "CREATE TABLE phase6_timeout_unwritten_{} (id INT)",
            std::process::id()
        ))
        .await;
    let _review = timeout(STEP, review_rx.recv()).await.unwrap().unwrap();
    assert_eq!(client.read().await["ok"], false);
    assert_eq!(counter.load(Ordering::SeqCst), before);
    println!("WRITER_UNAVAILABLE_RESOLUTION Timeout completed=false upstream_command_bytes=0");
    client.close().await;
    assert_eq!(handles.resolver.breaker_state(), initial_breaker);
    println!(
        "AUDIT_FAILURE_BREAKER_UNCHANGED before={initial_breaker:?} after={:?}",
        handles.resolver.breaker_state()
    );
    fs::set_permissions(&wal, fs::Permissions::from_mode(0o600)).unwrap();
    flush(&audit).await;

    let mut healthy = Client::open(port).await;
    let table = format!("phase6_committed_{}", std::process::id());
    for outcome in [ApprovalOutcome::Approved, ApprovalOutcome::Rejected] {
        healthy
            .send(&format!("CREATE TABLE {table} (id INT)"))
            .await;
        let review = timeout(STEP, review_rx.recv()).await.unwrap().unwrap();
        flush(&audit).await;
        assert!(resolve(&review, outcome).await);
        assert_eq!(
            healthy.read().await["ok"],
            outcome == ApprovalOutcome::Approved
        );
        println!("HEALTHY_RESOLUTION {outcome:?} durable=true");
    }
    healthy
        .send("CREATE TABLE phase6_timeout_healthy (id INT)")
        .await;
    let _review = timeout(STEP, review_rx.recv()).await.unwrap().unwrap();
    flush(&audit).await;
    assert_eq!(healthy.read().await["ok"], false);
    healthy.close().await;
    flush(&audit).await;
    server.abort();
    let epochs = epoch_log_path_for_wal(&wal);
    let report = verify_audit_log_with_epochs(&wal, &epochs).unwrap();
    assert!(report.ok, "{report:?}");
    let events: Vec<Value> = fs::read_to_string(&wal)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for kind in [
        "ApprovalGranted",
        "ApprovalRejected",
        "ApprovalTimeoutDenied",
    ] {
        assert!(events
            .iter()
            .any(|event| event["payload"]["event_type"] == kind));
    }
    let gaps: Vec<_> = events
        .iter()
        .filter(|event| event["reason_code"] == "mysql_audit_transport_gap")
        .collect();
    assert!(!gaps.is_empty());
    for gap in &gaps {
        let reason = gap["reason"].as_str().unwrap();
        assert!(!reason.contains("dropped_events=0;"));
        assert!(
            reason.contains("window_start=")
                && reason.contains("window_end=")
                && reason.contains("prior_process_losses=unknown")
        );
        println!(
            "GAP_FROM_SIGNED_BYTES {}",
            serde_json::to_string(gap).unwrap()
        );
    }
    println!(
        "LIVE_SIGNED_CHAIN verified_events={} last_event_hash={}",
        report.verified_events,
        report.last_event_hash.unwrap()
    );
    println!(
        "FINAL_OUT_OF_CHAIN_METRICS {}",
        serde_json::to_string(&audit.snapshot()).unwrap()
    );
    mutate_one_byte(&wal, &epochs, &directory, false);
    mutate_one_byte(&wal, &epochs, &directory, true);
    // Remove only this test's tables through the actual direct client API.
    use mysql_async::prelude::Queryable;
    let mut direct = mysql_async::Conn::new(
        mysql_async::Opts::from_url("mysql://testuser:testpass@127.0.0.1:3307/testdb").unwrap(),
    )
    .await
    .unwrap();
    cleanup.push(table);
    for table in cleanup {
        direct
            .query_drop(format!("DROP TABLE IF EXISTS {table}"))
            .await
            .unwrap();
    }
    direct.disconnect().await.unwrap();
    fs::remove_dir_all(key_dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires existing MySQL 8.4.11 and pinned PyMySQL; retains approval-field WAL evidence"]
async fn real_mysql_approval_fields_three_outcomes() {
    use mysql_async::prelude::Queryable;
    use sha2::{Digest, Sha256};

    let directory = PathBuf::from(
        std::env::var_os("AXIS_PHASE5B3_EVIDENCE_DIR").expect("new evidence directory"),
    );
    fs::create_dir(&directory).expect("never overwrite a previous run");
    let wal = directory.join("audit.wal");
    let key_dir = std::env::temp_dir().join(format!("axis-fields-test-key-{}", Uuid::new_v4()));
    let keys = write_evidence_keypair_files(&key_dir, false).unwrap();
    let logger = Arc::new(
        AuditLogger::with_projection_and_signing_key_path(&wal, None, &keys.private_key_path)
            .unwrap(),
    );
    let audit = new_signed_audit(logger, 1024, Duration::from_secs(2));
    let mut direct = mysql_async::Conn::new(
        mysql_async::Opts::from_url("mysql://testuser:testpass@127.0.0.1:3307/testdb").unwrap(),
    )
    .await
    .unwrap();
    let procedure = format!("phase5b3_fields_{}", std::process::id());
    direct
        .query_drop(format!("CREATE PROCEDURE {procedure}() SELECT 42"))
        .await
        .unwrap();

    let (reviews, mut review_rx) = mpsc::channel::<ApprovalReview>(8);
    let mut config = TapConfig {
        audit_sink: Some(audit.clone()),
        approval_writer: Some(audit.clone()),
        approval_review_tx: Some(reviews),
        log_events: false,
        ..Default::default()
    };
    config.engine_safety.approval_timeout = Duration::from_millis(800);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // Use the public automatic-link API, not a hand-written audit event.
    let server = tokio::spawn(async move {
        let client = listener.accept().await.unwrap().0;
        let upstream = TcpStream::connect(("127.0.0.1", 3307)).await.unwrap();
        let (observed, _rx) = mpsc::channel(1);
        protocol_mysql::tap::relay_session(client, upstream, config, observed)
            .await
            .unwrap();
    });
    let mut client = Client::open(port).await;
    let sql = format!("CALL {procedure}()");
    let mut expected = Vec::new();
    for (name, decision) in [
        ("approved", Some(ApprovalOutcome::Approved)),
        ("rejected", Some(ApprovalOutcome::Rejected)),
        ("timeout", None),
    ] {
        client.send(&sql).await;
        let review = timeout(STEP, review_rx.recv()).await.unwrap().unwrap();
        let effect_bytes = serde_json::to_vec(&review.payload.effect_set).unwrap();
        let unknown_bytes = serde_json::to_vec(&review.payload.unknown_set).unwrap();
        assert!(!review.payload.effect_set.is_empty());
        assert!(!review.payload.unknown_set.is_empty());
        assert_eq!(
            format!("{:x}", Sha256::digest(&effect_bytes)),
            review.payload.effect_set_hash()
        );
        assert_eq!(
            format!("{:x}", Sha256::digest(&unknown_bytes)),
            review.payload.unknown_set_hash()
        );
        fs::write(
            directory.join(format!("{name}.effect-set.json")),
            effect_bytes,
        )
        .unwrap();
        fs::write(
            directory.join(format!("{name}.unknown-set.json")),
            unknown_bytes,
        )
        .unwrap();
        let mut wanted = json!({"approval_outcome":name, "effect_set_hash":review.payload.effect_set_hash(), "unknown_set_hash":review.payload.unknown_set_hash(), "wire_hash":review.payload.wire_hash, "operator_identity":null, "jti":null});
        if let Some(decision) = decision {
            let audience = review.identity_audience();
            let now = chrono::Utc::now().timestamp();
            let jwt = mint_operator_identity_proof_for_test(SUBJECT, &audience, now + 60, SECRET);
            let verified =
                verify_operator_identity_proof(Some(&jwt), Some(SECRET), &audience, now).unwrap();
            wanted["operator_identity"] = json!(verified.identity());
            wanted["jti"] = json!(verified.jti());
            assert_ne!(verified.jti(), audience);
            assert!(
                review
                    .resolve(&review.payload.token(), decision, SUBJECT, verified)
                    .await
            );
        }
        let response = client.read().await;
        assert_eq!(response["ok"], name == "approved");
        if name == "approved" {
            assert_eq!(response["rows"], json!([[42]]));
        }
        println!("PRESENTED_PAYLOAD_BINDING {}", wanted);
        expected.push(wanted);
    }
    client.close().await;
    timeout(STEP, server).await.unwrap().unwrap();
    flush(&audit).await;
    let epochs = epoch_log_path_for_wal(&wal);
    let verification = verify_audit_log_with_epochs(&wal, &epochs).unwrap();
    assert!(verification.ok, "{verification:?}");
    let records: Vec<Value> = fs::read_to_string(&wal)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let resolved: Vec<_> = records
        .iter()
        .filter(|event| event["payload"].get("approval_outcome").is_some())
        .collect();
    assert_eq!(resolved.len(), 3);
    for (event, wanted) in resolved.iter().zip(expected) {
        let payload = &event["payload"];
        for (field, value) in wanted.as_object().unwrap() {
            assert_eq!(&payload[field], value, "{field}");
        }
        assert!(records
            .iter()
            .any(
                |request| request["payload"]["event_type"] == "ApprovalRequested"
                    && request["payload"]["approval_id"] == payload["approval_id"]
            ));
        assert!(!payload.as_object().unwrap().contains_key("ir"));
        if payload["approval_outcome"] == "timeout" {
            assert!(payload
                .as_object()
                .unwrap()
                .contains_key("operator_identity"));
            assert!(payload.as_object().unwrap().contains_key("jti"));
            assert!(payload["operator_identity"].is_null() && payload["jti"].is_null());
        } else {
            assert_eq!(payload["operator_identity"], SUBJECT);
            assert!(!payload["jti"].as_str().unwrap().is_empty());
        }
        println!("FIELDS_FROM_SIGNED_BYTES {}", event);
    }
    println!(
        "FIELDS_SIGNED_CHAIN verified_events={} last_event_hash={}",
        verification.verified_events,
        verification.last_event_hash.unwrap()
    );
    mutate_one_byte(&wal, &epochs, &directory, false);
    mutate_one_byte(&wal, &epochs, &directory, true);
    direct
        .query_drop(format!("DROP PROCEDURE {procedure}"))
        .await
        .unwrap();
    direct.disconnect().await.unwrap();
    fs::remove_dir_all(key_dir).unwrap();
}
