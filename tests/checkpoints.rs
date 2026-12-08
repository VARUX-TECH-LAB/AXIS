use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use base64::Engine;
use chrono::Utc;
use serde_json::json;
use uuid::Uuid;
use varux_db_guard::audit::checkpoint::{
    append_checkpoint_record, checkpoint_id, load_checkpoint_records, sign_checkpoint,
    verify_checkpoint_record_signature, CheckpointAnchor, CheckpointConfig, WebhookAnchor,
};
use varux_db_guard::audit::logger::{request_received_event, AuditLogger};
use varux_db_guard::audit::signing::{epoch_log_path_for_wal, load_epoch_log, AuditSigner};
use varux_db_guard::gate::classifier::{Operation, QueryType, ScopeEstimate, SqlTarget};
use varux_db_guard::gate::types::{ActorType, RequestContext};

#[test]
fn file_replica_checkpoint_verifies_and_signed_wrong_hash_fails_precisely() {
    let dir = unique_temp_dir("axis-checkpoints");
    fs::create_dir_all(&dir).expect("create temp dir");
    let wal_path = dir.join("audit.wal");
    let checkpoints_path = dir.join("checkpoints.log");
    let epochs_path = epoch_log_path_for_wal(&wal_path);

    let logger = Arc::new(AuditLogger::new(&wal_path).expect("audit logger"));
    logger
        .enable_checkpoints(CheckpointConfig {
            interval_events: 2,
            interval_minutes: 15,
            failure_alert_threshold: 3,
            max_backoff_seconds: 1,
            file_replica_path: Some(checkpoints_path.clone()),
            webhook_url: None,
            webhook_bearer_token: None,
        })
        .expect("enable checkpoints");

    logger
        .log(request_received_event(&request_context(1)))
        .expect("event 1");
    assert!(!checkpoints_path.exists());
    logger
        .log(request_received_event(&request_context(2)))
        .expect("event 2");
    wait_for_checkpoint_count(&checkpoints_path, 1);

    let verifier =
        std::env::var("CARGO_BIN_EXE_axis-audit-verify").expect("axis-audit-verify binary");
    let pass = Command::new(&verifier)
        .arg("--epochs")
        .arg(&epochs_path)
        .arg("--checkpoints")
        .arg(&checkpoints_path)
        .arg(&wal_path)
        .output()
        .expect("run verifier pass");
    assert!(
        pass.status.success(),
        "verifier failed: {}",
        String::from_utf8_lossy(&pass.stderr)
    );

    let epochs = load_epoch_log(&epochs_path).expect("load epochs");
    let mut corrupt_signature = load_checkpoint_records(&checkpoints_path)
        .expect("load good checkpoint")
        .remove(0)
        .checkpoint;
    let mut signature = base64::engine::general_purpose::STANDARD
        .decode(&corrupt_signature.signature)
        .expect("decode checkpoint signature");
    signature[0] ^= 1;
    corrupt_signature.signature = base64::engine::general_purpose::STANDARD.encode(signature);
    assert!(
        verify_checkpoint_record_signature(&corrupt_signature, &epochs).is_err(),
        "the checkpoint verifier primitive must reject corruption"
    );
    fs::remove_file(&checkpoints_path).expect("remove good checkpoint");
    append_checkpoint_record(&checkpoints_path, &corrupt_signature, "file_replica")
        .expect("append corrupt-signature checkpoint");
    let signature_fail = Command::new(&verifier)
        .arg("--epochs")
        .arg(&epochs_path)
        .arg("--checkpoints")
        .arg(&checkpoints_path)
        .arg(&wal_path)
        .output()
        .expect("run verifier signature failure");
    assert!(!signature_fail.status.success());
    assert!(
        String::from_utf8_lossy(&signature_fail.stderr).contains("checkpoint_signature_invalid")
    );

    let signer = AuditSigner::ephemeral_for_tests(&wal_path).expect("same test signer");
    let wrong_checkpoint = sign_checkpoint(
        &signer,
        1,
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        chrono::Utc::now(),
    )
    .expect("wrong checkpoint");
    fs::remove_file(&checkpoints_path).expect("remove corrupt-signature checkpoint");
    append_checkpoint_record(&checkpoints_path, &wrong_checkpoint, "file_replica")
        .expect("append wrong checkpoint");

    let fail = Command::new(verifier)
        .arg("--epochs")
        .arg(&epochs_path)
        .arg("--checkpoints")
        .arg(&checkpoints_path)
        .arg(&wal_path)
        .output()
        .expect("run verifier fail");
    assert!(!fail.status.success());
    assert!(String::from_utf8_lossy(&fail.stderr).contains("checkpoint_hash_mismatch"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn webhook_anchor_posts_signed_checkpoint_and_validates_receipt() {
    let dir = unique_temp_dir("axis-checkpoint-webhook");
    fs::create_dir_all(&dir).expect("create temp dir");
    let wal_path = dir.join("audit.wal");
    let signer = AuditSigner::ephemeral_for_tests(&wal_path).expect("signer");
    let checkpoint = sign_checkpoint(
        &signer,
        9,
        "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        Utc::now(),
    )
    .expect("checkpoint");
    let expected_id = checkpoint_id(&checkpoint);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind webhook");
    let address = listener.local_addr().expect("webhook address");
    let expected_id_for_server = expected_id.clone();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept webhook");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("read timeout");

        let request = read_http_request(&mut stream);
        let request_headers = request.to_ascii_lowercase();
        assert!(request.starts_with("POST /anchor HTTP/1.1"));
        assert!(request_headers.contains("authorization: bearer test-token"));
        assert!(request_headers.contains("idempotency-key: "));
        assert!(request.contains(&expected_id_for_server));

        let body = serde_json::to_string(&json!({
            "schema": "axis.audit.anchor_receipt.v1",
            "sink": "webhook",
            "checkpoint_id": expected_id_for_server,
            "anchored_at": Utc::now().to_rfc3339(),
            "status": "accepted"
        }))
        .expect("receipt body");
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream
            .write_all(response.as_bytes())
            .expect("write response");
    });

    let anchor = WebhookAnchor::new(
        format!("http://{address}/anchor"),
        Some("test-token".to_string()),
        Duration::from_secs(2),
    )
    .expect("webhook anchor");
    let receipt = anchor.anchor(&checkpoint).expect("anchor checkpoint");
    assert_eq!(receipt.sink, "webhook");
    assert_eq!(receipt.checkpoint_id, expected_id);
    server.join().expect("webhook server");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn checkpoint_webhook_is_not_on_the_synchronous_audit_write_path() {
    let dir = unique_temp_dir("axis-checkpoint-async");
    fs::create_dir_all(&dir).expect("create temp dir");
    let server = WebhookTestServer::start(vec![WebhookBehavior::SuccessAfter(
        Duration::from_millis(750),
    )]);
    let logger = Arc::new(AuditLogger::new(&dir.join("audit.wal")).expect("audit logger"));
    logger
        .enable_checkpoints(checkpoint_config(server.url(), 1))
        .expect("enable checkpoints");

    let started = Instant::now();
    logger
        .log(request_received_event(&request_context(10)))
        .expect("audit append");
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_millis(250),
        "audit append stalled for {elapsed:?} on a 750ms webhook"
    );
    server.wait_for_requests(1, Duration::from_secs(3));
    drop(logger);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn failed_checkpoint_anchor_writes_a_signed_warning_event() {
    let dir = unique_temp_dir("axis-checkpoint-warning");
    fs::create_dir_all(&dir).expect("create temp dir");
    let wal_path = dir.join("audit.wal");
    let server = WebhookTestServer::start(vec![
        WebhookBehavior::Failure,
        WebhookBehavior::SuccessAfter(Duration::ZERO),
    ]);
    let logger = Arc::new(AuditLogger::new(&wal_path).expect("audit logger"));
    logger
        .enable_checkpoints(checkpoint_config(server.url(), 1))
        .expect("enable checkpoints");
    logger
        .log(request_received_event(&request_context(20)))
        .expect("audit append");

    let warning = wait_for_warning_events(&wal_path, 1, Duration::from_secs(3));
    assert_eq!(
        warning[0]["event_type"],
        json!("AXIS_CHECKPOINT_ANCHOR_FAILED")
    );
    assert_eq!(warning[0]["payload"]["attempt_count"], json!(1));
    let report =
        varux_db_guard::audit::verifier::verify_audit_log(&wal_path).expect("verify warning WAL");
    assert!(report.ok, "warning event must remain signed and verifiable");
    drop(logger);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn checkpoint_failure_counter_resets_only_after_confirmed_success() {
    let dir = unique_temp_dir("axis-checkpoint-counter");
    fs::create_dir_all(&dir).expect("create temp dir");
    let wal_path = dir.join("audit.wal");
    let server = WebhookTestServer::start(vec![WebhookBehavior::Failure]);
    let logger = Arc::new(AuditLogger::new(&wal_path).expect("audit logger"));
    logger
        .enable_checkpoints(checkpoint_config(server.url(), 3))
        .expect("enable checkpoints");
    logger
        .log(request_received_event(&request_context(30)))
        .expect("audit append");

    let warnings = wait_for_warning_events(&wal_path, 2, Duration::from_secs(5));
    let attempts: Vec<u64> = warnings
        .iter()
        .take(2)
        .map(|event| event["payload"]["attempt_count"].as_u64().unwrap())
        .collect();
    assert_eq!(attempts, vec![1, 2]);
    drop(logger);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn checkpoint_failure_warning_is_not_checkpoint_eligible() {
    let dir = unique_temp_dir("axis-checkpoint-recursion");
    fs::create_dir_all(&dir).expect("create temp dir");
    let server = WebhookTestServer::start(vec![
        WebhookBehavior::Failure,
        WebhookBehavior::SuccessAfter(Duration::ZERO),
        WebhookBehavior::SuccessAfter(Duration::ZERO),
    ]);
    let logger = Arc::new(AuditLogger::new(&dir.join("audit.wal")).expect("audit logger"));
    logger
        .enable_checkpoints(checkpoint_config(server.url(), 1))
        .expect("enable checkpoints");
    logger
        .log(request_received_event(&request_context(40)))
        .expect("audit append");

    server.wait_for_requests(2, Duration::from_secs(4));
    std::thread::sleep(Duration::from_millis(500));
    let requests = server.requests();
    assert_eq!(
        requests.len(),
        2,
        "the warning event recursively enqueued another checkpoint: {requests:?}"
    );
    assert!(requests
        .iter()
        .all(|checkpoint| checkpoint["sequence_number"] == json!(0)));
    drop(logger);
    let _ = fs::remove_dir_all(&dir);
}

fn wait_for_checkpoint_count(path: &Path, expected: usize) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if path.exists()
            && load_checkpoint_records(path)
                .map(|records| records.len() >= expected)
                .unwrap_or(false)
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("checkpoint count {expected} was not reached");
}

// Test-local webhook receiver on its own std listener; never touches the guarded upstream DB socket.
#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let mut request = String::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        let bytes = reader.read_line(&mut line).expect("read header");
        assert!(bytes > 0, "webhook request ended before headers");
        if let Some(value) = line
            .to_ascii_lowercase()
            .strip_prefix("content-length:")
            .map(str::trim)
        {
            content_length = value.parse::<usize>().expect("content length");
        }
        if line == "\r\n" {
            request.push_str(&line);
            break;
        }
        request.push_str(&line);
    }
    let mut body = vec![0; content_length];
    reader.read_exact(&mut body).expect("read body");
    request.push_str(&String::from_utf8_lossy(&body));
    request
}

fn checkpoint_config(webhook_url: String, threshold: u64) -> CheckpointConfig {
    CheckpointConfig {
        interval_events: 1,
        interval_minutes: 15,
        failure_alert_threshold: threshold,
        max_backoff_seconds: 1,
        file_replica_path: None,
        webhook_url: Some(webhook_url),
        webhook_bearer_token: None,
    }
}

fn wait_for_warning_events(
    path: &Path,
    expected: usize,
    timeout: Duration,
) -> Vec<serde_json::Value> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let warnings: Vec<serde_json::Value> = fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .filter(|event: &serde_json::Value| {
                event["event_type"] == json!("AXIS_CHECKPOINT_ANCHOR_FAILED")
            })
            .collect();
        if warnings.len() >= expected {
            return warnings;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("{expected} checkpoint warning events were not written before timeout");
}

#[derive(Clone, Copy)]
enum WebhookBehavior {
    Failure,
    SuccessAfter(Duration),
}

struct WebhookTestServer {
    address: std::net::SocketAddr,
    requests: Arc<Mutex<Vec<serde_json::Value>>>,
    shutdown: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl WebhookTestServer {
    fn start(behaviors: Vec<WebhookBehavior>) -> Self {
        assert!(!behaviors.is_empty());
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind webhook test server");
        listener.set_nonblocking(true).expect("nonblocking webhook");
        let address = listener.local_addr().expect("webhook address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let requests_for_worker = Arc::clone(&requests);
        let shutdown_for_worker = Arc::clone(&shutdown);
        let worker = std::thread::spawn(move || {
            let mut attempt = 0usize;
            while !shutdown_for_worker.load(Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(error) => panic!("webhook accept failed: {error}"),
                };
                stream
                    .set_nonblocking(false)
                    .expect("webhook accepted stream blocking mode");
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .expect("webhook read timeout");
                let request = read_http_request(&mut stream);
                let body = request.split_once("\r\n\r\n").unwrap().1;
                let checkpoint: serde_json::Value =
                    serde_json::from_str(body).expect("checkpoint JSON body");
                requests_for_worker.lock().unwrap().push(checkpoint.clone());
                let behavior = behaviors[attempt.min(behaviors.len() - 1)];
                attempt += 1;
                match behavior {
                    WebhookBehavior::Failure => stream
                        .write_all(
                            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .expect("failure response"),
                    WebhookBehavior::SuccessAfter(delay) => {
                        std::thread::sleep(delay);
                        let checkpoint_id = format!(
                            "{}:{}",
                            checkpoint["sequence_number"].as_u64().unwrap(),
                            checkpoint["event_hash"].as_str().unwrap()
                        );
                        let body = serde_json::to_string(&json!({
                            "schema": "axis.audit.anchor_receipt.v1",
                            "sink": "webhook",
                            "checkpoint_id": checkpoint_id,
                            "anchored_at": Utc::now().to_rfc3339(),
                            "status": "accepted"
                        }))
                        .unwrap();
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(), body
                        );
                        stream
                            .write_all(response.as_bytes())
                            .expect("success response");
                    }
                }
            }
        });
        Self {
            address,
            requests,
            shutdown,
            worker: Some(worker),
        }
    }

    fn url(&self) -> String {
        format!("http://{}/anchor", self.address)
    }

    fn requests(&self) -> Vec<serde_json::Value> {
        self.requests.lock().unwrap().clone()
    }

    fn wait_for_requests(&self, expected: usize, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.requests.lock().unwrap().len() >= expected {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("{expected} webhook requests were not observed before timeout");
    }
}

impl Drop for WebhookTestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            if let Err(payload) = worker.join() {
                if !std::thread::panicking() {
                    std::panic::resume_unwind(payload);
                }
            }
        }
    }
}

fn request_context(seed: u64) -> RequestContext {
    let sql = format!("SELECT {seed}");
    let fingerprint = format!("fp-{seed}");
    RequestContext {
        request_id: Uuid::new_v4(),
        actor: "checkpoint-test".to_string(),
        actor_type: Some(ActorType::Service),
        app: "axis-tests".to_string(),
        tenant: "tenant".to_string(),
        role: "reader".to_string(),
        host: "localhost".to_string(),
        env: "test".to_string(),
        session_id: None,
        prepared_statement: None,
        sql: sql.clone(),
        sql_normalized: sql,
        sql_fingerprint: fingerprint,
        query_type: QueryType::Read,
        operation: Operation::Unknown,
        target: SqlTarget::default(),
        scope: ScopeEstimate::Single,
        risk_signals: Vec::new(),
        params: None,
        trusted_context: None,
        identity_conflicts: Vec::new(),
    }
}

fn unique_temp_dir(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("{}-{}", prefix, Uuid::new_v4()))
}
