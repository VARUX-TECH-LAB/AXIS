#![forbid(unsafe_code)]
//! Wire-frame conservation, concrete WAL faults and a separately killed run.
use axis_audit::{AuditEvent, AuditLogger};
#[cfg(feature = "test-support")]
use protocol_mysql::audit::{
    ApprovalAuditEvidence, ApprovalAuditOutcome, AuditEvent as MysqlEvent,
};
use protocol_mysql::{
    engine_metadata::EngineMetadataResolver,
    framing::encode_packet,
    mysql_signed_audit::MysqlSignedAudit,
    tap::{relay_session_linked, TapConfig, TapSessionLinks},
    ApprovalGate,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};

fn directory(label: &str) -> PathBuf {
    let parent = std::env::var_os("AXIS_C3_EVIDENCE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let path = parent.join(format!("{label}-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&path).unwrap();
    path
}
fn writer(path: &Path, timeout: Duration) -> (Arc<AuditLogger>, Arc<MysqlSignedAudit>) {
    let logger = Arc::new(AuditLogger::new(&path.join("audit.wal")).unwrap());
    let template: AuditEvent = serde_json::from_str(
        include_str!("../../../tests/fixtures/audit-historical-v0/audit.log")
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    let audit = MysqlSignedAudit::new(logger.clone(), template, None, 128, timeout);
    (logger, audit)
}
fn rows(path: &Path) -> Vec<Value> {
    fs::read_to_string(path.join("audit.wal"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}
fn verify(path: &Path) {
    let report = varux_db_guard::audit::verifier::verify_audit_log_with_epochs(
        path.join("audit.wal"),
        path.join("epochs.log"),
    )
    .unwrap();
    assert!(report.ok, "{report:?}");
    println!(
        "SIGNED_EVIDENCE path={} events={}",
        path.display(),
        report.verified_events
    );
}
async fn frame(stream: &mut TcpStream) -> Vec<u8> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await.unwrap();
    let length = header[0] as usize | ((header[1] as usize) << 8) | ((header[2] as usize) << 16);
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await.unwrap();
    [header.as_slice(), &bytes].concat()
}

#[tokio::test]
async fn real_frames_equal_all_four_permit_classes_and_consumed_sequences() {
    let path = directory("wire");
    let (_logger, audit) = writer(&path, Duration::from_secs(2));
    audit.start_run().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        socket.write_all(&encode_packet(&[0x0a], 0)).await.unwrap();
        received.push(frame(&mut socket).await);
        socket
            .write_all(&encode_packet(&[0, 0, 0, 2, 0, 0, 0], 2))
            .await
            .unwrap();
        received.push(frame(&mut socket).await);
        let mut prepare_ok = vec![0];
        prepare_ok.extend_from_slice(&42u32.to_le_bytes());
        prepare_ok.extend_from_slice(&[0, 0, 1, 0, 0, 0, 0]);
        socket
            .write_all(&encode_packet(&prepare_ok, 1))
            .await
            .unwrap();
        for _ in 0..3 {
            received.push(frame(&mut socket).await);
        }
        done_tx.send(()).unwrap();
        received
    });
    let tap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap.local_addr().unwrap();
    let counter = Arc::new(AtomicU64::new(0));
    let counter_for_relay = counter.clone();
    let audit_for_relay = audit.clone();
    let relay = tokio::spawn(async move {
        let (client, _) = tap.accept().await.unwrap();
        let upstream = TcpStream::connect(server_addr).await.unwrap();
        let mut config = TapConfig {
            audit_sink: Some(audit_for_relay.clone()),
            approval_writer: Some(audit_for_relay.clone()),
            ..Default::default()
        };
        config.engine_safety.enabled = false;
        let links = TapSessionLinks {
            resolver: EngineMetadataResolver::new(
                "127.0.0.1".into(),
                server_addr.port(),
                &config.engine_safety,
            ),
            gate: Arc::new(ApprovalGate::new(8)),
            upstream_forward_bytes: counter_for_relay,
            audit_tx: None,
            audit_sink: Some(audit_for_relay.clone()),
            approval_writer: Some(audit_for_relay),
            config: config.engine_safety.clone(),
        };
        let (tx, _rx) = mpsc::channel(128);
        relay_session_linked(client, upstream, config, tx, Some(links))
            .await
            .unwrap();
    });
    let mut client = TcpStream::connect(tap_addr).await.unwrap();
    frame(&mut client).await;
    let mut auth = vec![0; 32];
    auth[..4].copy_from_slice(&0x8200u32.to_le_bytes());
    auth[8] = 45;
    auth.extend_from_slice(b"u\0\0");
    client.write_all(&encode_packet(&auth, 1)).await.unwrap();
    frame(&mut client).await;
    client
        .write_all(&encode_packet(b"\x16SELECT 1", 0))
        .await
        .unwrap();
    frame(&mut client).await;
    client
        .write_all(&encode_packet(&[0x18, 42, 0, 0, 0, 0, 0, b'x'], 0))
        .await
        .unwrap();
    client
        .write_all(&encode_packet(&[0x19, 42, 0, 0, 0], 0))
        .await
        .unwrap();
    client.write_all(&encode_packet(&[1], 0)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), done_rx)
        .await
        .unwrap()
        .unwrap();
    drop(client);
    let received = server.await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), relay)
        .await
        .unwrap()
        .unwrap();
    audit.flush().await.unwrap();
    audit.close_run().await.unwrap();
    let events = rows(&path);
    let mut decisions: Vec<_> = events
        .iter()
        .filter(|event| {
            event["payload"]["permit_seq"].is_u64()
                && (event["payload"]["event_type"] == "PermitDecision"
                    || event["payload"]["event_type"] == "ControlCommandDecision")
        })
        .collect();
    decisions.sort_by_key(|event| event["payload"]["permit_seq"].as_u64().unwrap());
    assert_eq!(received.len(), 5);
    assert_eq!(decisions.len(), received.len());
    let mut classes = std::collections::BTreeMap::new();
    for (i, (decision, bytes)) in decisions.iter().zip(&received).enumerate() {
        assert_eq!(decision["payload"]["permit_seq"], (i + 1) as u64);
        assert_eq!(
            decision["payload"]["wire_hash"],
            format!("{:x}", Sha256::digest(bytes))
        );
        *classes
            .entry(decision["payload"]["permit_class"].as_str().unwrap())
            .or_insert(0) += 1;
    }
    assert_eq!(
        classes,
        [
            ("Handshake", 1),
            ("Lifecycle", 2),
            ("LongData", 1),
            ("PrepareOnly", 1)
        ]
        .into()
    );
    assert_eq!(
        counter.load(Ordering::Relaxed),
        received.iter().map(|bytes| bytes.len() as u64).sum::<u64>()
    );
    assert!(!events
        .iter()
        .any(|event| event["event_type"] == "mysql_audit_gap"));
    fs::write(path.join("wire-frames.json"),serde_json::to_vec_pretty(&json!({"frame_count":received.len(),"permit_classes":classes,"exceptions":0,"consumed_sequences":[1,2,3,4,5],"decision_sequences":[1,2,3,4,5],"frame_sha256":received.iter().map(|b|format!("{:x}",Sha256::digest(b))).collect::<Vec<_>>()})).unwrap()).unwrap();
    println!("COUNT_EQUALITY frames=5 prepare_only=1 handshake=1 lifecycle=2 long_data=1 exceptions=0 consumed_seq=5 decision_seq=5 gap=0");
    verify(&path);
}

/// Faz 6.3B: a write PREPARE reaches upstream only as a PrepareOnly frame; the
/// fresh EXECUTE decision denies the write and its frame never reaches upstream.
#[tokio::test]
async fn write_prepare_only_frame_forwarded_execute_denied_with_zero_bytes() {
    let path = directory("prepare-only");
    let (_logger, audit) = writer(&path, Duration::from_secs(2));
    audit.start_run().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        socket.write_all(&encode_packet(&[0x0a], 0)).await.unwrap();
        received.push(frame(&mut socket).await);
        socket
            .write_all(&encode_packet(&[0, 0, 0, 2, 0, 0, 0], 2))
            .await
            .unwrap();
        received.push(frame(&mut socket).await);
        let mut prepare_ok = vec![0];
        prepare_ok.extend_from_slice(&7u32.to_le_bytes());
        prepare_ok.extend_from_slice(&[0, 0, 1, 0, 0, 0, 0]);
        socket
            .write_all(&encode_packet(&prepare_ok, 1))
            .await
            .unwrap();
        // Everything after PREPARE_OK until the client disconnects.
        let mut rest = Vec::new();
        socket.read_to_end(&mut rest).await.unwrap();
        received.push(rest);
        received
    });
    let tap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap.local_addr().unwrap();
    let counter = Arc::new(AtomicU64::new(0));
    let counter_for_relay = counter.clone();
    let audit_for_relay = audit.clone();
    let relay = tokio::spawn(async move {
        let (client, _) = tap.accept().await.unwrap();
        let upstream = TcpStream::connect(server_addr).await.unwrap();
        let mut config = TapConfig {
            audit_sink: Some(audit_for_relay.clone()),
            approval_writer: Some(audit_for_relay.clone()),
            ..Default::default()
        };
        config.engine_safety.enabled = false;
        let links = TapSessionLinks {
            resolver: EngineMetadataResolver::new(
                "127.0.0.1".into(),
                server_addr.port(),
                &config.engine_safety,
            ),
            gate: Arc::new(ApprovalGate::new(8)),
            upstream_forward_bytes: counter_for_relay,
            audit_tx: None,
            audit_sink: Some(audit_for_relay.clone()),
            approval_writer: Some(audit_for_relay),
            config: config.engine_safety.clone(),
        };
        let (tx, _rx) = mpsc::channel(128);
        relay_session_linked(client, upstream, config, tx, Some(links))
            .await
            .unwrap();
    });
    let mut client = TcpStream::connect(tap_addr).await.unwrap();
    frame(&mut client).await;
    let mut auth = vec![0; 32];
    auth[..4].copy_from_slice(&0x8200u32.to_le_bytes());
    auth[8] = 45;
    auth.extend_from_slice(b"u\0\0");
    client.write_all(&encode_packet(&auth, 1)).await.unwrap();
    frame(&mut client).await;
    let prepare = encode_packet(b"\x16INSERT INTO t VALUES (?)", 0);
    client.write_all(&prepare).await.unwrap();
    let prepare_ok = frame(&mut client).await;
    assert_eq!(prepare_ok[4], 0, "PREPARE_OK must reach the client");
    // EXECUTE stmt 7, one NULL parameter.
    let execute = [0x17, 7, 0, 0, 0, 0, 1, 0, 0, 0, 0x01, 1, 0x06, 0];
    client.write_all(&encode_packet(&execute, 0)).await.unwrap();
    let err = frame(&mut client).await;
    assert_eq!(err[4], 0xff, "EXECUTE must be denied by AXIS");
    let message = String::from_utf8_lossy(&err[4..]).to_string();
    assert!(message.contains("write_blocked_at_execute"), "{message}");
    drop(client);
    let received = tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), relay)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received[1], prepare, "PREPARE frame forwarded byte-exact");
    assert!(received[2].is_empty(), "no upstream byte after PREPARE");
    assert_eq!(
        counter.load(Ordering::Relaxed),
        received.iter().map(|bytes| bytes.len() as u64).sum::<u64>()
    );
    audit.flush().await.unwrap();
    audit.close_run().await.unwrap();
    let events = rows(&path);
    let classes: Vec<_> = events
        .iter()
        .filter(|event| event["payload"]["event_type"] == "PermitDecision")
        .map(|event| {
            event["payload"]["permit_class"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    // No Execution permit was minted for the denied EXECUTE.
    assert_eq!(classes, ["Handshake", "PrepareOnly"]);
    println!("PREPARE_ONLY_WIRE prepare_forwarded=1 execute_upstream_bytes=0 classes={classes:?}");
    verify(&path);
}

#[tokio::test]
async fn killed_run_child() {
    let Some(path) = std::env::var_os("AXIS_KILLED_RUN_CHILD") else {
        return;
    };
    let (_logger, audit) = writer(Path::new(&path), Duration::from_secs(2));
    audit.start_run().await.unwrap();
    println!("RUN_CHILD_READY {}", audit.run_id());
    std::future::pending::<()>().await;
}
#[tokio::test]
async fn sigkill_subprocess_is_prior_run_unclean() {
    use std::os::unix::process::ExitStatusExt;
    let path = directory("sigkill");
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "killed_run_child", "--nocapture"])
        .env("AXIS_KILLED_RUN_CHILD", &path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = child.id().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
    let run = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(line) = output.next_line().await.unwrap() {
                if let Some(id) = line.strip_prefix("RUN_CHILD_READY ") {
                    break id.to_owned();
                }
            } else {
                panic!("child exited before run ack")
            }
        }
    })
    .await
    .unwrap();
    assert!(tokio::process::Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .await
        .unwrap()
        .success());
    assert_eq!(child.wait().await.unwrap().signal(), Some(9));
    let (_logger, audit) = writer(&path, Duration::from_secs(2));
    audit.start_run().await.unwrap();
    audit.close_run().await.unwrap();
    let events = rows(&path);
    assert!(events
        .iter()
        .any(|event| event["event_type"] == "prior_run_unclean"
            && event["payload"]["prior_run_id"] == run));
    assert_eq!(
        events
            .iter()
            .filter(|event| event["event_type"] == "run_closed_clean")
            .count(),
        1
    );
    println!("SIGKILL signal=9 prior_run={run} coverage=unknown lost_events=unknown");
    verify(&path);
}

#[cfg(feature = "test-support")]
fn approval() -> MysqlEvent {
    MysqlEvent::ApprovalGranted {
        approval_id: 42,
        hold_ms: 0,
        upstream_bytes_before_forward: 0,
        evidence: Some(ApprovalAuditEvidence {
            approval_outcome: ApprovalAuditOutcome::Approved,
            effect_set_hash: "e".repeat(64),
            unknown_set_hash: "a".repeat(64),
            operator_identity: Some("test.operator".into()),
            jti: Some("test-jti".into()),
            wire_hash: "b".repeat(64),
        }),
    }
}
#[cfg(feature = "test-support")]
#[tokio::test]
async fn approval_commit_failure_and_late_timeout_never_forward_and_disclose_unused_approval() {
    let path = directory("approval-timeout");
    let (logger, audit) = writer(&path, Duration::from_millis(20));
    audit.start_run().await.unwrap();
    logger.set_fail_commits(true);
    assert!(audit
        .commit_approved(approval(), "session-a")
        .await
        .is_err());
    logger.set_fail_commits(false);
    audit.flush().await.unwrap();
    audit.set_approval_delay_for_test(120);
    assert_eq!(
        audit
            .commit_approved(approval(), "session-a")
            .await
            .unwrap_err(),
        "mysql_audit_confirmation_timeout"
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if rows(&path)
                .iter()
                .any(|event| event["event_type"] == "approval_execution_failed")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    audit.set_approval_delay_for_test(0);
    audit.flush().await.unwrap();
    audit.close_run().await.unwrap();
    let events = rows(&path);
    assert!(events
        .iter()
        .any(|event| event["payload"]["event_type"] == "ApprovalGranted"));
    assert!(events
        .iter()
        .any(|event| event["event_type"] == "approval_execution_failed"
            && event["payload"]["reason"]
                .as_str()
                .unwrap_or("")
                .contains("not attempted")));
    assert!(!events
        .iter()
        .any(|event| event["payload"]["permit_seq"].is_u64()));
    println!("APPROVAL_FAULT commit_error=no_receipt timeout=no_receipt late_commit=disclosed permits=0 forwarded_frames=0");
    verify(&path);
}
