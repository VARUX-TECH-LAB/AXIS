use protocol_mysql::audit::{ApprovalAuditEvidence, ApprovalAuditOutcome, AuditEvent};
use std::{fs, sync::Arc, time::Duration};
use varux_db_guard::audit::{
    logger::AuditLogger, mysql_transport::new_signed_audit, signing::epoch_log_path_for_wal,
    verifier::verify_audit_log_with_epochs,
};

fn event() -> AuditEvent {
    AuditEvent::ApprovalGranted {
        approval_id: 42,
        hold_ms: 1,
        upstream_bytes_before_forward: 0,
        evidence: Some(ApprovalAuditEvidence {
            approval_outcome: ApprovalAuditOutcome::Approved,
            effect_set_hash: "e".repeat(64),
            unknown_set_hash: "a".repeat(64),
            operator_identity: Some("operator@example.test".into()),
            jti: Some("receipt-probe".into()),
            wire_hash: "b".repeat(64),
        }),
    }
}
fn directory() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("axis-receipt-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&dir).unwrap();
    dir
}
#[tokio::test]
async fn failed_ack_never_produces_receipt() {
    let dir = directory();
    let wal = dir.join("audit.wal");
    let logger = Arc::new(AuditLogger::new(&wal).unwrap());
    let audit = new_signed_audit(logger.clone(), 16, Duration::from_secs(2));
    logger.set_fail_commits(true);
    let receipt = audit.commit_approved(event(), "session-a").await;
    assert!(receipt.is_err());
    assert_eq!(fs::read(&wal).unwrap(), b"");
    // An actual successful append after the injected sync failure must restart
    // with no partial or hidden successful approval record. Gap evidence is
    // deliberately retained by the transport.
    logger.set_fail_commits(false);
    let receipt = audit.commit_approved(event(), "session-a").await.unwrap();
    assert_eq!(receipt.session_id(), "session-a");
    let report = verify_audit_log_with_epochs(&wal, epoch_log_path_for_wal(&wal)).unwrap();
    assert!(report.ok, "{report:?}");
    println!(
        "sync_failure_no_receipt; rollback_verified_events={}",
        report.verified_events
    );
}
#[tokio::test]
async fn genuine_wal_ack_produces_bound_receipt() {
    let dir = directory();
    let wal = dir.join("audit.wal");
    let logger = Arc::new(AuditLogger::new(&wal).unwrap());
    let audit = new_signed_audit(logger, 16, Duration::from_secs(2));
    let receipt = audit.commit_approved(event(), "session-a").await.unwrap();
    assert_eq!(receipt.wire_hash(), "b".repeat(64));
    assert_ne!(receipt.wire_hash(), "c".repeat(64));
    assert_eq!(receipt.session_id(), "session-a");
    let report = verify_audit_log_with_epochs(&wal, epoch_log_path_for_wal(&wal)).unwrap();
    assert!(report.ok, "{report:?}");
    assert_eq!(report.verified_events, 1);
    assert_eq!(
        Some(receipt.event_hash()),
        report.last_event_hash.as_deref()
    );
    println!(
        "GENUINE_ACK verified_events={} last_event_hash={}",
        report.verified_events,
        receipt.event_hash()
    );
    if let Some(out) = std::env::var_os("AXIS_C0_EVIDENCE") {
        fs::copy(&wal, std::path::Path::new(&out).join("receipt-genuine.wal")).unwrap();
        fs::copy(
            epoch_log_path_for_wal(&wal),
            std::path::Path::new(&out).join("receipt-genuine.epochs.log"),
        )
        .unwrap();
    }
}
#[tokio::test]
async fn malformed_or_unbound_approval_never_produces_receipt() {
    let dir = directory();
    let wal = dir.join("audit.wal");
    let audit = new_signed_audit(
        Arc::new(AuditLogger::new(&wal).unwrap()),
        16,
        Duration::from_secs(2),
    );
    for invalid in [
        AuditEvent::EngineSafetyDisabled {
            reason: "not approval".into(),
        },
        AuditEvent::ApprovalGranted {
            approval_id: 42,
            hold_ms: 0,
            upstream_bytes_before_forward: 0,
            evidence: None,
        },
    ] {
        assert!(audit.commit_approved(invalid, "session-a").await.is_err());
    }
    assert!(audit.commit_approved(event(), "").await.is_err());
    audit.flush().await.unwrap();
    for line in fs::read_to_string(&wal).unwrap().lines() {
        let event: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(event["event_type"], "mysql_audit_gap");
    }
}

#[tokio::test]
async fn mysql_transport_preserves_optional_checkpoint_notifications() {
    use varux_db_guard::audit::checkpoint::{load_checkpoint_records, CheckpointConfig};
    let dir = directory();
    let wal = dir.join("audit.wal");
    let checkpoints = dir.join("checkpoints.log");
    let logger = Arc::new(AuditLogger::new(&wal).unwrap());
    logger
        .enable_checkpoints(CheckpointConfig {
            interval_events: 1,
            interval_minutes: 15,
            failure_alert_threshold: 3,
            max_backoff_seconds: 1,
            file_replica_path: Some(checkpoints.clone()),
            webhook_url: None,
            webhook_bearer_token: None,
        })
        .unwrap();
    let audit = new_signed_audit(logger, 16, Duration::from_secs(2));
    audit
        .commit(AuditEvent::EngineSafetyDisabled {
            reason: "checkpoint fixture".into(),
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if load_checkpoint_records(&checkpoints).is_ok_and(|records| records.len() == 1) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let records = load_checkpoint_records(&checkpoints).unwrap();
    let report = verify_audit_log_with_epochs(&wal, epoch_log_path_for_wal(&wal)).unwrap();
    assert!(report.ok);
    assert_eq!(
        records[0].checkpoint.event_hash,
        report.last_event_hash.unwrap()
    );
    assert_eq!(records[0].checkpoint.sequence_number, 0);
}
