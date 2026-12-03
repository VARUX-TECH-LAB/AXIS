//! Concrete signed WAL run boundaries, flush faults and exact sequence gaps.
use axis_audit::{AuditEvent, AuditLogger};
use protocol_mysql::{
    audit::AuditEvent as MysqlEvent,
    audit_transport::{MysqlAuditRecord, MysqlAuditSink},
    mysql_signed_audit::MysqlSignedAudit,
};
use serde_json::Value;
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

fn template() -> AuditEvent {
    serde_json::from_str(
        include_str!("../../../tests/fixtures/audit-historical-v0/audit.log")
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap()
}
fn dir() -> PathBuf {
    let path = std::env::temp_dir().join(format!("axis-c2-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&path).unwrap();
    path
}
fn transport(path: &std::path::Path) -> (Arc<AuditLogger>, Arc<MysqlSignedAudit>) {
    let logger = Arc::new(AuditLogger::new(&path.join("audit.wal")).unwrap());
    let writer =
        MysqlSignedAudit::new(logger.clone(), template(), None, 64, Duration::from_secs(2));
    (logger, writer)
}
fn events(path: &std::path::Path) -> Vec<Value> {
    fs::read_to_string(path.join("audit.wal"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}
fn verify(path: &std::path::Path) {
    let wal = path.join("audit.wal");
    let report = varux_db_guard::audit::verifier::verify_audit_log_with_epochs(
        &wal,
        axis_audit::signing::epoch_log_path_for_wal(&wal),
    )
    .unwrap();
    assert!(report.ok, "{report:?}");
    println!(
        "RUN_CHAIN {}",
        serde_json::to_string(&events(path)).unwrap()
    );
}

#[tokio::test]
async fn start_failure_produces_no_run_or_clean_close() {
    let path = dir();
    let (logger, writer) = transport(&path);
    logger.set_fail_commits(true);
    assert!(writer.start_run().await.is_err());
    assert!(writer.close_run().await.is_err());
    assert!(events(&path).is_empty());
}

#[tokio::test]
async fn concrete_flush_ack_is_required_and_clean_runs_do_not_look_unclean() {
    let path = dir();
    let (logger, writer) = transport(&path);
    writer.start_run().await.unwrap();
    assert!(writer.start_run().await.is_err());
    // Public generic event submission cannot forge a clean-close marker.
    let mut forged = template();
    forged.event_type = axis_audit::AuditEventType::RunClosedClean;
    assert!(logger.commit_event(forged).is_err());
    writer.close_run().await.unwrap();
    drop(writer);
    drop(logger);
    let (_logger, writer) = transport(&path);
    writer.start_run().await.unwrap();
    writer.close_run().await.unwrap();
    let rows = events(&path);
    assert_eq!(rows.len(), 4);
    assert!(!rows.iter().any(|e| e["event_type"] == "prior_run_unclean"));
    assert_eq!(rows[1]["payload"]["flush_acknowledged"], true);
    verify(&path);
}

#[tokio::test]
async fn missing_clean_close_is_disclosed_with_unknown_coverage() {
    let path = dir();
    let (logger, writer) = transport(&path);
    writer.start_run().await.unwrap();
    let first = writer.run_id().to_owned();
    writer.flush().await.unwrap();
    drop(writer);
    drop(logger);
    let (_logger, writer) = transport(&path);
    writer.start_run().await.unwrap();
    writer.close_run().await.unwrap();
    let rows = events(&path);
    let prior = rows
        .iter()
        .find(|e| e["event_type"] == "prior_run_unclean")
        .unwrap();
    assert_eq!(prior["payload"]["prior_run_id"], first);
    assert_eq!(prior["payload"]["permit_sequence_coverage"], "unknown");
    assert_eq!(prior["payload"]["lost_events"], "unknown");
    verify(&path);
}

#[tokio::test]
async fn closing_flush_failure_never_writes_clean_close() {
    let path = dir();
    let (logger, writer) = transport(&path);
    writer.start_run().await.unwrap();
    logger.set_fail_commits(true);
    assert!(writer.close_run().await.is_err());
    let rows = events(&path);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["event_type"], "run_started");
    verify(&path);
}

#[tokio::test]
async fn dropped_decisions_preserve_exact_session_sequence_ranges() {
    let path = dir();
    let (logger, writer) = transport(&path);
    writer.start_run().await.unwrap();
    logger.set_fail_commits(true);
    for (session, seq) in [("a", 1), ("a", 2), ("a", 4), ("b", 9)] {
        writer
            .observe(MysqlAuditRecord::Protocol(MysqlEvent::PermitDecision {
                session_id: session.into(),
                permit_seq: seq,
                permit_class: "Execution".into(),
                command: "COM_QUERY".into(),
                wire_hash: "fixture-wire".into(),
                decision_digest: None,
            }))
            .unwrap();
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while writer.snapshot().lost_events < 4 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    logger.set_fail_commits(false);
    writer.flush().await.unwrap();
    writer.close_run().await.unwrap();
    let rows = events(&path);
    let gap = rows
        .iter()
        .find(|e| e["event_type"] == "mysql_audit_gap")
        .unwrap();
    assert_eq!(gap["payload"]["lost_events"], 4);
    assert_eq!(
        gap["payload"]["permit_sequence_ranges"],
        serde_json::json!([
            {"session_id":"a","start_seq":1,"end_seq":2}, {"session_id":"a","start_seq":4,"end_seq":4}, {"session_id":"b","start_seq":9,"end_seq":9}
        ])
    );
    assert_eq!(gap["payload"]["run_id"], writer.run_id());
    verify(&path);
}
