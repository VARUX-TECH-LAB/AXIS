use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use super::cancel::{
    CancelKey, CancelRegistry, CANCEL_DUPLICATE_WINDOW, CANCEL_RATE_LIMIT_PER_SOURCE,
    CANCEL_RATE_LIMIT_WINDOW, CANCEL_RESPONSE_FLOOR,
};
use super::extended::messages::{
    build_bind_frame, build_close_portal_frame, build_describe_portal_frame, build_execute_frame,
    build_flush_frame, build_parse_frame, build_sync_frame,
};
use super::forwarder::{
    backend_message, read_backend_frame, BackendFrame, BackendIoFuture, BackendTransport,
    UpstreamChannel,
};
use super::interceptor::{
    build_simple_query_frame, classify_startup, FrontendFrame, StartupKind, StartupPacket,
    CANCEL_REQUEST_CODE,
};
use super::responder::{parse_error_response_fields, PgErrorResponse};
use super::session::{PgwireSession, SessionControl};
use super::state::PgSessionState;
use super::PgwireServices;
use crate::approval::store::ApprovalStore;
use crate::audit::logger::AuditLogger;
use crate::audit::verifier::verify_audit_log;
use crate::config::{OperatingMode, PgwireConfig, PgwireUpstreamTlsMode, TlsConfig};
use crate::gate::pg_policy_bridge::SealedPgDecision;
use crate::pgwire::envelope::build_envelope;
use crate::pgwire::errors::{pg_error, PgwireErrorKind};
use crate::pgwire::extended::abort::{is_reserved_policy_portal, new_fake_policy_portal_name};
use crate::pgwire::upstream::PgwireUpstreamConnector;
use crate::pgwire::upstream_permit::{
    mint_bind, mint_empty_query, mint_execute, mint_query, mint_startup, mint_synthetic_abort,
    mint_terminate, ChannelPhase, PermitError, PermitKind, QueryProof, UpstreamPermit,
};
use crate::policy::evaluator::Decision;
use crate::policy::loader::{Policy, PolicyDefaults};
use crate::policy::manifest::{ActivePolicy, ActivePolicyMetadata};
use axis_policy::gate::{PermitEpochs, PermitSession};

#[test]
fn backend_tcp_dial_is_centralized_in_upstream_connector() {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut violations = Vec::new();
    collect_backend_dial_violations(&src, &mut violations);
    assert!(
        violations.is_empty(),
        "direct backend TCP dials outside pgwire/upstream.rs: {violations:?}"
    );
}

fn collect_backend_dial_violations(dir: &std::path::Path, violations: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read source directory") {
        let entry = entry.expect("read source entry");
        let path = entry.path();
        if path.is_dir() {
            collect_backend_dial_violations(&path, violations);
            continue;
        }
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs")
            || path.file_name().and_then(|name| name.to_str()) == Some("tests.rs")
            || path.ends_with("pgwire/upstream.rs")
        {
            continue;
        }
        let source = fs::read_to_string(&path).expect("read Rust source");
        if source.contains("TcpStream::connect") {
            violations.push(path);
        }
    }
}

#[tokio::test]
async fn missing_catalog_requires_approval_without_backend_forwarding() {
    let mut fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    fixture.services.pg_catalog = None;
    let mut session = fixture.session(PgSessionState::Idle);
    let sql = "SELECT * FROM accounts";
    let frame = simple_query(sql);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut peer) = tokio::io::duplex(8192);
    session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("fail closed");
    assert!(backend.written.is_empty());
    let fields = parse_error_response_fields(&read_available(&mut peer).await);
    assert_eq!(fields.get(&b'C'), Some(&"P0001".to_string()));
    let events = fixture.events();
    let evaluated = event(&events, "AXIS_POLICY_EVALUATED");
    println!("MISSING_CATALOG_POLICY {evaluated}");
    assert_eq!(evaluated["decision"], "REQUIRE_APPROVAL");
    assert_eq!(evaluated["reason_code"], "pg_effects_unknown");
    assert_no_event(&events, "AXIS_BACKEND_DISPATCHED");
}

#[tokio::test]
async fn simple_query_allow_forwards_original_bytes_and_audits_order() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let sql = "SELECT 1";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(4096);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("handle query");

    assert_eq!(control, SessionControl::Continue);
    assert_eq!(backend.written, frame);
    let client_bytes = read_available(&mut client_peer).await;
    assert!(client_bytes.starts_with(&backend_message(b'C', b"SELECT 1\0")));
    assert!(client_bytes.ends_with(&backend_message(b'Z', b"I")));

    assert_event_order(
        &fixture.events(),
        &[
            "AXIS_QUERY_RECEIVED",
            "AXIS_POLICY_EVALUATED",
            "AXIS_DECISION_APPLIED",
            "AXIS_BACKEND_DISPATCH_INTENT",
            "AXIS_BACKEND_DISPATCHED",
            "AXIS_BACKEND_COMPLETED",
            "AXIS_CLIENT_RESPONSE_EMITTED",
        ],
    );
    let report = verify_audit_log(&fixture.wal_path).expect("verify PG wire audit WAL");
    assert!(report.ok, "PG wire audit events must verify: {report:?}");
}

#[tokio::test]
async fn test_simple_query_multistatement_all_statements_classified_separately() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Block,
    ));
    let sql = "SELECT 1; UPDATE orders SET status = 'done' WHERE id = 1";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'C', b"UPDATE 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("handle multistatement");

    assert_eq!(control, SessionControl::Continue);
    assert_eq!(backend.written, frame);
    let client_tags = frontend_tags(&read_available(&mut client_peer).await);
    assert_eq!(client_tags, vec![b'C', b'C', b'Z']);

    let events = fixture.events();
    let policy_events: Vec<&Value> = events
        .iter()
        .filter(|event| event["event_type"] == "AXIS_POLICY_EVALUATED")
        .collect();
    assert_eq!(policy_events.len(), 2);
    assert_eq!(policy_events[0]["sql"]["operation"], "Read");
    assert_eq!(policy_events[1]["sql"]["operation"], "Update");
}

#[tokio::test]
async fn test_simple_query_hidden_delete_after_select_is_denied() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let sql = "SELECT 1; DELETE FROM orders WHERE amount > 50000";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("deny hidden delete");

    assert_eq!(control, SessionControl::Continue);
    assert!(backend.written.is_empty());
    let client_bytes = read_available(&mut client_peer).await;
    let frames = split_frames(&client_bytes);
    assert_eq!(frontend_tags(&client_bytes), vec![b'E', b'Z']);
    let fields = parse_error_response_fields(&frames[0]);
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    assert_eq!(
        fields.get(&b'M'),
        Some(&"query blocked by policy".to_string())
    );

    let events = fixture.events();
    assert!(events.iter().any(|event| {
        event["event_type"] == "AXIS_POLICY_EVALUATED" && event["sql"]["operation"] == "Delete"
    }));
    assert_no_event(&events, "AXIS_BACKEND_DISPATCHED");
}

#[tokio::test]
async fn test_simple_query_hidden_drop_after_harmless_select_is_denied() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Block,
    ));
    let sql = "SELECT 1; DROP TABLE orders";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("deny hidden drop");

    assert_eq!(control, SessionControl::Continue);
    assert!(backend.written.is_empty());
    let client_bytes = read_available(&mut client_peer).await;
    let frames = split_frames(&client_bytes);
    let fields = parse_error_response_fields(&frames[0]);
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    assert!(fixture.events().iter().any(|event| {
        event["event_type"] == "AXIS_POLICY_EVALUATED" && event["sql"]["operation"] == "Ddl"
    }));
}

#[tokio::test]
async fn test_simple_query_first_statement_denied_second_never_reaches_backend() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let sql = "DELETE FROM orders WHERE amount > 50000; SELECT 1";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("deny first statement");

    assert_eq!(control, SessionControl::Continue);
    assert!(backend.written.is_empty());
    let client_bytes = read_available(&mut client_peer).await;
    let frames = split_frames(&client_bytes);
    let fields = parse_error_response_fields(&frames[0]);
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    assert!(!bytes_contain(&backend.written, b"SELECT 1"));
}

#[tokio::test]
async fn test_simple_query_empty_statements_between_semicolons_not_misclassified() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let sql = "; SELECT 1;; ; SELECT 2; ";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("empty statements are harmless");

    assert_eq!(control, SessionControl::Continue);
    assert_eq!(backend.written, frame);
    assert_eq!(
        frontend_tags(&read_available(&mut client_peer).await),
        vec![b'C', b'C', b'Z']
    );
    let policy_events: Vec<Value> = fixture
        .events()
        .into_iter()
        .filter(|event| event["event_type"] == "AXIS_POLICY_EVALUATED")
        .collect();
    assert_eq!(policy_events.len(), 2);
    assert!(policy_events
        .iter()
        .all(|event| event["sql"]["operation"] == "Read"));
}

#[tokio::test]
async fn test_simple_query_comment_between_statements_does_not_hide_second_statement() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let sql = "SELECT 1; /* DELETE FROM orders; */ DELETE FROM orders WHERE id = 1";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("comment does not hide delete");

    assert_eq!(control, SessionControl::Continue);
    assert!(backend.written.is_empty());
    let client_bytes = read_available(&mut client_peer).await;
    let fields = parse_error_response_fields(&split_frames(&client_bytes)[0]);
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    assert!(fixture.events().iter().any(|event| {
        event["event_type"] == "AXIS_POLICY_EVALUATED" && event["sql"]["operation"] == "Delete"
    }));
}

#[tokio::test]
async fn test_simple_query_multistatement_allow_all_executes_all() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    let sql = "SELECT 1; UPDATE orders SET status = 'checked' WHERE id = 1";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'C', b"UPDATE 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("allow all multistatement");

    assert_eq!(control, SessionControl::Continue);
    assert_eq!(backend.written, frame);
    assert_eq!(
        frontend_tags(&read_available(&mut client_peer).await),
        vec![b'C', b'C', b'Z']
    );
}

#[tokio::test]
async fn test_simple_query_multistatement_deny_recovers_connection_after_sync_equivalent() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let denied_sql = "SELECT 1; DELETE FROM orders WHERE amount > 50000";
    let denied_frame = simple_query(denied_sql);
    let control = session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(denied_sql, &denied_frame),
        )
        .await
        .expect("deny multistatement");
    assert_eq!(control, SessionControl::Continue);
    assert!(backend.written.is_empty());
    assert_eq!(
        frontend_tags(&read_available(&mut client_peer).await),
        vec![b'E', b'Z']
    );

    let safe_sql = "SELECT 1";
    let safe_frame = simple_query(safe_sql);
    let control = session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(safe_sql, &safe_frame),
        )
        .await
        .expect("connection recovers");
    assert_eq!(control, SessionControl::Continue);
    assert_eq!(backend.written, safe_frame);
    assert_eq!(
        frontend_tags(&read_available(&mut client_peer).await),
        vec![b'C', b'Z']
    );
}

#[tokio::test]
async fn test_pgwire_multistatement_set_application_name_then_set_role_denies_before_backend_forward(
) {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let sql = "SET application_name = 'axis'; SET ROLE admin";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("set role denied");

    assert_eq!(control, SessionControl::Continue);
    assert!(backend.written.is_empty());
    assert_eq!(
        frontend_tags(&read_available(&mut client_peer).await),
        vec![b'E', b'Z']
    );
    assert_no_event(&fixture.events(), "AXIS_BACKEND_DISPATCHED");
}

#[tokio::test]
async fn test_pgwire_multistatement_set_role_then_set_application_name_denies_both_before_backend_forward(
) {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let sql = "SET ROLE admin; SET application_name = 'axis'";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("set role denied first");

    assert_eq!(control, SessionControl::Continue);
    assert!(backend.written.is_empty());
    assert_eq!(
        frontend_tags(&read_available(&mut client_peer).await),
        vec![b'E', b'Z']
    );
    assert_no_event(&fixture.events(), "AXIS_BACKEND_DISPATCHED");
}

#[tokio::test]
async fn simple_transaction_control_is_forwarded_and_tracks_ready_status() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let sql = "BEGIN";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"BEGIN\0"),
        backend_frame(b'Z', b"T"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(4096);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("handle transaction control");

    assert_eq!(control, SessionControl::Continue);
    assert_eq!(backend.written, frame);
    assert_eq!(session.transaction_state(), PgSessionState::InTransaction);
    let client_tags = frontend_tags(&read_available(&mut client_peer).await);
    assert_eq!(client_tags, vec![b'C', b'Z']);
}

#[tokio::test]
async fn simple_commit_in_failed_transaction_is_forwarded_to_backend() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let sql = "COMMIT";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::FailedTransaction);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"ROLLBACK\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(4096);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("handle commit");

    assert_eq!(control, SessionControl::Continue);
    assert_eq!(backend.written, frame);
    assert_eq!(session.transaction_state(), PgSessionState::Idle);
    let client_tags = frontend_tags(&read_available(&mut client_peer).await);
    assert_eq!(client_tags, vec![b'C', b'Z']);
}

#[tokio::test]
async fn simple_commit_with_semicolon_is_forwarded_to_backend() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let sql = "COMMIT;";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::FailedTransaction);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"ROLLBACK\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(4096);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("handle commit with semicolon");

    assert_eq!(control, SessionControl::Continue);
    assert_eq!(backend.written, frame);
    assert_eq!(session.transaction_state(), PgSessionState::Idle);
    let client_tags = frontend_tags(&read_available(&mut client_peer).await);
    assert_eq!(client_tags, vec![b'C', b'Z']);
}

#[tokio::test]
async fn pgwire_savepoint_stack_tracks_simple_successful_commands() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::InTransaction);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"SAVEPOINT\0"),
        backend_frame(b'Z', b"T"),
        backend_frame(b'C', b"SAVEPOINT\0"),
        backend_frame(b'Z', b"T"),
        backend_frame(b'C', b"ROLLBACK\0"),
        backend_frame(b'Z', b"T"),
        backend_frame(b'C', b"COMMIT\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    for sql in ["SAVEPOINT a", "SAVEPOINT b", "ROLLBACK TO SAVEPOINT a"] {
        let frame = simple_query(sql);
        session
            .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
            .await
            .expect("savepoint command");
        let _ = read_available(&mut client_peer).await;
    }
    assert_eq!(session.savepoint_names(), vec!["a"]);
    assert_eq!(session.transaction_state(), PgSessionState::InTransaction);

    let commit = "COMMIT";
    let frame = simple_query(commit);
    session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(commit, &frame),
        )
        .await
        .expect("commit");
    let _ = read_available(&mut client_peer).await;
    assert_eq!(session.transaction_state(), PgSessionState::Idle);
    assert_eq!(session.savepoint_count(), 0);
}

#[tokio::test]
async fn test_rollback_to_savepoint_not_blocked_in_failed_transaction() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::InTransaction);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"SAVEPOINT\0"),
        backend_frame(b'Z', b"T"),
        backend_frame(b'1', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"E"),
        backend_frame(b'C', b"ROLLBACK\0"),
        backend_frame(b'Z', b"T"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let savepoint = "SAVEPOINT axis_sp";
    session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(savepoint, &simple_query(savepoint)),
        )
        .await
        .expect("savepoint");
    let _ = read_available(&mut client_peer).await;
    assert_eq!(session.savepoint_names(), vec!["axis_sp"]);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "danger_sp",
                "DELETE FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse danger");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "danger_sp_portal",
                "danger_sp",
                &[0],
                &[Some(b"72001")],
                &[0],
            )),
        )
        .await
        .expect("deny bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync deny");
    let _ = read_available(&mut client_peer).await;
    assert_eq!(
        session.transaction_state(),
        PgSessionState::FailedTransaction
    );
    assert_eq!(session.savepoint_names(), vec!["axis_sp"]);

    let rollback_to = "ROLLBACK TO SAVEPOINT axis_sp";
    session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(rollback_to, &simple_query(rollback_to)),
        )
        .await
        .expect("rollback to savepoint");
    let _ = read_available(&mut client_peer).await;
    assert_eq!(session.transaction_state(), PgSessionState::InTransaction);
    assert_eq!(session.savepoint_names(), vec!["axis_sp"]);
}

#[tokio::test]
async fn test_policy_deny_without_savepoint_requires_full_rollback() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::InTransaction);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"E"),
        backend_frame(b'C', b"ROLLBACK\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "danger_no_sp",
                "DELETE FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse danger");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "danger_no_sp_portal",
                "danger_no_sp",
                &[0],
                &[Some(b"72002")],
                &[0],
            )),
        )
        .await
        .expect("deny bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync deny");
    let _ = read_available(&mut client_peer).await;

    assert_eq!(
        session.transaction_state(),
        PgSessionState::FailedTransaction
    );
    assert_eq!(session.savepoint_count(), 0);

    let rollback = "ROLLBACK";
    session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(rollback, &simple_query(rollback)),
        )
        .await
        .expect("rollback");
    let _ = read_available(&mut client_peer).await;

    assert_eq!(session.transaction_state(), PgSessionState::Idle);
    assert_eq!(session.savepoint_count(), 0);
    assert!(!bytes_contain(&backend.written, b"72002"));
}

#[tokio::test]
async fn test_policy_deny_with_savepoint_allows_rollback_to_savepoint_recovery() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::InTransaction);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"SAVEPOINT\0"),
        backend_frame(b'Z', b"T"),
        backend_frame(b'1', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"E"),
        backend_frame(b'C', b"ROLLBACK\0"),
        backend_frame(b'Z', b"T"),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"T"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let savepoint = "SAVEPOINT axis_sp";
    session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(savepoint, &simple_query(savepoint)),
        )
        .await
        .expect("savepoint");
    let _ = read_available(&mut client_peer).await;
    assert_eq!(session.savepoint_names(), vec!["axis_sp"]);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "danger_with_sp",
                "DELETE FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse danger");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "danger_with_sp_portal",
                "danger_with_sp",
                &[0],
                &[Some(b"72003")],
                &[0],
            )),
        )
        .await
        .expect("deny bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync deny");
    let _ = read_available(&mut client_peer).await;
    assert_eq!(
        session.transaction_state(),
        PgSessionState::FailedTransaction
    );

    let rollback_to = "ROLLBACK TO SAVEPOINT axis_sp";
    session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(rollback_to, &simple_query(rollback_to)),
        )
        .await
        .expect("rollback to savepoint");
    let _ = read_available(&mut client_peer).await;

    assert_eq!(session.transaction_state(), PgSessionState::InTransaction);
    assert_eq!(session.savepoint_names(), vec!["axis_sp"]);

    let select = "SELECT 1";
    session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(select, &simple_query(select)),
        )
        .await
        .expect("select after savepoint recovery");
    let _ = read_available(&mut client_peer).await;

    assert_eq!(session.transaction_state(), PgSessionState::InTransaction);
    assert!(!bytes_contain(&backend.written, b"72003"));
}

#[tokio::test]
async fn test_rollback_to_savepoint_not_discarded_by_stale_wire_cycle_flag() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::InTransaction);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"SAVEPOINT\0"),
        backend_frame(b'Z', b"T"),
        backend_frame(b'1', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"E"),
        backend_frame(b'C', b"ROLLBACK\0"),
        backend_frame(b'Z', b"T"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let savepoint = "SAVEPOINT axis_sp";
    session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(savepoint, &simple_query(savepoint)),
        )
        .await
        .expect("savepoint");
    let _ = read_available(&mut client_peer).await;

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "danger_stale_flag",
                "DELETE FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse danger");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "danger_stale_flag_portal",
                "danger_stale_flag",
                &[0],
                &[Some(b"72004")],
                &[0],
            )),
        )
        .await
        .expect("deny bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("danger_stale_flag_portal", 0)),
        )
        .await
        .expect("discard denied execute");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync deny");
    let _ = read_available(&mut client_peer).await;
    assert_eq!(
        session.transaction_state(),
        PgSessionState::FailedTransaction
    );

    let before_rollback_bytes = backend.written.len();
    let rollback_to = "ROLLBACK TO SAVEPOINT axis_sp";
    session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(rollback_to, &simple_query(rollback_to)),
        )
        .await
        .expect("rollback to savepoint");
    let _ = read_available(&mut client_peer).await;

    assert!(backend.written.len() > before_rollback_bytes);
    assert!(String::from_utf8_lossy(&backend.written).contains(rollback_to));
    assert_eq!(session.transaction_state(), PgSessionState::InTransaction);
    assert_eq!(session.savepoint_names(), vec!["axis_sp"]);
    assert!(!bytes_contain(&backend.written, b"72004"));
}

#[tokio::test]
async fn test_ready_for_query_status_remains_authoritative() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::InTransaction);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"ROLLBACK\0"),
        backend_frame(b'Z', b"E"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(4096);
    let sql = "ROLLBACK";
    let frame = simple_query(sql);

    session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("rollback");
    let _ = read_available(&mut client_peer).await;

    assert_eq!(
        session.transaction_state(),
        PgSessionState::FailedTransaction
    );
}

#[tokio::test]
async fn simple_query_block_writes_zero_backend_bytes() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let sql = "DELETE FROM accounts";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(4096);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("handle query");

    assert_eq!(control, SessionControl::Continue);
    assert!(backend.written.is_empty());
    let client_bytes = read_available(&mut client_peer).await;
    let fields = parse_error_response_fields(&client_bytes);
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    assert!(client_bytes.ends_with(&backend_message(b'Z', b"I")));

    let events = fixture.events();
    assert_no_event(&events, "AXIS_BACKEND_DISPATCHED");
    let block = event(&events, "AXIS_BLOCK_APPLIED");
    assert_eq!(block["payload"]["backend_forwarded"], false);
    assert_eq!(block["payload"]["tcp_bytes_forwarded"], 0);
}

#[tokio::test]
async fn test_execute_prepared_uses_inner_sql_template_for_policy() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let prepare_sql = "PREPARE risky_delete AS DELETE FROM orders WHERE amount > $1";
    let prepare_frame = simple_query(prepare_sql);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"PREPARE\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(prepare_sql, &prepare_frame),
        )
        .await
        .expect("prepare");
    let _ = read_available(&mut client_peer).await;
    println!(
        "PREPARE_REGRESSION name=risky_delete events={}",
        serde_json::to_string(&fixture.events()).expect("serialize diagnostic events")
    );
    assert!(session.has_prepared_sql("risky_delete"));

    backend.frames.clear();
    backend.written.clear();
    let execute_sql = "EXECUTE risky_delete(50000)";
    let execute_frame = simple_query(execute_sql);
    session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(execute_sql, &execute_frame),
        )
        .await
        .expect("execute denied");

    assert!(backend.written.is_empty());
    let client_bytes = read_available(&mut client_peer).await;
    let fields = parse_error_response_fields(&client_bytes);
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));

    let events = fixture.events();
    let received = events
        .iter()
        .find(|event| event["payload"]["query_mode"] == "sql_prepared_execute")
        .expect("sql prepared execute query event");
    assert_eq!(received["payload"]["query_mode"], "sql_prepared_execute");
    assert_eq!(
        received["payload"]["sql_prepared_execute"]["prepared_name"],
        "risky_delete"
    );
    assert_eq!(
        received["payload"]["sql_prepared_execute"]["sql_template"],
        "DELETE FROM orders WHERE amount > $1"
    );
    assert_eq!(
        received["payload"]["sql_prepared_execute"]["command_kind"],
        "Delete"
    );
    assert!(!serde_json::to_string(&events)
        .expect("events json")
        .contains("50000"));
}

#[tokio::test]
async fn test_execute_unknown_prepared_does_not_bypass_policy() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(4096);
    let sql = "EXECUTE missing_statement(1)";
    let frame = simple_query(sql);

    session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("unknown execute");

    assert!(backend.written.is_empty());
    let client_bytes = read_available(&mut client_peer).await;
    let fields = parse_error_response_fields(&client_bytes);
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    let events = fixture.events();
    let evaluated = event(&events, "AXIS_POLICY_EVALUATED");
    assert_eq!(evaluated["reason_code"], "unknown_prepared_execute_target");
}

#[tokio::test]
async fn test_deallocate_named_removes_only_one_prepared_statement() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"PREPARE\0"),
        backend_frame(b'Z', b"I"),
        backend_frame(b'C', b"PREPARE\0"),
        backend_frame(b'Z', b"I"),
        backend_frame(b'C', b"DEALLOCATE\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    for sql in [
        "PREPARE a AS SELECT 1",
        "PREPARE b AS SELECT 2",
        "DEALLOCATE a",
    ] {
        let frame = simple_query(sql);
        session
            .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
            .await
            .expect("prepared lifecycle");
        let _ = read_available(&mut client_peer).await;
    }

    assert_eq!(session.prepared_sql_count(), 1);
    assert!(!session.has_prepared_sql("a"));
    assert!(session.has_prepared_sql("b"));
}

#[tokio::test]
async fn test_deallocate_all_clears_prepared_statement_store() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"PREPARE\0"),
        backend_frame(b'Z', b"I"),
        backend_frame(b'C', b"PREPARE\0"),
        backend_frame(b'Z', b"I"),
        backend_frame(b'C', b"DEALLOCATE ALL\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    for sql in [
        "PREPARE a AS SELECT 1",
        "PREPARE b AS SELECT 2",
        "DEALLOCATE ALL",
    ] {
        let frame = simple_query(sql);
        session
            .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
            .await
            .expect("prepared lifecycle");
        let _ = read_available(&mut client_peer).await;
    }

    assert_eq!(session.prepared_sql_count(), 0);
}

#[tokio::test]
async fn test_prepare_execute_raw_args_never_logged() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"PREPARE\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);
    let prepare_sql = "PREPARE marker_select AS SELECT $1::text";
    let prepare_frame = simple_query(prepare_sql);
    session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(prepare_sql, &prepare_frame),
        )
        .await
        .expect("prepare");
    let _ = read_available(&mut client_peer).await;

    backend.written.clear();
    let marker = "AXIS_SECRET_EXECUTE_MARKER_12345";
    let execute_sql = format!("EXECUTE marker_select('{marker}')");
    let execute_frame = simple_query(&execute_sql);
    backend.frames = vec![
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]
    .into();
    session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(&execute_sql, &execute_frame),
        )
        .await
        .expect("execute");

    assert!(session.has_prepared_sql("marker_select"));
    assert!(!serde_json::to_string(&fixture.events())
        .expect("events json")
        .contains(marker));
}

#[tokio::test]
async fn approval_required_writes_zero_backend_bytes_and_creates_ticket() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::RequireApproval,
        Decision::RequireApproval,
    ));
    let sql = "INSERT INTO customer_feedback (tenant_id, user_id, score) VALUES ('acme', 42, 5)";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(4096);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("handle query");

    assert_eq!(control, SessionControl::Continue);
    assert!(backend.written.is_empty());
    assert_eq!(fixture.approval_store.list().len(), 1);
    let approval_id = fixture.approval_store.list()[0].approval_id.clone();
    let client_bytes = read_available(&mut client_peer).await;
    let fields = parse_error_response_fields(&client_bytes);
    assert_eq!(fields.get(&b'C'), Some(&"P0001".to_string()));
    assert!(fields
        .get(&b'D')
        .is_some_and(|detail| detail.contains(&approval_id)));

    let events = fixture.events();
    assert_no_event(&events, "AXIS_BACKEND_DISPATCHED");
    let approval = event(&events, "AXIS_APPROVAL_ISSUED");
    assert_eq!(approval["payload"]["backend_forwarded"], false);
    assert_eq!(approval["payload"]["tcp_bytes_forwarded"], 0);
}

#[tokio::test]
async fn malformed_extended_query_fails_closed_without_backend_forward() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(4096);
    let frame = FrontendFrame {
        tag: b'P',
        raw: vec![b'P', 0, 0, 0, 4],
        payload: vec![],
    };

    let control = session
        .handle_frontend_frame(&mut axis_client, &mut backend, frame)
        .await
        .expect("unsupported frame");

    assert_eq!(control, SessionControl::Close);
    assert!(backend.written.is_empty());
    let client_bytes = read_available(&mut client_peer).await;
    let fields = parse_error_response_fields(&client_bytes);
    assert_eq!(fields.get(&b'C'), Some(&"08P01".to_string()));
}

#[tokio::test]
async fn extended_query_allow_forwards_parse_bind_execute_sync() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    assert!(session.extended_pipelining_support());
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let parse = build_parse_frame("stmt1", "SELECT * FROM accounts WHERE id = $1", &[23]);
    let bind = build_bind_frame("portal1", "stmt1", &[0], &[Some(b"71001")], &[0]);
    let execute = build_execute_frame("portal1", 0);
    let sync = build_sync_frame();

    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(parse))
        .await
        .expect("parse");
    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(bind))
        .await
        .expect("bind");
    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(execute))
        .await
        .expect("execute");
    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(sync))
        .await
        .expect("sync");

    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'B', b'E', b'S']
    );
    let client_tags = frontend_tags(&read_available(&mut client_peer).await);
    assert_eq!(client_tags, vec![b'1', b'2', b'C', b'Z']);

    let events = fixture.events();
    let received = event(&events, "AXIS_QUERY_RECEIVED");
    assert_eq!(received["payload"]["query_mode"], "extended");
    assert_eq!(received["payload"]["extended_query"]["parameter_count"], 1);
    assert!(received["payload"]["extended_query"]["parameters_hash"]
        .as_str()
        .is_some_and(|hash| hash.starts_with("sha256:")));
    assert!(!serde_json::to_string(&events)
        .expect("events json")
        .contains("71001"));
}

#[tokio::test]
async fn extended_query_allows_parse_bind_describe_execute_sync_cycle() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'T', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "stmt_describe",
                "SELECT * FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "portal_describe",
                "stmt_describe",
                &[0],
                &[Some(b"71002")],
                &[0],
            )),
        )
        .await
        .expect("bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_describe_portal_frame("portal_describe")),
        )
        .await
        .expect("describe");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("portal_describe", 0)),
        )
        .await
        .expect("execute");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync");

    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'B', b'D', b'E', b'S']
    );
    let client_tags = frontend_tags(&read_available(&mut client_peer).await);
    assert_eq!(client_tags, vec![b'1', b'2', b'T', b'C', b'Z']);
}

#[tokio::test]
async fn extended_query_describe_close_and_flush_are_forwarded_when_not_discarding() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'T', b""),
        backend_frame(b'3', b""),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame("stmt1", "SELECT 1", &[])),
        )
        .await
        .expect("parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame("portal1", "stmt1", &[], &[], &[])),
        )
        .await
        .expect("bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_describe_portal_frame("portal1")),
        )
        .await
        .expect("describe");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_close_portal_frame("portal1")),
        )
        .await
        .expect("close");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_flush_frame()),
        )
        .await
        .expect("flush");

    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'B', b'D', b'C', b'H']
    );
    let client_tags = frontend_tags(&read_available(&mut client_peer).await);
    assert_eq!(client_tags, vec![b'1', b'2', b'T', b'3']);
}

#[tokio::test]
async fn extended_query_policy_deny_uses_fake_abort_and_discards_until_sync() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let parse = build_parse_frame("danger", "DELETE FROM accounts WHERE id = $1", &[23]);
    let bind = build_bind_frame("danger_portal", "danger", &[0], &[Some(b"72005")], &[0]);
    let real_execute = build_execute_frame("danger_portal", 0);
    let close = build_close_portal_frame("danger_portal");
    let flush = build_flush_frame();
    let sync = build_sync_frame();

    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(parse))
        .await
        .expect("parse");
    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(bind))
        .await
        .expect("bind deny");
    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(real_execute))
        .await
        .expect("discard execute");
    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(close))
        .await
        .expect("discard close");
    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(flush))
        .await
        .expect("discard flush");
    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(sync))
        .await
        .expect("sync");

    let backend_tags = frontend_tags(&backend.written);
    assert_eq!(backend_tags, vec![b'P', b'E', b'S']);
    assert!(std::str::from_utf8(&backend.written)
        .unwrap_or_default()
        .contains(super::extended::RESERVED_POLICY_DENY_PORTAL_PREFIX));
    assert!(!bytes_contain(&backend.written, b"72005"));

    let client_bytes = read_available(&mut client_peer).await;
    let frames = split_frames(&client_bytes);
    let error = frames
        .iter()
        .find(|frame| frame.first() == Some(&b'E'))
        .expect("policy error response");
    let fields = parse_error_response_fields(error);
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    assert_eq!(
        fields.get(&b'M'),
        Some(&"query blocked by policy".to_string())
    );
    assert!(!String::from_utf8_lossy(error).contains("portal does not exist"));
    assert!(!String::from_utf8_lossy(&client_bytes).contains("72005"));
    assert_eq!(frames.last().and_then(|frame| frame.first()), Some(&b'Z'));

    assert!(!serde_json::to_string(&fixture.events())
        .expect("events json")
        .contains("72005"));
}

#[tokio::test]
async fn extended_query_oid_less_bind_inferred_text_allowed_and_audited() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let parse = build_parse_frame("stmt_noid", "SELECT * FROM accounts WHERE id = $1", &[]);
    let bind = build_bind_frame("portal_noid", "stmt_noid", &[0], &[Some(b"71010")], &[0]);
    let execute = build_execute_frame("portal_noid", 0);
    let sync = build_sync_frame();

    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(parse))
        .await
        .expect("parse");
    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(bind))
        .await
        .expect("bind");
    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(execute))
        .await
        .expect("execute");
    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(sync))
        .await
        .expect("sync");

    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'B', b'E', b'S']
    );
    let client_tags = frontend_tags(&read_available(&mut client_peer).await);
    assert_eq!(client_tags, vec![b'1', b'2', b'C', b'Z']);

    let events = fixture.events();
    let received = event(&events, "AXIS_QUERY_RECEIVED");
    assert_eq!(
        received["payload"]["extended_query"]["parameter_type_oids"],
        serde_json::json!([])
    );
    assert_eq!(
        received["payload"]["extended_query"]["parameter_types_inferred"],
        serde_json::json!(true)
    );
    assert_eq!(
        received["payload"]["extended_query"]["parameter_type_oids_effective"],
        serde_json::json!([25])
    );
    assert!(!serde_json::to_string(&fixture.events())
        .expect("events json")
        .contains("71010"));
}

#[tokio::test]
async fn extended_query_oid_less_bind_inferred_text_does_not_bypass_policy_deny() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let parse = build_parse_frame("noid_danger", "DELETE FROM accounts WHERE id = $1", &[]);
    let bind = build_bind_frame(
        "noid_danger_portal",
        "noid_danger",
        &[0],
        &[Some(b"72011")],
        &[0],
    );
    let execute = build_execute_frame("noid_danger_portal", 0);
    let sync = build_sync_frame();

    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(parse))
        .await
        .expect("parse");
    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(bind))
        .await
        .expect("bind deny");
    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(execute))
        .await
        .expect("discard execute");
    session
        .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(sync))
        .await
        .expect("sync");

    assert_eq!(frontend_tags(&backend.written), vec![b'P', b'E', b'S']);
    assert!(!bytes_contain(&backend.written, b"72011"));

    let client_bytes = read_available(&mut client_peer).await;
    let frames = split_frames(&client_bytes);
    let error = frames
        .iter()
        .find(|frame| frame.first() == Some(&b'E'))
        .expect("policy error response");
    let fields = parse_error_response_fields(error);
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    assert_eq!(
        fields.get(&b'M'),
        Some(&"query blocked by policy".to_string())
    );
    assert!(!String::from_utf8_lossy(&client_bytes).contains("72011"));

    let events = fixture.events();
    assert!(events.iter().any(|event| {
        event["event_type"] == "AXIS_POLICY_EVALUATED" && event["sql"]["operation"] == "Delete"
    }));
    assert!(events.iter().any(|event| {
        event["event_type"] == "AXIS_DECISION_APPLIED" && event["payload"]["decision"] == "BLOCK"
    }));
    let received = event(&events, "AXIS_QUERY_RECEIVED");
    assert_eq!(
        received["payload"]["extended_query"]["parameter_types_inferred"],
        serde_json::json!(true)
    );
    assert_eq!(
        received["payload"]["extended_query"]["parameter_type_oids_effective"],
        serde_json::json!([25])
    );
    assert!(!serde_json::to_string(&events)
        .expect("events json")
        .contains("72011"));
}

#[tokio::test]
async fn extended_query_recovers_after_deny_sync_and_ready() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"I"),
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "danger",
                "DELETE FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("deny parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "danger_portal",
                "danger",
                &[0],
                &[Some(b"72006")],
                &[0],
            )),
        )
        .await
        .expect("deny bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("deny sync");

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame("safe", "SELECT 1", &[])),
        )
        .await
        .expect("safe parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame("safe_portal", "safe", &[], &[], &[])),
        )
        .await
        .expect("safe bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("safe_portal", 0)),
        )
        .await
        .expect("safe execute");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("safe sync");

    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'E', b'S', b'P', b'B', b'E', b'S']
    );
    let client_tags = frontend_tags(&read_available(&mut client_peer).await);
    assert_eq!(client_tags, vec![b'1', b'E', b'Z', b'1', b'2', b'C', b'Z']);
}

#[tokio::test]
async fn extended_query_deny_passes_through_failed_transaction_ready_status() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::InTransaction);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"E"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "danger",
                "DELETE FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "danger_portal",
                "danger",
                &[0],
                &[Some(b"72007")],
                &[0],
            )),
        )
        .await
        .expect("deny bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync");

    assert_eq!(
        session.transaction_state(),
        PgSessionState::FailedTransaction
    );
    let frames = split_frames(&read_available(&mut client_peer).await);
    let failed_ready = backend_message(b'Z', b"E");
    assert_eq!(
        frames.last().map(Vec::as_slice),
        Some(failed_ready.as_slice())
    );
}

#[tokio::test]
async fn test_prepare_via_extended_query_has_zero_wire_parameters() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"PREPARE\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "prep_stmt",
                "PREPARE risky_ext AS DELETE FROM orders WHERE amount > $1",
                &[],
            )),
        )
        .await
        .expect("parse prepare");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame("prep_portal", "prep_stmt", &[], &[], &[])),
        )
        .await
        .expect("bind prepare");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("prep_portal", 0)),
        )
        .await
        .expect("execute prepare");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync prepare");

    println!(
        "PREPARE_REGRESSION name=risky_ext events={}",
        serde_json::to_string(&fixture.events()).expect("serialize diagnostic events")
    );
    assert!(session.has_prepared_sql("risky_ext"));
    assert_eq!(session.prepared_sql_parameter_count("risky_ext"), Some(1));
    let _ = read_available(&mut client_peer).await;
    let events = fixture.events();
    let received = events
        .iter()
        .find(|event| {
            event["payload"]["extended_query"]["sql_template"]
                .as_str()
                .is_some_and(|sql| sql.starts_with("PREPARE risky_ext"))
        })
        .expect("extended prepare query event");
    assert_eq!(received["payload"]["extended_query"]["parameter_count"], 0);
}

#[tokio::test]
async fn pgwire_savepoint_stack_tracks_extended_successful_commands() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::InTransaction);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"SAVEPOINT\0"),
        backend_frame(b'Z', b"T"),
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"RELEASE\0"),
        backend_frame(b'Z', b"T"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    for (index, (statement, portal, sql)) in [
        ("sp_stmt", "sp_portal", "SAVEPOINT ext_sp"),
        ("rel_stmt", "rel_portal", "RELEASE SAVEPOINT ext_sp"),
    ]
    .into_iter()
    .enumerate()
    {
        session
            .handle_frontend_frame(
                &mut axis_client,
                &mut backend,
                frontend_frame(build_parse_frame(statement, sql, &[])),
            )
            .await
            .expect("parse");
        session
            .handle_frontend_frame(
                &mut axis_client,
                &mut backend,
                frontend_frame(build_bind_frame(portal, statement, &[], &[], &[])),
            )
            .await
            .expect("bind");
        session
            .handle_frontend_frame(
                &mut axis_client,
                &mut backend,
                frontend_frame(build_execute_frame(portal, 0)),
            )
            .await
            .expect("execute");
        session
            .handle_frontend_frame(
                &mut axis_client,
                &mut backend,
                frontend_frame(build_sync_frame()),
            )
            .await
            .expect("sync");
        let _ = read_available(&mut client_peer).await;
        if index == 0 {
            assert_eq!(session.savepoint_names(), vec!["ext_sp"]);
        }
    }

    assert_eq!(session.transaction_state(), PgSessionState::InTransaction);
    assert!(session.savepoint_names().is_empty());
}

#[tokio::test]
async fn test_extended_query_execute_prepared_uses_bind_parameters_redacted() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    session.insert_prepared_sql_for_test(
        super::sql_prepared::PreparedSqlState::new(
            "risky_ext",
            "DELETE FROM orders WHERE amount > $1",
            vec![],
            0,
            "prod_main",
        )
        .expect("prepared state"),
    );
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "exec_stmt",
                "EXECUTE risky_ext($1)",
                &[23],
            )),
        )
        .await
        .expect("parse execute wrapper");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "exec_portal",
                "exec_stmt",
                &[0],
                &[Some(b"50000")],
                &[0],
            )),
        )
        .await
        .expect("bind denied");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("exec_portal", 0)),
        )
        .await
        .expect("execute discarded");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync");

    assert_eq!(frontend_tags(&backend.written), vec![b'P', b'E', b'S']);
    assert!(!bytes_contain(&backend.written, b"50000"));
    let client_bytes = read_available(&mut client_peer).await;
    let fields = split_frames(&client_bytes)
        .iter()
        .find(|frame| frame.first() == Some(&b'E'))
        .map(|frame| parse_error_response_fields(frame))
        .expect("policy error");
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    let events = fixture.events();
    let received = events
        .iter()
        .find(|event| event["payload"]["query_mode"] == "sql_prepared_execute")
        .expect("sql prepared execute event");
    assert_eq!(
        received["payload"]["sql_prepared_execute"]["sql_template"],
        "DELETE FROM orders WHERE amount > $1"
    );
    assert_eq!(
        received["payload"]["sql_prepared_execute"]["argument_count"],
        1
    );
    assert!(!serde_json::to_string(&events)
        .expect("events json")
        .contains("50000"));
}

#[tokio::test]
async fn test_execute_prepared_multi_param_position_mapping_extended_query() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    session.insert_prepared_sql_for_test(
        super::sql_prepared::PreparedSqlState::new(
            "pair_ext",
            "SELECT $1::text, $2::int",
            vec!["text".to_string(), "int".to_string()],
            2,
            "prod_main",
        )
        .expect("prepared state"),
    );
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "exec_pair",
                "EXECUTE pair_ext($1, $2)",
                &[25, 23],
            )),
        )
        .await
        .expect("parse execute");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "pair_portal",
                "exec_pair",
                &[0, 0],
                &[Some(b"AXIS_SECRET_PAIR_A"), Some(b"AXIS_SECRET_PAIR_B")],
                &[0],
            )),
        )
        .await
        .expect("bind execute");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("pair_portal", 0)),
        )
        .await
        .expect("execute");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync");

    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'B', b'E', b'S']
    );
    let _ = read_available(&mut client_peer).await;
    let events = fixture.events();
    let received = events
        .iter()
        .find(|event| event["payload"]["query_mode"] == "sql_prepared_execute")
        .expect("sql prepared execute event");
    assert_eq!(
        received["payload"]["sql_prepared_execute"]["parameter_count"],
        2
    );
    assert_eq!(
        received["payload"]["sql_prepared_execute"]["argument_count"],
        2
    );
    assert!(
        received["payload"]["sql_prepared_execute"]["parameters_hash"]
            .as_str()
            .is_some_and(|hash| hash.starts_with("sha256:"))
    );
    let events_json = serde_json::to_string(&events).expect("events json");
    assert!(!events_json.contains("AXIS_SECRET_PAIR_A"));
    assert!(!events_json.contains("AXIS_SECRET_PAIR_B"));
}

#[tokio::test]
async fn extended_query_allows_multiple_binds_before_sync() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'2', b""),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "stmt1",
                "SELECT * FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "portal1",
                "stmt1",
                &[0],
                &[Some(b"71003")],
                &[0],
            )),
        )
        .await
        .expect("first bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "portal2",
                "stmt1",
                &[0],
                &[Some(b"71004")],
                &[0],
            )),
        )
        .await
        .expect("second bind allowed");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync");

    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'B', b'B', b'S']
    );
    assert!(bytes_contain(&backend.written, b"71004"));
    let client_tags = frontend_tags(&read_available(&mut client_peer).await);
    assert_eq!(client_tags, vec![b'1', b'2', b'2', b'Z']);
    let events = fixture.events();
    let policy_events: Vec<&Value> = events
        .iter()
        .filter(|event| event["event_type"] == "AXIS_POLICY_EVALUATED")
        .collect();
    assert_eq!(policy_events.len(), 2);
    assert_eq!(
        policy_events[0]["payload"]["extended_query"]["batch_item_index"],
        1
    );
    assert_eq!(
        policy_events[1]["payload"]["extended_query"]["batch_item_index"],
        2
    );
    assert!(!serde_json::to_string(&events)
        .expect("events json")
        .contains("71004"));
}

#[tokio::test]
async fn extended_query_reuses_prepared_statement_across_sync_cycles() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "stmt_reuse",
                "SELECT * FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "portal_reuse_1",
                "stmt_reuse",
                &[0],
                &[Some(b"71005")],
                &[0],
            )),
        )
        .await
        .expect("first bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("portal_reuse_1", 0)),
        )
        .await
        .expect("first execute");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("first sync");

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "portal_reuse_2",
                "stmt_reuse",
                &[0],
                &[Some(b"71006")],
                &[0],
            )),
        )
        .await
        .expect("second bind after sync");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("portal_reuse_2", 0)),
        )
        .await
        .expect("second execute after sync");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("second sync");

    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'B', b'E', b'S', b'B', b'E', b'S']
    );
    let client_tags = frontend_tags(&read_available(&mut client_peer).await);
    assert_eq!(client_tags, vec![b'1', b'2', b'C', b'Z', b'2', b'C', b'Z']);
}

#[tokio::test]
async fn extended_query_allows_bind_execute_bind_execute_before_sync() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "stmt_pipeline",
                "SELECT * FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "portal_pipeline_1",
                "stmt_pipeline",
                &[0],
                &[Some(b"71007")],
                &[0],
            )),
        )
        .await
        .expect("first bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("portal_pipeline_1", 0)),
        )
        .await
        .expect("first execute");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "portal_pipeline_2",
                "stmt_pipeline",
                &[0],
                &[Some(b"71008")],
                &[0],
            )),
        )
        .await
        .expect("second bind allowed");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("portal_pipeline_2", 0)),
        )
        .await
        .expect("second execute allowed");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync");

    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'B', b'E', b'B', b'E', b'S']
    );
    assert!(bytes_contain(&backend.written, b"71008"));
    let client_tags = frontend_tags(&read_available(&mut client_peer).await);
    assert_eq!(client_tags, vec![b'1', b'2', b'C', b'2', b'C', b'Z']);
}

#[tokio::test]
async fn extended_query_allows_second_parse_after_execute_before_sync() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "stmt_pipeline_1",
                "SELECT * FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("first parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "portal_pipeline_1",
                "stmt_pipeline_1",
                &[0],
                &[Some(b"71009")],
                &[0],
            )),
        )
        .await
        .expect("first bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("portal_pipeline_1", 0)),
        )
        .await
        .expect("first execute");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "stmt_pipeline_2",
                "SELECT * FROM accounts WHERE name = $1",
                &[25],
            )),
        )
        .await
        .expect("second parse allowed");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "portal_pipeline_2",
                "stmt_pipeline_2",
                &[0],
                &[Some(b"parse-second-secret")],
                &[0],
            )),
        )
        .await
        .expect("second bind allowed");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("portal_pipeline_2", 0)),
        )
        .await
        .expect("second execute allowed");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync");

    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'B', b'E', b'P', b'B', b'E', b'S']
    );
    assert!(bytes_contain(
        &backend.written,
        b"SELECT * FROM accounts WHERE name = $1"
    ));
    assert!(bytes_contain(&backend.written, b"parse-second-secret"));
    let client_tags = frontend_tags(&read_available(&mut client_peer).await);
    assert_eq!(client_tags, vec![b'1', b'2', b'C', b'1', b'2', b'C', b'Z']);
}

#[tokio::test]
async fn extended_pipeline_first_item_deny_discards_remaining_and_malformed_until_sync() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "deny_first",
                "DELETE FROM orders WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse denied statement");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "deny_first_portal",
                "deny_first",
                &[0],
                &[Some(b"72008")],
                &[0],
            )),
        )
        .await
        .expect("first bind denied");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "discarded_select",
                "SELECT * FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("discard parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            FrontendFrame {
                tag: b'B',
                raw: vec![b'B', 0, 0, 0, 4],
                payload: vec![],
            },
        )
        .await
        .expect("malformed discarded bind is not decoded");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("discarded_select_portal", 0)),
        )
        .await
        .expect("discard execute");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync");

    assert_eq!(frontend_tags(&backend.written), vec![b'P', b'E', b'S']);
    assert!(!bytes_contain(&backend.written, b"72008"));
    assert!(!bytes_contain(&backend.written, b"discarded_select"));
    let client_bytes = read_available(&mut client_peer).await;
    let frames = split_frames(&client_bytes);
    assert_eq!(frontend_tags(&client_bytes), vec![b'1', b'E', b'Z']);
    let error = frames
        .iter()
        .find(|frame| frame.first() == Some(&b'E'))
        .expect("synthetic policy error");
    let fields = parse_error_response_fields(error);
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    assert!(fields
        .get(&b'D')
        .is_some_and(|detail| detail.contains("batch_item_index=1")));
    assert!(!String::from_utf8_lossy(&client_bytes).contains("portal does not exist"));

    let events = fixture.events();
    let discarded: Vec<&Value> = events
        .iter()
        .filter(|event| {
            event["event_type"] == "AXIS_UNSUPPORTED_PROTOCOL"
                && event["payload"]["reason"] == "frontend_discard_until_sync"
        })
        .collect();
    assert_eq!(discarded.len(), 3);
    assert!(discarded
        .iter()
        .any(|event| event["payload"]["discarded_without_decoding"] == true));
}

#[tokio::test]
async fn extended_pipeline_last_item_deny_preserves_earlier_successes() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'1', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    for index in 1..=2 {
        session
            .handle_frontend_frame(
                &mut axis_client,
                &mut backend,
                frontend_frame(build_parse_frame(
                    &format!("allow_stmt_{index}"),
                    "SELECT * FROM accounts WHERE id = $1",
                    &[23],
                )),
            )
            .await
            .expect("allow parse");
        session
            .handle_frontend_frame(
                &mut axis_client,
                &mut backend,
                frontend_frame(build_bind_frame(
                    &format!("allow_portal_{index}"),
                    &format!("allow_stmt_{index}"),
                    &[0],
                    &[Some(format!("{}", 71020 + index).as_bytes())],
                    &[0],
                )),
            )
            .await
            .expect("allow bind");
        session
            .handle_frontend_frame(
                &mut axis_client,
                &mut backend,
                frontend_frame(build_execute_frame(&format!("allow_portal_{index}"), 0)),
            )
            .await
            .expect("allow execute");
    }
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "deny_last",
                "DELETE FROM orders WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("deny parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "deny_last_portal",
                "deny_last",
                &[0],
                &[Some(b"72009")],
                &[0],
            )),
        )
        .await
        .expect("deny bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("deny_last_portal", 0)),
        )
        .await
        .expect("discard denied execute");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync");

    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'B', b'E', b'P', b'B', b'E', b'P', b'E', b'S']
    );
    let client_bytes = read_available(&mut client_peer).await;
    assert_eq!(
        frontend_tags(&client_bytes),
        vec![b'1', b'2', b'C', b'1', b'2', b'C', b'1', b'E', b'Z']
    );
    let fields = split_frames(&client_bytes)
        .iter()
        .find(|frame| frame.first() == Some(&b'E'))
        .map(|frame| parse_error_response_fields(frame))
        .expect("synthetic deny error");
    assert!(fields
        .get(&b'D')
        .is_some_and(|detail| detail.contains("batch_item_index=3")));

    let events = fixture.events();
    let policy_events: Vec<&Value> = events
        .iter()
        .filter(|event| event["event_type"] == "AXIS_POLICY_EVALUATED")
        .collect();
    assert_eq!(policy_events.len(), 3);
    assert_eq!(
        policy_events[2]["payload"]["extended_query"]["batch_item_index"],
        3
    );
    assert!(!serde_json::to_string(&events)
        .expect("events json")
        .contains("72009"));
}

#[tokio::test]
async fn extended_execute_row_limit_keeps_portal_for_subsequent_execute() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b's', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "limited_stmt",
                "SELECT * FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "limited_portal",
                "limited_stmt",
                &[0],
                &[Some(b"7")],
                &[0],
            )),
        )
        .await
        .expect("bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("limited_portal", 1)),
        )
        .await
        .expect("partial execute");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("limited_portal", 0)),
        )
        .await
        .expect("resume execute");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync");

    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'B', b'E', b'E', b'S']
    );
    assert_eq!(
        frontend_tags(&read_available(&mut client_peer).await),
        vec![b'1', b'2', b's', b'C', b'Z']
    );
    let policy_events: Vec<Value> = fixture
        .events()
        .into_iter()
        .filter(|event| event["event_type"] == "AXIS_POLICY_EVALUATED")
        .collect();
    assert_eq!(policy_events.len(), 1);
}

#[tokio::test]
async fn extended_batch_size_bound_rejects_second_bind_when_limit_is_one() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Block,
    ))
    .with_max_batch_items(1);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "batch_bound_stmt",
                "SELECT * FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse");
    for portal in ["batch_bound_1", "batch_bound_2"] {
        session
            .handle_frontend_frame(
                &mut axis_client,
                &mut backend,
                frontend_frame(build_bind_frame(
                    portal,
                    "batch_bound_stmt",
                    &[0],
                    &[Some(b"1")],
                    &[0],
                )),
            )
            .await
            .expect("bind");
    }
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync");

    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'B', b'E', b'S']
    );
    let fields = split_frames(&read_available(&mut client_peer).await)
        .iter()
        .find(|frame| frame.first() == Some(&b'E'))
        .map(|frame| parse_error_response_fields(frame))
        .expect("batch bound error");
    assert!(fields
        .get(&b'D')
        .is_some_and(|detail| detail.contains("reason=extended_batch_too_large")));
}

#[tokio::test]
async fn extended_batch_allows_whitelisted_set_mixed_with_dml_before_sync() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"SET\0"),
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"UPDATE 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "set_app_stmt",
                "SET application_name = 'axis mixed batch'",
                &[],
            )),
        )
        .await
        .expect("parse SET application_name");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "set_app_portal",
                "set_app_stmt",
                &[],
                &[],
                &[],
            )),
        )
        .await
        .expect("bind SET application_name");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("set_app_portal", 0)),
        )
        .await
        .expect("execute SET application_name");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "mixed_update_stmt",
                "UPDATE accounts SET status = $1 WHERE tenant_id = 'acme' AND id = 1",
                &[25],
            )),
        )
        .await
        .expect("parse DML");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "mixed_update_portal",
                "mixed_update_stmt",
                &[0],
                &[Some(b"after-set")],
                &[0],
            )),
        )
        .await
        .expect("bind DML");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("mixed_update_portal", 0)),
        )
        .await
        .expect("execute DML");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync");

    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'B', b'E', b'P', b'B', b'E', b'S']
    );
    assert_eq!(
        frontend_tags(&read_available(&mut client_peer).await),
        vec![b'1', b'2', b'C', b'1', b'2', b'C', b'Z']
    );
    let events = fixture.events();
    let policy_events: Vec<&Value> = events
        .iter()
        .filter(|event| event["event_type"] == "AXIS_POLICY_EVALUATED")
        .collect();
    assert_eq!(policy_events.len(), 2);
    assert_eq!(
        policy_events[0]["payload"]["extended_query"]["batch_item_index"],
        1
    );
    assert_eq!(
        policy_events[1]["payload"]["extended_query"]["batch_item_index"],
        2
    );
    assert!(!serde_json::to_string(&events)
        .expect("events json")
        .contains("after-set"));
}

#[tokio::test]
async fn extended_batch_rejects_search_path_mixed_with_dml_and_preserves_item_indexing() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"UPDATE 1\0"),
        backend_frame(b'1', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "before_block_stmt",
                "UPDATE accounts SET status = $1 WHERE tenant_id = 'acme' AND id = 1",
                &[25],
            )),
        )
        .await
        .expect("parse before DML");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "before_block_portal",
                "before_block_stmt",
                &[0],
                &[Some(b"before-search-path")],
                &[0],
            )),
        )
        .await
        .expect("bind before DML");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("before_block_portal", 0)),
        )
        .await
        .expect("execute before DML");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "set_search_path_stmt",
                "SET search_path = public",
                &[],
            )),
        )
        .await
        .expect("parse search_path");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "set_search_path_portal",
                "set_search_path_stmt",
                &[],
                &[],
                &[],
            )),
        )
        .await
        .expect("bind search_path denied");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "after_block_stmt",
                "UPDATE accounts SET status = $1 WHERE tenant_id = 'acme' AND id = 2",
                &[25],
            )),
        )
        .await
        .expect("discard after DML parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "after_block_portal",
                "after_block_stmt",
                &[0],
                &[Some(b"after-search-path")],
                &[0],
            )),
        )
        .await
        .expect("discard after DML bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("after_block_portal", 0)),
        )
        .await
        .expect("discard after DML execute");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("sync");

    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'B', b'E', b'P', b'E', b'S']
    );
    assert!(!bytes_contain(&backend.written, b"after_block_stmt"));
    assert!(!bytes_contain(&backend.written, b"after-search-path"));
    let client_bytes = read_available(&mut client_peer).await;
    assert_eq!(
        frontend_tags(&client_bytes),
        vec![b'1', b'2', b'C', b'1', b'E', b'Z']
    );
    let fields = split_frames(&client_bytes)
        .iter()
        .find(|frame| frame.first() == Some(&b'E'))
        .map(|frame| parse_error_response_fields(frame))
        .expect("search_path synthetic error");
    assert!(fields
        .get(&b'D')
        .is_some_and(|detail| detail.contains("batch_item_index=2")));
    assert!(fields
        .get(&b'D')
        .is_some_and(|detail| detail.contains("reason=disallowed_session_parameter:search_path")));

    let events = fixture.events();
    let policy_events: Vec<&Value> = events
        .iter()
        .filter(|event| event["event_type"] == "AXIS_POLICY_EVALUATED")
        .collect();
    assert_eq!(policy_events.len(), 2);
    assert_eq!(
        policy_events[0]["payload"]["extended_query"]["batch_item_index"],
        1
    );
    assert_eq!(
        policy_events[1]["payload"]["extended_query"]["batch_item_index"],
        2
    );
    let events_json = serde_json::to_string(&events).expect("events json");
    assert!(events_json.contains("SET search_path = public"));
    assert!(!events_json.contains("after_block_stmt"));
    assert!(!events_json.contains("before-search-path"));
    assert!(!events_json.contains("after-search-path"));
}

#[tokio::test]
async fn extended_lifecycle_rejects_duplicate_portal_and_describe_unknown_portal() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"I"),
        backend_frame(b'1', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "dup_portal_stmt",
                "SELECT * FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "dup_portal",
                "dup_portal_stmt",
                &[0],
                &[Some(b"1")],
                &[0],
            )),
        )
        .await
        .expect("first bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "dup_portal",
                "dup_portal_stmt",
                &[0],
                &[Some(b"2")],
                &[0],
            )),
        )
        .await
        .expect("duplicate bind rejected");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("first sync");
    let first_bytes = read_available(&mut client_peer).await;
    let first_error = split_frames(&first_bytes)
        .iter()
        .find(|frame| frame.first() == Some(&b'E'))
        .map(|frame| parse_error_response_fields(frame))
        .expect("duplicate portal error");
    assert!(first_error
        .get(&b'D')
        .is_some_and(|detail| detail.contains("reason=duplicate_extended_portal")));

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame("describe_stmt", "SELECT 1", &[])),
        )
        .await
        .expect("parse after recovery");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_describe_portal_frame("missing_portal")),
        )
        .await
        .expect("describe missing rejected");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_sync_frame()),
        )
        .await
        .expect("second sync");
    let second_bytes = read_available(&mut client_peer).await;
    let second_error = split_frames(&second_bytes)
        .iter()
        .find(|frame| frame.first() == Some(&b'E'))
        .map(|frame| parse_error_response_fields(frame))
        .expect("describe error");
    assert!(second_error
        .get(&b'D')
        .is_some_and(|detail| detail.contains("reason=unresolved_extended_describe_target")));
}

#[test]
fn cancel_request_is_classified_as_separate_startup_packet() {
    let packet = StartupPacket {
        raw: CANCEL_REQUEST_CODE.to_be_bytes().to_vec(),
        protocol_or_code: CANCEL_REQUEST_CODE,
        params: Default::default(),
    };

    assert_eq!(classify_startup(&packet), StartupKind::CancelRequest);
}

#[tokio::test]
async fn unknown_cancel_request_is_silently_rejected_and_audited() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    let axis_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test axis listener");
    let axis_addr = axis_listener.local_addr().expect("axis listener addr");
    let services = fixture.services.clone();
    let config = super::session::PgwireSessionConfig {
        upstream_connector: plaintext_upstream_connector("127.0.0.1:1"),
        lab_mode: true,
        tls_acceptor: None,
    };
    let server = tokio::spawn(async move {
        let (stream, peer_addr) = axis_listener.accept().await.expect("accept client");
        PgwireSession::run(stream, peer_addr, config, services)
            .await
            .expect("session exits cleanly after fail-closed CancelRequest");
    });

    let mut client = TcpStream::connect(axis_addr)
        .await
        .expect("connect to test axis listener");
    let started_at = Instant::now();
    client
        .write_all(&cancel_request_packet(12_345, 67_890))
        .await
        .expect("write CancelRequest packet");
    let mut response = Vec::new();
    client
        .read_to_end(&mut response)
        .await
        .expect("read silent cancel close");
    server.await.expect("server task");

    assert!(
        response.is_empty(),
        "CancelRequest must never receive a response"
    );
    assert!(started_at.elapsed() >= CANCEL_RESPONSE_FLOOR);
    let events = fixture.events();
    assert!(events.iter().any(|event| {
        event["event_type"] == "AXIS_CANCEL_REQUEST_RECEIVED"
            && event["payload"]["proxy_process_id"] == 12_345
    }));
    assert!(events.iter().any(|event| {
        event["event_type"] == "AXIS_CANCEL_REJECTED"
            && event["payload"]["result"] == "unknown_key"
            && event["payload"]["backend_forwarded"] == false
    }));
    assert!(!events
        .iter()
        .any(|event| event["event_type"] == "AXIS_BACKEND_CONNECTED"));
}

#[tokio::test]
async fn expired_cancel_request_is_silently_rejected_without_backend_contact() {
    let mut fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    fixture.services.cancel_registry = Arc::new(CancelRegistry::with_limits(
        Duration::from_millis(1),
        CANCEL_DUPLICATE_WINDOW,
        CANCEL_RATE_LIMIT_WINDOW,
        CANCEL_RATE_LIMIT_PER_SOURCE,
    ));
    let registration = fixture
        .services
        .cancel_registry
        .register(
            CancelKey {
                process_id: 111,
                secret_key: 222,
            },
            "127.0.0.1:1".to_string(),
            "expired-session".to_string(),
        )
        .expect("register expiring cancel mapping");
    tokio::time::sleep(Duration::from_millis(5)).await;

    let axis_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test axis listener");
    let axis_addr = axis_listener.local_addr().expect("axis listener addr");
    let services = fixture.services.clone();
    let config = super::session::PgwireSessionConfig {
        upstream_connector: plaintext_upstream_connector("127.0.0.1:1"),
        lab_mode: true,
        tls_acceptor: None,
    };
    let server = tokio::spawn(async move {
        let (stream, peer_addr) = axis_listener.accept().await.expect("accept client");
        PgwireSession::run(stream, peer_addr, config, services)
            .await
            .expect("expired CancelRequest closes cleanly");
    });

    let mut client = TcpStream::connect(axis_addr)
        .await
        .expect("connect to test axis listener");
    let started_at = Instant::now();
    client
        .write_all(&cancel_request_packet(
            registration.proxy_key.process_id,
            registration.proxy_key.secret_key,
        ))
        .await
        .expect("write expired CancelRequest packet");
    let mut response = Vec::new();
    client
        .read_to_end(&mut response)
        .await
        .expect("read silent expired cancel close");
    server.await.expect("server task");

    assert!(response.is_empty());
    assert!(started_at.elapsed() >= CANCEL_RESPONSE_FLOOR);
    assert!(fixture.services.cancel_registry.is_empty());
    assert!(fixture.events().iter().any(|event| {
        event["event_type"] == "AXIS_CANCEL_REJECTED"
            && event["payload"]["result"] == "expired_mapping"
    }));
}

#[tokio::test]
async fn backend_key_data_is_substituted_and_valid_cancel_reaches_backend() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    let backend_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake backend");
    let backend_addr = backend_listener.local_addr().expect("fake backend addr");
    let real_key = CancelKey {
        process_id: 42_424,
        secret_key: -91_919,
    };
    let fake_backend = tokio::spawn(async move {
        let (mut session_stream, _) = backend_listener
            .accept()
            .await
            .expect("accept backend session");
        read_startup_packet_bytes(&mut session_stream).await;
        session_stream
            .write_all(&backend_message(b'R', &0i32.to_be_bytes()))
            .await
            .expect("write AuthenticationOk");
        session_stream
            .write_all(&backend_message(b'S', b"search_path\0\"$user\", public\0"))
            .await
            .expect("write search_path ParameterStatus");
        let mut real_key_payload = Vec::with_capacity(8);
        real_key_payload.extend_from_slice(&real_key.process_id.to_be_bytes());
        real_key_payload.extend_from_slice(&real_key.secret_key.to_be_bytes());
        session_stream
            .write_all(&backend_message(b'K', &real_key_payload))
            .await
            .expect("write real BackendKeyData");
        session_stream
            .write_all(&backend_message(b'Z', b"I"))
            .await
            .expect("write ReadyForQuery");

        let (mut cancel_stream, _) = backend_listener
            .accept()
            .await
            .expect("accept backend cancel connection");
        let mut cancel_packet = [0u8; 16];
        cancel_stream
            .read_exact(&mut cancel_packet)
            .await
            .expect("read backend CancelRequest");
        cancel_packet
    });

    let axis_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test axis listener");
    let axis_addr = axis_listener.local_addr().expect("axis listener addr");
    let services = fixture.services.clone();
    let config = super::session::PgwireSessionConfig {
        upstream_connector: plaintext_upstream_connector(&backend_addr.to_string()),
        lab_mode: true,
        tls_acceptor: None,
    };
    let axis_server = tokio::spawn(async move {
        let (session_stream, session_peer) =
            axis_listener.accept().await.expect("accept normal client");
        let session_services = services.clone();
        let session_config = config.clone();
        let session_task = tokio::spawn(async move {
            PgwireSession::run(
                session_stream,
                session_peer,
                session_config,
                session_services,
            )
            .await
            .expect("normal session");
        });

        let (cancel_stream, cancel_peer) =
            axis_listener.accept().await.expect("accept cancel client");
        let cancel_task = tokio::spawn(async move {
            PgwireSession::run(cancel_stream, cancel_peer, config, services)
                .await
                .expect("cancel session");
        });
        (session_task, cancel_task)
    });

    let mut client = TcpStream::connect(axis_addr)
        .await
        .expect("connect normal client");
    client
        .write_all(&startup_packet("varux", "prod_main"))
        .await
        .expect("write startup packet");
    let authentication = read_backend_frame(&mut client)
        .await
        .expect("read AuthenticationOk")
        .expect("AuthenticationOk frame");
    let parameter_status = read_backend_frame(&mut client)
        .await
        .expect("read search_path ParameterStatus")
        .expect("ParameterStatus frame");
    assert_eq!(parameter_status.tag, b'S');
    assert_eq!(
        parameter_status.payload,
        b"search_path\0\"$user\", public\0"
    );
    let proxy_key_frame = read_backend_frame(&mut client)
        .await
        .expect("read proxy BackendKeyData")
        .expect("proxy BackendKeyData frame");
    let ready = read_backend_frame(&mut client)
        .await
        .expect("read ReadyForQuery")
        .expect("ReadyForQuery frame");
    assert_eq!(authentication.tag, b'R');
    assert_eq!(proxy_key_frame.tag, b'K');
    assert_eq!(ready.tag, b'Z');
    let proxy_key = CancelKey {
        process_id: i32::from_be_bytes(
            proxy_key_frame.payload[0..4]
                .try_into()
                .expect("proxy pid bytes"),
        ),
        secret_key: i32::from_be_bytes(
            proxy_key_frame.payload[4..8]
                .try_into()
                .expect("proxy secret bytes"),
        ),
    };
    assert_ne!(proxy_key, real_key);

    let mut cancel_client = TcpStream::connect(axis_addr)
        .await
        .expect("connect cancel client");
    cancel_client
        .write_all(&cancel_request_packet(
            proxy_key.process_id,
            proxy_key.secret_key,
        ))
        .await
        .expect("write proxy-key CancelRequest");
    let mut cancel_response = Vec::new();
    cancel_client
        .read_to_end(&mut cancel_response)
        .await
        .expect("read silent valid cancel close");
    assert!(cancel_response.is_empty());

    let backend_cancel_packet = fake_backend.await.expect("fake backend task");
    assert_eq!(
        backend_cancel_packet.to_vec(),
        cancel_request_packet(real_key.process_id, real_key.secret_key)
    );
    drop(client);
    let (session_task, cancel_task) = axis_server.await.expect("axis accept task");
    session_task.await.expect("normal session task");
    cancel_task.await.expect("cancel session task");
    assert!(fixture.services.cancel_registry.is_empty());

    let events = fixture.events();
    for event_type in [
        "AXIS_BACKEND_KEYDATA_INTERCEPTED",
        "AXIS_BACKEND_KEYDATA_SUBSTITUTED",
        "AXIS_CANCEL_REQUEST_RECEIVED",
        "AXIS_CANCEL_REQUEST_VALIDATED",
        "AXIS_CANCEL_FORWARDED_TO_BACKEND",
        "AXIS_CANCEL_BACKEND_RESULT",
    ] {
        assert!(
            events.iter().any(|event| event["event_type"] == event_type),
            "missing cancel audit event {event_type}"
        );
    }
    assert!(events.iter().all(|event| {
        event["payload"].get("backend_process_id").is_none()
            && event["payload"].get("backend_secret_key").is_none()
            && event["payload"].get("proxy_secret_key").is_none()
    }));
}

#[tokio::test]
async fn cancel_error_is_relayed_to_client_and_session_recovers() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    let backend_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake backend");
    let backend_addr = backend_listener.local_addr().expect("fake backend addr");
    let real_key = CancelKey {
        process_id: 42_424,
        secret_key: -91_919,
    };

    let fake_backend = tokio::spawn(async move {
        let (mut session_stream, _) = backend_listener
            .accept()
            .await
            .expect("accept backend session");
        read_startup_packet_bytes(&mut session_stream).await;
        session_stream
            .write_all(&backend_message(b'R', &0i32.to_be_bytes()))
            .await
            .expect("write AuthenticationOk");
        session_stream
            .write_all(&backend_message(b'S', b"search_path\0\"$user\", public\0"))
            .await
            .expect("write search_path ParameterStatus");
        let mut real_key_payload = Vec::with_capacity(8);
        real_key_payload.extend_from_slice(&real_key.process_id.to_be_bytes());
        real_key_payload.extend_from_slice(&real_key.secret_key.to_be_bytes());
        session_stream
            .write_all(&backend_message(b'K', &real_key_payload))
            .await
            .expect("write real BackendKeyData");
        session_stream
            .write_all(&backend_message(b'Z', b"I"))
            .await
            .expect("write ReadyForQuery");

        let mut query_frame = vec![0; 1024];
        let mut read_len = 0;
        while read_len < 8 {
            let n = session_stream
                .read(&mut query_frame[read_len..])
                .await
                .expect("read query frame");
            if n == 0 {
                break;
            }
            read_len += n;
        }
        let mut body = String::new();
        body.push_str("SELECT pg_sleep(30)");

        let (mut cancel_stream, _) = backend_listener
            .accept()
            .await
            .expect("accept backend cancel connection");
        let mut cancel_packet = [0u8; 16];
        cancel_stream
            .read_exact(&mut cancel_packet)
            .await
            .expect("read backend CancelRequest");

        session_stream
            .write_all(&error_response_frame(
                "57014",
                "canceling statement due to user request",
            ))
            .await
            .expect("write ErrorResponse 57014");
        session_stream
            .write_all(&backend_message(b'Z', b"I"))
            .await
            .expect("write ReadyForQuery after error");

        let mut select_frame = [0u8; 32];
        let mut select_len = 0;
        while select_len < 8 {
            let n = session_stream
                .read(&mut select_frame[select_len..])
                .await
                .expect("read SELECT 1 frame");
            if n == 0 {
                break;
            }
            select_len += n;
        }
        session_stream
            .write_all(&backend_message(b'C', b"SELECT 1\0"))
            .await
            .expect("write CommandComplete");
        session_stream
            .write_all(&backend_message(b'Z', b"I"))
            .await
            .expect("write ReadyForQuery after SELECT 1");

        (cancel_packet, read_len > 0)
    });

    let axis_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test axis listener");
    let axis_addr = axis_listener.local_addr().expect("axis listener addr");
    let services = fixture.services.clone();
    let config = super::session::PgwireSessionConfig {
        upstream_connector: plaintext_upstream_connector(&backend_addr.to_string()),
        lab_mode: true,
        tls_acceptor: None,
    };
    let axis_server = tokio::spawn(async move {
        let (session_stream, session_peer) =
            axis_listener.accept().await.expect("accept normal client");
        let session_services = services.clone();
        let session_config = config.clone();
        let session_task = tokio::spawn(async move {
            PgwireSession::run(
                session_stream,
                session_peer,
                session_config,
                session_services,
            )
            .await
            .expect("normal session");
        });

        let (cancel_stream, cancel_peer) =
            axis_listener.accept().await.expect("accept cancel client");
        let cancel_task = tokio::spawn(async move {
            PgwireSession::run(cancel_stream, cancel_peer, config, services)
                .await
                .expect("cancel session");
        });
        (session_task, cancel_task)
    });

    let mut client = TcpStream::connect(axis_addr)
        .await
        .expect("connect normal client");
    client
        .write_all(&startup_packet("varux", "prod_main"))
        .await
        .expect("write startup packet");
    read_backend_frame(&mut client)
        .await
        .expect("AuthenticationOk");
    let parameter_status = read_backend_frame(&mut client)
        .await
        .expect("read search_path ParameterStatus")
        .expect("ParameterStatus frame");
    assert_eq!(parameter_status.tag, b'S');
    assert_eq!(
        parameter_status.payload,
        b"search_path\0\"$user\", public\0"
    );
    let proxy_key_frame = read_backend_frame(&mut client)
        .await
        .expect("read proxy BackendKeyData")
        .expect("proxy BackendKeyData frame");
    read_backend_frame(&mut client)
        .await
        .expect("ReadyForQuery");
    assert_eq!(proxy_key_frame.tag, b'K');
    let proxy_key = CancelKey {
        process_id: i32::from_be_bytes(
            proxy_key_frame.payload[0..4]
                .try_into()
                .expect("proxy pid bytes"),
        ),
        secret_key: i32::from_be_bytes(
            proxy_key_frame.payload[4..8]
                .try_into()
                .expect("proxy secret bytes"),
        ),
    };

    client
        .write_all(&simple_query("SELECT pg_sleep(30)"))
        .await
        .expect("write long running query");
    tokio::time::sleep(Duration::from_millis(300)).await;

    let mut cancel_client = TcpStream::connect(axis_addr)
        .await
        .expect("connect cancel client");
    cancel_client
        .write_all(&cancel_request_packet(
            proxy_key.process_id,
            proxy_key.secret_key,
        ))
        .await
        .expect("write proxy-key CancelRequest");
    let mut cancel_response = Vec::new();
    cancel_client
        .read_to_end(&mut cancel_response)
        .await
        .expect("read silent cancel close");
    assert!(cancel_response.is_empty());

    let error_frame = read_backend_frame(&mut client)
        .await
        .expect("read cancel ErrorResponse")
        .expect("cancel ErrorResponse frame");
    assert_eq!(error_frame.tag, b'E');
    let fields = parse_error_response_fields(&error_frame.raw);
    assert_eq!(fields.get(&b'C').map(String::as_str), Some("57014"));

    let ready = read_backend_frame(&mut client)
        .await
        .expect("read ReadyForQuery after cancel error")
        .expect("ReadyForQuery frame");
    assert_eq!(ready.tag, b'Z');
    assert_eq!(ready.payload, b"I");

    client
        .write_all(&simple_query("SELECT 1"))
        .await
        .expect("write recovery query");
    let command_complete = read_backend_frame(&mut client)
        .await
        .expect("read CommandComplete")
        .expect("CommandComplete frame");
    assert_eq!(command_complete.tag, b'C');
    let ready_after_recovery = read_backend_frame(&mut client)
        .await
        .expect("read ReadyForQuery after recovery")
        .expect("ReadyForQuery frame");
    assert_eq!(ready_after_recovery.tag, b'Z');

    let (cancel_packet, query_seen) = fake_backend.await.expect("fake backend task");
    assert!(
        query_seen,
        "fake backend must have seen the long running query"
    );
    assert_eq!(
        cancel_packet.to_vec(),
        cancel_request_packet(real_key.process_id, real_key.secret_key)
    );
    drop(client);
    drop(cancel_client);
    let (session_task, cancel_task) = axis_server.await.expect("axis accept task");
    session_task.await.expect("normal session task");
    cancel_task.await.expect("cancel session task");
    assert!(fixture.services.cancel_registry.is_empty());

    let events = fixture.events();
    for event_type in [
        "AXIS_CANCEL_REQUEST_RECEIVED",
        "AXIS_CANCEL_REQUEST_VALIDATED",
        "AXIS_CANCEL_FORWARDED_TO_BACKEND",
    ] {
        assert!(
            events.iter().any(|event| event["event_type"] == event_type),
            "missing cancel audit event {event_type}"
        );
    }
}

#[tokio::test]
async fn test_copy_from_stdin_is_rejected_or_explicitly_blocked() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    let sql = "COPY orders FROM STDIN";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(4096);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("copy fail closed");

    assert_eq!(control, SessionControl::Continue);
    assert!(backend.written.is_empty());
    let client_bytes = read_available(&mut client_peer).await;
    let fields = parse_error_response_fields(&client_bytes);
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    assert_no_event(&fixture.events(), "AXIS_BACKEND_DISPATCHED");
}

#[tokio::test]
async fn test_copy_to_stdout_is_rejected_or_explicitly_blocked() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    let sql = "COPY orders TO STDOUT";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(4096);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("copy to fail closed");

    assert_eq!(control, SessionControl::Continue);
    assert!(backend.written.is_empty());
    let client_bytes = read_available(&mut client_peer).await;
    let frames = split_frames(&client_bytes);
    let fields = parse_error_response_fields(&frames[0]);
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    assert_no_event(&fixture.events(), "AXIS_BACKEND_DISPATCHED");
}

#[tokio::test]
async fn test_connection_remains_usable_after_copy_rejection() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let copy_sql = "COPY orders FROM STDIN";
    let copy_frame = simple_query(copy_sql);
    let control = session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(copy_sql, &copy_frame),
        )
        .await
        .expect("copy rejected");
    assert_eq!(control, SessionControl::Continue);
    assert!(backend.written.is_empty());
    assert_eq!(
        frontend_tags(&read_available(&mut client_peer).await),
        vec![b'E', b'Z']
    );

    let safe_sql = "SELECT 1";
    let safe_frame = simple_query(safe_sql);
    let control = session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(safe_sql, &safe_frame),
        )
        .await
        .expect("safe query after copy rejection");
    assert_eq!(control, SessionControl::Continue);
    assert_eq!(backend.written, safe_frame);
    assert_eq!(
        frontend_tags(&read_available(&mut client_peer).await),
        vec![b'C', b'Z']
    );
}

#[tokio::test]
async fn backend_write_failure_does_not_emit_backend_dispatched() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    let sql = "SELECT 1";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::failing_writes();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(4096);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("backend down");

    assert_eq!(control, SessionControl::Close);
    assert!(backend.written.is_empty());
    let events = fixture.events();
    assert_no_event(&events, "AXIS_BACKEND_DISPATCHED");
    assert!(events
        .iter()
        .any(|event| event["event_type"] == "AXIS_BACKEND_FAILED"));
    let client_bytes = read_available(&mut client_peer).await;
    let fields = parse_error_response_fields(&client_bytes);
    assert_eq!(fields.get(&b'C'), Some(&"08006".to_string()));
}

#[tokio::test]
async fn audit_unavailable_blocks_before_backend_write() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    fixture.audit_logger.set_fail_commits(true);
    let sql = "UPDATE orders SET status = 'x' WHERE id = 1 AND tenant_id = 'acme'";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(4096);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("audit fail closed");

    assert_eq!(control, SessionControl::Close);
    assert!(backend.written.is_empty());
    let client_bytes = read_available(&mut client_peer).await;
    let fields = parse_error_response_fields(&client_bytes);
    assert_eq!(fields.get(&b'C'), Some(&"XX000".to_string()));
}

#[tokio::test]
async fn audit_corrupt_never_permits_allow_forwarding() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    append_corrupt_wal_tail(&fixture.wal_path);
    let sql = "SELECT 1";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(4096);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("audit corrupt fail closed");

    assert_eq!(control, SessionControl::Close);
    assert!(backend.written.is_empty());
    let client_bytes = read_available(&mut client_peer).await;
    let fields = parse_error_response_fields(&client_bytes);
    assert_eq!(fields.get(&b'C'), Some(&"XX000".to_string()));
    assert!(fields
        .get(&b'D')
        .is_some_and(|detail| detail.contains("audit_storage_corrupt")));
    assert_eq!(
        fixture.audit_logger.integrity_snapshot().health,
        crate::audit::logger::AuditIntegrityHealth::Critical
    );
}

#[tokio::test]
async fn startup_audit_corrupt_fails_closed_with_actionable_error() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    append_corrupt_wal_tail(&fixture.wal_path);

    let axis_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test axis listener");
    let axis_addr = axis_listener.local_addr().expect("axis listener addr");
    let services = fixture.services.clone();
    let config = super::session::PgwireSessionConfig {
        upstream_connector: plaintext_upstream_connector("127.0.0.1:1"),
        lab_mode: true,
        tls_acceptor: None,
    };
    let server = tokio::spawn(async move {
        let (stream, peer_addr) = axis_listener.accept().await.expect("accept client");
        PgwireSession::run(stream, peer_addr, config, services)
            .await
            .expect("session exits cleanly after fail-closed startup");
    });

    let mut client = TcpStream::connect(axis_addr)
        .await
        .expect("connect to test axis listener");
    client
        .write_all(&startup_packet("varux", "prod_main"))
        .await
        .expect("write startup packet");

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
        .await
        .expect("startup error response timeout")
        .expect("read startup error response");
    buf.truncate(n);
    let fields = parse_error_response_fields(&buf);

    assert_eq!(fields.get(&b'C'), Some(&"XX000".to_string()));
    assert!(fields
        .get(&b'D')
        .is_some_and(|detail| detail.contains("audit_storage_corrupt")));
    assert!(fields
        .get(&b'H')
        .is_some_and(|hint| hint.contains("audit WAL") && hint.contains("operator logs")));

    server.await.expect("server task");
    assert_eq!(
        fixture.audit_logger.integrity_snapshot().health,
        crate::audit::logger::AuditIntegrityHealth::Critical
    );
}

#[tokio::test]
async fn policy_unavailable_blocks_before_backend_write() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    let policy_lock = fixture.services.policy.clone();
    let old_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let _ = std::panic::catch_unwind(|| {
        let _guard = policy_lock.write().expect("write lock");
        panic!("poison active policy lock for test");
    });
    std::panic::set_hook(old_hook);
    let sql = "SELECT 1";
    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(4096);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("policy fail closed");

    assert_eq!(control, SessionControl::Close);
    assert!(backend.written.is_empty());
    let client_bytes = read_available(&mut client_peer).await;
    let fields = parse_error_response_fields(&client_bytes);
    assert_eq!(fields.get(&b'C'), Some(&"XX000".to_string()));
}

#[tokio::test]
async fn block_inside_transaction_poison_closes_and_only_sends_safety_rollback() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let sql = "DELETE FROM accounts";
    let frame = simple_query(sql);
    let rollback_frame = build_simple_query_frame("ROLLBACK");
    let mut session = fixture.session(PgSessionState::InTransaction);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"ROLLBACK\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, _client_peer) = tokio::io::duplex(4096);

    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("transaction poison");

    assert_eq!(control, SessionControl::Close);
    assert_eq!(backend.written, rollback_frame);
    assert_ne!(backend.written, frame);
    let events = fixture.events();
    assert_no_event(&events, "AXIS_BACKEND_DISPATCHED");
    assert!(events
        .iter()
        .any(|event| event["event_type"] == "AXIS_SAFETY_ROLLBACK_ISSUED"));
}

#[test]
fn error_response_has_required_postgresql_fields() {
    let error: PgErrorResponse = pg_error(
        PgwireErrorKind::ApprovalRequired,
        "req_unit",
        "REQUIRE_APPROVAL",
        "write_requires_approval",
        Some("approval_unit"),
    );

    let bytes = error.to_bytes();
    let fields = parse_error_response_fields(&bytes);

    assert_eq!(fields.get(&b'S'), Some(&"ERROR".to_string()));
    assert_eq!(fields.get(&b'V'), Some(&"ERROR".to_string()));
    assert_eq!(fields.get(&b'C'), Some(&"P0001".to_string()));
    assert!(fields
        .get(&b'M')
        .is_some_and(|message| message.contains("approval")));
    assert!(fields
        .get(&b'D')
        .is_some_and(|detail| detail.contains("axis_request_id=req_unit")
            && detail.contains("approval_ticket_id=approval_unit")));
    assert!(fields.get(&b'H').is_some_and(|hint| !hint.is_empty()));
}

#[derive(Default)]
struct RecordingBackend {
    written: Vec<u8>,
    frames: VecDeque<BackendFrame>,
    fail_writes: bool,
    phase: ChannelPhase,
    permits: Option<PermitSession>,
}

impl RecordingBackend {
    fn with_frames(frames: Vec<BackendFrame>) -> Self {
        Self {
            frames: frames.into(),
            ..Self::default()
        }
    }

    fn failing_writes() -> Self {
        Self {
            fail_writes: true,
            ..Self::default()
        }
    }
}

impl RecordingBackend {
    fn permits_mut(&mut self) -> &mut PermitSession {
        self.permits.get_or_insert_with(|| {
            PermitSession::new(
                "test-session",
                PermitEpochs {
                    policy: 0,
                    session_state: 0,
                },
            )
        })
    }
}

impl BackendTransport for RecordingBackend {
    fn permits(&mut self) -> &mut PermitSession {
        self.permits_mut()
    }

    fn send<'a>(&'a mut self, permit: UpstreamPermit) -> BackendIoFuture<'a, ()> {
        Box::pin(async move {
            // The mock keeps the permit contract visible: bytes arrive only by
            // consuming a permit, and a consumed permit cannot be replayed.
            let bytes = permit.into_grant().bytes().to_vec();
            if self.fail_writes {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "injected backend write failure",
                ));
            }
            self.written.extend_from_slice(&bytes);
            Ok(())
        })
    }

    fn read_frame<'a>(&'a mut self) -> BackendIoFuture<'a, Option<BackendFrame>> {
        Box::pin(async move { Ok(self.frames.pop_front()) })
    }

    fn bytes_written(&self) -> usize {
        self.written.len()
    }

    fn phase(&self) -> ChannelPhase {
        self.phase
    }

    fn note_authenticated(&mut self) {
        self.phase = ChannelPhase::Command;
    }

    fn shutdown_and_drain<'a>(
        &'a mut self,
        _drain_timeout: std::time::Duration,
    ) -> BackendIoFuture<'a, ()> {
        Box::pin(async move { Ok(()) })
    }
}

struct Fixture {
    services: PgwireServices,
    audit_logger: Arc<AuditLogger>,
    approval_store: Arc<ApprovalStore>,
    wal_path: PathBuf,
    temp_dir: PathBuf,
}

impl Fixture {
    fn new(policy: Policy) -> Self {
        let temp_dir = std::env::temp_dir().join(format!("axis-pgwire-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&temp_dir).expect("create temp dir");
        let wal_path = temp_dir.join("audit.wal");
        let approval_path = temp_dir.join("approvals.sqlite");
        let audit_logger = Arc::new(AuditLogger::new(&wal_path).expect("audit logger"));
        let approval_store = Arc::new(ApprovalStore::new(&approval_path).expect("approval store"));
        let active_policy = Arc::new(active_policy(policy));
        let services = PgwireServices {
            policy: Arc::new(RwLock::new(active_policy)),
            audit_logger: audit_logger.clone(),
            approval_store: approval_store.clone(),
            operating_mode: OperatingMode::Enforce,
            pg_catalog: Some(crate::gate::test_catalog::resolver()),
            default_db: "prod_main".to_string(),
            max_sql_bytes: 262_144,
            max_batch_items: 256,
            cancel_registry: Arc::new(CancelRegistry::new()),
        };
        Self {
            services,
            audit_logger,
            approval_store,
            wal_path,
            temp_dir,
        }
    }

    fn session(&self, state: PgSessionState) -> PgwireSession {
        let mut session =
            PgwireSession::new(self.services.clone(), "127.0.0.1:55000".to_string(), state);
        session.fixture_backend_session(
            crate::gate::test_catalog::ROLE,
            &backend_frame(b'S', b"search_path\0\"$user\", public\0"),
        );
        session
    }

    fn with_max_batch_items(mut self, max_batch_items: usize) -> Self {
        self.services.max_batch_items = max_batch_items;
        self
    }

    fn events(&self) -> Vec<Value> {
        fs::read_to_string(&self.wal_path)
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("audit json"))
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

fn policy_with_defaults(read: Option<Decision>, write: Decision, ddl: Decision) -> Policy {
    Policy {
        schema_version: "1.0".to_string(),
        policy_version: "test-policy-v1".to_string(),
        defaults: PolicyDefaults { read, write, ddl },
        write_rules: vec![],
        risk_tags: vec![],
    }
}

fn active_policy(policy: Policy) -> ActivePolicy {
    ActivePolicy {
        policy,
        metadata: ActivePolicyMetadata {
            manifest_version: 1,
            policy_id: "test-policy".to_string(),
            policy_version: "test-policy-v1".to_string(),
            policy_path: PathBuf::from("test-policy.json"),
            policy_sha256: "test-sha256".to_string(),
            loaded_at: chrono::Utc::now(),
            loaded_from_manifest: PathBuf::from("test-manifest.json"),
            environment: Some("test".to_string()),
            previous_policy_version: None,
            rollback_policy: None,
            rollback_sha256: None,
        },
    }
}

fn simple_query(sql: &str) -> Vec<u8> {
    build_simple_query_frame(sql)
}

fn query_message(sql: &str, frame: &[u8]) -> super::interceptor::SimpleQueryMessage {
    super::interceptor::SimpleQueryMessage {
        sql: sql.to_string(),
        original_frame: frame.to_vec(),
        message_len_bytes: frame.len(),
    }
}

fn frontend_frame(raw: Vec<u8>) -> FrontendFrame {
    assert!(raw.len() >= 5, "frontend frame too short");
    FrontendFrame {
        tag: raw[0],
        payload: raw[5..].to_vec(),
        raw,
    }
}

fn backend_frame(tag: u8, payload: &[u8]) -> BackendFrame {
    BackendFrame {
        tag,
        payload: payload.to_vec(),
        raw: backend_message(tag, payload),
    }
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

fn backend_error_payload(sqlstate: &'static str, message: &'static str) -> Vec<u8> {
    PgErrorResponse {
        severity: "ERROR",
        sqlstate,
        message: message.to_string(),
        detail: String::new(),
        hint: String::new(),
    }
    .to_bytes()[5..]
        .to_vec()
}

fn frontend_tags(bytes: &[u8]) -> Vec<u8> {
    split_frames(bytes)
        .iter()
        .filter_map(|frame| frame.first().copied())
        .collect()
}

fn split_frames(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    let mut index = 0;
    while bytes.len().saturating_sub(index) >= 5 {
        let len = i32::from_be_bytes(
            bytes[index + 1..index + 5]
                .try_into()
                .expect("frame length bytes"),
        );
        if len < 4 {
            break;
        }
        let end = index + 1 + len as usize;
        if end > bytes.len() {
            break;
        }
        frames.push(bytes[index..end].to_vec());
        index = end;
    }
    frames
}

fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

async fn read_available(stream: &mut DuplexStream) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(Duration::from_millis(50), stream.read(&mut buf)).await {
        Ok(Ok(n)) => {
            buf.truncate(n);
            buf
        }
        _ => Vec::new(),
    }
}

fn assert_event_order(events: &[Value], expected: &[&str]) {
    let actual: Vec<String> = events
        .iter()
        .filter_map(|event| event["event_type"].as_str().map(ToString::to_string))
        .collect();
    assert_eq!(actual, expected);
}

fn assert_no_event(events: &[Value], event_type: &str) {
    assert!(
        !events
            .iter()
            .any(|event| event["event_type"].as_str() == Some(event_type)),
        "unexpected event type {event_type}"
    );
}

fn event<'a>(events: &'a [Value], event_type: &str) -> &'a Value {
    events
        .iter()
        .find(|event| event["event_type"].as_str() == Some(event_type))
        .unwrap_or_else(|| panic!("missing event type {event_type}"))
}

fn event_all(events: &[Value], event_type: &str) -> Vec<Value> {
    events
        .iter()
        .filter(|event| event["event_type"].as_str() == Some(event_type))
        .cloned()
        .collect()
}

fn append_corrupt_wal_tail(path: &PathBuf) {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open WAL for corrupt tail append");
    writeln!(file, "{{not valid json").expect("append corrupt WAL tail");
    file.flush().expect("flush corrupt WAL tail");
}

fn startup_packet(user: &str, database: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&196_608i32.to_be_bytes());
    payload.extend_from_slice(b"user\0");
    payload.extend_from_slice(user.as_bytes());
    payload.push(0);
    payload.extend_from_slice(b"database\0");
    payload.extend_from_slice(database.as_bytes());
    payload.push(0);
    payload.push(0);

    let len = (payload.len() + 4) as i32;
    let mut packet = Vec::with_capacity(len as usize);
    packet.extend_from_slice(&len.to_be_bytes());
    packet.extend_from_slice(&payload);
    packet
}

fn cancel_request_packet(pid: i32, secret_key: i32) -> Vec<u8> {
    let mut packet = Vec::with_capacity(16);
    packet.extend_from_slice(&16i32.to_be_bytes());
    packet.extend_from_slice(&CANCEL_REQUEST_CODE.to_be_bytes());
    packet.extend_from_slice(&pid.to_be_bytes());
    packet.extend_from_slice(&secret_key.to_be_bytes());
    packet
}

fn error_response_frame(sqlstate: &str, message: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(b'S');
    payload.extend_from_slice(b"ERROR\0");
    payload.push(b'C');
    payload.extend_from_slice(sqlstate.as_bytes());
    payload.push(0);
    payload.push(b'M');
    payload.extend_from_slice(message.as_bytes());
    payload.push(0);
    payload.push(0);
    let len = (payload.len() + 4) as i32;
    let mut frame = Vec::with_capacity(1 + len as usize);
    frame.push(b'E');
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

async fn read_startup_packet_bytes(stream: &mut TcpStream) -> Vec<u8> {
    let mut len_bytes = [0u8; 4];
    stream
        .read_exact(&mut len_bytes)
        .await
        .expect("read startup length");
    let len = i32::from_be_bytes(len_bytes) as usize;
    let mut packet = Vec::with_capacity(len);
    packet.extend_from_slice(&len_bytes);
    let mut payload = vec![0u8; len - 4];
    stream
        .read_exact(&mut payload)
        .await
        .expect("read startup payload");
    packet.extend_from_slice(&payload);
    packet
}

fn pg_cte_baseline_fixture() -> Fixture {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let active = crate::policy::manifest::load_validated_active_policy(
        &root.join("policies"),
        &root.join("policies/policy_manifest.json"),
        "prod_main",
    )
    .expect("baseline policy");
    Fixture::new(active.policy)
}

#[tokio::test]
async fn baseline_scoped_update_requires_approval_without_actor_type() {
    let fixture = pg_cte_baseline_fixture();
    let sql = "UPDATE orders SET total = 10 WHERE tenant_id = 'acme' AND id = 7";
    let built = build_envelope(
        sql,
        &metadata_for("scoped-update"),
        PgSessionState::Idle,
        "prod_main",
    )
    .expect("scoped UPDATE envelope");
    assert!(built.context.actor_type.is_none());
    assert_eq!(
        built.context.scope,
        crate::gate::classifier::ScopeEstimate::Single
    );

    let frame = simple_query(sql);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"UPDATE 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut peer) = tokio::io::duplex(8192);
    session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("scoped UPDATE protocol step");

    let events = fixture.events();
    let evaluated = event(&events, "AXIS_POLICY_EVALUATED");
    println!("SCOPED_UPDATE_POLICY {evaluated}");
    assert_eq!(evaluated["decision"], "REQUIRE_APPROVAL");
    assert_eq!(evaluated["matched_rule"], "baseline.update.scoped_allow");
    assert_eq!(evaluated["reason_code"], "scoped_update_requires_approval");
    assert!(backend.written.is_empty());
    assert_no_event(&events, "AXIS_BACKEND_DISPATCHED");
    assert_eq!(fixture.approval_store.list().len(), 1);
    let fields = parse_error_response_fields(&read_available(&mut peer).await);
    assert_eq!(fields.get(&b'C'), Some(&"P0001".to_string()));
}

#[tokio::test]
async fn pg_cte_bind_blocks_before_backend_dispatch() {
    let fixture = pg_cte_baseline_fixture();
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);
    let sql = "WITH d AS (DELETE FROM accounts RETURNING id) UPDATE accounts SET status='ok' WHERE tenant_id=$1 AND id=$2";
    for raw in [
        build_parse_frame("cte", sql, &[25, 23]),
        build_bind_frame("cte_portal", "cte", &[0], &[Some(b"acme"), Some(b"7")], &[]),
        build_execute_frame("cte_portal", 0),
        build_sync_frame(),
    ] {
        session
            .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(raw))
            .await
            .expect("protocol step");
    }
    assert_eq!(frontend_tags(&backend.written), vec![b'P', b'E', b'S']);
    let client_bytes = read_available(&mut client_peer).await;
    let frames = split_frames(&client_bytes);
    let error = frames
        .iter()
        .find(|frame| frame.first() == Some(&b'E'))
        .expect("policy error frame");
    let fields = parse_error_response_fields(error);
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    let events = fixture.events();
    let evaluated = event(&events, "AXIS_POLICY_EVALUATED");
    println!("PG_CTE_BIND_POLICY {evaluated}");
    assert_eq!(evaluated["reason_code"], "cte_write_blocked");
    assert_no_event(&events, "AXIS_BACKEND_DISPATCHED");
    let block = event(&events, "AXIS_BLOCK_APPLIED");
    assert_eq!(block["payload"]["backend_forwarded"], false);
    assert_eq!(block["payload"]["tcp_bytes_forwarded"], 0);
}

#[tokio::test]
async fn pg_cte_sql_prepare_execute_rechecks_inner_query() {
    let fixture = pg_cte_baseline_fixture();
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'C', b"PREPARE\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);
    let prepare = "PREPARE cte AS WITH d AS (DELETE FROM accounts RETURNING id) UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7";
    let frame = simple_query(prepare);
    session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(prepare, &frame),
        )
        .await
        .expect("prepare only");
    let _ = read_available(&mut client_peer).await;
    println!(
        "PREPARE_REGRESSION name=cte events={}",
        serde_json::to_string(&fixture.events()).expect("serialize diagnostic events")
    );
    assert!(session.has_prepared_sql("cte"));
    backend.frames.clear();
    backend.written.clear();
    let execute = "EXECUTE cte";
    let frame = simple_query(execute);
    session
        .handle_simple_query(
            &mut axis_client,
            &mut backend,
            query_message(execute, &frame),
        )
        .await
        .expect("execute denied");
    assert!(backend.written.is_empty());
    let fields = parse_error_response_fields(&read_available(&mut client_peer).await);
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    let events = fixture.events();
    let denied = events
        .iter()
        .find(|event| {
            event["event_type"] == "AXIS_POLICY_EVALUATED"
                && event["reason_code"] == "cte_write_blocked"
        })
        .expect("inner query evaluated");
    println!("PG_CTE_PREPARED_POLICY {denied}");
}

#[tokio::test]
async fn pg_function_opaque_bind_blocks_before_backend_dispatch() {
    let fixture = pg_cte_baseline_fixture();
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(
            b'E',
            &backend_error_payload("34000", "portal does not exist"),
        ),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);
    let sql = "SELECT purge_accounts($1, $2)";
    for raw in [
        build_parse_frame("cte", sql, &[25, 23]),
        build_bind_frame("cte_portal", "cte", &[0], &[Some(b"acme"), Some(b"7")], &[]),
        build_execute_frame("cte_portal", 0),
        build_sync_frame(),
    ] {
        session
            .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(raw))
            .await
            .expect("protocol step");
    }
    assert_eq!(frontend_tags(&backend.written), vec![b'P', b'E', b'S']);
    let client_bytes = read_available(&mut client_peer).await;
    let frames = split_frames(&client_bytes);
    let error = frames
        .iter()
        .find(|frame| frame.first() == Some(&b'E'))
        .expect("policy error frame");
    let fields = parse_error_response_fields(error);
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    let events = fixture.events();
    let evaluated = event(&events, "AXIS_POLICY_EVALUATED");
    println!("PG_FUNCTION_BIND_POLICY {evaluated}");
    assert_eq!(evaluated["reason_code"], "function_call_requires_approval");
    assert_no_event(&events, "AXIS_BACKEND_DISPATCHED");
    let block = event(&events, "AXIS_BLOCK_APPLIED");
    assert_eq!(block["payload"]["backend_forwarded"], false);
    assert_eq!(block["payload"]["tcp_bytes_forwarded"], 0);
}

#[tokio::test]
async fn pg_function_red_ignores_unconditional_allow_policy() {
    let mut policy = policy_with_defaults(Some(Decision::Allow), Decision::Allow, Decision::Allow);
    policy.write_rules=serde_json::from_value(serde_json::json!([{"id":"allow_everything","match":{},"decision":"ALLOW","reason_code":"custom_allow"}])).unwrap();
    let fixture = Fixture::new(policy);
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);
    let sql = "SELECT pg_catalog.pg_read_file('/tmp/probe')";
    let frame = simple_query(sql);
    session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .unwrap();
    assert!(backend.written.is_empty());
    let bytes = read_available(&mut client_peer).await;
    let frames = split_frames(&bytes);
    let error = frames
        .iter()
        .find(|f| f.first() == Some(&b'E'))
        .expect("classifier block");
    assert_eq!(
        parse_error_response_fields(error).get(&b'C'),
        Some(&"42501".to_string())
    );
    let events = fixture.events();
    println!("PG_RED_CUSTOM_ALLOW {}", serde_json::json!(events));
    assert_no_event(&events, "AXIS_BACKEND_DISPATCHED");
    let rejected = event(&events, "AXIS_POLICY_EVALUATED");
    assert_eq!(rejected["decision"], "BLOCK");
    assert_eq!(rejected["matched_rule"], "parser.unsupported_sql_shape");
    assert_ne!(rejected["matched_rule"], "allow_everything");
}

// The direct target orders is ALLOW in legacy; only catalog FK closure adds
// payments, whose policy is BLOCK. These must fail with a legacy-only EXECUTE.
#[tokio::test]
async fn prepared_execute_catalog_proof_simple() {
    prepared_execute_catalog_proof(false).await;
}

#[tokio::test]
async fn prepared_execute_catalog_proof_extended() {
    prepared_execute_catalog_proof(true).await;
}

async fn prepared_execute_catalog_proof(extended: bool) {
    let legacy =
        axis_policy::evaluator::PolicyEvaluator::new(&crate::gate::test_catalog::cascade_policy())
            .evaluate(
                &crate::gate::test_catalog::proof_context("DELETE FROM orders WHERE id=1"),
                OperatingMode::Enforce,
            );
    assert_eq!(legacy.decision, Decision::Allow);
    println!(
        "PREPARED_EXECUTE_LEGACY extended={extended} decision={:?}",
        legacy.decision
    );
    let mut fixture = Fixture::new(crate::gate::test_catalog::cascade_policy());
    fixture.services.pg_catalog = Some(crate::gate::test_catalog::cascade_resolver());
    let mut session = fixture.session(PgSessionState::Idle);
    let prepare = "PREPARE risky_delete AS DELETE FROM orders WHERE id = 1";
    let mut backend = RecordingBackend::with_frames(if extended {
        vec![
            backend_frame(b'1', b""),
            backend_frame(b'2', b""),
            backend_frame(b'C', b"PREPARE\0"),
            backend_frame(b'Z', b"I"),
        ]
    } else {
        vec![backend_frame(b'C', b"PREPARE\0"), backend_frame(b'Z', b"I")]
    });
    let (mut client, mut peer) = tokio::io::duplex(16384);
    if extended {
        for raw in [
            build_parse_frame("prepare_stmt", prepare, &[]),
            build_bind_frame("prepare_portal", "prepare_stmt", &[], &[], &[]),
            build_execute_frame("prepare_portal", 0),
            build_sync_frame(),
        ] {
            session
                .handle_frontend_frame(&mut client, &mut backend, frontend_frame(raw))
                .await
                .unwrap();
        }
    } else {
        let frame = simple_query(prepare);
        session
            .handle_simple_query(&mut client, &mut backend, query_message(prepare, &frame))
            .await
            .unwrap();
    }
    let _ = read_available(&mut peer).await;
    assert!(session.has_prepared_sql("risky_delete"));
    backend.written.clear();
    backend.frames.clear();
    if extended {
        backend.frames.extend([
            backend_frame(b'1', b""),
            backend_frame(
                b'E',
                &backend_error_payload("34000", "portal does not exist"),
            ),
            backend_frame(b'Z', b"I"),
        ]);
        for raw in [
            build_parse_frame("exec_stmt", "EXECUTE risky_delete", &[]),
            build_bind_frame("exec_portal", "exec_stmt", &[], &[], &[]),
            build_execute_frame("exec_portal", 0),
            build_sync_frame(),
        ] {
            session
                .handle_frontend_frame(&mut client, &mut backend, frontend_frame(raw))
                .await
                .unwrap();
        }
        assert_eq!(frontend_tags(&backend.written), vec![b'P', b'E', b'S']);
    } else {
        let sql = "EXECUTE risky_delete";
        let frame = simple_query(sql);
        session
            .handle_simple_query(&mut client, &mut backend, query_message(sql, &frame))
            .await
            .unwrap();
        assert!(backend.written.is_empty());
    }
    let frames = split_frames(&read_available(&mut peer).await);
    let fields = frames
        .iter()
        .find(|f| f.first() == Some(&b'E'))
        .map(|f| parse_error_response_fields(f))
        .expect("policy error");
    assert_eq!(fields.get(&b'C'), Some(&"42501".to_string()));
    let events = fixture.events();
    let evaluated = events
        .iter()
        .find(|e| {
            e["event_type"] == "AXIS_POLICY_EVALUATED"
                && e["reason_code"] == "cascade_child_blocked"
        })
        .expect("catalog closure policy decision");
    println!("PREPARED_EXECUTE_CATALOG extended={extended} policy={evaluated}");
    assert_eq!(evaluated["decision"], "BLOCK");
}

// ==========================================================================
// Faz 8B-2 — UpstreamChannel permit mühürleri, sayım eşitliği, Execute
// yeniden kararı ve aynı Sync içindeki RESET ALL penceresi.
// ==========================================================================

/// Reads the leading cstring of a frontend frame payload.
fn portal_of(frame: &[u8]) -> String {
    let payload = &frame[5..];
    let end = payload.iter().position(|byte| *byte == 0).expect("cstring");
    String::from_utf8_lossy(&payload[..end]).to_string()
}

fn permit_session(id: &str) -> PermitSession {
    PermitSession::new(
        id,
        PermitEpochs {
            policy: 0,
            session_state: 0,
        },
    )
}

fn metadata_for(session_id: &str) -> crate::pgwire::envelope::PgwireSessionMetadata {
    crate::pgwire::envelope::PgwireSessionMetadata {
        session_id: session_id.to_string(),
        client_addr: "127.0.0.1:55000".to_string(),
        target_database: Some("prod_main".to_string()),
        unauthenticated_claimed_db_user: Some(crate::gate::test_catalog::ROLE.to_string()),
        application_name_client_claimed: None,
    }
}

/// Runs the real bridge so a permit test never hand-crafts an `Allow`.
fn sealed_for(fixture: &Fixture, sql: &str) -> SealedPgDecision {
    let built = build_envelope(
        sql,
        &metadata_for("permit-test"),
        PgSessionState::Idle,
        "prod_main",
    )
    .expect("envelope");
    let active = fixture.services.policy.read().expect("policy lock").clone();
    crate::gate::pg_policy_bridge::evaluate_pg_sealed(
        &built.context,
        &active,
        OperatingMode::Enforce,
        fixture.services.pg_catalog.as_deref(),
        Some("\"$user\", public"),
        Some(crate::gate::test_catalog::ROLE),
    )
}

async fn loopback_peer() -> (String, tokio::net::TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr").to_string();
    (addr, listener)
}

#[tokio::test]
async fn channel_forwards_permit_bytes_verbatim_and_accounts_every_frame() {
    let (addr, listener) = loopback_peer().await;
    let connector = plaintext_upstream_connector(&addr);
    let mut channel = UpstreamChannel::connect(&connector, "session-a")
        .await
        .expect("channel");
    let peer = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut sink = Vec::new();
        let _ = tokio::io::AsyncReadExt::read_to_end(&mut socket, &mut sink).await;
        sink
    });

    let startup = vec![0, 0, 0, 8, 0, 3, 0, 0];
    let terminate = vec![b'X', 0, 0, 0, 4];
    let first = mint_startup(&startup, channel.permits()).expect("startup permit");
    channel.send(first).await.expect("send startup");
    channel.note_authenticated();
    let second = mint_terminate(&terminate, channel.permits()).expect("terminate permit");
    channel.send(second).await.expect("send terminate");
    drop(channel);

    let received = tokio::time::timeout(Duration::from_secs(2), peer)
        .await
        .expect("peer")
        .expect("peer join");
    let mut expected = startup.clone();
    expected.extend_from_slice(&terminate);
    assert_eq!(
        received, expected,
        "permit bytes must reach the wire verbatim"
    );
}

#[tokio::test]
async fn channel_rejects_stale_and_foreign_permits_without_writing_bytes() {
    let (addr, listener) = loopback_peer().await;
    let connector = plaintext_upstream_connector(&addr);
    let mut channel = UpstreamChannel::connect(&connector, "session-a")
        .await
        .expect("channel");
    let mut peer_socket = {
        let accept = tokio::spawn(async move { listener.accept().await.map(|(s, _)| s) });
        accept.await.expect("join").expect("accept")
    };

    // A permit reserved on another channel's sequence owner is foreign.
    let mut foreign = permit_session("session-b");
    let foreign_permit = mint_startup(&[0, 0, 0, 8, 0, 3, 0, 0], &mut foreign).expect("mint");
    assert_eq!(
        channel
            .send(foreign_permit)
            .await
            .expect_err("foreign permit must not write")
            .kind(),
        io::ErrorKind::InvalidInput
    );

    // Sending a newer sequence first makes the older one permanently stale:
    // a consumed-looking permit can never be replayed onto the socket.
    let older = mint_startup(&[0, 0, 0, 8, 0, 3, 0, 0], channel.permits()).expect("mint");
    let newer = mint_terminate(&[b'X', 0, 0, 0, 4], channel.permits()).expect("mint");
    channel.send(newer).await.expect("newer send");
    assert_eq!(
        channel
            .send(older)
            .await
            .expect_err("stale permit must not write")
            .kind(),
        io::ErrorKind::InvalidInput
    );

    // Only the one accepted send may appear on the socket: the rejected permits
    // must contribute zero bytes, so the stream holds exactly 5 bytes.
    let mut observed = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(2), peer_socket.read(&mut observed))
        .await
        .expect("one frame arrives")
        .expect("read");
    assert_eq!(read, 5, "only the accepted permit may reach the socket");
    assert!(
        tokio::time::timeout(
            Duration::from_millis(150),
            peer_socket.read(&mut observed[..1])
        )
        .await
        .is_err(),
        "a rejected permit must put no further bytes on the socket"
    );
}

#[tokio::test]
async fn channel_phase_rejects_startup_permit_after_authentication() {
    let (addr, listener) = loopback_peer().await;
    let connector = plaintext_upstream_connector(&addr);
    let mut channel = UpstreamChannel::connect(&connector, "session-a")
        .await
        .expect("channel");
    drop(tokio::spawn(async move { listener.accept().await }));

    let permit = mint_startup(&[0, 0, 0, 8, 0, 3, 0, 0], channel.permits()).expect("mint");
    channel.note_authenticated();
    assert_eq!(channel.phase(), ChannelPhase::Command);
    assert_eq!(
        channel
            .send(permit)
            .await
            .expect_err("startup after auth must be refused")
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(channel.bytes_written(), 0);
    assert!(channel.sent_frames().is_empty());
}

#[tokio::test]
async fn channel_sends_are_recorded_per_kind_with_decision_digest() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let (addr, listener) = loopback_peer().await;
    let connector = plaintext_upstream_connector(&addr);
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut sink = Vec::new();
        let _ = tokio::io::AsyncReadExt::read_to_end(&mut socket, &mut sink).await;
    });
    let mut channel = UpstreamChannel::connect(&connector, "session-a")
        .await
        .expect("channel");
    channel.note_authenticated();
    let sealed = sealed_for(&fixture, "SELECT 1");
    let frame = build_simple_query_frame("SELECT 1");
    let permit = mint_query(
        QueryProof {
            frame_sql: "SELECT 1",
            sealed: std::slice::from_ref(&sealed),
        },
        &frame,
        channel.permits(),
    )
    .expect("query permit");
    use sha2::{Digest as _, Sha256};
    let mut expected_digest = Sha256::new();
    expected_digest.update(b"axis-pg-query-permit-v1\0");
    expected_digest.update(sealed.digest());
    channel.send(permit).await.expect("send");
    let sent = channel.sent_frames().to_vec();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].kind, "query");
    assert_eq!(sent[0].seq, 1);
    assert_eq!(sent[0].bytes, frame.len());
    assert_eq!(
        sent[0].decision_digest,
        Some(<[u8; 32]>::try_from(&expected_digest.finalize()[..]).expect("digest"))
    );
    assert_eq!(channel.sent_bytes(), channel.bytes_written());
}

#[test]
fn mints_refuse_bytes_that_do_not_match_their_authorisation() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = permit_session("permit-test");

    // Query: exact SQL binding.
    let sealed = sealed_for(&fixture, "SELECT 1");
    let wrong = build_simple_query_frame("DROP TABLE accounts");
    assert!(matches!(
        mint_query(
            QueryProof {
                frame_sql: "SELECT 1",
                sealed: std::slice::from_ref(&sealed),
            },
            &wrong,
            &mut session
        ),
        Err(PermitError::ByteMismatch)
    ));
    // A decision-free proof never yields a query permit.
    assert!(matches!(
        mint_query(
            QueryProof {
                frame_sql: "SELECT 1",
                sealed: &[],
            },
            &build_simple_query_frame("SELECT 1"),
            &mut session
        ),
        Err(PermitError::NotAllowed(_))
    ));

    // Bind: portal and statement names are re-read from the frame.
    let bind = build_bind_frame("portal1", "stmt1", &[0], &[Some(b"1")], &[0]);
    assert!(matches!(
        mint_bind(&sealed, "other", "stmt1", &bind, &mut session),
        Err(PermitError::ByteMismatch)
    ));
    assert!(mint_bind(&sealed, "portal1", "stmt1", &bind, &mut session).is_ok());

    // Execute: portal binding plus the stricter-of-two floor.
    let execute = build_execute_frame("portal1", 0);
    assert!(matches!(
        mint_execute(&sealed, Decision::Allow, "other", &execute, &mut session),
        Err(PermitError::ByteMismatch)
    ));
    assert!(mint_execute(&sealed, Decision::Allow, "portal1", &execute, &mut session).is_ok());
    assert!(matches!(
        mint_execute(
            &sealed,
            Decision::RequireApproval,
            "portal1",
            &execute,
            &mut session
        ),
        Err(PermitError::NotAllowed(Decision::RequireApproval))
    ));

    // Startup rejects a CancelRequest framed as a StartupMessage.
    assert!(matches!(
        mint_startup(
            &[0, 0, 0, 16, 4, 210, 22, 142, 0, 0, 0, 0, 0, 0, 0, 0],
            &mut session
        ),
        Err(PermitError::FrameShape(_))
    ));

    // Empty Query refuses a frame that carries real SQL.
    let hidden = build_simple_query_frame("SELECT 1");
    assert!(matches!(
        mint_empty_query("SELECT 1", "prod", "prod_main", &hidden, &mut session),
        Err(PermitError::FrameShape(_))
    ));
    let blank = build_simple_query_frame("/* only a comment */");
    assert!(mint_empty_query(
        "/* only a comment */",
        "prod",
        "prod_main",
        &blank,
        &mut session
    )
    .is_ok());

    // The synthetic abort may only target the AXIS-reserved deny portal.
    assert!(matches!(
        mint_synthetic_abort("client_portal", &mut session),
        Err(PermitError::FrameShape(_))
    ));
    let reserved = new_fake_policy_portal_name();
    let abort = mint_synthetic_abort(&reserved, &mut session).expect("abort permit");
    assert_eq!(abort.kind(), PermitKind::SyntheticAbort);
    assert_eq!(abort.len(), build_execute_frame(&reserved, 0).len());
}

#[test]
fn non_allow_bridge_decisions_cannot_mint_execution_permits() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = permit_session("permit-test");
    let sealed = sealed_for(&fixture, "DELETE FROM accounts WHERE id = 1");
    assert_eq!(sealed.decision(), Decision::Block);
    let frame = build_simple_query_frame("DELETE FROM accounts WHERE id = 1");
    assert!(matches!(
        mint_query(
            QueryProof {
                frame_sql: "DELETE FROM accounts WHERE id = 1",
                sealed: std::slice::from_ref(&sealed),
            },
            &frame,
            &mut session
        ),
        Err(PermitError::NotAllowed(Decision::Block))
    ));
    // Bind is gated by the same rule: a denied bridge result is unmintable even
    // when the frame bytes are perfectly well-formed.
    let denied_bind = build_bind_frame("p1", "s1", &[0], &[Some(b"1")], &[0]);
    assert!(matches!(
        mint_bind(&sealed, "p1", "s1", &denied_bind, &mut session),
        Err(PermitError::NotAllowed(Decision::Block))
    ));
    // Minting failure must not consume a sequence number.
    assert_eq!(session.reserve_sequence().expect("seq"), 1);
}

#[tokio::test]
async fn extended_cycle_forwards_every_stage_through_its_own_permit() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'T', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let parse = build_parse_frame("stmt1", "SELECT * FROM accounts WHERE id = $1", &[23]);
    let bind = build_bind_frame("portal1", "stmt1", &[0], &[Some(b"71001")], &[0]);
    let describe = build_describe_portal_frame("portal1");
    let execute = build_execute_frame("portal1", 0);
    let flush = build_flush_frame();
    let sync = build_sync_frame();
    let sent = vec![
        parse.clone(),
        bind.clone(),
        describe.clone(),
        execute.clone(),
        flush.clone(),
        sync.clone(),
    ];
    for frame in sent.iter().cloned() {
        session
            .handle_frontend_frame(&mut axis_client, &mut backend, frontend_frame(frame))
            .await
            .expect("frame");
    }

    // Count equality: six dispatch stages, six frames, byte-identical to what
    // the client sent. No stage is permitted to forward anything else.
    assert_eq!(
        frontend_tags(&backend.written),
        vec![b'P', b'B', b'D', b'E', b'H', b'S']
    );
    assert_eq!(
        split_frames(&backend.written),
        sent,
        "every forwarded frame must be the exact client bytes"
    );
    assert_eq!(backend.bytes_written(), backend.written.len());
    read_available(&mut client_peer).await;
}

#[tokio::test]
async fn execute_redecides_after_policy_change_and_blocks_the_frame() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(
            b'E',
            &backend_error_payload("42501", "insufficient privilege"),
        ),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let sql = "DELETE FROM accounts WHERE id = $1";
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame("s1", sql, &[23])),
        )
        .await
        .expect("parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame("p1", "s1", &[0], &[Some(b"1")], &[0])),
        )
        .await
        .expect("bind");
    assert_eq!(frontend_tags(&backend.written), vec![b'P', b'B']);

    // Active policy changes after Bind: this is the TOCTOU window Bind-time
    // permission used to leave open.
    *fixture.services.policy.write().expect("policy lock") = Arc::new(active_policy(
        policy_with_defaults(Some(Decision::Allow), Decision::Block, Decision::Block),
    ));

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("p1", 0)),
        )
        .await
        .expect("execute");

    // The admitted portal's Execute frame never reached the backend; only the
    // AXIS synthetic abort on the reserved deny portal did.
    let forwarded = split_frames(&backend.written);
    let last = forwarded.last().expect("abort frame");
    assert_eq!(last[0], b'E');
    assert!(
        is_reserved_policy_portal(&portal_of(last)),
        "expected the reserved deny portal, got {}",
        portal_of(last)
    );
    assert!(
        !forwarded
            .iter()
            .any(|frame| frame.first() == Some(&b'E') && portal_of(frame) == "p1"),
        "the admitted portal's Execute frame must never reach the backend"
    );

    let events = fixture.events();
    let applied = event_all(&events, "AXIS_DECISION_APPLIED")
        .into_iter()
        .find(|entry| entry["payload"]["query_mode"] == "extended_execute_revalidation")
        .expect("revalidation decision event");
    assert_eq!(applied["payload"]["bind_decision"], "ALLOW");
    assert_eq!(applied["payload"]["execute_decision"], "BLOCK");
    assert_eq!(applied["payload"]["backend_forwarded"], false);
    read_available(&mut client_peer).await;
}

#[tokio::test]
async fn execute_keeps_allow_when_nothing_changed_between_bind_and_execute() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'C', b"SELECT 1\0"),
        backend_frame(b'Z', b"I"),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);
    let execute = build_execute_frame("portal1", 0);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "s1",
                "SELECT * FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame(
                "portal1",
                "s1",
                &[0],
                &[Some(b"71001")],
                &[0],
            )),
        )
        .await
        .expect("bind");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(execute.clone()),
        )
        .await
        .expect("execute");

    assert_eq!(frontend_tags(&backend.written), vec![b'P', b'B', b'E']);
    assert_eq!(split_frames(&backend.written)[2], execute);
    assert!(
        !serde_json::to_string(&fixture.events())
            .expect("events")
            .contains("extended_execute_revalidation"),
        "an unchanged decision must not add decision-trace noise"
    );
    read_available(&mut client_peer).await;
}

#[tokio::test]
async fn portal_without_admission_proof_cannot_execute() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Allow,
        Decision::Allow,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![backend_frame(b'Z', b"I")]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    // Seed a portal the way an older admission would have: allowed, but with no
    // policy context to re-run.
    session.extended_for_tests(|extended| {
        extended.store_portal(
            super::extended::portal::PortalState::allowed("legacy", "s1", 0, vec![], vec![], "h"),
            false,
        );
    });
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("legacy", 0)),
        )
        .await
        .expect("execute");

    let forwarded = split_frames(&backend.written);
    assert_eq!(forwarded.len(), 1, "only the synthetic abort may be sent");
    assert_eq!(forwarded[0][0], b'E');
    assert!(is_reserved_policy_portal(&portal_of(&forwarded[0])));
    read_available(&mut client_peer).await;
}

#[tokio::test]
async fn reset_all_in_same_sync_cycle_fails_closed_for_later_portals() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'1', b""),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame("rs", "RESET ALL", &[])),
        )
        .await
        .expect("parse reset");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame("rp", "rs", &[], &[], &[])),
        )
        .await
        .expect("bind reset");
    assert_eq!(frontend_tags(&backend.written), vec![b'P', b'B']);
    assert!(
        session.pending_search_path_reprobe_for_tests(),
        "RESET ALL must arm the re-probe before any later decision"
    );

    // Still inside the same Sync cycle: the session value is stale, so an
    // unqualified relation can no longer be proven and must fail closed.
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "s2",
                "SELECT * FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse select");
    let before = backend.written.len();
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame("p2", "s2", &[0], &[Some(b"1")], &[0])),
        )
        .await
        .expect("bind select");

    let added = split_frames(&backend.written[before..]);
    assert!(
        !added.iter().any(|frame| frame.first() == Some(&b'B')),
        "the post-RESET ALL Bind must not be forwarded, got {added:?}"
    );
    assert_eq!(
        added
            .iter()
            .filter_map(|frame| frame.first().copied())
            .collect::<Vec<_>>(),
        vec![b'E'],
        "only the AXIS synthetic abort may leave the proxy"
    );
    // The stale value is never trusted: the unqualified relation loses its
    // schema proof, so the SearchPathUnknown floor lifts the decision to
    // REQUIRE_APPROVAL and the Bind stops at the proxy.
    let events = fixture.events();
    let applied = event_all(&events, "AXIS_DECISION_APPLIED")
        .into_iter()
        .rev()
        .find(|entry| entry["payload"]["reason"] == "pg_effects_unknown")
        .expect("search-path-unknown decision floor");
    assert_eq!(
        applied["payload"]["decision"],
        Value::from("REQUIRE_APPROVAL")
    );
    read_available(&mut client_peer).await;
}

#[tokio::test]
async fn reset_all_inside_a_batch_fails_closed_for_later_statements() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::default();
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    let sql = "RESET ALL; SELECT * FROM accounts";
    let frame = build_simple_query_frame(sql);
    let control = session
        .handle_simple_query(&mut axis_client, &mut backend, query_message(sql, &frame))
        .await
        .expect("batch");

    assert_eq!(control, SessionControl::Continue);
    assert!(
        backend.written.is_empty(),
        "a batch with an unprovable later statement must not be forwarded"
    );
    let events = fixture.events();
    let floored = events
        .iter()
        .find(|entry| {
            entry["payload"]["reason"] == "pg_effects_unknown"
                && entry["payload"]["query_mode"] == "simple"
        })
        .unwrap_or_else(|| panic!("no pg_effects_unknown evaluation in {events:#?}"));
    assert_eq!(floored["decision"], Value::from("REQUIRE_APPROVAL"));
    read_available(&mut client_peer).await;
}

/// Isolates the Execute-time gate: Bind keeps admitting the portal, the
/// Bind-time check stays in place, and only the session context changes
/// (search_path becomes unprovable) between Bind and Execute. If Execute
/// stopped re-running the bridge, this portal would reach the backend.
#[tokio::test]
async fn execute_blocks_when_only_the_session_context_changed_after_bind() {
    let fixture = Fixture::new(policy_with_defaults(
        Some(Decision::Allow),
        Decision::Block,
        Decision::Block,
    ));
    let mut session = fixture.session(PgSessionState::Idle);
    let mut backend = RecordingBackend::with_frames(vec![
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
        backend_frame(b'1', b""),
        backend_frame(b'2', b""),
    ]);
    let (mut axis_client, mut client_peer) = tokio::io::duplex(8192);

    // 1. The later statement is Bound and admitted while the path is proven.
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame(
                "sel",
                "SELECT * FROM accounts WHERE id = $1",
                &[23],
            )),
        )
        .await
        .expect("parse select");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame("psel", "sel", &[0], &[Some(b"1")], &[0])),
        )
        .await
        .expect("bind select");
    assert_eq!(frontend_tags(&backend.written), vec![b'P', b'B']);
    let portal_proof = {
        let mut proof = (None, None);
        session.extended_for_tests(|extended| {
            if let Some(portal) = extended.portals.get("psel") {
                proof = (
                    portal.admitted,
                    portal.policy_context.as_ref().map(|_| true),
                );
            }
        });
        proof
    };
    assert_eq!(portal_proof, (Some(Decision::Allow), Some(true)));

    // 2. Still inside the same Sync cycle a RESET ALL is admitted, which makes
    //    the previously probed search_path stale. No policy or rule changed.
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_parse_frame("rs", "RESET ALL", &[])),
        )
        .await
        .expect("parse reset");
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_bind_frame("prs", "rs", &[], &[], &[])),
        )
        .await
        .expect("bind reset");
    assert!(session.pending_search_path_reprobe_for_tests());

    // 3. Execute re-reads the session state: the unqualified relation lost its
    //    schema proof, so the admitted portal may no longer be executed.
    let before = backend.written.len();
    session
        .handle_frontend_frame(
            &mut axis_client,
            &mut backend,
            frontend_frame(build_execute_frame("psel", 0)),
        )
        .await
        .expect("execute select");

    let added = split_frames(&backend.written[before..]);
    assert_eq!(
        added
            .iter()
            .filter_map(|f| f.first().copied())
            .collect::<Vec<_>>(),
        vec![b'E'],
        "only the synthetic abort may leave the proxy"
    );
    assert!(
        is_reserved_policy_portal(&portal_of(&added[0])),
        "the admitted portal must not be executed, got {}",
        portal_of(&added[0])
    );

    let events = fixture.events();
    let applied = event_all(&events, "AXIS_DECISION_APPLIED")
        .into_iter()
        .find(|entry| entry["payload"]["query_mode"] == "extended_execute_revalidation")
        .expect("revalidation event");
    assert_eq!(applied["payload"]["bind_decision"], "ALLOW");
    assert_eq!(applied["payload"]["execute_decision"], "REQUIRE_APPROVAL");
    assert_eq!(applied["payload"]["effective_decision"], "REQUIRE_APPROVAL");
    assert_eq!(applied["payload"]["backend_forwarded"], false);
    read_available(&mut client_peer).await;
}
