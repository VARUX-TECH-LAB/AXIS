//! Phase E - engine-safety contract tests (no live server needed).
//! These pin the public contracts that the E2E evidence tests build on:
//! engine categorization, table extraction, implicit-commit classification,
//! approval-gate semantics and audit event shapes.

use protocol_mysql::approval::{ApprovalGate, ApprovalOutcome, ApprovalWaitResult};
use protocol_mysql::audit::AuditEvent;
use protocol_mysql::classifier::{classify_mysql_sql, MysqlCategory};
use protocol_mysql::com_query::{decide_com_query, Decision};
use protocol_mysql::engine_metadata::{
    engine_category, EngineCategory, EngineMetadataResolver, EngineSafetyConfig, ResolutionSource,
};
use protocol_mysql::engine_safety::{
    assess_write, engine_safety_hard_deny, extract_referenced_tables, TableEngine,
    TransactionEngineTracker,
};
use protocol_mysql::implicit_commit::{is_implicit_commit_statement, ImplicitCommitKind};
use protocol_mysql::session::{MySqlSessionState, CLIENT_MULTI_STATEMENTS};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn table(schema: &str, name: &str, engine: &str) -> TableEngine {
    TableEngine {
        schema: Some(schema.to_string()),
        table: name.to_string(),
        engine: Some(engine.to_string()),
        category: engine_category(engine),
    }
}

#[test]
fn e1_engine_categories_are_fail_closed() {
    // Only the known transactional engines are rollback-safe.
    for tx in ["InnoDB", "INNODB", "NDB", "NDBCLUSTER"] {
        assert_eq!(engine_category(tx), EngineCategory::Transactional, "{}", tx);
        assert!(engine_category(tx).is_rollback_safe());
    }
    for non_tx in [
        "MyISAM",
        "MEMORY",
        "ARCHIVE",
        "CSV",
        "BLACKHOLE",
        "FEDERATED",
    ] {
        assert_eq!(
            engine_category(non_tx),
            EngineCategory::NonTransactional,
            "{}",
            non_tx
        );
        assert!(!engine_category(non_tx).is_rollback_safe());
    }
    // Unknown / third-party -> Unknown -> NOT rollback-safe (fail-closed).
    assert_eq!(engine_category("RocksDB"), EngineCategory::Unknown);
    assert!(!engine_category("RocksDB").is_rollback_safe());
}

#[test]
fn e2_extraction_is_statement_type_independent() {
    for (sql, expected) in [
        ("INSERT INTO orders VALUES (1)", vec![("orders",)]),
        ("UPDATE orders SET a=1 WHERE id=1", vec![("orders",)]),
        ("DELETE FROM orders WHERE id=1", vec![("orders",)]),
        ("INSERT INTO a SELECT * FROM b", vec![("a",), ("b",)]),
        ("CREATE TABLE t (id INT)", vec![("t",)]),
        ("ALTER TABLE t ADD COLUMN c INT", vec![("t",)]),
        ("DROP TABLE t1, t2", vec![("t1",), ("t2",)]),
        ("RENAME TABLE a TO b", vec![("a",), ("b",)]),
        ("TRUNCATE TABLE t", vec![("t",)]),
    ] {
        let got: Vec<String> = extract_referenced_tables(sql)
            .into_iter()
            .map(|t| t.table)
            .collect();
        let want: Vec<String> = expected.iter().map(|(n,)| n.to_string()).collect();
        assert_eq!(got, want, "extraction mismatch for: {}", sql);
    }
}

#[test]
fn e2_mixed_detection_requires_two_categories_in_one_tx() {
    let mut tracker = TransactionEngineTracker::default();
    let innodb = vec![table("testdb", "t1", "InnoDB")];
    // First InnoDB write: no escalation (rollback is safe).
    let a = assess_write(&tracker, &innodb, None);
    assert!(!a.escalate);
    // Simulate upstream OK -> tracker records.
    tracker.record(Some("testdb"), "t1", EngineCategory::Transactional);
    // MyISAM write in the SAME transaction: escalation with mixed flag.
    let myisam = vec![table("testdb", "t2", "MyISAM")];
    let b = assess_write(&tracker, &myisam, None);
    assert!(b.escalate);
    assert!(b.mixed_detected);
    assert!(b.reason_codes.contains(&"engine.nontransactional_write"));
    assert!(b.reason_codes.contains(&"engine.mixed_transaction"));
}

#[test]
fn e3_classifications_match_15_3_3() {
    // Verified list (MySQL 8.4 Reference Manual §15.3.3, checked 2026-09-01).
    assert_eq!(
        is_implicit_commit_statement("CREATE TABLE x (id INT)"),
        Some(ImplicitCommitKind::Ddl)
    );
    assert_eq!(
        is_implicit_commit_statement("ALTER TABLE x ENGINE=MyISAM"),
        Some(ImplicitCommitKind::Ddl)
    );
    assert_eq!(
        is_implicit_commit_statement("CREATE TEMPORARY TABLE x (id INT)"),
        None,
        "documented TEMPORARY exception"
    );
    assert_eq!(
        is_implicit_commit_statement("GRANT SELECT ON *.* TO u"),
        Some(ImplicitCommitKind::MysqlSystemTable)
    );
    assert_eq!(
        is_implicit_commit_statement("BEGIN"),
        Some(ImplicitCommitKind::TransactionStart)
    );
    assert!(ImplicitCommitKind::TransactionStart.starts_new_transaction());
    assert!(!ImplicitCommitKind::Ddl.starts_new_transaction());
}

#[tokio::test]
async fn e4_gate_hold_resolve_and_bounds() {
    let gate = Arc::new(ApprovalGate::new(1));
    let (id, rx) = gate
        .create("d1".into(), "engine.nontransactional_write".into())
        .unwrap();
    // Bound: second pending refused.
    assert!(gate.create("d2".into(), "x".into()).is_none());
    // Metadata visible while pending (timeout audit enrichment).
    let (digest, reason, _started) = gate.pending_metadata(id).unwrap();
    assert_eq!(digest, "d1");
    assert_eq!(reason, "engine.nontransactional_write");
    // Resolve approve.
    assert!(gate.resolve(id, ApprovalOutcome::Approved));
    let r = ApprovalGate::wait(rx, Instant::now(), Duration::from_secs(1)).await;
    assert!(
        matches!(r, ApprovalWaitResult::Resolved(resolution) if resolution.outcome == ApprovalOutcome::Approved)
    );
    assert_eq!(gate.pending_count(), 0);
}

#[tokio::test]
async fn e4_gate_timeout_is_denial() {
    let gate = ApprovalGate::new(4);
    let (_id, rx) = gate
        .create("d".into(), "engine.mixed_transaction".into())
        .unwrap();
    let started = Instant::now();
    let r = ApprovalGate::wait(rx, started, Duration::from_millis(30)).await;
    assert!(matches!(r, ApprovalWaitResult::TimedOut));
}

#[test]
fn e_audit_events_are_typed_json() {
    let ev = AuditEvent::ImplicitCommitBoundary {
        statement_class: "ddl".into(),
        statement_digest: "deadbeef".into(),
        transaction_was_active: true,
        new_transaction_started: false,
        active_database: Some("testdb".into()),
    };
    let json = ev.to_json();
    assert!(json.contains("\"event_type\":\"ImplicitCommitBoundary\""));
    assert!(json.contains("\"transaction_was_active\":true"));

    let ev = AuditEvent::ApprovalGranted {
        approval_id: 42,
        hold_ms: 15,
        upstream_bytes_before_forward: 0,
        evidence: None,
    };
    let json = ev.to_json();
    assert!(json.contains("\"event_type\":\"ApprovalGranted\""));
    assert!(json.contains("\"upstream_bytes_before_forward\":0"));

    let ev = AuditEvent::EngineTransactionState {
        categories: vec!["transactional".into(), "non_transactional".into()],
        mixed_detected: true,
        touched_tables: 2,
    };
    let json = ev.to_json();
    assert!(json.contains("\"event_type\":\"EngineTransactionState\""));
    assert!(json.contains("\"mixed_detected\":true"));
}

#[tokio::test]
async fn e1_resolver_without_credentials_fails_closed_fast() {
    let cfg = EngineSafetyConfig {
        enabled: true,
        introspection_user: None,
        introspection_password: None,
        ..Default::default()
    };
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 1, &cfg);
    let r = resolver.resolve("testdb", "t").await;
    assert_eq!(r.category, EngineCategory::Unknown);
    assert_eq!(r.source, ResolutionSource::Error);
    let st = resolver.stats();
    assert_eq!(st.resolve_errors, 1);
    assert_eq!(st.introspection_queries, 0);
}

// ---- Review-findings verification pins (2026-09-01 audit answers) ----

/// Review blocker 1 — the Engine Safety Contract is policy-INDEPENDENT by
/// construction: the helper signature has no policy input, so no policy change
/// can reopen the O4/O7 bypasses while engine_safety is enabled.
#[test]
fn blocker1_hard_deny_contract_takes_no_policy_input() {
    // Disabled -> never denies (Phase A-D behavior preserved).
    assert_eq!(
        engine_safety_hard_deny(false, 3, MysqlCategory::Unsupported),
        None
    );
    assert_eq!(
        engine_safety_hard_deny(false, 2, MysqlCategory::Write),
        None
    );
    // Enabled + multi-statement packet: denied regardless of category (even READ).
    assert_eq!(
        engine_safety_hard_deny(true, 2, MysqlCategory::Read),
        Some("engine.multi_statement_hard_deny")
    );
    // Enabled + single Unsupported: denied (covers WITH...UPDATE, O7).
    assert_eq!(
        engine_safety_hard_deny(true, 1, MysqlCategory::Unsupported),
        Some("engine.unsupported_hard_deny")
    );
    // Enabled + normal single statements: no deny.
    for cat in [
        MysqlCategory::Read,
        MysqlCategory::Write,
        MysqlCategory::Ddl,
        MysqlCategory::Dcl,
        MysqlCategory::TransactionControl,
    ] {
        assert_eq!(engine_safety_hard_deny(true, 1, cat), None, "{:?}", cat);
    }
}
/// Review item 3 (CTE bypass claim) — empirical pin of what the extractor and
/// classifier actually do with CTE forms.
#[test]
fn review_cte_forms_extraction_and_classification() {
    // (a) Valid MySQL 8.0+: INSERT ... WITH cte SELECT. The CTE BODY table IS
    // captured (linear FROM-scan), so a MyISAM reference inside the CTE still
    // reaches engine-safety escalation.
    let refs = extract_referenced_tables(
        "INSERT INTO innodb_t WITH x AS (SELECT * FROM myisam_t) SELECT * FROM x",
    );
    let names: Vec<&str> = refs.iter().map(|r| r.table.as_str()).collect();
    assert!(names.contains(&"innodb_t"), "{:?}", names);
    assert!(
        names.contains(&"myisam_t"),
        "CTE body table must be captured: {:?}",
        names
    );
    // The CTE alias x is captured as a pseudo-table: resolver -> not found ->
    // Unknown -> escalation. False positive, but in the FAIL-CLOSED direction.
    assert!(names.contains(&"x"), "{:?}", names);

    // (b) WITH ... UPDATE (valid MySQL 8.0+): the UPDATE target is NOT captured
    // (the "update" intro-arm requires first_verb == "update").
    let refs = extract_referenced_tables("WITH x AS (SELECT 1) UPDATE myisam_t SET id=1");
    let names: Vec<&str> = refs.iter().map(|r| r.table.as_str()).collect();
    assert!(
        !names.contains(&"myisam_t"),
        "documents the O7 gap: {:?}",
        names
    );

    // (c) BUT the classifier sends the unrecognized WITH-prefixed statement to
    // Unsupported, and the current policy BLOCKS Unsupported -> fail-closed
    // today. The bypass only opens if a future policy ALLOWS such statements.
    let cls =
        classify_mysql_sql("WITH x AS (SELECT 1) UPDATE myisam_t SET id=1", "testdb").unwrap();
    assert_eq!(cls.category, MysqlCategory::Unsupported);

    // (d) WITH ... DELETE: the FROM arm still captures the target (asymmetry).
    let refs = extract_referenced_tables("WITH x AS (SELECT 1) DELETE FROM myisam_t");
    assert!(refs.iter().any(|r| r.table == "myisam_t"));
}

/// Review net-question (report O4) — multi-statement COM_QUERY: policy is
/// evaluated across ALL statements, but engine-safety only ever sees
/// `decision.sql`, which is the FIRST non-read statement. A packet mixing
/// InnoDB + MyISAM writes therefore reaches engine-safety with only one table
/// visible. Under the current temporary policy both writes are BLOCKed (no
/// execution); the bypass opens under permissive allow-rules.
#[test]
fn review_multi_statement_packet_engine_safety_gap() {
    let s = MySqlSessionState {
        effective_capabilities: CLIENT_MULTI_STATEMENTS,
        ..Default::default()
    };
    let mut payload = vec![0x03];
    payload.extend_from_slice(b"INSERT INTO innodb_t VALUES (1); INSERT INTO myisam_t VALUES (1)");
    let d = decide_com_query(&payload, &s, "testdb").unwrap();
    // Policy DID look at both statements (Write -> Block, BLOCK precedence).
    assert_eq!(d.decision, Decision::Block);
    assert_eq!(d.statements.len(), 2);
    // ...but engine-safety input is only the first statement:
    assert_eq!(d.sql, "INSERT INTO innodb_t VALUES (1)");
    let tables = extract_referenced_tables(&d.sql);
    assert_eq!(tables.len(), 1);
    assert_eq!(tables[0].table, "innodb_t");
    assert!(
        !tables.iter().any(|t| t.table == "myisam_t"),
        "confirms the packet-unaware gap: myisam_t is invisible to engine-safety"
    );
}
