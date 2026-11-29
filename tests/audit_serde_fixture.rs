use std::fs;
use std::path::PathBuf;

use serde_json::Value;
use uuid::Uuid;
use varux_db_guard::audit::logger::{decision_made_event, policy_loaded_event, AuditEvent};
use varux_db_guard::audit::verifier::verify_audit_log_with_epochs;
use varux_db_guard::config::OperatingMode;
use varux_db_guard::gate::classifier::analyze_sql;
use varux_db_guard::gate::types::{ActorType, RequestContext};
use varux_db_guard::policy::effective_policy::active_pg_effective_policy_id;
use varux_db_guard::policy::evaluator::PolicyEvaluator;
use varux_db_guard::policy::manifest::load_validated_active_policy;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("audit-serde-v1")
}

#[test]
fn new_policy_audit_event_contains_effective_policy_id() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let active = load_validated_active_policy(
        &root.join("policies"),
        &root.join("policies/policy_manifest.json"),
        "prod_main",
    )
    .expect("load active policy");
    let event = policy_loaded_event(&active.metadata);
    let expected = active_pg_effective_policy_id(active.policy_sha256());
    assert_eq!(
        event.effective_policy_id.as_deref(),
        Some(expected.as_str())
    );
    let value = serde_json::to_value(event).expect("serialize new audit event");
    assert_eq!(value["effective_policy_id"], expected);
    assert_eq!(value["build_commit"], env!("AXIS_GIT_COMMIT"));

    let sql = "SELECT id FROM accounts WHERE tenant_id = 'acme'";
    let analysis = analyze_sql(sql, "production", "prod_main").expect("analyze SQL");
    let context = RequestContext {
        request_id: Uuid::nil(),
        actor: "fixture-operator".to_string(),
        actor_type: Some(ActorType::Human),
        app: "phase1-test".to_string(),
        tenant: "acme".to_string(),
        role: "auditor".to_string(),
        host: "localhost".to_string(),
        env: "production".to_string(),
        session_id: Some("fixture-session".to_string()),
        prepared_statement: None,
        sql: sql.to_string(),
        sql_normalized: analysis.sql_normalized,
        sql_fingerprint: analysis.sql_fingerprint,
        query_type: analysis.query_type,
        operation: analysis.operation,
        target: analysis.target,
        scope: analysis.scope,
        risk_signals: analysis.risk_signals,
        params: None,
        trusted_context: None,
        identity_conflicts: vec![],
    };
    let evaluation =
        PolicyEvaluator::new_active(&active).evaluate(&context, OperatingMode::Enforce);
    let decision_event = decision_made_event(&context, &evaluation);
    assert_eq!(
        decision_event.effective_policy_id.as_deref(),
        Some(expected.as_str())
    );
    assert_eq!(
        decision_event.build_commit.as_deref(),
        Some(env!("AXIS_GIT_COMMIT"))
    );
}

#[test]
fn synthetic_v1_forward_fixture_keeps_hash_and_signature_chain_verifiable() {
    // Generated on 2026-11-26 with synthetic requests and optional provenance
    // omitted. This is a forward baseline. Authentic pre-Phase-1 compatibility
    // remains unverified because the original signed fixture was unavailable.
    let dir = fixture_dir();
    let wal = dir.join("audit.log");
    let epochs = dir.join("epochs.log");

    let report = verify_audit_log_with_epochs(&wal, &epochs).expect("verify frozen audit fixture");
    assert!(report.ok, "frozen audit fixture failed: {report:?}");
    assert_eq!(report.total_events, 3);
    assert_eq!(report.verified_events, 3);

    let contents = fs::read_to_string(&wal).expect("read frozen audit fixture");
    assert!(
        !contents.contains("effective_policy_id"),
        "fixture must retain its omitted effective_policy_id representation"
    );
    for (index, line) in contents.lines().enumerate() {
        let value: Value = serde_json::from_str(line).expect("fixture line is JSON");
        let event: AuditEvent = serde_json::from_value(value.clone())
            .unwrap_or_else(|error| panic!("fixture line {} no longer parses: {error}", index + 1));
        assert!(event.effective_policy_id.is_none());
        assert!(event.build_commit.is_none());

        let serialized = serde_json::to_value(event).expect("serialize fixture event");
        assert_eq!(
            serialized,
            value,
            "serde representation drift at line {}",
            index + 1
        );
    }
}

#[test]
fn synthetic_v1_changed_payload_bytes_fail_even_when_json_values_are_equal() {
    let source = fs::read_to_string(fixture_dir().join("audit.log")).unwrap();
    let changed = source.replacen(
        "\"payload\":{\"context_source\"",
        "\"payload\":{ \"context_source\"",
        1,
    );
    assert_ne!(source, changed);
    let decode = |text: &str| {
        text.lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(decode(&source), decode(&changed));
    let path = std::env::temp_dir().join(format!("axis-payload-bytes-{}.jsonl", Uuid::new_v4()));
    fs::write(&path, changed).unwrap();
    let report = verify_audit_log_with_epochs(&path, fixture_dir().join("epochs.log")).unwrap();
    fs::remove_file(path).unwrap();
    assert_eq!(report.error_code.as_deref(), Some("event_hash_mismatch"));
    assert_eq!(report.broken_at_line, Some(1));
    println!("verifier_rejected_changed_raw_payload_at_line=1");
}
