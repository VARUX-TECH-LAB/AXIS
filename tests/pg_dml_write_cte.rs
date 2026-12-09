use serde_json::json;
use std::path::PathBuf;
use uuid::Uuid;
use varux_db_guard::config::OperatingMode;
use varux_db_guard::gate::classifier::{analyze_sql, SqlAnalysis};
use varux_db_guard::gate::types::{ActorType, RequestContext};
use varux_db_guard::pgwire::extended::messages::{decode_bind_payload, decode_parse_payload};
use varux_db_guard::pgwire::extended::resolver::{
    analyze_bind_with_typed_parameters, ParsedTemplateCache,
};
use varux_db_guard::pgwire::extended::statement::StatementState;
use varux_db_guard::policy::evaluator::{EvaluationResult, PolicyEvaluator};
use varux_db_guard::policy::manifest::load_validated_active_policy;
use varux_db_guard::policy::types::Decision;

const SELECT_CTE: &str = "WITH d AS (DELETE FROM accounts RETURNING id) SELECT * FROM d";

fn evaluate(sql: &str, analysis: SqlAnalysis) -> EvaluationResult {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let active = load_validated_active_policy(
        &root.join("policies"),
        &root.join("policies/policy_manifest.json"),
        "prod_main",
    )
    .unwrap();
    let context = RequestContext {
        request_id: Uuid::nil(),
        actor: "cte-test".into(),
        actor_type: Some(ActorType::Human),
        app: "cte-test".into(),
        tenant: "acme".into(),
        role: "dba".into(),
        host: "localhost".into(),
        env: "production".into(),
        session_id: None,
        prepared_statement: None,
        sql: sql.into(),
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
    PolicyEvaluator::new_active(&active).evaluate(&context, OperatingMode::Enforce)
}

fn probe(label: &str, sql: &str) -> Option<EvaluationResult> {
    match analyze_sql(sql, "production", "prod_main") {
        Ok(analysis) => {
            let evaluation = evaluate(sql, analysis.clone());
            println!(
                "{}",
                json!({"case":label,"sql":sql,"analysis":analysis,"evaluation":evaluation})
            );
            Some(evaluation)
        }
        Err(error) => {
            println!(
                "{}",
                json!({"case":label,"sql":sql,"classification_error":format!("{error:?}")})
            );
            None
        }
    }
}

fn assert_write_cte(label: &str, sql: &str) {
    let reference = evaluate(
        SELECT_CTE,
        analyze_sql(SELECT_CTE, "production", "prod_main").unwrap(),
    );
    let analysis = analyze_sql(sql, "production", "prod_main").unwrap();
    let signals = analysis.risk_signals.clone();
    let actual = probe(label, sql).unwrap();
    assert!(
        signals.iter().any(|s| s == "cte_write"),
        "missing cte_write: {label}"
    );
    assert_eq!(actual.decision, Decision::Block, "{label}");
    assert_eq!(actual.reason_code, reference.reason_code, "{label}");
    assert_eq!(actual.matched_rule, reference.matched_rule, "{label}");
    assert_eq!(
        actual.classification.operation, reference.classification.operation,
        "{label}"
    );
    assert_eq!(
        actual.classification.query_type, reference.classification.query_type,
        "{label}"
    );
    assert_eq!(actual.risk_level, reference.risk_level, "{label}");
}

macro_rules! cte_cases {
    ($( $name:ident => $sql:literal, )*) => {
        $(#[test] fn $name() { assert_write_cte(stringify!($name), $sql); })*
        #[test]
        #[ignore = "manual before/after evidence capture without asserting the fixed behavior"]
        fn pg_write_cte_probe() { $(probe(stringify!($name), $sql);)* probe("select_reference", SELECT_CTE); }
    }
}

cte_cases! {
    insert_top_with => "WITH d AS (DELETE FROM accounts RETURNING id) INSERT INTO customer_feedback (tenant_id, user_id, message) VALUES ('acme', 7, 'ok')",
    update_top_with => "WITH d AS (DELETE FROM accounts RETURNING id) UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7",
    delete_top_with => "WITH d AS (DELETE FROM accounts RETURNING id) DELETE FROM accounts WHERE tenant_id='acme' AND id=7",
    nested_cte => "WITH outer_cte AS (WITH d AS (DELETE FROM accounts RETURNING id) SELECT * FROM d) UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7",
    recursive_cte => "WITH RECURSIVE outer_cte AS (WITH d AS (DELETE FROM accounts RETURNING id) SELECT * FROM d) UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7",
    select_subquery => "SELECT * FROM (WITH d AS (DELETE FROM accounts RETURNING id) SELECT * FROM d) s",
    update_from => "UPDATE accounts SET status='ok' FROM (WITH d AS (DELETE FROM accounts RETURNING id) SELECT * FROM d) s WHERE tenant_id='acme' AND accounts.id=7",
    delete_using => "DELETE FROM accounts USING (WITH d AS (DELETE FROM accounts RETURNING id) SELECT * FROM d) s WHERE tenant_id='acme' AND accounts.id=7",
    update_scalar => "UPDATE accounts SET status=(WITH d AS (DELETE FROM accounts RETURNING id) SELECT 'ok' FROM d) WHERE tenant_id='acme' AND id=7",
    insert_values_subquery => "INSERT INTO customer_feedback (tenant_id,user_id,message) VALUES ('acme',7,(WITH d AS (DELETE FROM accounts RETURNING id) SELECT 'ok' FROM d))",
    update_returning => "UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7 RETURNING (WITH d AS (DELETE FROM accounts RETURNING id) SELECT id FROM d)",
    select_insert_cte => "WITH d AS (INSERT INTO accounts (id) VALUES (7) RETURNING id) SELECT * FROM d",
    select_update_cte => "WITH d AS (UPDATE accounts SET status='ok' RETURNING id) SELECT * FROM d",
    cte_dml_nested_with => "WITH d AS (WITH r AS (SELECT 1) UPDATE accounts SET status='ok' RETURNING id) UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7",
}

#[test]
fn read_cte_controls() {
    for (sql, expected) in [
        ("WITH r AS (SELECT 1) UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7", Decision::RequireApproval),
        ("WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL SELECT n+1 FROM r WHERE n<3) SELECT * FROM r", Decision::Allow),
        ("SELECT 'WITH d AS (DELETE FROM accounts RETURNING id)'", Decision::Allow),
        ("INSERT INTO customer_feedback (tenant_id,user_id,message) VALUES ('acme',7,'ok')", Decision::Allow),
    ] {
        let analysis = analyze_sql(sql, "production", "prod_main").unwrap();
        assert!(!analysis.risk_signals.iter().any(|s| s == "cte_write"));
        assert_eq!(
            probe("read_control", sql).unwrap().decision,
            expected
        );
    }
}

#[test]
fn unsupported_sources_and_merge_stay_closed() {
    use varux_db_guard::pgwire::envelope::{
        build_envelope, classification_explain, PgwireSessionMetadata,
    };
    use varux_db_guard::pgwire::state::PgSessionState;
    let metadata = PgwireSessionMetadata {
        session_id: "test".into(),
        client_addr: "127.0.0.1".into(),
        target_database: Some("prod_main".into()),
        unauthenticated_claimed_db_user: None,
        application_name_client_claimed: None,
    };
    for (label,sql) in [
        ("insert_select", "INSERT INTO customer_feedback (tenant_id,user_id,message) WITH d AS (DELETE FROM accounts RETURNING id) SELECT 'acme',7,'ok' FROM d"),
        ("merge", "WITH d AS (DELETE FROM accounts RETURNING id) MERGE INTO accounts a USING d ON a.id=d.id WHEN MATCHED THEN UPDATE SET status='ok'"),
        ("explain_analyze", "EXPLAIN ANALYZE WITH d AS (DELETE FROM accounts RETURNING id) UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7"),
    ] {
        assert!(probe(label,sql).is_none());
        let failure = build_envelope(sql,&metadata,PgSessionState::Idle,"prod_main").unwrap_err();
        let explain = classification_explain(&failure, "test", "test", "test");
        println!("{}",json!({"case":label,"gate":explain}));
        assert_eq!(explain.decision,Decision::Block);
    }
}

#[test]
fn bind_uses_fixed_analyzer_including_cache_hit() {
    let sql = "WITH d AS (DELETE FROM accounts RETURNING id) UPDATE accounts SET status='ok' WHERE tenant_id=$1 AND id=$2";
    let mut parse_payload = b"stmt\0".to_vec();
    parse_payload.extend_from_slice(sql.as_bytes());
    parse_payload.push(0);
    parse_payload.extend_from_slice(&2_u16.to_be_bytes());
    for oid in [25_u32, 23] {
        parse_payload.extend_from_slice(&oid.to_be_bytes());
    }
    let parsed = decode_parse_payload(&parse_payload).unwrap();
    let statement = StatementState::new(
        parsed.statement_name,
        parsed.sql_template,
        parsed.parameter_type_oids,
    );
    let mut bind_payload = b"portal\0stmt\0".to_vec();
    bind_payload.extend_from_slice(&0_u16.to_be_bytes());
    bind_payload.extend_from_slice(&2_u16.to_be_bytes());
    for value in [b"acme".as_slice(), b"7".as_slice()] {
        bind_payload.extend_from_slice(&(value.len() as i32).to_be_bytes());
        bind_payload.extend_from_slice(value);
    }
    bind_payload.extend_from_slice(&0_u16.to_be_bytes());
    let bind = decode_bind_payload(&bind_payload).unwrap();
    let mut cache = ParsedTemplateCache::default();
    for round in 0..2 {
        let resolved = analyze_bind_with_typed_parameters(
            &mut cache,
            &statement,
            &bind,
            "production",
            "prod_main",
        )
        .unwrap();
        let has_cte = resolved
            .analysis
            .risk_signals
            .iter()
            .any(|s| s == "cte_write");
        let evaluation = evaluate(sql, resolved.analysis);
        println!(
            "{}",
            json!({"case":"bind","round":round,"evaluation":evaluation})
        );
        assert!(has_cte);
        assert_eq!(evaluation.decision, Decision::Block);
        assert_eq!(evaluation.reason_code, "cte_write_blocked");
    }
}
