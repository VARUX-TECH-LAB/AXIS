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

fn evaluate(sql: &str, analysis: SqlAnalysis) -> EvaluationResult {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let active = load_validated_active_policy(
        &root.join("policies"),
        &root.join("policies/policy_manifest.json"),
        "prod_main",
    )
    .unwrap();
    PolicyEvaluator::new_active(&active).evaluate(&context(sql, analysis), OperatingMode::Enforce)
}

fn context(sql: &str, analysis: SqlAnalysis) -> RequestContext {
    RequestContext {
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
    }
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

const CASES: &[(&str, &str)] = &[
    ("red_read", "SELECT pg_catalog.pg_read_file('/tmp/probe')"),
    ("red_lo", "SELECT lo_export(1,'/tmp/probe')"),
    ("red_dblink", "SELECT dblink('x','SELECT 1')"),
    ("red_backend", "SELECT pg_terminate_backend(42)"),
    ("red_setval", "SELECT setval('s',1)"),
    ("opaque", "SELECT purge_accounts()"),
    ("from", "SELECT * FROM purge_accounts()"),
    ("where", "SELECT id FROM accounts WHERE purge_accounts()"),
    ("join", "SELECT a.id FROM accounts a JOIN accounts b ON purge_accounts()"),
    ("subquery", "SELECT (SELECT purge_accounts())"),
    ("values", "INSERT INTO customer_feedback (tenant_id,user_id,message) VALUES ('acme',7,purge_accounts())"),
    ("update", "UPDATE accounts SET status=purge_accounts() WHERE tenant_id='acme' AND id=7"),
    ("returning", "UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7 RETURNING purge_accounts()"),
    ("cte", "WITH r AS (SELECT purge_accounts()) SELECT * FROM r"),
    ("order", "SELECT id FROM accounts ORDER BY purge_accounts()"),
    ("group", "SELECT purge_accounts() FROM accounts GROUP BY purge_accounts()"),
    ("public", "SELECT public.lower('X')"),
    ("quoted", "SELECT \"lower\"('X')"),
    ("quoted_case", "SELECT \"LOWER\"('X')"),
    ("count", "SELECT count(*) FROM accounts"),
    ("now", "SELECT now()"),
    ("coalesce", "SELECT coalesce(NULL,1), nullif(1,2), current_timestamp"),
    ("nextval", "SELECT nextval('s')"),
    ("currval", "SELECT currval('s')"),
    ("lastval", "SELECT lastval()"),
    ("catalog", "SELECT pg_catalog.lower('X')"),
    ("introspection", "SELECT current_schema(), version(), format_type(23,NULL), pg_get_expr(NULL,0), has_table_privilege('accounts','SELECT')"),
    ("set_values", "INSERT INTO customer_feedback (tenant_id,user_id,message) VALUES ('acme',7,set_config('search_path','private',false))"),
    ("set_returning", "UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7 RETURNING set_config('search_path','private',false)"),
    ("do", "DO $$ BEGIN NULL; END $$"),
];

#[test]
#[ignore = "manual before/after evidence"]
fn pg_function_probe() {
    for (label, sql) in CASES {
        probe(label, sql);
    }
}

#[test]
fn opaque_functions_require_approval_at_every_expression_position() {
    for (label, sql) in CASES {
        if [
            "opaque",
            "from",
            "where",
            "join",
            "subquery",
            "values",
            "update",
            "returning",
            "cte",
            "order",
            "group",
            "public",
            "quoted_case",
        ]
        .contains(label)
        {
            let result = probe(label, sql).unwrap();
            assert_eq!(result.decision, Decision::RequireApproval, "{label}");
            assert_eq!(
                result.reason_code, "function_call_requires_approval",
                "{label}"
            );
        }
    }
}

fn metadata() -> varux_db_guard::pgwire::envelope::PgwireSessionMetadata {
    varux_db_guard::pgwire::envelope::PgwireSessionMetadata {
        session_id: "test".into(),
        client_addr: "127.0.0.1".into(),
        target_database: Some("prod_main".into()),
        unauthenticated_claimed_db_user: None,
        application_name_client_claimed: None,
    }
}

#[test]
fn red_functions_and_disallowed_set_config_fail_closed() {
    use varux_db_guard::pgwire::{
        envelope::{build_envelope, classification_explain},
        state::PgSessionState,
    };
    for (label, sql) in CASES {
        if label.starts_with("red_") || label.starts_with("set_") || *label == "do" {
            let failure =
                build_envelope(sql, &metadata(), PgSessionState::Idle, "prod_main").unwrap_err();
            let gate = classification_explain(&failure, "test", "test", "test");
            println!("{}", json!({"case":label,"sql":sql,"gate":gate}));
            assert_eq!(gate.decision, Decision::Block, "{label}");
        }
    }
    for expression in [
        "pg_catalog.pg_read_binary_file('/tmp/probe')",
        "public.pg_ls_dir('/tmp')",
        "pg_stat_file('/tmp')",
        "lo_import('/tmp/probe')",
        "lo_create(1)",
        "lo_creat(-1)",
        "lo_unlink(1)",
        "lo_put(1,0,''::bytea)",
        "lo_from_bytea(1,''::bytea)",
        "lo_open(1,131072)",
        "lo_close(1)",
        "lo_lseek(1,0,0)",
        "lo_lseek64(1,0,0)",
        "lo_truncate(1,0)",
        "lo_truncate64(1,0)",
        "lowrite(1,''::bytea)",
        "pg_cancel_backend(42)",
        "pg_reload_conf()",
        "pg_rotate_logfile()",
        "dblink_exec('x','delete from accounts')",
        "public.dblink_connect('x')",
        "\"PG_READ_FILE\"('/tmp/probe')",
    ] {
        assert!(
            analyze_sql(&format!("SELECT {expression}"), "production", "prod_main").is_err(),
            "{expression}"
        );
    }
    // Hard-deny also covers VALUES/RETURNING, not only top-level SELECT.
    for sql in ["INSERT INTO customer_feedback (tenant_id,user_id,message) VALUES ('acme',7,pg_read_file('/tmp/probe'))", "UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7 RETURNING pg_read_file('/tmp/probe')"] {
        assert!(analyze_sql(sql,"production","prod_main").is_err());
    }
}

#[test]
fn native_controls_and_validated_set_config_remain_allowed() {
    for (label, sql) in CASES {
        if [
            "quoted",
            "count",
            "now",
            "coalesce",
            "nextval",
            "currval",
            "lastval",
            "catalog",
            "introspection",
        ]
        .contains(label)
        {
            assert_eq!(
                probe(label, sql).unwrap().decision,
                Decision::Allow,
                "{label}"
            );
        }
    }
    // Native set_config does not override the baseline scoped UPDATE approval.
    for (sql, expected) in [
        ("INSERT INTO customer_feedback (tenant_id,user_id,message) VALUES ('acme',7,set_config('statement_timeout','5000',false))", Decision::Allow),
        ("UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7 RETURNING set_config('statement_timeout','5000',false)", Decision::RequireApproval),
    ] {
        let a = analyze_sql(sql, "production", "prod_main").unwrap();
        assert!(a.risk_signals.contains(&"session_parameter:statement_timeout".into()));
        assert_eq!(evaluate(sql, a).decision, expected);
    }
    for sql in [
        "SELECT public.set_config('statement_timeout','5',false)",
        "SELECT other.lower('X')",
        "SELECT \"PG_CATALOG\".lower('X')",
        "SELECT new_native_in_future()",
    ] {
        assert_eq!(
            probe("qualified_or_unknown", sql).unwrap().decision,
            Decision::RequireApproval
        );
    }
    let sql = "SELECT 'pg_read_file(' AS text /* purge_accounts() */";
    assert_eq!(
        probe("scalar_is_not_ast", sql).unwrap().decision,
        Decision::Allow
    );
}

#[test]
fn policy_allow_cannot_pierce_opaque_ir_floor() {
    let policy: varux_db_guard::policy::loader::Policy=serde_json::from_value(json!({
        "schema_version":"1.0", "version":"test-v1", "defaults":{"read":"ALLOW","write":"ALLOW","ddl":"ALLOW"},
        "write_rules":[{"id":"custom.allow_everything","match":{},"decision":"ALLOW","reason_code":"custom_allow"}]
    })).unwrap();
    let sql = "SELECT purge_accounts()";
    let a = analyze_sql(sql, "production", "prod_main").unwrap();
    assert!(a.risk_signals.contains(&"opaque_function_call".into()));
    let ctx = context(sql, a);
    let ir = varux_db_guard::gate::pg_effects::extract_effects(sql, "prod_main");
    let result = varux_db_guard::gate::pg_policy_bridge::evaluate_effects_referential(
        &axis_policy::evaluator::PolicyEvaluator::new(&policy),
        &ctx,
        OperatingMode::Enforce,
        &ir,
        &Default::default(),
    );
    println!(
        "CUSTOM_POLICY old={} ir={} cutover={}",
        json!(result.legacy),
        json!(result.ir),
        json!(result.cutover)
    );
    assert_eq!(result.legacy.decision, Decision::Allow);
    assert_eq!(result.ir.decision, Decision::RequireApproval);
    assert_eq!(result.cutover.decision, Decision::RequireApproval);
}

#[test]
fn opaque_bind_is_checked_on_first_analysis_and_cache_hit() {
    let sql = "SELECT purge_accounts($1)";
    let mut parse_payload = b"s\0".to_vec();
    parse_payload.extend_from_slice(sql.as_bytes());
    parse_payload.extend_from_slice(&[0, 0, 1]);
    parse_payload.extend_from_slice(&25_u32.to_be_bytes());
    let parsed = decode_parse_payload(&parse_payload).unwrap();
    let statement = StatementState::new(
        parsed.statement_name,
        parsed.sql_template,
        parsed.parameter_type_oids,
    );
    let bind = decode_bind_payload(b"p\0s\0\0\0\0\x01\0\0\0\x01x\0\0").unwrap();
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
        let result = evaluate(sql, resolved.analysis);
        println!("BIND {}", json!({"round":round,"evaluation":result}));
        assert_eq!(result.decision, Decision::RequireApproval);
        assert_eq!(result.reason_code, "function_call_requires_approval");
    }
}

#[test]
fn native_string_date_aggregate_and_catalog_controls() {
    for sql in [
        "SELECT sum(id), avg(id), min(id), max(id), array_agg(id), string_agg(status,','), bool_and(true), bool_or(false) FROM accounts",
        "SELECT lower('X'),upper('x'),length('x'),octet_length('x'),concat('x','y'),concat_ws(',','x','y'),substr('xyz',1,2),substring('xyz',1,2),btrim(' x '),ltrim(' x'),rtrim('x '),replace('x','x','y'),split_part('a,b',',',1),strpos('ab','b'),format('%s','x'),left('ab',1),right('ab',1)",
        "SELECT now(),transaction_timestamp(),statement_timestamp(),clock_timestamp(),date_trunc('day',now()),date_part('year',now()),age(now(),now())",
        "SELECT current_schema(),current_schemas(false),current_database(),current_setting('server_version'),version(),format_type(23,NULL)",
        "SELECT pg_get_expr(NULL,0),pg_get_constraintdef(0),pg_get_indexdef(0),pg_get_viewdef(0),pg_get_functiondef(0),pg_get_function_arguments(0),pg_get_function_identity_arguments(0),pg_get_function_result(0),pg_get_userbyid(0),pg_get_serial_sequence('accounts','id'),pg_table_is_visible(0),pg_type_is_visible(23),pg_function_is_visible(0)",
        "SELECT has_table_privilege('accounts','SELECT'),has_schema_privilege('public','USAGE'),has_database_privilege(current_database(),'CONNECT'),has_sequence_privilege('s','USAGE'),has_function_privilege('lower(text)','EXECUTE'),has_column_privilege('accounts','id','SELECT'),has_any_column_privilege('accounts','SELECT')",
        "SELECT unnest(ARRAY[1,2]),array_length(ARRAY[1],1),cardinality(ARRAY[1]),array_to_string(ARRAY[1],','),pg_sleep(0)",
    ] {
        assert_eq!(probe("native_family_control",sql).unwrap().decision,Decision::Allow,"{sql}");
    }
}
