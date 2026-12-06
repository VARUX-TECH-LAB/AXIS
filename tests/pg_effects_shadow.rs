//! Phase 8B-1a shadow comparison harness.
//!
//! Runs the legacy `analyze_sql` decision path and the new parse-tree effect
//! extractor side by side over the PG corpora and classifies every row:
//! - `superset`: IR contains the legacy target with the same effect
//! - `ir_adds`: IR adds targets/effects/unknowns the legacy path did not see
//! - `ir_missing`: something the legacy path saw is absent from the IR (must be 0)
//! - `both_unsupported`: both paths fail closed
//!
//! The extractor is never called from production code; this harness is the
//! only comparison point until the 8B-1c cutover.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use uuid::Uuid;
use varux_db_guard::config::OperatingMode;
use varux_db_guard::gate::classifier::{analyze_sql, SqlAnalysis};
use varux_db_guard::gate::pg_effects::extract_effects;
use varux_db_guard::gate::types::{ActorType, RequestContext};
use varux_db_guard::policy::evaluator::PolicyEvaluator;
use varux_db_guard::policy::manifest::load_validated_active_policy;
use varux_db_guard::policy::types::Decision;

use axis_contract::{Decision as FloorDecision, Effect, EffectSet, Operation, TargetKind};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[derive(Clone)]
struct Row {
    id: String,
    sql: String,
    env: String,
    source: String,
}

fn row(id: String, sql: &str) -> Row {
    Row {
        id,
        sql: sql.to_string(),
        env: "production".to_string(),
        source: String::new(),
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Class {
    Superset,
    IrAdds,
    IrMissing,
    BothUnsupported,
}

impl Class {
    fn label(self) -> &'static str {
        match self {
            Class::Superset => "superset",
            Class::IrAdds => "ir_adds",
            Class::IrMissing => "ir_missing",
            Class::BothUnsupported => "both_unsupported",
        }
    }
}

fn golden_rows() -> Vec<Row> {
    let contents =
        fs::read_to_string(root().join("tests/fixtures/golden-decision-corpus/decisions.jsonl"))
            .expect("read golden decision corpus");
    contents
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("parse corpus JSONL"))
        .filter(|case| case["protocol"] == "postgresql")
        .map(|case| Row {
            id: format!("golden:{}", case["id"].as_str().expect("case id")),
            sql: case["input"]["raw_input"]
                .as_str()
                .unwrap_or("")
                .to_string(),
            env: case["input"]["request_context"]["env"]
                .as_str()
                .unwrap_or("production")
                .to_string(),
            source: "golden-decision-corpus".to_string(),
        })
        .collect()
}

fn cte_rows() -> Vec<Row> {
    let cases: Vec<(&str, &str)> = vec![
        ("select_reference", "WITH d AS (DELETE FROM accounts RETURNING id) SELECT * FROM d"),
        ("insert_top_with", "WITH d AS (DELETE FROM accounts RETURNING id) INSERT INTO customer_feedback (tenant_id, user_id, message) VALUES ('acme', 7, 'ok')"),
        ("update_top_with", "WITH d AS (DELETE FROM accounts RETURNING id) UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7"),
        ("delete_top_with", "WITH d AS (DELETE FROM accounts RETURNING id) DELETE FROM accounts WHERE tenant_id='acme' AND id=7"),
        ("nested_cte", "WITH outer_cte AS (WITH d AS (DELETE FROM accounts RETURNING id) SELECT * FROM d) UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7"),
        ("recursive_cte", "WITH RECURSIVE outer_cte AS (WITH d AS (DELETE FROM accounts RETURNING id) SELECT * FROM d) UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7"),
        ("select_subquery", "SELECT * FROM (WITH d AS (DELETE FROM accounts RETURNING id) SELECT * FROM d) s"),
        ("update_from", "UPDATE accounts SET status='ok' FROM (WITH d AS (DELETE FROM accounts RETURNING id) SELECT * FROM d) s WHERE tenant_id='acme' AND accounts.id=7"),
        ("delete_using", "DELETE FROM accounts USING (WITH d AS (DELETE FROM accounts RETURNING id) SELECT * FROM d) s WHERE tenant_id='acme' AND accounts.id=7"),
        ("update_scalar", "UPDATE accounts SET status=(WITH d AS (DELETE FROM accounts RETURNING id) SELECT 'ok' FROM d) WHERE tenant_id='acme' AND id=7"),
        ("insert_values_subquery", "INSERT INTO customer_feedback (tenant_id,user_id,message) VALUES ('acme',7,(WITH d AS (DELETE FROM accounts RETURNING id) SELECT 'ok' FROM d))"),
        ("update_returning", "UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7 RETURNING (WITH d AS (DELETE FROM accounts RETURNING id) SELECT id FROM d)"),
        ("select_insert_cte", "WITH d AS (INSERT INTO accounts (id) VALUES (7) RETURNING id) SELECT * FROM d"),
        ("select_update_cte", "WITH d AS (UPDATE accounts SET status='ok' RETURNING id) SELECT * FROM d"),
        ("cte_dml_nested_with", "WITH d AS (WITH r AS (SELECT 1) UPDATE accounts SET status='ok' RETURNING id) UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7"),
        ("read_control_with_r", "WITH r AS (SELECT 1) UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7"),
        ("read_control_recursive", "WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL SELECT n+1 FROM r WHERE n<3) SELECT * FROM r"),
        ("read_control_string_literal", "SELECT 'WITH d AS (DELETE FROM accounts RETURNING id)'"),
        ("read_control_plain_insert", "INSERT INTO customer_feedback (tenant_id,user_id,message) VALUES ('acme',7,'ok')"),
        ("unsupported_insert_select", "INSERT INTO customer_feedback (tenant_id,user_id,message) WITH d AS (DELETE FROM accounts RETURNING id) SELECT 'acme',7,'ok' FROM d"),
        ("unsupported_merge", "WITH d AS (DELETE FROM accounts RETURNING id) MERGE INTO accounts a USING d ON a.id=d.id WHEN MATCHED THEN UPDATE SET status='ok'"),
        ("unsupported_explain_analyze", "EXPLAIN ANALYZE WITH d AS (DELETE FROM accounts RETURNING id) UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7"),
    ];
    cases
        .into_iter()
        .map(|(label, sql)| Row {
            source: "tests/pg_dml_write_cte.rs".to_string(),
            ..row(format!("cte:{label}"), sql)
        })
        .collect()
}

fn function_gate_rows() -> Vec<Row> {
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
    const RED_EXPRESSIONS: &[&str] = &[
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
    ];
    const NATIVE_FAMILIES: &[&str] = &[
        "SELECT sum(id), avg(id), min(id), max(id), array_agg(id), string_agg(status,','), bool_and(true), bool_or(false) FROM accounts",
        "SELECT lower('X'),upper('x'),length('x'),octet_length('x'),concat('x','y'),concat_ws(',','x','y'),substr('xyz',1,2),substring('xyz',1,2),btrim(' x '),ltrim(' x'),rtrim('x '),replace('x','x','y'),split_part('a,b',',',1),strpos('ab','b'),format('%s','x'),left('ab',1),right('ab',1)",
        "SELECT now(),transaction_timestamp(),statement_timestamp(),clock_timestamp(),date_trunc('day',now()),date_part('year',now()),age(now(),now())",
        "SELECT current_schema(),current_schemas(false),current_database(),current_setting('server_version'),version(),format_type(23,NULL)",
        "SELECT pg_get_expr(NULL,0),pg_get_constraintdef(0),pg_get_indexdef(0),pg_get_viewdef(0),pg_get_functiondef(0),pg_get_function_arguments(0),pg_get_function_identity_arguments(0),pg_get_function_result(0),pg_get_userbyid(0),pg_get_serial_sequence('accounts','id'),pg_table_is_visible(0),pg_type_is_visible(23),pg_function_is_visible(0)",
        "SELECT has_table_privilege('accounts','SELECT'),has_schema_privilege('public','USAGE'),has_database_privilege(current_database(),'CONNECT'),has_sequence_privilege('s','USAGE'),has_function_privilege('lower(text)','EXECUTE'),has_column_privilege('accounts','id','SELECT'),has_any_column_privilege('accounts','SELECT')",
        "SELECT unnest(ARRAY[1,2]),array_length(ARRAY[1],1),cardinality(ARRAY[1]),array_to_string(ARRAY[1],','),pg_sleep(0)",
    ];
    const QUALIFIED_OR_UNKNOWN: &[&str] = &[
        "SELECT public.set_config('statement_timeout','5',false)",
        "SELECT other.lower('X')",
        "SELECT \"PG_CATALOG\".lower('X')",
        "SELECT new_native_in_future()",
    ];
    const SET_CONFIG_ALLOWED: &[&str] = &[
        "INSERT INTO customer_feedback (tenant_id,user_id,message) VALUES ('acme',7,set_config('statement_timeout','5000',false))",
        "UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7 RETURNING set_config('statement_timeout','5000',false)",
    ];
    const RED_DML_POSITIONS: &[&str] = &[
        "INSERT INTO customer_feedback (tenant_id,user_id,message) VALUES ('acme',7,pg_read_file('/tmp/probe'))",
        "UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7 RETURNING pg_read_file('/tmp/probe')",
    ];

    let mut rows = Vec::new();
    for (label, sql) in CASES {
        rows.push(row(format!("fn:{label}"), sql));
    }
    for (index, expression) in RED_EXPRESSIONS.iter().enumerate() {
        rows.push(row(
            format!("fnred:{index}"),
            &format!("SELECT {expression}"),
        ));
    }
    for (index, sql) in NATIVE_FAMILIES.iter().enumerate() {
        rows.push(row(format!("fnnative:{index}"), sql));
    }
    for (index, sql) in QUALIFIED_OR_UNKNOWN.iter().enumerate() {
        rows.push(row(format!("fnqualified:{index}"), sql));
    }
    for (index, sql) in SET_CONFIG_ALLOWED.iter().enumerate() {
        rows.push(row(format!("fnsetconfig:{index}"), sql));
    }
    for (index, sql) in RED_DML_POSITIONS.iter().enumerate() {
        rows.push(row(format!("fnreddml:{index}"), sql));
    }
    rows.push(row(
        "fnscalar:0".to_string(),
        "SELECT 'pg_read_file(' AS text /* purge_accounts() */",
    ));
    rows.push(row("fnbind:0".to_string(), "SELECT purge_accounts($1)"));
    for entry in &mut rows {
        entry.source = "tests/pg_function_gate.rs".to_string();
    }
    rows
}

fn fixture_rows() -> Vec<Row> {
    let path =
        root().join("docs/technical/phase8/evidence-8b0/sql-source-candidates-complete.json");
    let contents = fs::read_to_string(&path).expect("read 8B-0 SQL inventory");
    let entries: Vec<serde_json::Value> = serde_json::from_str(&contents).expect("parse inventory");
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    for entry in entries {
        let sql = entry["sql"].as_str().unwrap_or("").to_string();
        if sql.is_empty() || !seen.insert(sql.clone()) {
            continue;
        }
        rows.push(Row {
            source: entry["source"].as_str().unwrap_or("?").to_string(),
            ..row(format!("fixture:{:03}", rows.len()), &sql)
        });
    }
    rows
}

fn statement_json(sql: &str) -> Option<serde_json::Value> {
    let parsed = pg_query::parse(sql).ok()?;
    if parsed.protobuf.stmts.len() != 1 {
        return None;
    }
    let node = parsed.protobuf.stmts[0].stmt.as_ref()?.node.as_ref()?;
    serde_json::to_value(node).ok()
}

fn cte_aliases(sql: &str) -> BTreeSet<String> {
    fn collect(value: &serde_json::Value, out: &mut BTreeSet<String>) {
        match value {
            serde_json::Value::Object(fields) => {
                for (key, payload) in fields {
                    if key == "CommonTableExpr" {
                        if let Some(name) = payload.get("ctename").and_then(|v| v.as_str()) {
                            out.insert(name.to_string());
                        }
                    }
                    collect(payload, out);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    collect(item, out);
                }
            }
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    if let Some(ast) = statement_json(sql) {
        collect(&ast, &mut out);
    }
    out
}

fn is_select_into(sql: &str) -> bool {
    statement_json(sql)
        .and_then(|ast| {
            ast.get("SelectStmt")
                .and_then(|s| s.get("into_clause"))
                .cloned()
        })
        .is_some_and(|into| !into.is_null())
}

fn is_prepared_lifecycle(sql: &str) -> bool {
    statement_json(sql)
        .and_then(|ast| {
            ast.as_object()
                .and_then(|fields| fields.keys().next().map(String::from))
        })
        .is_some_and(|tag| tag == "PrepareStmt" || tag == "ExecuteStmt" || tag == "DeallocateStmt")
}

fn expected_effect(operation: Operation) -> Option<Effect> {
    match operation {
        Operation::Read => Some(Effect::Read),
        Operation::Insert | Operation::Update | Operation::Delete | Operation::Dml => {
            Some(Effect::Write)
        }
        Operation::Ddl => Some(Effect::Ddl),
        Operation::Unknown => None,
    }
}

fn format_target(pair: &axis_contract::EffectPair) -> String {
    let name = match &pair.target {
        t if matches!(
            t.kind,
            TargetKind::Table | TargetKind::View | TargetKind::Relation
        ) =>
        {
            format!(
                "{}.{}",
                t.schema.as_deref().unwrap_or("?"),
                t.name.as_deref().unwrap_or("?")
            )
        }
        t => format!("{:?}:{}", t.kind, t.name.as_deref().unwrap_or("?")),
    };
    format!("{name}={:?}", pair.effect)
}

fn format_ir(set: &EffectSet) -> String {
    let pairs: Vec<String> = set.effects().iter().map(format_target).collect();
    let unknowns: Vec<String> = set
        .unknown()
        .iter()
        .map(|u| format!("{:?}/{:?}", u.reason, u.severity))
        .collect();
    format!(
        "[{}] U[{}] floor={:?}",
        pairs.join(","),
        unknowns.join(","),
        set.decision_floor()
    )
}

fn evaluate_legacy_policy(sql: &str, analysis: &SqlAnalysis, env: &str) -> Decision {
    let active = load_validated_active_policy(
        &root().join("policies"),
        &root().join("policies/policy_manifest.json"),
        "prod_main",
    )
    .expect("load active policy");
    let context = RequestContext {
        request_id: Uuid::nil(),
        actor: "shadow-harness".into(),
        actor_type: Some(ActorType::Human),
        app: "shadow-harness".into(),
        tenant: "acme".into(),
        role: "dba".into(),
        host: "localhost".into(),
        env: env.to_string(),
        session_id: None,
        prepared_statement: None,
        sql: sql.into(),
        sql_normalized: analysis.sql_normalized.clone(),
        sql_fingerprint: analysis.sql_fingerprint.clone(),
        query_type: analysis.query_type,
        operation: analysis.operation,
        target: analysis.target.clone(),
        scope: analysis.scope,
        risk_signals: analysis.risk_signals.clone(),
        params: None,
        trusted_context: None,
        identity_conflicts: vec![],
    };
    PolicyEvaluator::new_active(&active)
        .evaluate(&context, OperatingMode::Enforce)
        .decision
}

fn classify(row: &Row) -> (Class, String, String, Vec<String>) {
    let old = analyze_sql(&row.sql, &row.env, "prod_main");
    let ir = extract_effects(&row.sql, "prod_main");
    let mut notes: Vec<String> = Vec::new();

    let old_display = match &old {
        Ok(analysis) => format!(
            "{}.{}.{} op={:?}",
            analysis.target.db.as_deref().unwrap_or("-"),
            analysis.target.schema.as_deref().unwrap_or("-"),
            analysis.target.table.as_deref().unwrap_or("-"),
            analysis.operation
        ),
        Err(error) => format!("ERR:{}", error),
    };
    let ir_display = format_ir(&ir);

    let class = match &old {
        Err(_) => {
            if ir.decision_floor() == FloorDecision::Block {
                Class::BothUnsupported
            } else {
                notes.push("old_fail_closed_ir_open".to_string());
                Class::IrAdds
            }
        }
        Ok(analysis) => {
            let expected = expected_effect(analysis.operation);
            let mut missing = false;
            if let (Some(table), Some(effect)) = (&analysis.target.table, expected) {
                let covered = ir.effects().iter().any(|pair| {
                    pair.target.name.as_deref() == Some(table.as_str())
                        && pair.target.schema.as_deref() == analysis.target.schema.as_deref()
                        && pair.effect == effect
                });
                if !covered {
                    if cte_aliases(&row.sql).contains(table.as_str()) {
                        notes.push("old_target_is_cte_alias".to_string());
                    } else if effect == Effect::Ddl
                        && is_select_into(&row.sql)
                        && ir.effects().iter().any(|pair| pair.effect == Effect::Ddl)
                        && ir
                            .effects()
                            .iter()
                            .any(|pair| pair.target.name.as_deref() == Some(table.as_str()))
                    {
                        // Legacy SELECT INTO reports the source relation with a
                        // DDL operation; the IR puts DDL on the created table
                        // and keeps the source as a Read.
                        notes.push("select_into_reshaped".to_string());
                    } else {
                        missing = true;
                    }
                }
            }
            if missing {
                Class::IrMissing
            } else {
                let extra_pairs: Vec<String> = ir
                    .effects()
                    .iter()
                    .filter(|pair| {
                        !(analysis.target.table.as_deref() == pair.target.name.as_deref()
                            && expected == Some(pair.effect))
                    })
                    .map(format_target)
                    .collect();
                if !extra_pairs.is_empty() {
                    notes.push(format!("adds:{{{}}}", extra_pairs.join(";")));
                }
                if !ir.unknown().is_empty() {
                    notes.push(format!(
                        "unknowns:{{{}}}",
                        ir.unknown()
                            .iter()
                            .map(|u| format!("{:?}", u.reason))
                            .collect::<Vec<_>>()
                            .join(";")
                    ));
                }
                if notes.iter().any(|note| {
                    note.starts_with("adds:")
                        || note.starts_with("unknowns:")
                        || note == "old_target_is_cte_alias"
                        || note == "select_into_reshaped"
                }) {
                    Class::IrAdds
                } else {
                    Class::Superset
                }
            }
        }
    };

    // Live-bypass probe: legacy ALLOW on a Read classification while the IR
    // sees a data-changing effect. Prepared-lifecycle statements re-run the
    // analyzer at Bind/Execute time, so they are not live bypasses.
    if let Ok(analysis) = &old {
        if analysis.operation == Operation::Read && !is_prepared_lifecycle(&row.sql) {
            let decision = evaluate_legacy_policy(&row.sql, analysis, &row.env);
            if decision == Decision::Allow {
                let dangerous = ir.effects().iter().any(|pair| {
                    matches!(
                        pair.effect,
                        Effect::Write | Effect::Ddl | Effect::FileIo | Effect::ProgramExec
                    ) && matches!(
                        pair.target.kind,
                        TargetKind::Table
                            | TargetKind::View
                            | TargetKind::Relation
                            | TargetKind::File
                    )
                });
                if dangerous {
                    notes.push("CANLI_ACIK:legacy_allow_ir_sees_write".to_string());
                }
            }
        }
    }

    (class, old_display, ir_display, notes)
}

#[test]
fn pg_effects_shadow_harness() {
    let golden = golden_rows();
    assert_eq!(golden.len(), 50, "PG golden corpus must stay 50 rows");
    let mut corpus = golden;
    corpus.extend(cte_rows());
    corpus.extend(function_gate_rows());
    corpus.extend(fixture_rows());

    let mut counts = std::collections::BTreeMap::new();
    let mut missing: Vec<String> = Vec::new();
    let mut live_open: Vec<String> = Vec::new();
    let mut adds_rows: Vec<String> = Vec::new();

    println!("SHADOW_TABLE_BEGIN");
    for row in &corpus {
        let (class, old_display, ir_display, notes) = classify(row);
        *counts.entry(class.label()).or_insert(0usize) += 1;
        let source = row.source.as_str();
        println!(
            "SHADOW_ROW id={} | old={} | ir={} | class={}{}{}",
            row.id,
            old_display,
            ir_display,
            class.label(),
            if notes.is_empty() {
                String::new()
            } else {
                format!(" | notes={}", notes.join(","))
            },
            if source.is_empty() {
                String::new()
            } else {
                format!(" | src={source}")
            }
        );
        if class == Class::IrMissing {
            missing.push(format!("{}: old={} ir={}", row.id, old_display, ir_display));
        }
        if notes.iter().any(|note| note.starts_with("CANLI_ACIK")) {
            live_open.push(format!("{}: {}", row.id, row.sql));
        }
        if class == Class::IrAdds {
            adds_rows.push(row.id.clone());
        }
    }
    println!("SHADOW_TABLE_END");

    println!("SHADOW_SUMMARY_BEGIN");
    for (label, count) in &counts {
        println!("SHADOW_COUNT {label}={count}");
    }
    println!("SHADOW_COUNT ir_missing_total={}", missing.len());
    for entry in &missing {
        println!("SHADOW_MISSING {entry}");
    }
    println!("SHADOW_COUNT live_open_total={}", live_open.len());
    for entry in &live_open {
        println!("CANLI_ACIK {entry}");
    }
    println!("SHADOW_IR_ADDS_IDS {}", adds_rows.join(","));
    println!("SHADOW_SUMMARY_END");

    assert!(
        missing.is_empty(),
        "monotonicity violated: legacy-visible targets/effects missing from IR:\n{}",
        missing.join("\n")
    );
}
