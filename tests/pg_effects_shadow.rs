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

// ---------------------------------------------------------------------------
// Phase 8B-1b: the same corpus re-run through the live catalog resolver, with
// two extra per-row columns (`ir_floor_with_catalog`, `legacy_decision`).
//
// Ignored because it needs the temporary fixture cluster from
// docs/technical/phase8/evidence-8b1b/fixture-schema.sql (Unix socket only)
// and a read-only catalog account. CI has no PostgreSQL, so this stays
// `#[ignore]`; the evidence directory carries the raw run output. Set:
//   AXIS_PG_CATALOG_SOCKET (socket dir), AXIS_PG_CATALOG_DB,
//   AXIS_PG_CATALOG_USER, optional AXIS_PG_CATALOG_PASSWORD.
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum CatalogClass {
    /// IR+catalog floor is stricter than the legacy decision.
    IrStricter,
    /// IR+catalog floor is looser than the legacy decision.
    IrLooser,
    /// Catalog cleared at least one unknown but the decision is unchanged.
    CatalogResolved,
    /// No catalog change and identical decision.
    Equal,
    /// Catalog unavailable (account/cluster absent): fail-closed, all
    /// unknowns kept, `CatalogUnavailable` added.
    CatalogUnavailable,
}

impl CatalogClass {
    fn label(self) -> &'static str {
        match self {
            CatalogClass::IrStricter => "ir_stricter",
            CatalogClass::IrLooser => "ir_looser",
            CatalogClass::CatalogResolved => "catalog_resolved",
            CatalogClass::Equal => "equal",
            CatalogClass::CatalogUnavailable => "catalog_unavailable",
        }
    }
}

fn severity(d: Decision) -> u8 {
    match d {
        Decision::Allow => 0,
        Decision::RequireApproval => 1,
        Decision::Block => 2,
    }
}

fn live_catalog() -> Option<varux_db_guard::gate::pg_catalog::CatalogResolver> {
    use varux_db_guard::gate::pg_catalog::{CatalogConfig, CatalogResolver, PgIntrospectionClient};
    let socket = std::env::var("AXIS_PG_CATALOG_SOCKET").ok()?;
    let db = std::env::var("AXIS_PG_CATALOG_DB").ok()?;
    let user = std::env::var("AXIS_PG_CATALOG_USER").ok()?;
    let port = std::env::var("AXIS_PG_CATALOG_PORT").unwrap_or_else(|_| "5499".to_string());
    let mut conninfo =
        format!("host={socket} port={port} dbname={db} user={user} connect_timeout=2");
    if let Ok(password) = std::env::var("AXIS_PG_CATALOG_PASSWORD") {
        conninfo.push_str(&format!(" password={password}"));
    }
    let client = Box::new(PgIntrospectionClient::new(conninfo));
    let config = CatalogConfig {
        // The harness measures per-statement catalog facts; write statements
        // bypass the cache anyway (O8-FRESH).
        ..Default::default()
    };
    Some(CatalogResolver::new(Some(client), config))
}

fn legacy_decision_of(row: &Row) -> (Decision, String) {
    match analyze_sql(&row.sql, &row.env, "prod_main") {
        Ok(analysis) => {
            let decision = evaluate_legacy_policy(&row.sql, &analysis, &row.env);
            (decision, format!("{decision:?}"))
        }
        Err(error) => (Decision::Block, format!("ERR:{error}")),
    }
}

fn fixture_extra_rows() -> Vec<Row> {
    const CASES: &[(&str, &str)] = &[
        ("view_read", "SELECT id FROM v_accounts"),
        (
            "trigger_write",
            "INSERT INTO audit_log (action) VALUES ('x')",
        ),
        ("rule_write", "INSERT INTO rule_target (id) VALUES (1)"),
        ("fk_cascade_delete", "DELETE FROM order_head WHERE id = 1"),
        (
            "fk_setnull_delete",
            "DELETE FROM setnull_parent WHERE id = 1",
        ),
        (
            "fk_restrict_delete",
            "DELETE FROM restrict_parent WHERE id = 1",
        ),
        (
            "partition_write",
            "UPDATE part_parent SET region = 'north' WHERE id = 1",
        ),
        ("inherit_write", "DELETE FROM inherit_parent WHERE id = 1"),
        ("rls_read", "SELECT id FROM rls_table WHERE id = 1"),
        ("shadowed_lower", "SELECT lower('x'::varchar)"),
        ("qualified_catalog_lower", "SELECT pg_catalog.lower('X')"),
        ("security_definer_call", "SELECT purge_accounts()"),
    ];
    CASES
        .iter()
        .map(|(label, sql)| Row {
            source: "evidence-8b1b/fixture-schema.sql".to_string(),
            ..row(format!("cat:{label}"), sql)
        })
        .collect()
}

#[test]
#[ignore = "requires the temporary PG 18 catalog fixture cluster (see evidence-8b1b/fixture-schema.sql); CI has no PostgreSQL"]
fn pg_effects_shadow_harness_with_live_catalog() {
    let Some(resolver) = live_catalog() else {
        panic!("AXIS_PG_CATALOG_SOCKET/DB/USER not set: start the fixture cluster first");
    };

    let mut corpus = golden_rows();
    assert_eq!(corpus.len(), 50, "PG golden corpus must stay 50 rows");
    corpus.extend(cte_rows());
    corpus.extend(function_gate_rows());
    corpus.extend(fixture_rows());
    corpus.extend(fixture_extra_rows());

    let mut counts = std::collections::BTreeMap::new();
    let mut cleared_by_reason: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut stricter: Vec<String> = Vec::new();
    let mut looser: Vec<String> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    let mut unavailable = 0usize;

    println!("CATALOG_TABLE_BEGIN");
    for row in &corpus {
        let (class1a, old_display, ir_display, notes1a) = classify(row);
        if class1a == Class::IrMissing {
            missing.push(format!("{}: old={} ir={}", row.id, old_display, ir_display));
        }
        let (legacy_decision, legacy_display) = legacy_decision_of(row);
        let ir = extract_effects(&row.sql, "prod_main");
        let resolution = resolver.resolve(&row.sql, &ir);
        let catalog_floor = resolution.effects.decision_floor();
        let catalog_display = format_ir(&resolution.effects);

        let catalog_class = if resolution.catalog_failed {
            unavailable += 1;
            CatalogClass::CatalogUnavailable
        } else if severity(catalog_floor) > severity(legacy_decision) {
            CatalogClass::IrStricter
        } else if severity(catalog_floor) < severity(legacy_decision) {
            CatalogClass::IrLooser
        } else if !resolution.cleared.is_empty() || !resolution.added.is_empty() {
            CatalogClass::CatalogResolved
        } else {
            CatalogClass::Equal
        };
        for (reason, n) in &resolution.cleared {
            *cleared_by_reason.entry((*reason).to_string()).or_default() += *n;
        }
        if catalog_class == CatalogClass::IrStricter {
            stricter.push(format!(
                "{}: legacy={} ir_no_catalog={} ir_with_catalog={}",
                row.id,
                legacy_display,
                format!("{:?}", ir.decision_floor()),
                format!("{catalog_floor:?}")
            ));
        }
        if catalog_class == CatalogClass::IrLooser {
            looser.push(format!(
                "{}: sql={} legacy={} ir_with_catalog={} cleared={:?} added={:?}",
                row.id,
                row.sql,
                legacy_display,
                format!("{catalog_floor:?}"),
                resolution.cleared,
                resolution.added
            ));
        }
        *counts.entry(catalog_class.label()).or_insert(0usize) += 1;
        println!(
            "CATALOG_ROW id={} | old={} | ir={} | ir_floor_with_catalog={catalog_display} | legacy_decision={legacy_display} | class8b1a={} | catalog_class={}{}",
            row.id,
            old_display,
            ir_display,
            class1a.label(),
            catalog_class.label(),
            if resolution.evidence.is_empty() {
                String::new()
            } else {
                format!(" | evidence={}", resolution.evidence.join(";"))
            }
        );
        if !notes1a.is_empty() {
            println!("CATALOG_ROW id={} notes8b1a={}", row.id, notes1a.join(","));
        }
    }
    println!("CATALOG_TABLE_END");

    println!("CATALOG_SUMMARY_BEGIN");
    for (label, count) in &counts {
        println!("CATALOG_COUNT {label}={count}");
    }
    println!("CATALOG_COUNT ir_missing_total={}", missing.len());
    println!("CATALOG_COUNT catalog_unavailable_total={unavailable}");
    for (reason, count) in &cleared_by_reason {
        println!("CATALOG_CLEARED {reason}={count}");
    }
    println!("CATALOG_COUNT ir_stricter_total={}", stricter.len());
    for entry in &stricter {
        println!("CATALOG_STRICTER {entry}");
    }
    println!("CATALOG_COUNT ir_looser_total={}", looser.len());
    for entry in &looser {
        println!("CATALOG_LOOSER {entry}");
    }
    println!("CATALOG_SUMMARY_END");

    // The catalog path must never introduce an IR-missing row.
    assert!(
        missing.is_empty(),
        "monotonicity violated with live catalog:\n{}",
        missing.join("\n")
    );
    if std::env::var("AXIS_SHADOW_EXPECT_CATALOG_DOWN").is_ok() {
        // Negative control 1 (full corpus): with the catalog connection cut,
        // no unknown may clear and every catalog-dependent row must show
        // CatalogUnavailable. The rows that never needed the catalog are
        // exempt (they resolve without it).
        assert!(
            cleared_by_reason.is_empty(),
            "catalog down run cleared unknowns: {cleared_by_reason:?}"
        );
        assert!(
            unavailable > 0,
            "catalog down run marked nothing unavailable"
        );
        println!("CATALOG_NEG mode=catalog_down unavailable={unavailable} cleared=0");
        return;
    }
    // Every catalog-dependent golden/fixture row must have been resolvable;
    // a fully unavailable catalog here means the cluster is not the fixture.
    assert!(
        unavailable == 0,
        "live catalog run reported {unavailable} unavailable rows; fixture cluster misconfigured"
    );
}

// Negative controls (section 7). Each is a separate ignored test so a
// broken switch is reported as its own failure.
#[test]
#[ignore = "requires the temporary PG 18 catalog fixture cluster; CI has no PostgreSQL"]
fn negative_control_missing_catalog_account_keeps_all_unknowns() {
    use varux_db_guard::gate::pg_catalog::{CatalogConfig, CatalogResolver, PgIntrospectionClient};
    // A socket path that cannot exist: the resolver must fail closed.
    let client = Box::new(PgIntrospectionClient::new(
        "host=/nonexistent-socket-dir dbname=none user=none connect_timeout=1".to_string(),
    ));
    let resolver = CatalogResolver::new(Some(client), CatalogConfig::default());
    let sql = "UPDATE accounts SET status='x' WHERE id=1";
    let ir = extract_effects(sql, "prod_main");
    let resolution = resolver.resolve(sql, &ir);
    assert!(resolution.catalog_failed);
    assert_eq!(
        resolution.effects.decision_floor(),
        FloorDecision::RequireApproval,
        "catalog failure must never relax toward Allow"
    );
    for reason in [
        axis_contract::UnknownReason::ViewResolutionRequired,
        axis_contract::UnknownReason::TriggerDependency,
        axis_contract::UnknownReason::DependencyClosureNotQueried,
        axis_contract::UnknownReason::CatalogUnavailable,
    ] {
        assert!(
            resolution
                .effects
                .unknown()
                .iter()
                .any(|u| u.reason == reason),
            "unknown {reason:?} was dropped by an unavailable catalog"
        );
    }
    assert!(
        resolution.cleared.is_empty(),
        "nothing may clear without a catalog"
    );
}

#[test]
#[ignore = "requires the temporary PG 18 catalog fixture cluster; CI has no PostgreSQL"]
fn negative_control_shadowing_switch_off_breaks_the_shadow_case() {
    use varux_db_guard::gate::pg_catalog::{CatalogConfig, CatalogResolver, PgIntrospectionClient};
    let (socket, db, user) = fixture_env();
    let port = std::env::var("AXIS_PG_CATALOG_PORT").unwrap_or_else(|_| "5499".to_string());
    let mut conninfo =
        format!("host={socket} port={port} dbname={db} user={user} connect_timeout=2");
    if let Ok(password) = std::env::var("AXIS_PG_CATALOG_PASSWORD") {
        conninfo.push_str(&format!(" password={password}"));
    }
    let sql = "SELECT lower('x'::varchar)";
    let ir = extract_effects(sql, "prod_main");

    let on = CatalogResolver::new(
        Some(Box::new(PgIntrospectionClient::new(conninfo.clone()))),
        CatalogConfig::default(),
    );
    let resolution = on.resolve(sql, &ir);
    assert!(resolution
        .effects
        .unknown()
        .iter()
        .any(|u| u.reason == axis_contract::UnknownReason::RoutineShadowing));

    // Switch OFF: the very same statement must lose the shadowing unknown,
    // proving the control is the thing doing the work.
    let off = CatalogResolver::new(
        Some(Box::new(PgIntrospectionClient::new(conninfo))),
        CatalogConfig {
            shadow_check: false,
            ..Default::default()
        },
    );
    let resolution_off = off.resolve(sql, &ir);
    assert!(!resolution_off
        .effects
        .unknown()
        .iter()
        .any(|u| u.reason == axis_contract::UnknownReason::RoutineShadowing));
}

#[test]
#[ignore = "requires the temporary PG 18 catalog fixture cluster; CI has no PostgreSQL"]
fn negative_control_fk_closure_switch_off_breaks_cascade_case() {
    use varux_db_guard::gate::pg_catalog::{CatalogConfig, CatalogResolver, PgIntrospectionClient};
    let (socket, db, user) = fixture_env();
    let port = std::env::var("AXIS_PG_CATALOG_PORT").unwrap_or_else(|_| "5499".to_string());
    let mut conninfo =
        format!("host={socket} port={port} dbname={db} user={user} connect_timeout=2");
    if let Ok(password) = std::env::var("AXIS_PG_CATALOG_PASSWORD") {
        conninfo.push_str(&format!(" password={password}"));
    }
    let sql = "DELETE FROM order_head WHERE id = 1";
    let ir = extract_effects(sql, "prod_main");

    let on = CatalogResolver::new(
        Some(Box::new(PgIntrospectionClient::new(conninfo.clone()))),
        CatalogConfig::default(),
    );
    let with_closure = on.resolve(sql, &ir);
    let reached: Vec<String> = with_closure
        .effects
        .effects()
        .iter()
        .filter(|p| p.effect == Effect::Write)
        .map(|p| p.target.name.clone().unwrap_or_default())
        .collect();
    assert!(
        reached.contains(&"order_line".to_string()) && reached.contains(&"order_note".to_string()),
        "FK closure missing with the switch on: {reached:?}"
    );
    assert!(with_closure
        .effects
        .unknown()
        .iter()
        .all(|u| u.reason != axis_contract::UnknownReason::DependencyClosureNotQueried));

    // Switch OFF: the closure is unproven again, so the dependency unknown
    // must come back and the child write pairs must disappear.
    let off = CatalogResolver::new(
        Some(Box::new(PgIntrospectionClient::new(conninfo))),
        CatalogConfig {
            fk_closure: false,
            ..Default::default()
        },
    );
    let without = off.resolve(sql, &ir);
    let reached_off: Vec<String> = without
        .effects
        .effects()
        .iter()
        .filter(|p| p.effect == Effect::Write)
        .map(|p| p.target.name.clone().unwrap_or_default())
        .collect();
    assert_eq!(reached_off, vec!["order_head".to_string()]);
    assert!(without
        .effects
        .unknown()
        .iter()
        .any(|u| u.reason == axis_contract::UnknownReason::DependencyClosureNotQueried));
}

fn fixture_env() -> (String, String, String) {
    (
        std::env::var("AXIS_PG_CATALOG_SOCKET").expect("AXIS_PG_CATALOG_SOCKET"),
        std::env::var("AXIS_PG_CATALOG_DB").expect("AXIS_PG_CATALOG_DB"),
        std::env::var("AXIS_PG_CATALOG_USER").expect("AXIS_PG_CATALOG_USER"),
    )
}
