#[path = "support/audit.rs"]
mod audit_fixture;
#[path = "support/identity.rs"]
mod identity_fixture;

use axis_contract::{Decision, Effect, TargetKind, UnknownReason};
use protocol_mysql::effects::extract_effects;
use protocol_mysql::policy_bridge::{MysqlDecisionPhase, MysqlPolicyEngine, MysqlPolicyOptions};
use protocol_mysql::{classify_mysql_sql, MysqlCategory};

fn permissive() -> MysqlPolicyEngine {
    MysqlPolicyEngine::from_bytes(br#"{"schema_version":"1.0","policy_version":"phase5a3-permissive","defaults":{"read":"ALLOW","write":"ALLOW","ddl":"ALLOW"},"write_rules":[]}"#).unwrap()
}

fn evaluate(sql: &str) -> Decision {
    evaluate_in(sql, "db")
}

fn evaluate_in(sql: &str, database: &str) -> Decision {
    let classification = classify_mysql_sql(sql, database).unwrap();
    let evaluation = permissive().evaluate(
        &classification,
        sql,
        MysqlDecisionPhase::ComQuery,
        &MysqlPolicyOptions::default(),
    );
    println!(
        "DECISION {sql:?} {:?} {}",
        evaluation.decision,
        serde_json::to_string(&evaluation.effects).unwrap()
    );
    evaluation.decision
}

#[test]
fn phase5a3_unqualified_native_call_has_no_routine_target() {
    let effects = extract_effects("SELECT COUNT(*) FROM t", "db");
    assert_eq!(effects.effects().len(), 1);
    assert_eq!(
        effects.effects().first().unwrap().target.name.as_deref(),
        Some("t")
    );
    assert!(!effects
        .unknown()
        .iter()
        .any(|u| u.reason == UnknownReason::StoredRoutineBody));
    assert_eq!(evaluate("SELECT COUNT(1)"), Decision::Allow);
}

#[test]
fn phase5a3_qualified_native_name_stays_opaque() {
    for sql in ["SELECT db.count(1)", "SELECT db.now()"] {
        assert_eq!(evaluate(sql), Decision::RequireApproval);
    }
}

#[test]
fn phase5a3_quoted_native_name_stays_opaque() {
    for sql in [
        "SELECT `count`(1)",
        "SELECT `now`()",
        "SELECT `db`.`count`(1)",
    ] {
        assert_eq!(evaluate(sql), Decision::RequireApproval);
    }
}

#[test]
fn phase5a3_unlisted_name_stays_opaque() {
    for sql in [
        "SELECT custom_fn(1)",
        "SELECT GET_LOCK('x', 0)",
        "SELECT SLEEP(0)",
    ] {
        assert_eq!(evaluate(sql), Decision::RequireApproval);
    }
}

#[test]
fn phase5a3_separated_calls_stay_opaque() {
    for sql in [
        "SELECT COUNT (1)",
        "SELECT NOW ()",
        "SELECT COUNT/*gap*/(1)",
        "SELECT COUNT\n(1)",
        "SELECT COUNT(1), COUNT (1)",
        "SELECT LOWER ('A')",
    ] {
        assert_eq!(evaluate(sql), Decision::RequireApproval);
    }
}

#[test]
fn phase5a3_parser_ast_normalizes_call_gaps() {
    use sqlparser::{dialect::MySqlDialect, parser::Parser, tokenizer::Tokenizer};
    let parse = |sql| {
        let tokens = Tokenizer::new(&MySqlDialect {}, sql).tokenize().unwrap();
        Parser::new(&MySqlDialect {})
            .with_tokens(tokens)
            .parse_statements()
            .unwrap()
    };
    let adjacent = parse("SELECT COUNT(1)");
    for sql in ["SELECT COUNT (1)", "SELECT COUNT/*gap*/(1)"] {
        assert_eq!(adjacent, parse(sql));
        println!("AST_EQUAL adjacent=SELECT_COUNT_1 separated={sql:?} true; original_token_gap_guard_required=true");
    }
}

#[test]
fn phase5a3_load_file_stays_file_io_blocked() {
    let effects = extract_effects("SELECT load_file('/tmp/x')", "db");
    assert!(effects.effects().iter().any(|p| p.effect == Effect::FileIo));
    assert_eq!(evaluate("SELECT load_file('/tmp/x')"), Decision::Block);
}

#[test]
fn phase5a3_call_stays_opaque_even_with_native_name() {
    for sql in ["CALL p()", "CALL db.count(1)", "CALL now()"] {
        assert_eq!(evaluate(sql), Decision::RequireApproval);
    }
}

#[test]
fn phase5a3_aggregate_and_scalar_have_identical_relation_effects() {
    let expected = extract_effects("SELECT id FROM t", "db");
    for sql in [
        "SELECT COUNT(*) FROM t",
        "SELECT SUM(id) FROM t",
        "SELECT MAX(id) FROM t",
        "SELECT LOWER(id) FROM t",
        "SELECT CONCAT(id, 'x') FROM t",
        "SELECT NOW() FROM t",
    ] {
        assert_eq!(extract_effects(sql, "db"), expected, "{sql}");
    }
    // Opening the outer function never removes argument/subquery dependencies.
    let nested = extract_effects("SELECT COALESCE((SELECT id FROM other_t), 0) FROM t", "db");
    assert!(nested
        .effects()
        .iter()
        .any(|p| p.target.name.as_deref() == Some("other_t") && p.effect == Effect::Read));
    assert_eq!(
        evaluate("SELECT ABS(custom_fn(1))"),
        Decision::RequireApproval
    );
}

#[test]
fn phase5a3_system_catalog_reads_are_metadata() {
    for (db, sql) in [
        ("db", "SELECT * FROM INFORMATION_SCHEMA.TABLES"),
        ("db", "SELECT * FROM performance_schema.global_variables"),
        ("information_schema", "SELECT * FROM `TABLES`"),
        ("db", "SELECT * FROM `InFoRmAtIoN_sChEmA`.`TABLES`"),
    ] {
        let effects = extract_effects(sql, db);
        println!(
            "SYSTEM {sql:?} {}",
            serde_json::to_string(&effects).unwrap()
        );
        assert!(effects.unknown().is_empty());
        assert!(effects
            .effects()
            .iter()
            .all(|p| p.target.kind == TargetKind::SystemCatalog && p.effect == Effect::Metadata));
        assert_eq!(evaluate_in(sql, db), Decision::Allow);
    }
}

#[test]
fn phase5a3_mysql_schema_and_user_views_stay_normal_relations() {
    for sql in ["SELECT * FROM mysql.user", "SELECT * FROM app.user_view"] {
        let effects = extract_effects(sql, "db");
        assert!(effects
            .effects()
            .iter()
            .all(|p| p.target.kind == TargetKind::Relation));
        assert!(effects
            .unknown()
            .iter()
            .any(|u| u.reason == UnknownReason::ViewResolutionRequired));
    }
    assert_eq!(
        evaluate("SELECT custom_fn(TABLE_NAME) FROM information_schema.TABLES"),
        Decision::RequireApproval
    );
}

#[test]
fn phase5a3_system_writes_cannot_be_opened_by_permissive_policy() {
    for sql in [
        "INSERT INTO information_schema.TABLES VALUES (1)",
        "UPDATE performance_schema.setup_consumers SET ENABLED='YES'",
        "DELETE FROM performance_schema.setup_consumers",
        "TRUNCATE TABLE performance_schema.setup_consumers",
        "CREATE TABLE information_schema.x (id INT)",
        "ALTER TABLE performance_schema.setup_consumers ADD COLUMN x INT",
        "DROP TABLE information_schema.TABLES",
        "DROP DATABASE performance_schema",
    ] {
        assert_eq!(evaluate(sql), Decision::Block, "{sql}");
    }
}

#[test]
fn phase5a3_metadata_policy_matches_schema_and_object() {
    for decision in ["BLOCK", "REQUIRE_APPROVAL"] {
        let policy = serde_json::json!({"schema_version":"1.0", "policy_version":"metadata-guard", "defaults":{"read":"ALLOW", "write":"ALLOW", "ddl":"ALLOW"}, "write_rules":[{"id":"catalog-guard", "match":{"target":{"db":["information_schema"],"table":["TABLES"]},"operation":["READ"]},"decision":decision,"reason_code":"catalog_restricted"}]});
        let engine = MysqlPolicyEngine::from_bytes(&serde_json::to_vec(&policy).unwrap()).unwrap();
        let sql = "SELECT * FROM information_schema.TABLES";
        let result = engine.evaluate(
            &classify_mysql_sql(sql, "db").unwrap(),
            sql,
            MysqlDecisionPhase::ComQuery,
            &MysqlPolicyOptions::default(),
        );
        println!(
            "METADATA_POLICY decision={:?} reason={}",
            result.decision, result.reason_code
        );
        assert_eq!(serde_json::to_value(result.decision).unwrap(), decision);
        assert_eq!(result.reason_code, "catalog_restricted");
        assert!(result.effects.unknown().is_empty());
    }
}

#[test]
fn phase5a3_permissive_policy_cannot_open_phase_f_or_engine_denies() {
    for sql in [
        "SELECT 1 INTO OUTFILE '/tmp/x'",
        "SELECT 1 INTO DUMPFILE '/tmp/x'",
        "LOAD DATA LOCAL INFILE '/tmp/x' INTO TABLE t",
        "START REPLICA",
        "CHANGE REPLICATION SOURCE TO SOURCE_HOST='x'",
    ] {
        assert_eq!(evaluate(sql), Decision::Block, "{sql}");
    }
    for (count, category, expected) in [
        (2, MysqlCategory::Write, "engine.multi_statement_hard_deny"),
        (
            1,
            MysqlCategory::Unsupported,
            "engine.unsupported_hard_deny",
        ),
    ] {
        let result = protocol_mysql::engine_safety_hard_deny(true, count, category);
        println!("HARD_DENY count={count} category={category:?} result={result:?}");
        assert_eq!(result, Some(expected));
    }
}

#[test]
fn phase5a3_batch_scope_and_boundary_gaps_are_preserved() {
    use protocol_mysql::com_query::decide_com_query_with_policy;
    use protocol_mysql::{MySqlSessionState, MysqlPolicyRuntime};
    for multi in [false, true] {
        let session = MySqlSessionState {
            effective_capabilities: if multi {
                protocol_mysql::session::CLIENT_MULTI_STATEMENTS
            } else {
                0
            },
            ..Default::default()
        };
        for sql in [
            "USE db; SELECT COUNT(*) FROM t",
            "SET sql_mode='IGNORE_SPACE'; SELECT COUNT (1)",
            "CALL p(); SELECT 1",
        ] {
            let payload = [b"\x03".as_slice(), sql.as_bytes()].concat();
            let result = decide_com_query_with_policy(
                &payload,
                &session,
                "db",
                &MysqlPolicyRuntime::from_engine(permissive()),
                &MysqlPolicyOptions::default(),
            )
            .unwrap();
            println!(
                "BATCH multi={multi} {sql:?} {}",
                serde_json::to_string(&result.statement_decisions).unwrap()
            );
            assert_eq!(result.decision, Decision::Block);
        }
    }
}

#[tokio::test]
#[ignore = "requires disposable MySQL 8.4.11 fixture, AXIS_PHASE5A2_MYSQL_PORT and PyMySQL 1.1.2"]
async fn phase5a3_live_native_catalog_and_negative_wire() {
    use mysql_async::prelude::Queryable;
    use protocol_mysql::com_query::decide_com_query_with_catalog;
    use protocol_mysql::engine_metadata::{EngineMetadataResolver, EngineSafetyConfig};
    use protocol_mysql::tap::{relay_session, TapConfig};
    use protocol_mysql::{ApprovalOutcome, MySqlSessionState, MysqlPolicyRuntime};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc;

    let upstream_port: u16 = std::env::var("AXIS_PHASE5A2_MYSQL_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let metadata = EngineSafetyConfig {
        introspection_user: Some("phase5a2_meta".into()),
        introspection_password: Some("phase5a2_meta_fixture".into()),
        ..Default::default()
    };
    let policy = MysqlPolicyRuntime::from_engine(permissive());
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), upstream_port, &metadata);
    let session = MySqlSessionState {
        active_database: Some("prod_main".into()),
        ..Default::default()
    };
    for sql in [
        "SELECT COUNT(*) FROM accounts",
        "SELECT TABLE_NAME FROM information_schema.TABLES",
        "SELECT VARIABLE_NAME FROM performance_schema.global_variables",
    ] {
        let payload = [b"\x03".as_slice(), sql.as_bytes()].concat();
        let result = decide_com_query_with_catalog(
            &payload,
            &session,
            &policy,
            &MysqlPolicyOptions::default(),
            Some(&resolver),
        )
        .await
        .unwrap();
        println!(
            "LIVE_DECISION {sql:?} {}",
            serde_json::to_string(&result.statement_decisions).unwrap()
        );
        assert_eq!(result.decision, Decision::Allow);
        assert!(result.statement_decisions[0].effects.unknown().is_empty());
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (review_tx, mut review_rx) = mpsc::channel::<protocol_mysql::approval::ApprovalReview>(16);
    let (events, mut event_rx) = mpsc::channel(1024);
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = requests.clone();
    let reviews = tokio::spawn(async move {
        while let Some(review) = review_rx.recv().await {
            counter.fetch_add(1, Ordering::SeqCst);
            assert!(
                review
                    .resolve(
                        &review.payload.token(),
                        ApprovalOutcome::Rejected,
                        "fixture.operator",
                        identity_fixture::verified(&review.payload)
                    )
                    .await
            );
        }
    });
    let drain = tokio::spawn(async move { while event_rx.recv().await.is_some() {} });
    let signed_audit = audit_fixture::sink();
    let config = TapConfig {
        approval_review_tx: Some(review_tx),
        audit_sink: Some(signed_audit.clone()),
        approval_writer: Some(signed_audit),
        mysql_policy: policy,
        engine_safety: metadata,
        default_db: "prod_main".into(),
        log_events: false,
        ..Default::default()
    };
    let relay = tokio::spawn(async move {
        loop {
            let client = listener.accept().await.unwrap().0;
            let server = TcpStream::connect(("127.0.0.1", upstream_port))
                .await
                .unwrap();
            let (config, events) = (config.clone(), events.clone());
            tokio::spawn(async move {
                relay_session(client, server, config, events).await.unwrap();
            });
        }
    });
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        tokio::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../demo/evidence/phase5a3/critical_driver.py"
            ))
            .arg(address.port().to_string())
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    println!(
        "PYMYSQL_RAW_STDOUT\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
    println!(
        "PYMYSQL_RAW_STDERR\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    println!(
        "PYMYSQL_EXIT_CODE={:?} approval_requests={}",
        output.status.code(),
        requests.load(Ordering::SeqCst)
    );
    assert!(output.status.success());
    assert_eq!(requests.load(Ordering::SeqCst), 0);

    let url = format!("mysql://phase5a2_app:phase5a2_app_fixture@{address}/prod_main");
    let mut conn = mysql_async::Conn::new(mysql_async::Opts::from_url(&url).unwrap())
        .await
        .unwrap();
    for sql in [
        "UPDATE performance_schema.setup_consumers SET ENABLED='YES'",
        "DELETE FROM performance_schema.setup_consumers",
        "CREATE TABLE information_schema.x (id INT)",
        "DROP TABLE performance_schema.setup_consumers",
        "SELECT 1 INTO OUTFILE '/tmp/axis-phase5a3-blocked'",
        "LOAD DATA LOCAL INFILE '/tmp/x' INTO TABLE accounts",
        "START REPLICA",
    ] {
        let error = conn.query_drop(sql).await.unwrap_err();
        println!("WIRE_NEGATIVE {sql:?} error={error}");
        assert!(error.to_string().contains("by AXIS"));
        assert_eq!(requests.load(Ordering::SeqCst), 0);
    }
    conn.disconnect().await.unwrap();
    println!(
        "wire_negative_approval_requests={}",
        requests.load(Ordering::SeqCst)
    );
    relay.abort();
    reviews.abort();
    drain.abort();
}
