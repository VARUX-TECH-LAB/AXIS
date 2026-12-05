#[path = "support/audit.rs"]
mod audit_fixture;
#[path = "support/identity.rs"]
mod identity_fixture;

use std::collections::BTreeSet;
use std::time::Duration;

use axis_contract::{Decision, Effect, UnknownReason};
use protocol_mysql::com_query::decide_com_query_with_policy;
use protocol_mysql::effects::{extract_effects, ping_effects};
use protocol_mysql::framing::encode_packet;
use protocol_mysql::policy_bridge::{MysqlPolicyEngine, MysqlPolicyOptions, MysqlPolicyRuntime};
use protocol_mysql::session::{
    MySqlSessionState, CLIENT_CONNECT_WITH_DB, CLIENT_MULTI_STATEMENTS, CLIENT_PROTOCOL_41,
};
use protocol_mysql::tap::{relay_session, TapConfig};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing_subscriber::util::SubscriberInitExt;

const SQL: &str = "INSERT INTO rapor SELECT * FROM maas";
const STEP: Duration = Duration::from_secs(5);
const OK: &[u8] = &[0, 0, 0, 2, 0, 0, 0];

fn policy(read_decision: Decision) -> MysqlPolicyRuntime {
    let policy = json!({
        "schema_version": "1.0",
        "policy_version": "phase5a-two-targets",
        "defaults": {"read": "ALLOW", "write": "BLOCK", "ddl": "BLOCK"},
        "write_rules": [
            {
                "id": "allow-report-write",
                "match": {"target": {"db": ["testdb"], "table": ["rapor"]}, "operation": ["INSERT"]},
                "decision": "ALLOW",
                "reason_code": "report_target_allowed"
            },
            {
                "id": "payroll-read",
                "match": {"target": {"db": ["testdb"], "table": ["maas"]}, "operation": ["READ"]},
                "decision": read_decision,
                "reason_code": "payroll_source_restricted"
            }
        ]
    });
    MysqlPolicyRuntime::from_engine(
        MysqlPolicyEngine::from_bytes(&serde_json::to_vec(&policy).unwrap()).unwrap(),
    )
}

fn payload(sql: &str) -> Vec<u8> {
    [b"\x03".as_slice(), sql.as_bytes()].concat()
}

#[test]
fn phase5a_noop_and_unknown() {
    for sql in [
        "SELECT 1",
        "SELECT 1 AS health",
        "SELECT 1 AS ping",
        "SELECT 1 AS ok",
    ] {
        let result = extract_effects(sql, "testdb");
        assert_eq!(result.effects().len(), 1);
        assert_eq!(result.effects().first().unwrap().effect, Effect::NoOp);
        assert!(result.unknown().is_empty());
        println!("NOOP {sql} {}", serde_json::to_string(&result).unwrap());
    }
    let ping = ping_effects();
    assert_eq!(ping.effects().len(), 1);
    assert_eq!(ping.effects().first().unwrap().effect, Effect::NoOp);
    assert!(ping.unknown().is_empty());
    println!("NOOP PING {}", serde_json::to_string(&ping).unwrap());

    for sql in [
        "",
        "MERGE INVALID",
        "LOCK TABLES t READ",
        "SELECT 1; SELECT 2",
        "EXECUTE q",
    ] {
        let result = extract_effects(sql, "testdb");
        assert!(!result.unknown().is_empty(), "{sql}");
        assert!(!result
            .effects()
            .iter()
            .any(|pair| pair.effect == Effect::NoOp));
        assert_eq!(result.decision_floor(), Decision::Block);
        println!(
            "UNKNOWN {sql:?} {}",
            serde_json::to_string(&result).unwrap()
        );
    }
    assert!(extract_effects("LOCK TABLES t READ", "testdb")
        .unknown()
        .iter()
        .any(|entry| entry.reason == UnknownReason::UnclassifiedStatement));
    let constant = extract_effects("SELECT 2", "testdb");
    assert_eq!(constant.effects().len(), 1);
    assert_eq!(constant.effects().first().unwrap().effect, Effect::Read);
}

#[test]
fn phase5a_soundness_parse_tree_oracle() {
    use Effect::{Ddl, Metadata, NoOp, Privilege, ProgramExec, Read, SessionState, Write};
    use UnknownReason::{
        DynamicSql, StoredRoutineBody, TriggerDependency, UnsupportedSyntax, ViewResolutionRequired,
    };

    // Hand-annotated syntactic object occurrences. A CTE alias may appear
    // in the approximation but has no base relation in the reference set.
    type Case<'a> = (&'a str, &'a [(&'a str, Effect)], &'a [UnknownReason]);
    let corpus: &[Case<'_>] = &[
        (
            SQL,
            &[("rapor", Write), ("maas", Read)],
            &[TriggerDependency, ViewResolutionRequired],
        ),
        (
            "SELECT id FROM maas WHERE 1=0",
            &[("maas", Read)],
            &[ViewResolutionRequired],
        ),
        (
            "SELECT a.id FROM maas a JOIN dept d ON a.id=d.id",
            &[("maas", Read), ("dept", Read)],
            &[],
        ),
        (
            "WITH c AS (SELECT id FROM maas) SELECT * FROM c",
            &[("maas", Read)],
            &[],
        ),
        (
            "SELECT id FROM rapor UNION SELECT id FROM maas",
            &[("rapor", Read), ("maas", Read)],
            &[],
        ),
        (
            "UPDATE rapor SET id=(SELECT id FROM maas LIMIT 1)",
            &[("rapor", Write), ("maas", Read)],
            &[TriggerDependency],
        ),
        (
            "DELETE FROM rapor WHERE id IN (SELECT id FROM maas)",
            &[("rapor", Write), ("maas", Read)],
            &[TriggerDependency],
        ),
        (
            "CREATE TABLE rapor2 AS SELECT * FROM maas",
            &[("rapor2", Ddl), ("rapor2", Write), ("maas", Read)],
            &[],
        ),
        (
            "ALTER TABLE rapor ADD COLUMN note INT",
            &[("rapor", Ddl)],
            &[],
        ),
        (
            "DROP TABLE rapor, maas",
            &[("rapor", Ddl), ("maas", Ddl)],
            &[],
        ),
        (
            "CREATE VIEW v AS SELECT id FROM maas",
            &[("v", Ddl), ("maas", Read)],
            &[],
        ),
        (
            "SELECT id FROM v",
            &[("v", Read)],
            &[ViewResolutionRequired],
        ),
        ("DESC rapor", &[("rapor", Metadata)], &[]),
        (
            "GRANT SELECT ON maas TO reader",
            &[("maas", Privilege), ("reader", Privilege)],
            &[],
        ),
        ("USE testdb", &[("testdb", SessionState)], &[]),
        ("CALL p()", &[("p", ProgramExec)], &[StoredRoutineBody]),
        ("PREPARE p FROM 'SELECT 1'", &[], &[DynamicSql]),
        ("SELECT 1", &[("health_check", NoOp)], &[]),
        ("SELECT FROM", &[], &[UnsupportedSyntax]),
    ];

    let mut violations = Vec::new();
    let mut over_approximations = 0;
    let mut empty_reference_cases = 0;
    for (sql, expected, unknown) in corpus {
        let result = extract_effects(sql, "testdb");
        let actual: BTreeSet<_> = result
            .effects()
            .iter()
            .map(|pair| (pair.target.name.as_deref().unwrap(), pair.effect))
            .collect();
        let expected: BTreeSet<_> = expected.iter().copied().collect();
        empty_reference_cases += usize::from(expected.is_empty());
        let missing: Vec<_> = expected.difference(&actual).collect();
        let missing_unknown: Vec<_> = unknown
            .iter()
            .filter(|reason| !result.unknown().iter().any(|item| item.reason == **reason))
            .collect();
        if !missing.is_empty() || !missing_unknown.is_empty() {
            violations.push(format!(
                "{sql}: missing={missing:?} unknown={missing_unknown:?}"
            ));
        }
        let extra: Vec<_> = actual.difference(&expected).collect();
        over_approximations += usize::from(!extra.is_empty());
        println!(
            "ORACLE {sql:?} reference={expected:?} extra={extra:?} effects={}",
            serde_json::to_string(&result).unwrap()
        );
        assert!(!result.effects().is_empty() || !result.unknown().is_empty());
        if !result.unknown().is_empty() {
            assert_ne!(result.decision_floor(), Decision::Allow);
        }
    }
    println!(
        "cases={} subset_violations={} over_approximation_cases={over_approximations}",
        corpus.len(),
        violations.len()
    );
    assert!(violations.is_empty(), "{}", violations.join("\n"));
    println!("syntactic_pair_constraining_cases={} subset_trivial_empty_reference_cases={empty_reference_cases} empty_reference_unknown_checks={empty_reference_cases}", corpus.len() - empty_reference_cases);
}

#[test]
fn phase5a_multi_independent_decisions() {
    let session = MySqlSessionState {
        effective_capabilities: CLIENT_MULTI_STATEMENTS,
        ..Default::default()
    };
    let result = decide_com_query_with_policy(
        &payload(&format!("SELECT 1; {SQL}; SELECT 1 AS ok")),
        &session,
        "testdb",
        &policy(Decision::Block),
        &MysqlPolicyOptions::default(),
    )
    .unwrap();
    assert_eq!(result.decision, Decision::Block);
    assert_eq!(
        result
            .statement_decisions
            .iter()
            .map(|item| item.decision)
            .collect::<Vec<_>>(),
        [Decision::Allow, Decision::Block, Decision::Allow]
    );
    assert_eq!(result.statement_decisions[1].matched_rule, "payroll-read");
    assert_eq!(result.statement_decisions[1].statement_index, 1);
    println!(
        "{}",
        serde_json::to_string(&result.statement_decisions).unwrap()
    );
}

async fn read_packet(stream: &mut TcpStream) -> Vec<u8> {
    timeout(STEP, async {
        let mut header = [0; 4];
        stream.read_exact(&mut header).await.unwrap();
        let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
        let mut packet = header.to_vec();
        packet.resize(len + 4, 0);
        stream.read_exact(&mut packet[4..]).await.unwrap();
        packet
    })
    .await
    .expect("packet deadline")
}

async fn mock_relay(
    cfg: TapConfig,
) -> (
    TcpStream,
    TcpStream,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let (events, _receiver) = mpsc::channel(64);
    let relay = tokio::spawn(async move {
        let client = proxy.accept().await.unwrap().0;
        let server = TcpStream::connect(upstream_addr).await.unwrap();
        relay_session(client, server, cfg, events).await
    });
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let mut server = upstream.accept().await.unwrap().0;
    let flags = CLIENT_PROTOCOL_41 | CLIENT_MULTI_STATEMENTS | CLIENT_CONNECT_WITH_DB;
    let mut greeting = b"\x0a8.4.11\0".to_vec();
    greeting.extend_from_slice(&[1, 0, 0, 0]);
    greeting.extend_from_slice(b"12345678\0");
    greeting.extend_from_slice(&(flags as u16).to_le_bytes());
    greeting.extend_from_slice(&[45, 2, 0]);
    greeting.extend_from_slice(&((flags >> 16) as u16).to_le_bytes());
    greeting.extend_from_slice(&[0; 11]);
    server
        .write_all(&encode_packet(&greeting, 0))
        .await
        .unwrap();
    assert_eq!(read_packet(&mut client).await[4], 0x0a);
    let mut login = vec![0; 32];
    login[..4].copy_from_slice(&flags.to_le_bytes());
    login[8] = 45;
    login.extend_from_slice(b"case\0\0testdb\0");
    client.write_all(&encode_packet(&login, 1)).await.unwrap();
    assert_eq!(read_packet(&mut server).await[4..], login);
    server.write_all(&encode_packet(OK, 2)).await.unwrap();
    assert_eq!(read_packet(&mut client).await[4..], *OK);
    (client, server, relay)
}

async fn assert_no_upstream_bytes(server: &TcpStream) {
    let mut byte = [0];
    assert!(timeout(Duration::from_millis(100), server.peek(&mut byte))
        .await
        .is_err());
}

#[tokio::test]
async fn phase5a_closure_block_wire() {
    let _tracing = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_test_writer()
        .set_default();
    let config = TapConfig {
        engine_safety: protocol_mysql::engine_metadata::EngineSafetyConfig {
            enabled: false,
            ..Default::default()
        },
        mysql_policy: policy(Decision::Block),
        log_events: false,
        ..Default::default()
    };
    assert!(!config.engine_safety.enabled);
    let (mut client, server, relay) = mock_relay(config).await;
    for sql in [SQL.to_owned(), format!("SELECT 1; {SQL}; SELECT 1 AS ok")] {
        let query = encode_packet(&payload(&sql), 0);
        client.write_all(&query).await.unwrap();
        let error = read_packet(&mut client).await;
        assert_eq!(error[4], 0xff);
        let message = String::from_utf8_lossy(&error[13..]);
        assert!(message.contains("payroll-read"), "{message}");
        assert_no_upstream_bytes(&server).await;
        println!("engine_safety.enabled=false upstream_bytes=0 err={message}");
    }
    relay.abort();
}

#[tokio::test]
async fn phase5a_closure_approval_wire() {
    let _tracing = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_test_writer()
        .set_default();
    let (tx, mut rx) = mpsc::channel(4);
    let signed_audit = audit_fixture::sink();
    let digest_salt = signed_audit.digest_salt().clone();
    let config = TapConfig {
        engine_safety: protocol_mysql::engine_metadata::EngineSafetyConfig {
            enabled: false,
            ..Default::default()
        },
        mysql_policy: policy(Decision::RequireApproval),
        approval_review_tx: Some(tx),
        audit_sink: Some(signed_audit.clone()),
        approval_writer: Some(signed_audit),
        log_events: false,
        ..Default::default()
    };
    assert!(!config.engine_safety.enabled);
    let (mut client, mut server, relay) = mock_relay(config).await;
    let raw_packet = encode_packet(&payload(SQL), 0);
    client.write_all(&raw_packet).await.unwrap();
    let review = timeout(STEP, rx.recv()).await.unwrap().unwrap();
    assert_eq!(review.payload.wire_hash, digest_salt.digest(&raw_packet));
    assert_eq!(review.payload.statement_count, 1);
    assert_eq!(
        review
            .payload
            .effect_set
            .iter()
            .map(|item| {
                (
                    item.target.name.as_deref().unwrap(),
                    item.effect,
                    item.statement_index,
                )
            })
            .collect::<BTreeSet<_>>(),
        [("rapor", Effect::Write, 0), ("maas", Effect::Read, 0)].into()
    );
    assert_eq!(
        review.sql_evidence,
        ["insert into rapor select * from maas"]
    );
    assert_no_upstream_bytes(&server).await;
    let token = review.payload.token();
    let mut changed = review.payload.clone();
    changed.unknown_set[0].reason = UnknownReason::PlannerNotApplicable;
    assert_eq!(changed.effect_set_hash(), review.payload.effect_set_hash());
    assert_ne!(
        changed.unknown_set_hash(),
        review.payload.unknown_set_hash()
    );
    use protocol_mysql::ApprovalOutcome::Approved;
    assert!(
        !review
            .resolve(
                &changed.token(),
                Approved,
                "fixture.operator",
                identity_fixture::verified(&review.payload)
            )
            .await
    );
    assert_no_upstream_bytes(&server).await;
    assert!(
        review
            .resolve(
                &token,
                Approved,
                "fixture.operator",
                identity_fixture::verified(&review.payload)
            )
            .await
    );
    assert!(
        !review
            .resolve(
                &token,
                Approved,
                "fixture.operator",
                identity_fixture::verified(&review.payload)
            )
            .await
    );
    assert_eq!(read_packet(&mut server).await, raw_packet);
    server.write_all(&encode_packet(OK, 1)).await.unwrap();
    assert_eq!(read_packet(&mut client).await[4..], *OK);
    println!(
        "engine_safety.enabled=false upstream_bytes_before_approval=0 forwarded_original_bytes={}",
        raw_packet.len()
    );
    println!(
        "APPROVAL {}",
        serde_json::to_string(&review.payload).unwrap()
    );
    println!(
        "EFFECT_HASH {} UNKNOWN_HASH {}",
        review.payload.effect_set_hash(),
        review.payload.unknown_set_hash()
    );
    println!("{review}");
    relay.abort();
}

#[tokio::test]
#[ignore = "requires disposable MySQL fixture at AXIS_PHASE5A_MYSQL_PORT"]
async fn phase5a_live_catalog_keeps_view_dependencies_opaque() {
    use mysql_async::prelude::Queryable;
    use protocol_mysql::ApprovalOutcome::Approved;

    let port = std::env::var("AXIS_PHASE5A_MYSQL_PORT")
        .expect("live fixture port")
        .parse::<u16>()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (review_tx, mut review_rx) = mpsc::channel(4);
    let (events, _receiver) = mpsc::channel(64);
    let signed_audit = audit_fixture::sink();
    let mut config = TapConfig {
        approval_review_tx: Some(review_tx),
        audit_sink: Some(signed_audit.clone()),
        approval_writer: Some(signed_audit),
        log_events: false,
        default_db: "axis_oracle".to_owned(),
        ..Default::default()
    };
    config.engine_safety.introspection_user = Some("phase5a_oracle".to_owned());
    config.engine_safety.introspection_password = Some("phase5a_oracle_fixture".to_owned());
    let relay = tokio::spawn(async move {
        let client = listener.accept().await.unwrap().0;
        let upstream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        relay_session(client, upstream, config, events)
            .await
            .unwrap();
    });
    let query = tokio::spawn(async move {
        let url = format!("mysql://phase5a_oracle:phase5a_oracle_fixture@{address}/axis_oracle");
        let mut conn = mysql_async::Conn::new(mysql_async::Opts::from_url(&url).unwrap())
            .await
            .unwrap();
        let rows: Vec<i32> = conn.query("SELECT id FROM v ORDER BY id").await.unwrap();
        conn.disconnect().await.unwrap();
        rows
    });
    let review = timeout(STEP, review_rx.recv()).await.unwrap().unwrap();
    assert_eq!(review.payload.effect_set.len(), 1);
    let item = &review.payload.effect_set[0];
    assert_eq!(item.target.kind, axis_contract::TargetKind::View);
    assert_eq!(item.target.name.as_deref(), Some("v"));
    assert_eq!(item.effect, Effect::Read);
    assert!(review
        .payload
        .unknown_set
        .iter()
        .any(|item| item.reason == UnknownReason::ViewResolutionRequired));
    println!(
        "LIVE_MYSQL_REVIEW {}",
        serde_json::to_string(&review.payload).unwrap()
    );
    assert!(
        review
            .resolve(
                &review.payload.token(),
                Approved,
                "fixture.operator",
                identity_fixture::verified(&review.payload)
            )
            .await
    );
    let rows = timeout(STEP, query).await.unwrap().unwrap();
    assert_eq!(rows, [1, 2]);
    println!("LIVE_MYSQL_APPROVED_VIEW_ROWS={rows:?}");
    relay.abort();
}

#[tokio::test]
async fn phase7c_block_observation_is_signed_masked_and_fail_open() {
    use std::sync::Arc;
    use varux_db_guard::audit::{
        logger::AuditLogger, mysql_transport::new_signed_audit,
        verifier::verify_audit_log_with_epochs,
    };
    for writer_fault in [false, true] {
        let dir = std::env::temp_dir().join(format!("axis-7c-block-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let logger = Arc::new(AuditLogger::new(&dir.join("audit.wal")).unwrap());
        let audit = new_signed_audit(logger.clone(), 128, STEP);
        audit.start_run().await.unwrap();
        let config = TapConfig {
            engine_safety: protocol_mysql::engine_metadata::EngineSafetyConfig {
                enabled: false,
                ..Default::default()
            },
            mysql_policy: policy(Decision::Block),
            audit_sink: Some(audit.clone()),
            approval_writer: Some(audit.clone()),
            log_events: false,
            ..Default::default()
        };
        let (mut client, server, relay) = mock_relay(config).await;
        audit.flush().await.unwrap();
        logger.set_fail_commits(writer_fault);
        let sql = format!("{SQL} WHERE id = 4711 AND secret = 'LEAK_BLOCK_7C'");
        let wire = encode_packet(&payload(&sql), 0);
        client.write_all(&wire).await.unwrap();
        let error = read_packet(&mut client).await;
        assert_eq!(error[4], 0xff);
        assert_no_upstream_bytes(&server).await;
        if writer_fault {
            assert!(audit.flush().await.is_err());
            assert!(audit.snapshot().lost_events >= 1);
            assert!(audit.snapshot().writer_failures >= 1);
            assert_eq!(audit.snapshot().critical_failures, 0);
        }
        logger.set_fail_commits(false);
        audit.flush().await.unwrap();
        let wal = std::fs::read_to_string(dir.join("audit.wal")).unwrap();
        assert!(!wal.contains("LEAK_BLOCK_7C"));
        let blocked: Vec<serde_json::Value> = wal
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event["payload"]["event_type"] == "StatementBlocked")
            .collect();
        assert_eq!(blocked.len(), usize::from(!writer_fault));
        if !writer_fault {
            let mut event = blocked[0]["payload"].clone();
            assert_eq!(event["wire_hash"], audit.digest_salt().digest(&wire));
            event["session_id"] = json!("<session>");
            event["run_id"] = json!("<run>");
            event["wire_hash"] = json!("<salted-complete-frame>");
            let expected: serde_json::Value = serde_json::from_str(
                include_str!("../../../tests/fixtures/mysql-blocked-events.jsonl").trim(),
            )
            .unwrap();
            assert_eq!(event, expected, "new BLOCK golden: {event}");
            println!("R3_NEW_GOLDEN {event}");
        }
        let report =
            verify_audit_log_with_epochs(dir.join("audit.wal"), dir.join("epochs.log")).unwrap();
        assert!(report.ok, "{report:?}");
        println!("R3 writer_fault={writer_fault} client=BLOCK upstream_bytes=0 lost={} critical={} signed_block_events={} chain_verified={}", audit.snapshot().lost_events, audit.snapshot().critical_failures, blocked.len(), report.verified_events);
        relay.abort();
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[derive(Clone)]
struct TraceCapture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for TraceCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn phase7c_masked_review_requires_identity_and_durable_reveal() {
    use std::sync::Arc;
    use varux_db_guard::audit::{
        logger::AuditLogger, mysql_transport::new_signed_audit,
        verifier::verify_audit_log_with_epochs,
    };
    let traces = Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = TraceCapture(traces.clone());
    let _tracing = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || capture.clone())
        .set_default();
    let dir = std::env::temp_dir().join(format!("axis-7c-reveal-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let logger = Arc::new(AuditLogger::new(&dir.join("audit.wal")).unwrap());
    let audit = new_signed_audit(logger.clone(), 128, STEP);
    audit.start_run().await.unwrap();
    let (tx, mut rx) = mpsc::channel(4);
    let config = TapConfig {
        engine_safety: protocol_mysql::engine_metadata::EngineSafetyConfig {
            enabled: false,
            ..Default::default()
        },
        mysql_policy: policy(Decision::RequireApproval),
        approval_review_tx: Some(tx),
        audit_sink: Some(audit.clone()),
        approval_writer: Some(audit.clone()),
        log_events: false,
        ..Default::default()
    };
    let (mut client, server, relay) = mock_relay(config).await;
    let sql = format!("{SQL} WHERE secret = 'LEAK_REVIEW_7C' AND id = 4711");
    client
        .write_all(&encode_packet(&payload(&sql), 0))
        .await
        .unwrap();
    let review = timeout(STEP, rx.recv()).await.unwrap().unwrap();
    let display = review.to_string();
    assert!(!display.contains("LEAK_REVIEW_7C"));
    assert!(!display.contains("4711"));
    assert!(display.contains("secret = ?"));
    let mut changed = review.payload.clone();
    changed.wire_hash.push('0');
    assert!(review
        .reveal_sql(
            &changed.token(),
            "fixture.operator",
            identity_fixture::verified(&review.payload)
        )
        .await
        .is_err());
    let mut other = review.payload.clone();
    other.nonce = uuid::Uuid::new_v4();
    assert!(review
        .reveal_sql(
            &review.payload.token(),
            "fixture.operator",
            identity_fixture::verified(&other)
        )
        .await
        .is_err());
    assert!(review
        .reveal_sql(
            &review.payload.token(),
            "wrong.operator",
            identity_fixture::verified(&review.payload)
        )
        .await
        .is_err());
    logger.set_fail_commits(true);
    assert!(review
        .reveal_sql(
            &review.payload.token(),
            "fixture.operator",
            identity_fixture::verified(&review.payload)
        )
        .await
        .is_err());
    logger.set_fail_commits(false);
    let revealed = review
        .reveal_sql(
            &review.payload.token(),
            "fixture.operator",
            identity_fixture::verified(&review.payload),
        )
        .await
        .unwrap();
    assert_eq!(revealed, [sql]);
    let wal = std::fs::read_to_string(dir.join("audit.wal")).unwrap();
    assert!(wal.contains("ApprovalSqlRevealed"));
    assert!(wal.contains("ApprovalSqlRevealDenied"));
    assert!(!wal.contains("LEAK_REVIEW_7C"));
    assert_no_upstream_bytes(&server).await;
    assert!(
        review
            .resolve(
                &review.payload.token(),
                protocol_mysql::ApprovalOutcome::Rejected,
                "fixture.operator",
                identity_fixture::verified(&review.payload)
            )
            .await
    );
    assert_eq!(read_packet(&mut client).await[4], 0xff);
    assert!(review
        .reveal_sql(
            &review.payload.token(),
            "fixture.operator",
            identity_fixture::verified(&review.payload)
        )
        .await
        .is_err());
    audit.flush().await.unwrap();
    let report =
        verify_audit_log_with_epochs(dir.join("audit.wal"), dir.join("epochs.log")).unwrap();
    assert!(report.ok, "{report:?}");
    let tracing = String::from_utf8(traces.lock().unwrap().clone()).unwrap();
    assert!(!tracing.contains("LEAK_REVIEW_7C"), "{tracing}");
    println!("R4 masked_DTO={display}\nR4 wrong_token=denied wrong_audience=denied wrong_identity=denied wal_fault=no_reveal resolved=no_reveal durable_reveal=true signed_events={} tracing_marker_count=0", report.verified_events);
    relay.abort();
    std::fs::remove_dir_all(dir).unwrap();
}
