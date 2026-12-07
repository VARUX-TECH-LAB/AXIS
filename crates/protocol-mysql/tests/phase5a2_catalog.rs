//! Phase 5a.2: dependency closure on the write path and legitimate traffic.
//!
//! The live cases need the disposable fixture from
//! PHASE5A2_EVIDENCE/catalog_fixture.sql at AXIS_PHASE5A2_MYSQL_PORT.

#[path = "support/audit.rs"]
mod audit_fixture;
#[path = "support/identity.rs"]
mod identity_fixture;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axis_contract::{Decision, Effect, TargetKind, UnknownReason};
use mysql_async::prelude::Queryable;
use protocol_mysql::com_query::{decide_com_query_with_catalog, ComQueryDecision};
use protocol_mysql::engine_metadata::{EngineMetadataResolver, EngineSafetyConfig};
use protocol_mysql::policy_bridge::{MysqlPolicyEngine, MysqlPolicyOptions, MysqlPolicyRuntime};
use protocol_mysql::tap::{relay_session, TapConfig};
use protocol_mysql::{ApprovalOutcome, MySqlSessionState};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const CORPUS: &str =
    include_str!("../../../tests/fixtures/legitimate-traffic-corpus/mysql_phase_g.jsonl");
const PYMYSQL_SCRIPT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/fixtures/legitimate-traffic-corpus/phase_g_pymysql.py"
);

fn port() -> u16 {
    std::env::var("AXIS_PHASE5A2_MYSQL_PORT")
        .unwrap()
        .parse()
        .unwrap()
}

fn config(user: &str, password: &str) -> EngineSafetyConfig {
    EngineSafetyConfig {
        introspection_user: Some(user.into()),
        introspection_password: Some(password.into()),
        ..Default::default()
    }
}

fn meta_config() -> EngineSafetyConfig {
    config("phase5a2_meta", "phase5a2_meta_fixture")
}

fn policy(value: Value) -> MysqlPolicyRuntime {
    MysqlPolicyRuntime::from_engine(
        MysqlPolicyEngine::from_bytes(&serde_json::to_vec(&value).unwrap()).unwrap(),
    )
}

fn permissive() -> MysqlPolicyRuntime {
    policy(json!({
        "schema_version": "1.0",
        "policy_version": "phase5a2-permissive",
        "defaults": {"read": "ALLOW", "write": "ALLOW", "ddl": "ALLOW"},
        "write_rules": []
    }))
}

async fn admin() -> mysql_async::Conn {
    let url = format!(
        "mysql://phase5a2_admin:phase5a2_admin_fixture@127.0.0.1:{}/prod_main",
        port()
    );
    mysql_async::Conn::new(mysql_async::Opts::from_url(&url).unwrap())
        .await
        .unwrap()
}

async fn decide(
    resolver: &EngineMetadataResolver,
    policy: &MysqlPolicyRuntime,
    session: &MySqlSessionState,
    sql: &str,
) -> ComQueryDecision {
    let payload = [b"\x03".as_slice(), sql.as_bytes()].concat();
    decide_com_query_with_catalog(
        &payload,
        session,
        policy,
        &MysqlPolicyOptions::default(),
        Some(resolver),
    )
    .await
    .unwrap()
}

fn session(db: &str) -> MySqlSessionState {
    MySqlSessionState {
        active_database: Some(db.into()),
        ..Default::default()
    }
}

fn explain(label: &str, decision: &ComQueryDecision) -> Vec<UnknownReason> {
    println!(
        "{label} decision={:?} {}",
        decision.decision,
        serde_json::to_string(&decision.statement_decisions).unwrap()
    );
    decision.statement_decisions[0]
        .effects
        .unknown()
        .iter()
        .map(|item| item.reason)
        .collect()
}

/// Written tables as `db.name`, with their target kinds.
fn writes(decision: &ComQueryDecision) -> Vec<(TargetKind, String)> {
    decision.statement_decisions[0]
        .effects
        .effects()
        .iter()
        .filter(|pair| pair.effect == Effect::Write)
        .map(|pair| {
            (
                pair.target.kind,
                format!(
                    "{}.{}",
                    pair.target.db.as_deref().unwrap_or("?"),
                    pair.target.name.as_deref().unwrap_or("?")
                ),
            )
        })
        .collect()
}

fn table(name: &str) -> (TargetKind, String) {
    (TargetKind::Table, name.to_owned())
}

// --- Items 1, 2: base table without trigger or foreign key ---------------

#[tokio::test]
#[ignore = "requires disposable MySQL fixture at AXIS_PHASE5A2_MYSQL_PORT"]
async fn phase5a2_live_plain_table_writes_allow() {
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), port(), &meta_config());
    let policy = permissive();
    let session = session("prod_main");
    for (label, sql) in [
        ("insert", "INSERT INTO plain_rw VALUES (1, 'a')"),
        ("update", "UPDATE plain_rw SET note = 'b' WHERE id = 1"),
        ("delete", "DELETE FROM plain_rw WHERE id = 1"),
    ] {
        let decision = decide(&resolver, &policy, &session, sql).await;
        assert!(explain(label, &decision).is_empty(), "{sql}");
        assert_eq!(decision.decision, Decision::Allow, "{sql}");
        assert_eq!(writes(&decision), [table("prod_main.plain_rw")]);
    }
    println!(
        "introspection_queries={}",
        resolver.stats().introspection_queries
    );
}

// --- Wire harness: driver -> recorder -> AXIS relay -> MySQL ---------------

/// One client command seen on the wire, with the first server reply.
#[derive(Debug, Clone)]
struct WireCommand {
    connection: usize,
    command: u8,
    text: String,
    reviews_before: usize,
    reviews_after: Option<usize>,
    reply: Option<String>,
}

impl WireCommand {
    fn outcome(&self) -> &'static str {
        if self
            .reviews_after
            .is_some_and(|after| after > self.reviews_before)
        {
            "REQUIRE_APPROVAL"
        } else if self
            .reply
            .as_deref()
            .is_some_and(|reply| reply.starts_with("err") && reply.contains("by AXIS"))
        {
            "BLOCK"
        } else if self.reply.is_none() {
            "NO_REPLY"
        } else {
            "ALLOW"
        }
    }

    fn json(&self) -> Value {
        json!({"connection": self.connection, "command": format!("0x{:02x}", self.command),
               "text": self.text, "reply": self.reply, "outcome": self.outcome()})
    }
}

type WireLog = Arc<Mutex<Vec<WireCommand>>>;

struct Harness {
    address: SocketAddr,
    log: WireLog,
    reviews: Arc<Mutex<Vec<Value>>>,
    review_count: Arc<AtomicUsize>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn read_packet(stream: &mut tokio::net::tcp::OwnedReadHalf) -> Option<(u8, Vec<u8>)> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await.ok()?;
    let length = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
    let mut packet = header.to_vec();
    packet.resize(4 + length, 0);
    stream.read_exact(&mut packet[4..]).await.ok()?;
    Some((header[3], packet))
}

fn describe_reply(payload: &[u8]) -> String {
    match payload.first() {
        Some(0x00) => "ok".into(),
        Some(0xff) if payload.len() >= 3 => {
            let code = u16::from_le_bytes([payload[1], payload[2]]);
            let message = if payload.get(3) == Some(&b'#') && payload.len() >= 9 {
                &payload[9..]
            } else {
                &payload[3..]
            };
            format!("err:{code}:{}", String::from_utf8_lossy(message))
        }
        _ => "data".into(),
    }
}

/// Forward bytes unchanged and record each command with its first reply.
// Test-only loopback proxy relays sockets it accepted itself, not the guarded upstream connection.
#[allow(clippy::disallowed_methods)]
async fn record(
    client: TcpStream,
    server: TcpStream,
    connection: usize,
    log: WireLog,
    reviews: Arc<AtomicUsize>,
) {
    let (mut client_read, mut client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    // (authenticated, index of the command awaiting its first reply)
    let state = Arc::new(Mutex::new((false, None::<usize>)));
    let up = {
        let (state, log, reviews) = (state.clone(), log.clone(), reviews.clone());
        async move {
            while let Some((sequence, packet)) = read_packet(&mut client_read).await {
                {
                    let mut state = state.lock().unwrap();
                    if state.0 && sequence == 0 && packet.len() > 4 {
                        let command = packet[4];
                        let text = if matches!(command, 0x03 | 0x16) {
                            String::from_utf8_lossy(&packet[5..]).into_owned()
                        } else {
                            String::new()
                        };
                        let mut log = log.lock().unwrap();
                        log.push(WireCommand {
                            connection,
                            command,
                            text,
                            reviews_before: reviews.load(Ordering::SeqCst),
                            reviews_after: None,
                            reply: None,
                        });
                        // COM_QUIT, COM_STMT_SEND_LONG_DATA and COM_STMT_CLOSE
                        // have no reply.
                        state.1 = (!matches!(command, 0x01 | 0x18 | 0x19)).then_some(log.len() - 1);
                    }
                }
                if server_write.write_all(&packet).await.is_err() {
                    break;
                }
            }
            let _ = server_write.shutdown().await;
        }
    };
    let down = async move {
        while let Some((sequence, packet)) = read_packet(&mut server_read).await {
            {
                let mut state = state.lock().unwrap();
                if !state.0 {
                    state.0 = sequence != 0 && packet.get(4) == Some(&0x00);
                } else if let Some(index) = state.1.take() {
                    let mut log = log.lock().unwrap();
                    log[index].reply = Some(describe_reply(&packet[4..]));
                    log[index].reviews_after = Some(reviews.load(Ordering::SeqCst));
                }
            }
            if client_write.write_all(&packet).await.is_err() {
                break;
            }
        }
        let _ = client_write.shutdown().await;
    };
    tokio::join!(up, down);
}

/// Every approval request is recorded and rejected, so nothing held is
/// forwarded and the session continues.
async fn start_harness(policy: MysqlPolicyRuntime) -> Harness {
    // These catalog/policy fixtures isolate dependency closure from engine risk escalation.
    start_harness_with_safety(policy, false).await
}

async fn start_harness_with_safety(policy: MysqlPolicyRuntime, enabled: bool) -> Harness {
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_address = relay_listener.local_addr().unwrap();
    let recorder_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = recorder_listener.local_addr().unwrap();
    let (review_tx, mut review_rx) = mpsc::channel(16);
    let (events, mut received) = mpsc::channel(1024);
    let signed_audit = audit_fixture::sink();
    let config = TapConfig {
        approval_review_tx: Some(review_tx),
        audit_sink: Some(signed_audit.clone()),
        approval_writer: Some(signed_audit),
        engine_safety: EngineSafetyConfig {
            enabled,
            ..meta_config()
        },
        mysql_policy: policy,
        log_events: false,
        default_db: "testdb".into(),
        ..TapConfig::default()
    };
    let log = WireLog::default();
    let reviews = Arc::new(Mutex::new(Vec::new()));
    let review_count = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    tasks.push(tokio::spawn(async move {
        loop {
            let client = relay_listener.accept().await.unwrap().0;
            let upstream = TcpStream::connect(("127.0.0.1", port())).await.unwrap();
            let (config, events) = (config.clone(), events.clone());
            tokio::spawn(async move {
                let _ = relay_session(client, upstream, config, events).await;
            });
        }
    }));
    tasks.push(tokio::spawn(async move {
        while received.recv().await.is_some() {}
    }));
    {
        let (reviews, review_count) = (reviews.clone(), review_count.clone());
        tasks.push(tokio::spawn(async move {
            while let Some(review) = review_rx.recv().await {
                reviews.lock().unwrap().push(json!({
                    "effects": review.payload.effect_set,
                    "unknown": review.payload.unknown_set,
                    "sql": review.sql_evidence,
                }));
                review_count.fetch_add(1, Ordering::SeqCst);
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
        }));
    }
    {
        let (log, review_count) = (log.clone(), review_count.clone());
        tasks.push(tokio::spawn(async move {
            let mut connection = 0;
            loop {
                let client = recorder_listener.accept().await.unwrap().0;
                let relay = TcpStream::connect(relay_address).await.unwrap();
                tokio::spawn(record(
                    client,
                    relay,
                    connection,
                    log.clone(),
                    review_count.clone(),
                ));
                connection += 1;
            }
        }));
    }
    Harness {
        address,
        log,
        reviews,
        review_count,
        tasks,
    }
}

async fn app_conn(address: SocketAddr, db: &str) -> mysql_async::Conn {
    let url = format!("mysql://phase5a2_app:phase5a2_app_fixture@{address}/{db}");
    mysql_async::Conn::new(mysql_async::Opts::from_url(&url).unwrap())
        .await
        .unwrap()
}

// --- Items 1, 2 on the wire, plus the Phase 5a.1 SELECT -------------------

#[tokio::test]
#[ignore = "requires disposable MySQL fixture at AXIS_PHASE5A2_MYSQL_PORT"]
async fn phase5a2_live_wire_plain_writes_without_approval() {
    let mut admin = admin().await;
    admin.query_drop("DELETE FROM plain_rw").await.unwrap();
    let harness = start_harness(permissive()).await;
    let mut conn = app_conn(harness.address, "prod_main").await;
    for sql in [
        "INSERT INTO plain_rw VALUES (1, 'wire-insert')",
        "UPDATE plain_rw SET note = 'wire-update' WHERE id = 1",
        "INSERT INTO plain_rw VALUES (2, 'wire-second')",
        "DELETE FROM plain_rw WHERE id = 2",
    ] {
        conn.query_drop(sql).await.unwrap();
    }
    let rows: Vec<i32> = conn.query("SELECT id FROM accounts").await.unwrap();
    conn.disconnect().await.unwrap();
    let stored: Vec<(i32, String)> = admin
        .query("SELECT id, note FROM plain_rw ORDER BY id")
        .await
        .unwrap();
    admin.disconnect().await.unwrap();
    for command in harness.log.lock().unwrap().iter() {
        println!("WIRE {}", command.json());
    }
    let approvals = harness.review_count.load(Ordering::SeqCst);
    println!("plain_rw={stored:?} accounts={rows:?} approval_requests={approvals}");
    assert_eq!(approvals, 0);
    assert_eq!(stored, [(1, "wire-update".to_owned())]);
    assert_eq!(rows, [1]);
}

// --- Item 3: writing referential actions ----------------------------------

#[tokio::test]
#[ignore = "requires disposable MySQL fixture at AXIS_PHASE5A2_MYSQL_PORT"]
async fn phase5a2_live_cascade_targets_are_written() {
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), port(), &meta_config());
    let session = session("prod_main");
    let delete = "DELETE FROM fk_parent WHERE id = 1";
    let decision = decide(&resolver, &permissive(), &session, delete).await;
    assert!(explain("cascade_delete", &decision).is_empty());
    assert_eq!(decision.decision, Decision::Allow);
    assert_eq!(
        writes(&decision),
        [
            table("other_db.fk_remote_child"),
            table("prod_main.fk_child_cascade"),
            table("prod_main.fk_child_setnull"),
            table("prod_main.fk_grandchild"),
            table("prod_main.fk_parent"),
        ]
    );

    // Policy sees each table reached by a referential action. SET NULL
    // updates the child although the statement deletes.
    for (rule_table, operation) in [("fk_grandchild", "DELETE"), ("fk_child_setnull", "UPDATE")] {
        let guarded = policy(json!({
            "schema_version": "1.0",
            "policy_version": "phase5a2-guard",
            "defaults": {"read": "ALLOW", "write": "ALLOW", "ddl": "ALLOW"},
            "write_rules": [{
                "id": "guard-referenced",
                "match": {"target": {"db": ["prod_main"], "table": [rule_table]},
                          "operation": [operation]},
                "decision": "BLOCK",
                "reason_code": "referenced_table_guarded"
            }]
        }));
        let blocked = decide(&resolver, &guarded, &session, delete).await;
        explain(&format!("guard_{rule_table}_{operation}"), &blocked);
        assert_eq!(blocked.decision, Decision::Block);
        assert_eq!(blocked.reason_code, "referenced_table_guarded");
    }

    // ON UPDATE CASCADE on the grandchild continues an update of the child.
    let update = "UPDATE fk_child_cascade SET id = 20 WHERE id = 2";
    let decision = decide(&resolver, &permissive(), &session, update).await;
    assert!(explain("cascade_update", &decision).is_empty());
    assert_eq!(
        writes(&decision),
        [
            table("prod_main.fk_child_cascade"),
            table("prod_main.fk_grandchild")
        ]
    );

    // A constraint the target holds only checks the referenced table.
    let child = "INSERT INTO fk_child_setnull VALUES (5, 1)";
    let decision = decide(&resolver, &permissive(), &session, child).await;
    assert!(explain("referencing_insert", &decision).is_empty());
    assert_eq!(writes(&decision), [table("prod_main.fk_child_setnull")]);

    // Constraints that reference the target are followed for every write.
    // REPLACE and ON DUPLICATE KEY UPDATE start referential actions, so the
    // statement kind is not used to narrow this. A plain INSERT reports more
    // than the server writes.
    let middle = "INSERT INTO fk_child_cascade VALUES (5, 1)";
    let decision = decide(&resolver, &permissive(), &session, middle).await;
    assert!(explain("referenced_insert_overapproximation", &decision).is_empty());
    assert_eq!(
        writes(&decision),
        [
            table("prod_main.fk_child_cascade"),
            table("prod_main.fk_grandchild")
        ]
    );

    // The server performs exactly these writes.
    let mut admin = admin().await;
    for sql in [
        "DELETE FROM other_db.fk_remote_child",
        "DELETE FROM fk_grandchild",
        "DELETE FROM fk_child_setnull",
        "DELETE FROM fk_child_cascade",
        "DELETE FROM fk_parent",
        "INSERT INTO fk_parent VALUES (1), (2)",
        "INSERT INTO fk_child_cascade VALUES (1, 1), (2, 2)",
        "INSERT INTO fk_grandchild VALUES (1, 2)",
        "INSERT INTO fk_child_setnull VALUES (1, 1)",
        "INSERT INTO other_db.fk_remote_child VALUES (1, 1)",
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    let harness = start_harness(permissive()).await;
    let mut conn = app_conn(harness.address, "prod_main").await;
    conn.query_drop(delete).await.unwrap();
    conn.query_drop(update).await.unwrap();
    conn.disconnect().await.unwrap();
    let state: Vec<(String, i64, Option<i64>)> = admin
        .query(
            "SELECT 'fk_child_cascade', id, pid FROM fk_child_cascade
             UNION ALL SELECT 'fk_grandchild', id, cid FROM fk_grandchild
             UNION ALL SELECT 'fk_child_setnull', id, pid FROM fk_child_setnull
             UNION ALL SELECT 'fk_remote_child', id, pid FROM other_db.fk_remote_child",
        )
        .await
        .unwrap();
    admin.disconnect().await.unwrap();
    println!(
        "server_state_after_wire={state:?} approval_requests={}",
        harness.review_count.load(Ordering::SeqCst)
    );
    assert_eq!(harness.review_count.load(Ordering::SeqCst), 0);
    assert_eq!(
        state,
        [
            ("fk_child_cascade".to_owned(), 20, Some(2)),
            ("fk_grandchild".to_owned(), 1, Some(20)),
            ("fk_child_setnull".to_owned(), 1, None),
        ]
    );
}

// --- Item 4: RESTRICT and NO ACTION ---------------------------------------

#[tokio::test]
#[ignore = "requires disposable MySQL fixture at AXIS_PHASE5A2_MYSQL_PORT"]
async fn phase5a2_live_self_reference_checks_update_policy() {
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), port(), &meta_config());
    let sql = "DELETE FROM fk_self WHERE id = 1";
    let guarded = policy(json!({
        "schema_version": "1.0",
        "policy_version": "self-reference",
        "defaults": {"read": "ALLOW", "write": "ALLOW", "ddl": "ALLOW"},
        "write_rules": [{
            "id": "self-no-update",
            "match": {"target": {"db": ["prod_main"], "table": ["fk_self"]},
                      "operation": ["UPDATE"]},
            "decision": "BLOCK",
            "reason_code": "self_reference_update_denied"
        }]
    }));
    let blocked = decide(&resolver, &guarded, &session("prod_main"), sql).await;
    assert!(explain("self_reference", &blocked).is_empty());
    assert_eq!(blocked.decision, Decision::Block);
    assert_eq!(blocked.reason_code, "self_reference_update_denied");
    assert_eq!(writes(&blocked), [table("prod_main.fk_self")]);

    let mut admin = admin().await;
    admin.query_drop("DELETE FROM fk_self").await.unwrap();
    admin
        .query_drop("INSERT INTO fk_self VALUES (1, NULL), (2, 1)")
        .await
        .unwrap();
    let harness = start_harness(permissive()).await;
    let mut conn = app_conn(harness.address, "prod_main").await;
    conn.query_drop(sql).await.unwrap();
    conn.disconnect().await.unwrap();
    let state: Vec<(i64, Option<i64>)> = admin.query("SELECT id, pid FROM fk_self").await.unwrap();
    admin.disconnect().await.unwrap();
    println!(
        "self_reference_server_state={state:?} approval_requests={}",
        harness.review_count.load(Ordering::SeqCst)
    );
    assert_eq!(state, [(2, None)]);
    assert_eq!(harness.review_count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
#[ignore = "requires disposable MySQL fixture at AXIS_PHASE5A2_MYSQL_PORT"]
async fn phase5a2_live_restrict_constraints_add_no_uncertainty() {
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), port(), &meta_config());
    let session = session("prod_main");
    for (label, sql, written) in [
        (
            "restrict_parent_delete",
            "DELETE FROM fk_restrict_parent WHERE id = 1",
            "prod_main.fk_restrict_parent",
        ),
        (
            "restrict_parent_update",
            "UPDATE fk_restrict_parent SET id = 3 WHERE id = 1",
            "prod_main.fk_restrict_parent",
        ),
        (
            "restrict_child_insert",
            "INSERT INTO fk_restrict_child VALUES (1, 1)",
            "prod_main.fk_restrict_child",
        ),
        (
            "noaction_child_update",
            "UPDATE fk_noaction_child SET pid = 2 WHERE id = 1",
            "prod_main.fk_noaction_child",
        ),
    ] {
        let decision = decide(&resolver, &permissive(), &session, sql).await;
        assert!(explain(label, &decision).is_empty(), "{sql}");
        assert_eq!(decision.decision, Decision::Allow);
        assert_eq!(writes(&decision), [table(written)]);
    }
}

// --- Items 5, 8 and constraint visibility --------------------------------

#[tokio::test]
#[ignore = "requires disposable MySQL fixture at AXIS_PHASE5A2_MYSQL_PORT"]
async fn phase5a2_live_unproven_dependencies_stay_unknown() {
    use UnknownReason::{
        CatalogUnavailable, DependencyClosureNotQueried, TriggerDependency, ViewResolutionRequired,
    };
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), port(), &meta_config());
    let policy = permissive();
    let session = session("prod_main");

    // Item 5: a visible trigger keeps its own reason; constraints are proven.
    let decision = decide(
        &resolver,
        &policy,
        &session,
        "INSERT INTO with_trigger VALUES (1)",
    )
    .await;
    assert_eq!(explain("trigger_table", &decision), [TriggerDependency]);
    assert_eq!(decision.decision, Decision::RequireApproval);

    // Item 8: no catalog row.
    let decision = decide(
        &resolver,
        &policy,
        &session,
        "INSERT INTO missing VALUES (1)",
    )
    .await;
    let reasons = explain("no_catalog_row", &decision);
    for reason in [
        TriggerDependency,
        ViewResolutionRequired,
        DependencyClosureNotQueried,
    ] {
        assert!(reasons.contains(&reason));
    }
    assert!(!reasons.contains(&CatalogUnavailable));
    assert_eq!(decision.decision, Decision::RequireApproval);

    // A schema-scoped account cannot see constraints held in other schemas.
    let scoped = EngineMetadataResolver::new(
        "127.0.0.1".into(),
        port(),
        &config("phase5a2_schema", "phase5a2_schema_fixture"),
    );
    for sql in [
        "INSERT INTO plain_rw VALUES (1, 'a')",
        "DELETE FROM fk_parent WHERE id = 1",
    ] {
        let decision = decide(&scoped, &policy, &session, sql).await;
        let reasons = explain("schema_scoped_account", &decision);
        assert_eq!(reasons, [DependencyClosureNotQueried], "{sql}");
        assert_eq!(decision.decision, Decision::RequireApproval);
        assert!(writes(&decision)
            .iter()
            .all(|(_, name)| !name.contains("child")));
    }

    // With partial revokes enabled, a global grant can hide a schema.
    let mut admin = admin().await;
    admin
        .query_drop("SET GLOBAL partial_revokes = ON")
        .await
        .unwrap();
    let decision = decide(
        &resolver,
        &policy,
        &session,
        "INSERT INTO plain_rw VALUES (1, 'a')",
    )
    .await;
    admin
        .query_drop("SET GLOBAL partial_revokes = OFF")
        .await
        .unwrap();
    let restored: Vec<i64> = admin
        .query("SELECT @@GLOBAL.partial_revokes")
        .await
        .unwrap();
    admin.disconnect().await.unwrap();
    let reasons = explain("partial_revokes_on", &decision);
    println!("partial_revokes_restored={restored:?}");
    assert_eq!(reasons, [DependencyClosureNotQueried]);
    assert_eq!(restored, [0]);
}

// --- Item 6: a constraint added after the first decision -------------------

#[tokio::test]
#[ignore = "requires disposable MySQL fixture at AXIS_PHASE5A2_MYSQL_PORT"]
async fn phase5a2_live_fresh_write_observes_new_foreign_key() {
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), port(), &meta_config());
    let policy = permissive();
    let session = session("prod_main");
    let sql = "DELETE FROM switch_parent WHERE id = 1";
    let before = decide(&resolver, &policy, &session, sql).await;
    assert!(explain("fresh_before_ddl", &before).is_empty());
    assert_eq!(writes(&before), [table("prod_main.switch_parent")]);
    let queries_before = resolver.stats().introspection_queries;

    let mut admin = admin().await;
    admin
        .query_drop(
            "ALTER TABLE switch_child ADD CONSTRAINT switch_added FOREIGN KEY (pid)
             REFERENCES switch_parent (id) ON DELETE CASCADE",
        )
        .await
        .unwrap();
    let after = decide(&resolver, &policy, &session, sql).await;
    admin
        .query_drop("ALTER TABLE switch_child DROP FOREIGN KEY switch_added")
        .await
        .unwrap();
    admin.disconnect().await.unwrap();
    assert!(explain("fresh_after_ddl", &after).is_empty());
    assert_eq!(
        writes(&after),
        [
            table("prod_main.switch_child"),
            table("prod_main.switch_parent")
        ]
    );
    let queries_after = resolver.stats().introspection_queries;
    println!("introspection_queries before={queries_before} after={queries_after}");
    // One query for the first decision; the parent and the new child after.
    assert_eq!((queries_before, queries_after), (1, 3));
}

// --- Golden corpus inventory (item 5 of the report) -----------------------

#[tokio::test]
#[ignore = "requires disposable MySQL fixture at AXIS_PHASE5A2_MYSQL_PORT"]
async fn phase5a2_live_golden_unknown_inventory() {
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), port(), &meta_config());
    let policy = MysqlPolicyRuntime::default();
    for line in
        include_str!("../../../tests/fixtures/golden-decision-corpus/decisions.jsonl").lines()
    {
        let row: Value = serde_json::from_str(line).unwrap();
        if row["protocol"] != "mysql" {
            continue;
        }
        let input = &row["input"];
        let scope = &input["request_context"];
        let session = MySqlSessionState {
            charset_client: scope["charset_client"].as_u64().unwrap() as u8,
            active_database: Some(scope["default_db"].as_str().unwrap().to_owned()),
            ..Default::default()
        };
        let decision = decide(
            &resolver,
            &policy,
            &session,
            input["raw_input"].as_str().unwrap(),
        )
        .await;
        for item in decision.statement_decisions {
            let reasons: Vec<_> = item.effects.unknown().iter().map(|u| u.reason).collect();
            println!(
                "CORPUS {}",
                json!({"id":row["id"], "index":item.statement_index,
                "decision":item.decision, "reasons":reasons})
            );
        }
    }
}

// --- Legitimate traffic corpus over the wire ------------------------------

fn corpus() -> Vec<Value> {
    CORPUS
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn mysql_params(values: &Value) -> mysql_async::Params {
    mysql_async::Params::Positional(
        values
            .as_array()
            .unwrap()
            .iter()
            .map(|value| match value {
                Value::Number(number) => mysql_async::Value::Int(number.as_i64().unwrap()),
                Value::String(text) => mysql_async::Value::from(text.as_str()),
                other => panic!("unsupported parameter {other}"),
            })
            .collect(),
    )
}

async fn run_session(address: SocketAddr, entries: &[&Value]) {
    let mut conn = app_conn(address, "testdb").await;
    for entry in entries {
        let sql = entry["sql"].as_str().unwrap();
        if entry["command"] == "COM_STMT_PREPARE" {
            if let Ok(statement) = conn.prep(sql).await {
                let _ = conn
                    .exec_drop(&statement, mysql_params(&entry["params"]))
                    .await;
            }
        } else {
            let _ = conn.query_drop(sql).await;
        }
    }
    conn.disconnect().await.unwrap();
}

async fn run_pymysql(address: SocketAddr) {
    let output = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::process::Command::new("python3")
            .arg(PYMYSQL_SCRIPT)
            .args([
                "127.0.0.1",
                &address.port().to_string(),
                "phase5a2_app",
                "phase5a2_app_fixture",
            ])
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        println!("PYMYSQL stdout {line}");
    }
    for line in String::from_utf8_lossy(&output.stderr).lines() {
        println!("PYMYSQL stderr {line}");
    }
    assert!(output.status.success(), "PyMySQL session failed");
}

fn severity(outcome: &str) -> u8 {
    match outcome {
        "ALLOW" => 0,
        "REQUIRE_APPROVAL" => 1,
        _ => 2,
    }
}

async fn measure_corpus(label: &str, policy: MysqlPolicyRuntime, enabled: bool) -> Vec<Value> {
    let entries = corpus();
    let mut sessions: Vec<(String, Vec<&Value>)> = Vec::new();
    for entry in &entries {
        let name = entry["session"].as_str().unwrap();
        match sessions.last_mut() {
            Some((current, rows)) if current == name => rows.push(entry),
            _ => sessions.push((name.to_owned(), vec![entry])),
        }
    }

    let mut admin = admin().await;
    for table in [
        "g1_jdbc",
        "g1_batch",
        "g1_batch_other",
        "g2_prisma",
        "g2_parent",
        "g2_child",
        "g3_py",
        "g3_go",
        "g3_dotnet",
    ] {
        admin
            .query_drop(format!("DELETE FROM testdb.{table}"))
            .await
            .unwrap();
    }
    admin.disconnect().await.unwrap();

    let harness = start_harness_with_safety(policy, enabled).await;
    for (name, rows) in &sessions {
        if name == "g3_pymysql_real" {
            run_pymysql(harness.address).await;
        } else {
            run_session(harness.address, rows).await;
        }
        // Let the recorder see the final replies of this connection.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let log = harness.log.lock().unwrap().clone();
    let reviews = harness.reviews.lock().unwrap().clone();

    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), port(), &meta_config());
    let decision_policy = if label == "permissive" {
        permissive()
    } else {
        MysqlPolicyRuntime::default()
    };
    let mut review_index = 0;
    let mut not_allowed = 0;
    let mut not_sent = 0;
    let mut outcomes = Vec::new();
    for (connection, (name, rows)) in sessions.iter().enumerate() {
        let commands: Vec<&WireCommand> = log
            .iter()
            .filter(|command| command.connection == connection)
            .collect();
        let mut matched: Vec<Vec<&WireCommand>> = vec![Vec::new(); rows.len()];
        let mut next = 0;
        let mut last_prepare = None;
        for command in commands {
            let expected = rows.get(next);
            let is_text = matches!(command.command, 0x03 | 0x16);
            if is_text && expected.is_some_and(|entry| entry["sql"] == command.text.as_str()) {
                matched[next].push(command);
                last_prepare = (command.command == 0x16).then_some(next);
                next += 1;
            } else if let (Some(index), 0x17 | 0x19 | 0x1a) = (last_prepare, command.command) {
                matched[index].push(command);
            } else if command.command != 0x01 {
                println!(
                    "LEGIT_EXTRA {}",
                    json!({"policy": label, "session": name, "wire": command.json()})
                );
            }
            if command.outcome() == "REQUIRE_APPROVAL" {
                review_index += 1;
            }
        }
        for (entry, wire) in rows.iter().zip(matched) {
            let outcome = wire
                .iter()
                .map(|command| command.outcome())
                .max_by_key(|outcome| severity(outcome))
                .unwrap_or("NOT_SENT");
            not_sent += usize::from(wire.is_empty());
            not_allowed += usize::from(outcome != "ALLOW");
            let approval_requests: usize = wire
                .iter()
                .map(|command| {
                    command.reviews_after.unwrap_or(command.reviews_before) - command.reviews_before
                })
                .sum();
            let wire_reviews: Vec<_> = wire
                .iter()
                .flat_map(|command| {
                    let end = command.reviews_after.unwrap_or(command.reviews_before);
                    reviews[command.reviews_before..end].iter()
                })
                .collect();
            if outcome == "ALLOW" {
                assert_eq!(approval_requests, 0, "{}", entry["id"]);
            }
            let level = if entry["command"] == "COM_QUERY" {
                let session = MySqlSessionState {
                    active_database: Some("testdb".into()),
                    charset_client: 45,
                    // The mysql_async batch session negotiates multi-statements.
                    // Phase 5a.2's synthetic decision used capabilities=0 and
                    // misreported its wire dependency gap as packet ambiguity.
                    effective_capabilities: if name == "g1_batch" {
                        protocol_mysql::session::CLIENT_MULTI_STATEMENTS
                    } else {
                        0
                    },
                    ..Default::default()
                };
                let decision = decide(
                    &resolver,
                    &decision_policy,
                    &session,
                    entry["sql"].as_str().unwrap(),
                )
                .await;
                let reasons: Vec<UnknownReason> = decision
                    .statement_decisions
                    .iter()
                    .flat_map(|item| item.effects.unknown().iter().map(|u| u.reason))
                    .collect();
                json!({"decision": decision.decision, "reason_code": decision.reason_code,
                       "matched_rule": decision.matched_rule, "reasons": reasons})
            } else {
                Value::Null
            };
            outcomes.push(json!({"id": entry["id"], "outcome": outcome}));
            println!(
                "LEGIT {}",
                json!({"policy": label, "enabled": enabled, "id": entry["id"], "session": name,
                       "source": entry["source"], "command": entry["command"],
                       "sql": entry["sql"], "outcome": outcome,
                       "wire": wire.iter().map(|c| c.json()).collect::<Vec<_>>(),
                       "approval_requests": approval_requests, "wire_reviews": wire_reviews,
                       "decision_level": level})
            );
        }
    }
    for review in &reviews {
        println!(
            "LEGIT_REVIEW {}",
            json!({"policy": label, "review": review})
        );
    }
    println!(
        "LEGIT_SUMMARY {}",
        json!({"policy": label, "enabled": enabled, "entries": entries.len(), "not_allowed": not_allowed,
               "not_sent": not_sent, "approval_requests": reviews.len(),
               "wire_commands": log.len(),
               "legitimate_false_deny_rate": not_allowed as f64 / entries.len() as f64})
    );
    assert_eq!(review_index, reviews.len());
    assert_eq!(not_sent, 0);
    outcomes
}

#[tokio::test]
#[ignore = "requires disposable MySQL fixture and PyMySQL on PYTHONPATH"]
async fn phase5a2_live_legitimate_corpus() {
    measure_corpus("permissive", permissive(), false).await;
    measure_corpus("baseline", MysqlPolicyRuntime::default(), false).await;
}

#[tokio::test]
#[ignore = "requires disposable MySQL 8.4 catalog fixture and PyMySQL"]
async fn phase612_live_flag_corpus_comparison() {
    for label in ["permissive", "baseline"] {
        let runtime = || {
            if label == "permissive" {
                permissive()
            } else {
                MysqlPolicyRuntime::default()
            }
        };
        let off = measure_corpus(label, runtime(), false).await;
        let on = measure_corpus(label, runtime(), true).await;
        assert_eq!(off.len(), 117);
        assert_eq!(on.len(), 117);
        for (off, on) in off.iter().zip(&on) {
            assert_eq!(off["id"], on["id"]);
            println!(
                "FLAG_DIFF {}",
                json!({"corpus":"legitimate", "policy": label, "id":off["id"], "off":off["outcome"], "on":on["outcome"], "changed":off != on})
            );
        }
    }
    let off = measure_golden_wire(false).await;
    let on = measure_golden_wire(true).await;
    for (off, on) in off.iter().zip(&on) {
        assert_eq!(off["id"], on["id"]);
        assert_eq!(
            off["outcome"], on["outcome"],
            "golden decision changed: {}",
            off["id"]
        );
        println!(
            "GOLDEN_WIRE_DIFF {}",
            json!({"id":off["id"], "off":off, "on":on})
        );
    }
    // Golden is a decision corpus, not a stateful wire workload. Exercise its
    // exact decision entry point and the flag-controlled relay hard-deny floor.
    for line in
        include_str!("../../../tests/fixtures/golden-decision-corpus/decisions.jsonl").lines()
    {
        let row: Value = serde_json::from_str(line).unwrap();
        if row["protocol"] != "mysql" {
            continue;
        }
        let scope = &row["input"]["request_context"];
        let session = MySqlSessionState {
            charset_client: scope["charset_client"].as_u64().unwrap() as u8,
            ..Default::default()
        };
        let sql = row["input"]["raw_input"].as_str().unwrap();
        let payload = [b"\x03".as_slice(), sql.as_bytes()].concat();
        let decision = protocol_mysql::decide_com_query(
            &payload,
            &session,
            scope["default_db"].as_str().unwrap(),
        )
        .unwrap();
        let floor = protocol_mysql::engine_safety::engine_safety_hard_deny(
            true,
            decision.statements.len(),
            decision.category,
        );
        let on = if floor.is_some() {
            Decision::Block
        } else {
            decision.decision
        };
        println!(
            "FLAG_DIFF {}",
            json!({"corpus":"golden", "id":row["id"], "off":decision.decision, "on":on, "off_reason":decision.reason_code, "on_reason":floor.unwrap_or(&decision.reason_code), "changed":decision.decision != on || floor.is_some()})
        );
    }
}

async fn measure_golden_wire(enabled: bool) -> Vec<Value> {
    let harness = start_harness_with_safety(MysqlPolicyRuntime::default(), enabled).await;
    let mut outcomes = Vec::new();
    for line in
        include_str!("../../../tests/fixtures/golden-decision-corpus/decisions.jsonl").lines()
    {
        let row: Value = serde_json::from_str(line).unwrap();
        if row["protocol"] != "mysql" {
            continue;
        }
        let db = row["input"]["request_context"]["default_db"]
            .as_str()
            .unwrap();
        let mut conn = app_conn(harness.address, db).await;
        let before = harness.review_count.load(Ordering::SeqCst);
        let result = conn
            .query_drop(row["input"]["raw_input"].as_str().unwrap())
            .await;
        let error = result.as_ref().err().map(ToString::to_string);
        let outcome = if harness.review_count.load(Ordering::SeqCst) > before {
            "REQUIRE_APPROVAL"
        } else if error
            .as_ref()
            .is_some_and(|error| error.contains("BLOCKED by AXIS"))
        {
            "BLOCK"
        } else if result.is_ok() {
            "ALLOW"
        } else {
            "SERVER_ERROR"
        };
        assert_ne!(outcome, "SERVER_ERROR", "{}: {error:?}", row["id"]);
        outcomes.push(json!({"id":row["id"], "outcome":outcome, "error":error}));
        conn.disconnect().await.unwrap();
    }
    assert_eq!(outcomes.len(), 12);
    outcomes
}
