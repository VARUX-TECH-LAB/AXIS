//! FAZ G.1 — Classifier Fix + TLS Enforcement (protocol-mysql)
//!
//! Kapsam disiplini: `axis-core` / `protocol-pg` / Faz A-G davranışına
//! dokunulmaz; iki nokta düzeltme dışında davranış değiştirilmez.
//! Değişiklik envanteri (src): `classifier.rs` (DESCRIBE/DESC/EXPLAIN ->
//! Read/ALLOW + EXPLAIN sarmalama delegasyonu) ve `tap.rs` (`TapConfig.
//! require_client_cert` + handshake-leg ERR+close zorlaması). Başka
//! statement tipi / başka TLS senaryosu değiştirilmedi.
//!
//! G.1.1 kök neden: `classify_mysql_sql` içinde DESCRIBE/DESC/EXPLAIN için
//! HİÇBİR dal yoktu (classifier.rs:96-317) — `is_select`/`is_dcl`/`is_ddl`
//! dahil hiçbir prefix eşleşmez, en alttaki `Unsupported` dalına düşer
//! (classifier.rs:307-316) → `com_query::evaluate_policy` Unsupported->
//! BLOCK (com_query.rs:168-172) → Faz C `decide_prepare_v2` Unsupported->
//! BLOCK (prepared_enforce.rs:119). G raporundaki DESCRIBE e2e'si bunu
//! `ERR 1142 unsupported_sql` olarak kanıtlamıştı (artık ALLOW olmalı).

mod support;

#[path = "support/audit.rs"]
mod audit_fixture;
#[path = "support/identity.rs"]
mod identity_fixture;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mysql_async::prelude::*;
use mysql_async::Error as MyErr;
use protocol_mysql::approval::{ApprovalGate, ApprovalOutcome};
use protocol_mysql::audit::AuditEvent;
use protocol_mysql::classifier::{classify_mysql_sql, MysqlCategory};
use protocol_mysql::com_query::{decide_com_query, Decision};
use protocol_mysql::engine_metadata::EngineMetadataResolver;
use protocol_mysql::engine_metadata::EngineSafetyConfig;
use protocol_mysql::framing::encode_packet;
use protocol_mysql::observed_event::ObservedEvent;
use protocol_mysql::prepared_enforce::decide_prepare_v2;
use protocol_mysql::session::MySqlSessionState;
use protocol_mysql::tap::{relay_session_linked, TapConfig, TapSessionLinks};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const UPSTREAM: &str = "127.0.0.1:3307";
const DIRECT_URL: &str = "mysql://testuser:testpass@127.0.0.1:3307/testdb";
const SETUP_URL: &str = "mysql://root:root@127.0.0.1:3307/testdb";
const META_USER: &str = "axis_meta";
const META_PASS: &str = "axis_meta_pass_2026";

async fn direct_conn() -> mysql_async::Conn {
    let pool = mysql_async::Pool::new(DIRECT_URL);
    pool.get_conn().await.unwrap()
}

async fn setup_tables(specs: &[(&str, &str)]) -> mysql_async::Conn {
    let pool = mysql_async::Pool::new(SETUP_URL);
    let mut conn = pool.get_conn().await.unwrap();
    conn.query_drop(format!(
        "CREATE USER IF NOT EXISTS '{META_USER}'@'%' IDENTIFIED BY '{META_PASS}'"
    ))
    .await
    .unwrap();
    conn.query_drop(format!("GRANT SELECT ON *.* TO '{META_USER}'@'%'"))
        .await
        .unwrap();
    // Effect extraction needs explicit schema-level trigger visibility.
    conn.query_drop(format!("GRANT TRIGGER ON testdb.* TO '{META_USER}'@'%'"))
        .await
        .unwrap();
    for (name, engine) in specs {
        conn.query_drop(format!("DROP TABLE IF EXISTS {name}"))
            .await
            .unwrap();
        conn.query_drop(format!(
            "CREATE TABLE {name} (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE={engine}"
        ))
        .await
        .unwrap();
    }
    drop(conn);
    pool.disconnect().await.ok();
    direct_conn().await
}

fn uniq(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}_{}_{}", std::process::id(), nanos % 1_000_000_000)
}

fn server_error(e: &MyErr) -> Option<(u16, String)> {
    if let MyErr::Server(se) = e {
        Some((se.code, se.message.clone()))
    } else {
        None
    }
}

#[allow(dead_code)]
struct TapHandle {
    addr: std::net::SocketAddr,
    counter: Arc<std::sync::atomic::AtomicU64>,
    store: Arc<Mutex<Vec<AuditEvent>>>,
    gate: Arc<ApprovalGate>,
    _worker: tokio::task::JoinHandle<()>,
}

#[allow(dead_code)]
enum WorkerMode {
    ApproveAfter(u64),
    Never,
}

fn split_upstream() -> (String, u16) {
    match UPSTREAM.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().unwrap()),
        None => (UPSTREAM.to_string(), 3306),
    }
}

fn engine_cfg_enabled() -> EngineSafetyConfig {
    EngineSafetyConfig {
        enabled: true,
        introspection_user: Some(META_USER.to_string()),
        introspection_password: Some(META_PASS.to_string()),
        cache_ttl: Duration::from_secs(300),
        error_cache_ttl: Duration::from_secs(2),
        approval_timeout: Duration::from_millis(30_000),
        max_pending_approvals_per_connection: 8,
        breaker_failure_threshold: 3,
        breaker_cooldown_seconds: 30,
    }
}

/// G.1 harness: single-accept tap that ALWAYS carries links (counter + audit)
/// so 0-byte and SecurityBlocked proofs work regardless of engine_safety.
async fn start_tap_links(cfg: TapConfig, mode: WorkerMode) -> TapHandle {
    let (host, port) = split_upstream();
    let resolver = EngineMetadataResolver::new(host, port, &cfg.engine_safety);
    let gate: Arc<ApprovalGate> = Arc::new(ApprovalGate::new(
        cfg.engine_safety.max_pending_approvals_per_connection,
    ));
    let counter = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (audit_tx, audit_rx) = mpsc::channel::<AuditEvent>(8192);
    let store: Arc<Mutex<Vec<AuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let signed_audit = audit_fixture::sink();
    let links = TapSessionLinks {
        resolver,
        gate: Arc::clone(&gate),
        upstream_forward_bytes: Arc::clone(&counter),
        audit_tx: Some(audit_tx),
        audit_sink: Some(signed_audit.clone()),
        approval_writer: Some(signed_audit),
        config: cfg.engine_safety.clone(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (client, peer) = listener.accept().await.unwrap();
        println!("[tap] client connected {peer}");
        let upstream = TcpStream::connect(UPSTREAM).await.unwrap();
        let (obs_tx, _obs_rx) = mpsc::channel::<ObservedEvent>(8192);
        let _ = relay_session_linked(client, upstream, cfg, obs_tx, Some(links)).await;
        println!("[tap] relay session ended");
    });
    let worker_store = Arc::clone(&store);
    let worker_gate = Arc::clone(&gate);
    let worker = tokio::spawn(async move {
        let mut rx = audit_rx;
        while let Some(ev) = rx.recv().await {
            if let (
                AuditEvent::ApprovalRequested { approval_id, .. },
                WorkerMode::ApproveAfter(ms),
            ) = (&ev, &mode)
            {
                tokio::time::sleep(Duration::from_millis(*ms)).await;
                if let Some(payload) = worker_gate.pending_payload(*approval_id) {
                    worker_gate
                        .resolve_bound(
                            *approval_id,
                            &payload.token(),
                            ApprovalOutcome::Approved,
                            "fixture.operator",
                            identity_fixture::verified(&payload),
                        )
                        .await;
                }
            }
            worker_store.lock().unwrap().push(ev);
        }
    });
    TapHandle {
        addr,
        counter,
        store,
        gate,
        _worker: worker,
    }
}

async fn tap_conn(addr: std::net::SocketAddr) -> mysql_async::Conn {
    let url = format!("mysql://testuser:testpass@{addr}/testdb");
    let pool = mysql_async::Pool::new(url.as_str());
    pool.get_conn().await.unwrap()
}

async fn drain_events(store: &Arc<Mutex<Vec<AuditEvent>>>) -> Vec<AuditEvent> {
    tokio::time::sleep(Duration::from_millis(400)).await;
    store.lock().unwrap().clone()
}

// ---------------------------------------------------------------------------
// G.1.1 unit: DESCRIBE / DESC table formu -> Read / ALLOW (kod referansı:
// classifier.rs `classify_describe_explain`; daha önce en alttaki
// Unsupported dalına düşüyordu).
// ---------------------------------------------------------------------------

#[test]
fn g1_unit_describe_family_read_allow() {
    let sess = MySqlSessionState::default();
    let cases = [
        "DESCRIBE g1_t",
        "DESC g1_t",
        "describe g1_t",
        "desc g1_t",
        "DESCRIBE `g1_t`",
        "DESC `g1_t` `id`",
        "DESCRIBE testdb.g1_t",
        "/* lead */ DESCRIBE g1_t",
        "DESCRIBE g1_t",
    ];
    for sql in cases {
        let cls = classify_mysql_sql(sql, "testdb")
            .unwrap_or_else(|e| panic!("G1 RAW classify failed: {sql}: {e}"));
        assert_eq!(
            cls.category,
            MysqlCategory::Read,
            "G1 RAW DESCRIBE-family must be READ: {sql}"
        );
        let mut payload = vec![0x03u8];
        payload.extend_from_slice(sql.as_bytes());
        let dec = decide_com_query(&payload, &sess, "testdb").unwrap();
        assert_eq!(
            dec.decision,
            Decision::Allow,
            "G1 RAW DESCRIBE-family must be ALLOW: {sql}"
        );
        let mut prep = vec![0x16u8];
        prep.extend_from_slice(sql.as_bytes());
        let pdec = decide_prepare_v2(&prep, &sess, "testdb").unwrap();
        assert_eq!(
            pdec.decision,
            Decision::Allow,
            "G1 RAW DESCRIBE-family PREPARE must be ALLOW: {sql}"
        );
        println!("G1 RAW describe ALLOW ok (COM_QUERY + PREPARE): {sql}");
    }
    println!(
        "G1 RAW describe-family: {} forms, all READ/ALLOW",
        cases.len()
    );
}

// ---------------------------------------------------------------------------
// G.1.1 classifier categories and Phase 5a EXPLAIN effect decisions.
// ---------------------------------------------------------------------------

#[test]
fn g1_unit_explain_select_forms_apply_dependency_floor() {
    let sess = MySqlSessionState::default();
    let cases = [
        ("EXPLAIN SELECT * FROM g1_t", Decision::RequireApproval),
        ("explain select * from g1_t", Decision::RequireApproval),
        (
            "EXPLAIN FORMAT=JSON SELECT * FROM g1_t",
            Decision::RequireApproval,
        ),
        (
            "EXPLAIN FORMAT=TREE SELECT * FROM g1_t",
            Decision::RequireApproval,
        ),
        (
            "EXPLAIN ANALYZE SELECT * FROM g1_t",
            Decision::RequireApproval,
        ),
        ("EXPLAIN PARTITIONS SELECT * FROM g1_t", Decision::Block),
        ("EXPLAIN EXTENDED SELECT * FROM g1_t", Decision::Block),
        (
            "/* lead */ EXPLAIN SELECT * FROM g1_t",
            Decision::RequireApproval,
        ),
        ("EXPLAIN g1_t", Decision::Allow),
        ("EXPLAIN `g1_t`", Decision::Allow),
    ];
    for (sql, expected) in cases {
        let cls = classify_mysql_sql(sql, "testdb")
            .unwrap_or_else(|e| panic!("G1 RAW classify failed: {sql}: {e}"));
        assert_eq!(
            cls.category,
            MysqlCategory::Read,
            "G1 RAW EXPLAIN-select must be READ: {sql}"
        );
        let mut payload = vec![0x03u8];
        payload.extend_from_slice(sql.as_bytes());
        let dec = decide_com_query(&payload, &sess, "testdb").unwrap();
        assert_eq!(
            dec.decision, expected,
            "G1 RAW EXPLAIN-select decision: {sql}"
        );
        println!("G1 EXPLAIN {expected:?}: {sql}");
    }
}

// ---------------------------------------------------------------------------
// G.1.1 unit: EXPLAIN sarmalama BYPASS YOK — iç sorgunun policy'si aynen
// uygulanır. Desteklenmeyen sarmalamalar fail-closed kalır.
// ---------------------------------------------------------------------------

#[test]
fn g1_unit_explain_wrapping_no_bypass() {
    let sess = MySqlSessionState::default();
    // (sql, beklenen karar, beklenen kategori)
    let cases: &[(&str, Decision, MysqlCategory)] = &[
        (
            "EXPLAIN SELECT * FROM g1_t INTO OUTFILE '/tmp/x'",
            Decision::Block,
            MysqlCategory::FileIo,
        ),
        (
            "EXPLAIN SELECT * FROM g1_t INTO DUMPFILE '/tmp/x'",
            Decision::Block,
            MysqlCategory::FileIo,
        ),
        (
            "EXPLAIN INSERT INTO g1_t VALUES (1, 'a')",
            Decision::Block,
            MysqlCategory::Write,
        ),
        (
            "EXPLAIN UPDATE g1_t SET note='a'",
            Decision::Block,
            MysqlCategory::Write,
        ),
        (
            "EXPLAIN DELETE FROM g1_t",
            Decision::Block,
            MysqlCategory::Write,
        ),
        (
            "EXPLAIN LOAD DATA LOCAL INFILE '/tmp/x' INTO TABLE g1_t",
            Decision::Block,
            MysqlCategory::FileIo,
        ),
        (
            "EXPLAIN FORMAT=JSON INSERT INTO g1_t VALUES (1, 'a')",
            Decision::Block,
            MysqlCategory::Write,
        ),
        (
            "EXPLAIN /*c*/ INSERT INTO g1_t VALUES (1, 'a')",
            Decision::Block,
            MysqlCategory::Write,
        ),
        (
            "DESCRIBE SELECT * FROM g1_t INTO OUTFILE '/tmp/x'",
            Decision::Block,
            MysqlCategory::FileIo,
        ),
        (
            "DESC INSERT INTO g1_t VALUES (1, 'a')",
            Decision::Block,
            MysqlCategory::Write,
        ),
        (
            "EXPLAIN CREATE TABLE g1_new (id INT)",
            Decision::Block,
            MysqlCategory::Ddl,
        ),
        (
            "EXPLAIN CALL g1_proc()",
            Decision::Block,
            MysqlCategory::RoutineCall,
        ),
    ];
    for (sql, want_dec, want_cat) in cases {
        let cls = classify_mysql_sql(sql, "testdb")
            .unwrap_or_else(|e| panic!("G1 RAW classify failed: {sql}: {e}"));
        assert_eq!(cls.category, *want_cat, "G1 RAW wrap category: {sql}");
        let mut payload = vec![0x03u8];
        payload.extend_from_slice(sql.as_bytes());
        let dec = decide_com_query(&payload, &sess, "testdb").unwrap();
        assert_eq!(dec.decision, *want_dec, "G1 RAW wrap decision: {sql}");
        println!("G1 RAW wrap no-bypass ok: {sql} => {want_dec:?}/{want_cat:?}");
    }
    // Prepared yolu da aynı: DESCRIBE okuma ALLOW, EXPLAIN-yazma BLOCK.
    let mut prep = vec![0x16u8];
    prep.extend_from_slice("DESCRIBE g1_t".as_bytes());
    assert_eq!(
        decide_prepare_v2(&prep, &sess, "testdb").unwrap().decision,
        Decision::Allow
    );
    let mut prep2 = vec![0x16u8];
    prep2.extend_from_slice("EXPLAIN INSERT INTO g1_t VALUES (1, 'a')".as_bytes());
    assert_eq!(
        decide_prepare_v2(&prep2, &sess, "testdb").unwrap().decision,
        Decision::Block
    );
    println!("G1 RAW wrap PREPARE pins ok (DESCRIBE ALLOW, EXPLAIN-INSERT BLOCK)");
}

// ---------------------------------------------------------------------------
// G.1.1 unit: EXPLAIN özyineleme tavanı — fail-closed, stack overflow yok.
// ---------------------------------------------------------------------------

#[test]
fn g1_unit_explain_depth_cap_fail_closed() {
    let sess = MySqlSessionState::default();
    // 2 katman: hâlâ içe bakılır (Read).
    let two = "EXPLAIN EXPLAIN SELECT * FROM g1_t";
    let cls = classify_mysql_sql(two, "testdb").unwrap();
    assert_eq!(
        cls.category,
        MysqlCategory::Read,
        "G1 RAW depth-2 must be READ"
    );
    println!("G1 RAW depth-2 EXPLAIN still delegates (READ)");
    // 20 katman: tavan → Unsupported → BLOCK (hızlı, overflow yok).
    let deep = format!("{}SELECT * FROM g1_t", "EXPLAIN ".repeat(20));
    let started = Instant::now();
    let cls = classify_mysql_sql(&deep, "testdb").unwrap();
    assert_eq!(
        cls.category,
        MysqlCategory::Unsupported,
        "G1 RAW deep EXPLAIN must be Unsupported (fail-closed)"
    );
    let mut payload = vec![0x03u8];
    payload.extend_from_slice(deep.as_bytes());
    let dec = decide_com_query(&payload, &sess, "testdb").unwrap();
    assert_eq!(dec.decision, Decision::Block);
    println!(
        "G1 RAW depth-20 EXPLAIN fail-closed Unsupported/BLOCK in {:?} (no overflow)",
        started.elapsed()
    );
}

// ---------------------------------------------------------------------------
// G.1.1 e2e: DESCRIBE / DESC / EXPLAIN SELECT gerçek tap+MySQL'de ALLOW.
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g1_describe_explain_allow_e2e() {
    support::require_mysql(UPSTREAM).await;
    let table = uniq("g1_desc");
    let _setup = setup_tables(&[(table.as_str(), "InnoDB")]).await;
    // `EXPLAIN SELECT ...` delegates to the inner statement, so its effect set
    // carries ViewResolutionRequired / DependencyClosureNotQueried. Only an
    // authoritative catalog response can clear those, which needs a configured
    // introspection account — with engine_safety disabled the statement floors
    // at REQUIRE_APPROVAL and the hold never resolves.
    let cfg = TapConfig {
        log_events: false,
        event_channel_capacity: 8192,
        engine_safety: engine_cfg_enabled(),
        ..Default::default()
    };
    let tap = start_tap_links(cfg, WorkerMode::Never).await;
    let mut conn = tap_conn(tap.addr).await;

    let rows: Vec<mysql_async::Row> = conn
        .query(format!("DESCRIBE `{table}`").as_str())
        .await
        .unwrap();
    assert!(!rows.is_empty(), "G1 RAW DESCRIBE must return column rows");
    println!("G1 RAW e2e DESCRIBE ok ({} column rows)", rows.len());
    let rows: Vec<mysql_async::Row> = conn
        .query(format!("DESC `{table}`").as_str())
        .await
        .unwrap();
    assert!(!rows.is_empty());
    println!("G1 RAW e2e DESC ok ({} column rows)", rows.len());
    let rows: Vec<mysql_async::Row> = conn
        .query(format!("EXPLAIN SELECT * FROM `{table}`").as_str())
        .await
        .unwrap();
    assert!(!rows.is_empty());
    println!("G1 RAW e2e EXPLAIN SELECT ok ({} plan rows)", rows.len());
    // Bağlantı canlı, sayaç-only-reads: BLOCK yok.
    let one: i32 = conn.query_first("SELECT 1").await.unwrap().unwrap();
    assert_eq!(one, 1);
    println!("G1 RAW e2e DESCRIBE/DESC/EXPLAIN all ALLOW through tap");
}

// ---------------------------------------------------------------------------
// G.1 kapanış ekstrası: DESCRIBE tbl col / DESCRIBE tbl 'wild%' kolon-filtre
// formları.
//
// KNOWN COMPATIBILITY GAP (pinned 2026-11-29). The *classifier* treats the bare
// table form — including a column filter — as a pure Read
// (`classify_describe_explain` decides on the first token only; covered offline
// by `g1_unit_describe_family_read_allow`). The *effect-set* builder has no
// representation for the column-filter form, so it records a Block-severity
// Unknown and `decision_floor()` floors the statement at BLOCK. The floor is
// monotonic, so it wins over the ALLOW the classifier intended.
//
// The result is fail-closed, not a bypass: 0 bytes reach upstream and the
// connection stays alive. Widening the effect-set enumeration so these reads
// flow would turn BLOCK into ALLOW — a product/policy decision that is
// deliberately NOT taken in a test, and is tracked in
// docs/technical/RELEASE_STATUS.md. This test pins the current safe behaviour
// so a future enumeration change is a conscious, reviewed one.
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g1_describe_column_filter_fails_closed_e2e() {
    support::require_mysql(UPSTREAM).await;
    let table = uniq("g1_descf");
    let _setup = setup_tables(&[(table.as_str(), "InnoDB")]).await;
    // Same prerequisite as g1_describe_explain_allow_e2e: a configured
    // introspection account is what lets the guard prove a relation's
    // dependency closure at all. The deny below is not caused by a missing
    // resolver — it is the Block-severity unknown from the parse tree.
    let cfg = TapConfig {
        log_events: false,
        event_channel_capacity: 8192,
        engine_safety: engine_cfg_enabled(),
        ..Default::default()
    };
    let tap = start_tap_links(cfg, WorkerMode::Never).await;
    let mut conn = tap_conn(tap.addr).await;

    for (form, sql) in [
        ("column-name", format!("DESCRIBE `{table}` id")),
        ("quoted-wildcard", format!("DESCRIBE `{table}` 'no%'")),
    ] {
        let before = tap.counter.load(std::sync::atomic::Ordering::SeqCst);
        let error = conn.query_drop(sql.as_str()).await.expect_err(
            "DESCRIBE with a column filter currently floors at BLOCK; if rows are returned now, the effect-set enumeration changed and this test plus docs/technical/RELEASE_STATUS.md must be updated deliberately",
        );
        let (code, message) = server_error(&error).expect("wire error");
        let after = tap.counter.load(std::sync::atomic::Ordering::SeqCst);
        println!(
            "G1 RAW e2e DESCRIBE {form} form: code={code} message={message} bytes_delta={}",
            after - before
        );
        assert_eq!(code, 1142);
        assert!(
            message.contains("mysql_effects_unknown"),
            "expected the effect-set invariant as the blocking reason, got: {message}"
        );
        assert_eq!(
            after, before,
            "no bytes may reach upstream for a blocked statement"
        );
    }

    // Fail-closed, not fail-dead: the connection survives both denies.
    let one: i32 = conn.query_first("SELECT 1").await.unwrap().unwrap();
    assert_eq!(one, 1);
    println!(
        "G1 RAW e2e DESCRIBE column-filter forms: BLOCK fail-closed, 0 bytes, connection alive"
    );
}

// ---------------------------------------------------------------------------
// G.1.1 e2e: EXPLAIN, BLOCK'lu iç sorguyu aklamaz (0 byte + canlı).
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g1_explain_blocked_inner_still_blocked_e2e() {
    support::require_mysql(UPSTREAM).await;
    let table = uniq("g1_expl");
    let mut setup = setup_tables(&[(table.as_str(), "InnoDB")]).await;
    setup
        .query_drop(format!("INSERT INTO {table} VALUES (1, 'row')"))
        .await
        .unwrap();
    let cfg = TapConfig {
        log_events: false,
        event_channel_capacity: 8192,
        engine_safety: engine_cfg_enabled(),
        ..Default::default()
    };
    let tap = start_tap_links(cfg, WorkerMode::Never).await;
    let mut conn = tap_conn(tap.addr).await;
    conn.query_first::<i32, _>("SELECT 1")
        .await
        .unwrap()
        .unwrap();
    let c0 = tap.counter.load(std::sync::atomic::Ordering::SeqCst);

    // EXPLAIN-wrapped OUTFILE: FileIo BLOCK (detektör sarmalayı görür).
    let path = format!("/var/lib/mysql-files/{}_expl.txt", uniq("g1"));
    let err = conn
        .query_drop(format!("EXPLAIN SELECT * FROM {table} INTO OUTFILE '{path}'").as_str())
        .await
        .unwrap_err();
    let (code, msg) = server_error(&err).expect("expected server ERR");
    assert_eq!(code, 1142);
    assert!(msg.contains("BLOCKED"), "must be AXIS deny, got: {msg}");
    println!("G1 RAW e2e EXPLAIN..OUTFILE => BLOCK 1142 (no laundering)");

    // EXPLAIN-wrapped INSERT: Write BLOCK.
    let err = conn
        .query_drop(format!("EXPLAIN INSERT INTO {table} VALUES (2, 'evil')").as_str())
        .await
        .unwrap_err();
    let (code, msg) = server_error(&err).expect("expected server ERR");
    assert_eq!(code, 1142);
    assert!(msg.contains("BLOCKED"), "must be AXIS deny, got: {msg}");
    println!("G1 RAW e2e EXPLAIN INSERT => BLOCK 1142 (no laundering)");

    let c1 = tap.counter.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(c1, c0, "G1 RAW wrapped BLOCKs must forward 0 bytes");
    assert_eq!(
        conn.query_first::<i32, _>("SELECT 1")
            .await
            .unwrap()
            .unwrap(),
        1
    );
    let n: i32 = setup
        .query_first(format!("SELECT COUNT(*) FROM {table}"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 1, "G1 RAW table untouched (only seed row)");
    let events = drain_events(&tap.store).await;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AuditEvent::SecurityBlocked { kind, .. } if kind == "file_io"
        )),
        "expected SecurityBlocked(file_io), got: {events:?}"
    );
    println!(
        "G1 RAW e2e wrapped BLOCKs: 0 bytes, conn alive, table untouched, file_io audit present"
    );
}

// ---------------------------------------------------------------------------
// GREETING CLIENT_SSL strip sonrası PREFERRED davranışı (GERÇEK PyMySQL +
// mock upstream, paket seviyesi):
// Kök neden (önceki durum, raw kanıt 2026-09-04 verification-tools/
// greeting-ssl-evidence/pymysql_before.txt): downstream greeting CLIENT_SSL
// set yansıtılıyordu → PyMySQL PREFERRED 32B SSLRequest + TLS ClientHello
// gönderiyor, tap TLS kayıtlarını MySQL framing'i sanıp yutuyor, client
// SSL EOF ile hard-fail oluyordu.
// Yeni davranış: tap downstream greeting'den CLIENT_SSL'i strip eder →
// PyMySQL (2.2.8 connections.py:921-931) sunucu SSL advertise etmediğinde
// PREFERRED sessizce plaintext HandshakeResponse41'e düşer (SSLRequest
// YOK). Bu test mock'un gördüğü ilk client frame'inin HSR olduğunu ve
// CLIENT_SSL biti taşımadığını kanıtlar.
// ---------------------------------------------------------------------------

async fn read_packet(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut hdr))
        .await
        .unwrap()
        .unwrap();
    let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let seq = hdr[3];
    let mut payload = vec![0u8; len];
    if len > 0 {
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut payload))
            .await
            .unwrap()
            .unwrap();
    }
    (seq, payload)
}

const CLIENT_SSL_BIT: u32 = 0x0000_0800;

#[tokio::test]
async fn g1_downstream_strip_preferred_sends_no_sslrequest() {
    // Mock upstream: SSL-bit'li handshake gönderir (tap downstream leg'de
    // strip etmeli), sonra tap'tan gelen baytları kaydeder (auth'u asla
    // tamamlamaz — bu test handshake leg'ine odaklanır).
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    type ReadLog = Vec<(u128, Vec<u8>)>;
    let seen: Arc<Mutex<ReadLog>> = Arc::new(Mutex::new(Vec::new()));
    let t0 = Instant::now();
    let seen_clone = Arc::clone(&seen);
    tokio::spawn(async move {
        let (mut up, _) = mock_listener.accept().await.unwrap();
        let caps: u32 =
            protocol_mysql::session::CLIENT_LOCAL_FILES | 0x0000_FFFF | (0x0000_FFFF << 16);
        let lower = (caps & 0xFFFF) as u16;
        let upper = ((caps >> 16) & 0xFFFF) as u16;
        let mut hs = vec![0x0Au8];
        hs.extend_from_slice(b"8.4.11-mock\x00");
        hs.extend_from_slice(&[9, 0, 0, 0]);
        hs.extend_from_slice(&[7u8; 8]);
        hs.push(0x00);
        hs.extend_from_slice(&lower.to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0x02, 0x00]);
        hs.extend_from_slice(&upper.to_le_bytes());
        hs.push(21);
        hs.extend_from_slice(&[0u8; 10]);
        hs.extend_from_slice(&[7u8; 13]);
        hs.extend_from_slice(b"caching_sha2_password\x00");
        up.write_all(&encode_packet(&hs, 0)).await.unwrap();
        let mut buf = vec![0u8; 8192];
        loop {
            match tokio::time::timeout(Duration::from_secs(8), up.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    seen_clone
                        .lock()
                        .unwrap()
                        .push((t0.elapsed().as_millis(), buf[..n].to_vec()));
                }
                _ => break,
            }
        }
    });

    // Tap (DEFAULT config — SSLRequest deny artık koşulsuz, greeting strip
    // config gerektirmez) mock'a bağlanır.
    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap_listener.local_addr().unwrap();
    let (obs_tx, _obs_rx) = mpsc::channel::<ObservedEvent>(64);
    tokio::spawn(async move {
        let (client, _) = tap_listener.accept().await.unwrap();
        let up = TcpStream::connect(mock_addr).await.unwrap();
        let _ = protocol_mysql::tap::relay_session(
            client,
            up,
            TapConfig {
                log_events: false,
                ..Default::default()
            },
            obs_tx,
        )
        .await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    // GERÇEK PyMySQL, PREFERRED (default ssl) + kısa timeout'lar. Mock auth'u
    // tamamlamadığı için bağlantı HSR sonrasında timeout ile sonuçlanır —
    // ölçtüğümüz şey bağlantı değil, gönderilen ilk frame'in şekli.
    let script = format!(
        r#"import pymysql
print("PY DBG connecting PREFERRED to 127.0.0.1:{port}", flush=True)
try:
    conn = pymysql.connect(host='127.0.0.1', port={port}, user='u', password='p', database='testdb', connect_timeout=4, read_timeout=4, write_timeout=4, charset='utf8mb4')
    print("PY NOTE: connected (mock completed auth?) secure={{}}", conn._secure, flush=True)
except Exception as e:
    print(f"PY RAW client gave up: {{type(e).__name__}}: {{e}}", flush=True)
"#,
        port = tap_addr.port()
    );
    let script_path = std::env::temp_dir().join(format!("g1_tls_{}.py", uniq("run")));
    std::fs::write(&script_path, script).unwrap();
    let started = Instant::now();
    let out = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::process::Command::new("python")
            .arg(&script_path)
            .output(),
    )
    .await
    .expect("python must finish within 30s")
    .expect("python must run");
    let elapsed = started.elapsed();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    println!("G1 RAW tls-probe stdout:\n{stdout}");
    println!("G1 RAW tls-probe stderr:\n{stderr}");
    println!("G1 RAW client finished after {elapsed:?}");
    let _ = std::fs::remove_file(&script_path);
    assert!(
        stdout.contains("gave up") || stdout.contains("NOTE"),
        "G1 RAW PyMySQL PREFERRED must resolve (connect or fail) through tap, stdout: {stdout}"
    );

    // Mock'un gördükleri: SADECE plaintext HandshakeResponse41 (SSLRequest YOK).
    tokio::time::sleep(Duration::from_millis(500)).await;
    let recs = seen.lock().unwrap().clone();
    println!(
        "G1 RAW mock upstream read events (ms, len): {:?}",
        recs.iter().map(|(t, b)| (*t, b.len())).collect::<Vec<_>>()
    );
    let mut flat: Vec<u8> = Vec::new();
    for (_, b) in &recs {
        flat.extend_from_slice(b);
    }
    assert!(
        flat.len() >= 36,
        "G1 RAW upstream must see a HandshakeResponse41 frame, got {} bytes",
        flat.len()
    );
    let frame_len = (flat[0] as usize) | ((flat[1] as usize) << 8) | ((flat[2] as usize) << 16);
    let payload = &flat[4..4 + frame_len.min(flat.len() - 4)];
    println!("G1 RAW first client frame: len={frame_len} (SSLRequest would be exactly 32)");
    assert_ne!(
        payload.len(),
        32,
        "G1 RAW PREFERRED must NOT send a 32B SSLRequest anymore"
    );
    let caps = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    println!(
        "G1 RAW first client frame caps: {caps:#010x} (SSL bit set: {})",
        caps & CLIENT_SSL_BIT != 0
    );
    assert_eq!(
        caps & CLIENT_SSL_BIT,
        0,
        "G1 RAW plaintext HSR must not carry CLIENT_SSL (downstream greeting strip worked)"
    );
    println!("G1 RAW: PREFERRED fell back to plaintext HSR after CLIENT_SSL strip — no SSLRequest, no TLS ClientHello eaten");
}

// ---------------------------------------------------------------------------
// G.1.2 zorlama: require_client_cert=true + plaintext HSR -> ERR+close,
// 0 byte upstream (mock pair, paket-seviyesi).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn g1_tls_enforcement_plaintext_denied_zero_bytes() {
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap_listener.local_addr().unwrap();

    let counter = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (audit_tx, audit_rx) = mpsc::channel::<AuditEvent>(64);
    let store: Arc<Mutex<Vec<AuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let counter2 = Arc::clone(&counter);
    let store2 = Arc::clone(&store);
    tokio::spawn(async move {
        let mut rx = audit_rx;
        while let Some(ev) = rx.recv().await {
            store2.lock().unwrap().push(ev);
        }
    });
    tokio::spawn(async move {
        let (client, _) = tap_listener.accept().await.unwrap();
        let up = TcpStream::connect(mock_addr).await.unwrap();
        let (obs_tx, _obs_rx) = mpsc::channel::<ObservedEvent>(64);
        let (host, port) = split_upstream();
        let gate = Arc::new(ApprovalGate::new(8));
        let signed_audit = audit_fixture::sink();
        let links = TapSessionLinks {
            resolver: EngineMetadataResolver::new(host, port, &EngineSafetyConfig::default()),
            gate,
            upstream_forward_bytes: Arc::clone(&counter2),
            audit_tx: Some(audit_tx),
            audit_sink: Some(signed_audit.clone()),
            approval_writer: Some(signed_audit),
            config: EngineSafetyConfig::default(),
        };
        let _ = relay_session_linked(
            client,
            up,
            TapConfig {
                log_events: false,
                require_client_cert: true,
                ..Default::default()
            },
            obs_tx,
            Some(links),
        )
        .await;
    });
    let (up_tx, up_rx) = tokio::sync::oneshot::channel::<TcpStream>();
    tokio::spawn(async move {
        let (mut up, _) = mock_listener.accept().await.unwrap();
        let caps: u32 = 0x0000_FFFF | (0x0000_FFFF << 16);
        let lower = (caps & 0xFFFF) as u16;
        let upper = ((caps >> 16) & 0xFFFF) as u16;
        let mut hs = vec![0x0Au8];
        hs.extend_from_slice(b"8.4.11-mock\x00");
        hs.extend_from_slice(&[9, 0, 0, 0]);
        hs.extend_from_slice(&[7u8; 8]);
        hs.push(0x00);
        hs.extend_from_slice(&lower.to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0x02, 0x00]);
        hs.extend_from_slice(&upper.to_le_bytes());
        hs.push(21);
        hs.extend_from_slice(&[0u8; 10]);
        hs.extend_from_slice(&[7u8; 13]);
        hs.extend_from_slice(b"caching_sha2_password\x00");
        up.write_all(&encode_packet(&hs, 0)).await.unwrap();
        // HSR'yi OKU (tap iletmeyecek — 0 byte kanıtı bu read'in timeout'u).
        let _ = up_tx.send(up);
    });

    let mut client = TcpStream::connect(tap_addr).await.unwrap();
    let (_seq, _hs) = read_packet(&mut client).await;
    // Plaintext HandshakeResponse (SSL biti YOK — PREFERRED-dışı/legacy client).
    let caps: u32 = 0x0000_82A7;
    let mut hsr = Vec::new();
    hsr.extend_from_slice(&caps.to_le_bytes());
    hsr.extend_from_slice(&[0, 0, 0, 0]);
    hsr.push(45);
    hsr.extend_from_slice(&[0u8; 23]);
    hsr.extend_from_slice(b"testuser\x00");
    hsr.push(0x14);
    hsr.extend_from_slice(&[2u8; 20]);
    hsr.extend_from_slice(b"testdb\x00");
    hsr.extend_from_slice(b"caching_sha2_password\x00");
    client.write_all(&encode_packet(&hsr, 1)).await.unwrap();
    println!("G1 RAW strict: plaintext HSR sent (no SSLRequest)");

    let (seq, resp) = read_packet(&mut client).await;
    assert_eq!(resp[0], 0xFF, "G1 RAW strict plaintext HSR must get ERR");
    assert_eq!(seq, 2, "G1 RAW ERR reuses next seq");
    let code = u16::from_le_bytes([resp[1], resp[2]]);
    let msg = String::from_utf8_lossy(&resp[9..]).to_string();
    println!("G1 RAW strict ERR: seq={seq} code={code} msg={msg}");
    assert_eq!(code, 1047);
    assert!(msg.contains("require_client_cert"), "got: {msg}");

    // Upstream'e 0 byte: mock ya timeout'a düşer (relay hâlâ açık ama
    // iletmedi) ya da 0 baytla EOF/RST görür (relay kapattı) — her ikisi de
    // 0-byte kanıtıdır; n>0 FAIL'dir.
    let mut upstream = up_rx.await.unwrap();
    let mut probe = vec![0u8; 64];
    match tokio::time::timeout(Duration::from_millis(500), upstream.read(&mut probe)).await {
        Err(_) => println!("G1 RAW strict: upstream read timed out (0 bytes forwarded)"),
        Ok(Ok(0)) => println!("G1 RAW strict: upstream EOF with 0 bytes forwarded"),
        Ok(Ok(n)) => panic!("G1 RAW upstream must see 0 bytes, got {n}"),
        Ok(Err(e)) => println!("G1 RAW strict: upstream closed/reset with 0 bytes: {e}"),
    }
    assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 0);
    println!("G1 RAW strict: upstream_forward_bytes == 0");

    // Bağlantı kapandı: sonraki read EOF/hata vermeli (relay ERR sonrası kapattı).
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut probe2 = [0u8; 4];
    match tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut probe2)).await {
        Ok(Err(e)) => println!("G1 RAW strict: post-ERR read failed as expected (closed): {e}"),
        Ok(Ok(_)) => panic!("G1 RAW connection must be closed after enforcement deny"),
        Err(_) => panic!("G1 RAW connection did not close after enforcement deny (timeout)"),
    }
    // Audit: tls_required mevcut.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let events = store.lock().unwrap().clone();
    println!("G1 RAW strict audit: {events:?}");
    assert!(
        events.iter().any(|e| matches!(
            e,
            AuditEvent::SecurityBlocked { kind, .. } if kind == "tls_required"
        )),
        "expected SecurityBlocked(tls_required), got: {events:?}"
    );
    println!("G1 RAW strict plaintext: ERR 1047 + close + 0 bytes + tls_required audit");
}

// ---------------------------------------------------------------------------
// SSLRequest deny artık KOŞULSUZ (greeting CLIENT_SSL strip ile birlikte
// 2026-09-04 kararı): default config'te bile ERR 1047 + close + 0 byte
// upstream. Bu bir "henüz TLS terminate edemiyoruz" gerçeği, opt-in policy
// değil; `require_client_cert` yalnızca plaintext-HSR reddini kontrol eder.
// (Mock pair, paket-seviyesi; kötü niyetli/uyumsuz client simülasyonu =
// synthetic SSLRequest enjeksiyonu — defense-in-depth path.)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn g1_sslrequest_denied_unconditional_default_config() {
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap_listener.local_addr().unwrap();

    let counter = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (audit_tx, audit_rx) = mpsc::channel::<AuditEvent>(64);
    let store: Arc<Mutex<Vec<AuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let counter2 = Arc::clone(&counter);
    let store2 = Arc::clone(&store);
    tokio::spawn(async move {
        let mut rx = audit_rx;
        while let Some(ev) = rx.recv().await {
            store2.lock().unwrap().push(ev);
        }
    });
    tokio::spawn(async move {
        let (client, _) = tap_listener.accept().await.unwrap();
        let up = TcpStream::connect(mock_addr).await.unwrap();
        let (obs_tx, _obs_rx) = mpsc::channel::<ObservedEvent>(64);
        let (host, port) = split_upstream();
        let gate = Arc::new(ApprovalGate::new(8));
        let signed_audit = audit_fixture::sink();
        let links = TapSessionLinks {
            resolver: EngineMetadataResolver::new(host, port, &EngineSafetyConfig::default()),
            gate,
            upstream_forward_bytes: Arc::clone(&counter2),
            audit_tx: Some(audit_tx),
            audit_sink: Some(signed_audit.clone()),
            approval_writer: Some(signed_audit),
            config: EngineSafetyConfig::default(),
        };
        // DEFAULT config — SSLRequest deny koşulsuz olduğu için hiçbir flag
        // set edilmiyor (require_client_cert=false).
        let _ = relay_session_linked(
            client,
            up,
            TapConfig {
                log_events: false,
                ..Default::default()
            },
            obs_tx,
            Some(links),
        )
        .await;
    });
    let (up_tx, up_rx) = tokio::sync::oneshot::channel::<TcpStream>();
    tokio::spawn(async move {
        let (mut up, _) = mock_listener.accept().await.unwrap();
        let caps: u32 = 0x0000_FFFF | (0x0000_FFFF << 16);
        let lower = (caps & 0xFFFF) as u16;
        let upper = ((caps >> 16) & 0xFFFF) as u16;
        let mut hs = vec![0x0Au8];
        hs.extend_from_slice(b"8.4.11-mock\x00");
        hs.extend_from_slice(&[9, 0, 0, 0]);
        hs.extend_from_slice(&[7u8; 8]);
        hs.push(0x00);
        hs.extend_from_slice(&lower.to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0x02, 0x00]);
        hs.extend_from_slice(&upper.to_le_bytes());
        hs.push(21);
        hs.extend_from_slice(&[0u8; 10]);
        hs.extend_from_slice(&[7u8; 13]);
        hs.extend_from_slice(b"caching_sha2_password\x00");
        up.write_all(&encode_packet(&hs, 0)).await.unwrap();
        let _ = up_tx.send(up);
    });

    let mut client = TcpStream::connect(tap_addr).await.unwrap();
    let (_seq, _hs) = read_packet(&mut client).await;
    // 32B SSLRequest (CLIENT_SSL set) — synthetic injection.
    let caps: u32 = 0x0000_82A7 | CLIENT_SSL_BIT;
    let mut ssl_req = Vec::new();
    ssl_req.extend_from_slice(&caps.to_le_bytes());
    ssl_req.extend_from_slice(&[0, 0, 0, 0]);
    ssl_req.push(45);
    ssl_req.extend_from_slice(&[0u8; 23]);
    assert_eq!(ssl_req.len(), 32);
    client.write_all(&encode_packet(&ssl_req, 1)).await.unwrap();
    println!("G1 RAW: synthetic SSLRequest sent (32B, CLIENT_SSL set, default config)");

    let (seq, resp) = read_packet(&mut client).await;
    assert_eq!(
        resp[0], 0xFF,
        "G1 RAW SSLRequest must get ERR (default config)"
    );
    assert_eq!(seq, 2);
    let code = u16::from_le_bytes([resp[1], resp[2]]);
    let msg = String::from_utf8_lossy(&resp[9..]).to_string();
    println!("G1 RAW SSLRequest ERR: code={code} msg={msg}");
    assert_eq!(code, 1047);
    assert!(msg.contains("SSLRequest always rejected"), "got: {msg}");

    let mut upstream = up_rx.await.unwrap();
    let mut probe = vec![0u8; 64];
    match tokio::time::timeout(Duration::from_millis(500), upstream.read(&mut probe)).await {
        Err(_) => println!("G1 RAW SSLRequest: upstream timeout (0 bytes)"),
        Ok(Ok(0)) => println!("G1 RAW SSLRequest: upstream EOF with 0 bytes"),
        Ok(Ok(n)) => panic!("G1 RAW SSLRequest must forward 0 bytes, got {n}"),
        Ok(Err(e)) => println!("G1 RAW SSLRequest: upstream closed with 0 bytes: {e}"),
    }
    assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 0);
    println!("G1 RAW SSLRequest: upstream_forward_bytes == 0 (no uninspected tunnel)");

    // Bağlantı ERR sonrası kapanmalı.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut probe2 = [0u8; 4];
    match tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut probe2)).await {
        Ok(Err(e)) => println!("G1 RAW SSLRequest: post-ERR read failed as expected (closed): {e}"),
        Ok(Ok(_)) => panic!("G1 RAW connection must be closed after SSLRequest deny"),
        Err(_) => panic!("G1 RAW connection did not close after SSLRequest deny (timeout)"),
    }

    // Audit: ssl_request_denied mevcut.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let events = store.lock().unwrap().clone();
    println!("G1 RAW SSLRequest audit: {events:?}");
    assert!(
        events.iter().any(|e| matches!(
            e,
            AuditEvent::SecurityBlocked { kind, .. } if kind == "ssl_request_denied"
        )),
        "expected SecurityBlocked(ssl_request_denied), got: {events:?}"
    );
    println!(
        "G1 RAW SSLRequest (default config): ERR 1047 + close + 0 bytes + ssl_request_denied audit"
    );
}

// ---------------------------------------------------------------------------
// DOWNSTREAM GREETING STRIP (paket seviyesi): tap client'a gönderdiği
// greeting'den CLIENT_SSL'i (ve CLIENT_LOCAL_FILES'i) düşer; DİĞER tüm
// capability bitleri ve payload byte'ları korunur. Upstream bacağına
// dokunulmaz (greeting upstream'den gelir; tap onu sadece downstream'de
// rewrite eder — mock'un yazdığı greeting baytları mock tarafından kontrol
// edilir, tap'ın upstream'e greeting yazması mümkün değildir).
// Greeting caps gerçek MySQL 8.4.11 değeri kullanılır: 0xDFFFFFFF.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn g1_downstream_greeting_ssl_stripped_other_bits_intact() {
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap_listener.local_addr().unwrap();
    let (obs_tx, _obs_rx) = mpsc::channel::<ObservedEvent>(64);
    tokio::spawn(async move {
        let (client, _) = tap_listener.accept().await.unwrap();
        let up = TcpStream::connect(mock_addr).await.unwrap();
        let _ = protocol_mysql::tap::relay_session(
            client,
            up,
            TapConfig {
                log_events: false,
                ..Default::default()
            },
            obs_tx,
        )
        .await;
    });
    tokio::spawn(async move {
        let (mut up, _) = mock_listener.accept().await.unwrap();
        // Gerçek 8.4.11 greeting capability seti (LOCAL + SSL dahil).
        let caps: u32 = 0xDFFF_FFFF;
        let lower = (caps & 0xFFFF) as u16;
        let upper = ((caps >> 16) & 0xFFFF) as u16;
        let mut hs = vec![0x0Au8];
        hs.extend_from_slice(b"8.4.11\x00");
        hs.extend_from_slice(&[0x0A, 0x00, 0x00, 0x00]);
        hs.extend_from_slice(&[0x6D, 0x15, 0x73, 0x25, 0x60, 0x2C, 0x32, 0x43]);
        hs.push(0x00);
        hs.extend_from_slice(&lower.to_le_bytes());
        hs.push(0xFF);
        hs.extend_from_slice(&[0xDF, 0x02]); // status
        hs.extend_from_slice(&upper.to_le_bytes());
        hs.push(21);
        hs.extend_from_slice(&[0u8; 10]);
        hs.extend_from_slice(&[
            0x2B, 0x72, 0x33, 0x29, 0x28, 0x78, 0x51, 0x0A, 0x26, 0x32, 0x4D, 0x36, 0x00,
        ]);
        hs.extend_from_slice(b"caching_sha2_password\x00");
        up.write_all(&encode_packet(&hs, 0)).await.unwrap();
        // Client'tan gelecek bir şeyi okumaya çalışma — test greeting'i
        // okuyup kapanır; mock tarafı relay sonlanınca düşer.
        let mut buf = vec![0u8; 1024];
        let _ = tokio::time::timeout(Duration::from_secs(5), up.read(&mut buf)).await;
    });

    let mut client = TcpStream::connect(tap_addr).await.unwrap();
    let (seq, payload) = read_packet(&mut client).await;
    assert_eq!(seq, 0);
    assert_eq!(payload[0], 0x0A, "greeting must still be HandshakeV10");
    // caps parse (HandshakeV10 layout): version NUL'undan SONRAKI byte'tan
    // itibaren conn_id(4) + auth1(8) + filler(1) → caps_lower.
    let ver_end = payload[1..].iter().position(|&b| b == 0).unwrap(); // NUL'un payload[1..] içindeki konumu
    let after_nul = 1 + ver_end + 1; // NUL'dan sonraki ilk byte
    let lower_off = after_nul + 4 + 8 + 1;
    let upper_off = lower_off + 2 + 1 + 2;
    let caps = (payload[lower_off] as u32)
        | ((payload[lower_off + 1] as u32) << 8)
        | ((payload[upper_off] as u32) << 16)
        | ((payload[upper_off + 1] as u32) << 24);
    println!("G1 RAW downstream greeting caps: {caps:#010x} (upstream sent 0xDFFFFFFF)");
    assert_eq!(
        caps & CLIENT_SSL_BIT,
        0,
        "CLIENT_SSL must be stripped downstream"
    );
    assert_eq!(
        caps & 0x0000_0080,
        0,
        "CLIENT_LOCAL_FILES must be stripped downstream (F1)"
    );
    let expected = 0xDFFF_FFFF & !(CLIENT_SSL_BIT | 0x0000_0080);
    assert_eq!(
        caps, expected,
        "all OTHER capability bits must be preserved byte-exactly"
    );
    // Versiyon string'i korunur.
    let nul2 = payload[1..].iter().position(|&b| b == 0).unwrap();
    assert_eq!(
        &payload[1..1 + nul2],
        b"8.4.11",
        "server version string must pass through untouched"
    );
    // Auth plugin adı korunur.
    let plugin = b"caching_sha2_password";
    assert!(
        payload.windows(plugin.len()).any(|w| w == plugin),
        "auth plugin name must pass through untouched"
    );
    println!("G1 RAW greeting strip: SSL+LOCAL cleared, caps={caps:#010x}, version+plugin intact");
}

// ---------------------------------------------------------------------------
// G.1.2 gerçek-MySQL zorlama: plaintext mysql_async connect reddedilir
// (ERR 1047 + 0 byte); GERÇEK PyMySQL (ssl_disabled) da reddedilir.
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g1_tls_enforcement_real_mysql_denies_plaintext() {
    support::require_mysql(UPSTREAM).await;
    let _setup = setup_tables(&[]).await;
    let cfg = TapConfig {
        log_events: false,
        event_channel_capacity: 8192,
        engine_safety: engine_cfg_enabled(),
        require_client_cert: true,
        ..Default::default()
    };
    let tap = start_tap_links(cfg, WorkerMode::Never).await;

    // mysql_async (plaintext HSR, SSLRequest yok) -> handshake reddi.
    let url = format!("mysql://testuser:testpass@{}/testdb", tap.addr);
    let pool = mysql_async::Pool::new(url.as_str());
    let err = pool.get_conn().await.unwrap_err();
    let (code, msg) = server_error(&err).expect("expected server ERR packet");
    println!("G1 RAW strict real-mysql mysql_async ERR: code={code} msg={msg}");
    assert_eq!(code, 1047);
    assert!(msg.contains("require_client_cert"), "got: {msg}");
    assert_eq!(tap.counter.load(std::sync::atomic::Ordering::SeqCst), 0);
    println!("G1 RAW strict real-mysql: 0 bytes upstream");
    pool.disconnect().await.ok();

    // GERÇEK PyMySQL plaintext (ssl_disabled) -> OperationalError + ERR metni.
    // (single-accept tap tek client alır — ikinci tap gerekir.)
    let cfg2 = TapConfig {
        log_events: false,
        event_channel_capacity: 8192,
        engine_safety: engine_cfg_enabled(),
        require_client_cert: true,
        ..Default::default()
    };
    let tap2 = start_tap_links(cfg2, WorkerMode::Never).await;
    let script = format!(
        r#"import pymysql
try:
    conn = pymysql.connect(host='127.0.0.1', port={port}, user='testuser', password='testpass', database='testdb', connect_timeout=5, read_timeout=5, write_timeout=5, charset='utf8mb4', ssl_disabled=True)
    print("PY UNEXPECTED: plaintext connected under enforcement", flush=True)
except Exception as e:
    print(f"PY RAW strict denied as expected: {{type(e).__name__}}: {{e}}", flush=True)
"#,
        port = tap2.addr.port()
    );
    let script_path = std::env::temp_dir().join(format!("g1_strict_{}.py", uniq("run")));
    std::fs::write(&script_path, script).unwrap();
    let out = tokio::time::timeout(
        Duration::from_secs(25),
        tokio::process::Command::new("python")
            .arg(&script_path)
            .output(),
    )
    .await
    .expect("python must finish")
    .expect("python must run");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    println!("G1 RAW strict pymysql stdout:\n{stdout}");
    println!("G1 RAW strict pymysql stderr:\n{stderr}");
    let _ = std::fs::remove_file(&script_path);
    assert!(
        stdout.contains("denied as expected"),
        "G1 RAW PyMySQL plaintext must be denied, stdout: {stdout}"
    );
    assert!(
        stdout.contains("require_client_cert") || stdout.contains("1047"),
        "G1 RAW denial must carry enforcement text, stdout: {stdout}"
    );
    let events = drain_events(&tap2.store).await;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AuditEvent::SecurityBlocked { kind, .. } if kind == "tls_required"
        )),
        "expected SecurityBlocked(tls_required), got: {events:?}"
    );
    println!(
        "G1 RAW strict real-mysql: mysql_async + PyMySQL plaintext denied, 0 bytes, audit present"
    );
}

// ---------------------------------------------------------------------------
// Negatif pin: `require_client_cert` (plaintext-HSR reddi) default false
// KALIR; buna karşılık SSLRequest deny artık koşulsuz (default config'te de
// aktif) ve downstream greeting CLIENT_SSL strip'i de koşulsuzdur. Yani
// "default-config değişmedi" pini yalnızca opt-in flag'i kapsar.
// ---------------------------------------------------------------------------

#[test]
fn g1_tls_enforcement_default_off_pin() {
    assert!(
        !TapConfig::default().require_client_cert,
        "G1 RAW default require_client_cert must stay false (plaintext-HSR rejection stays opt-in)"
    );
    println!("G1 RAW default-off pin ok (plaintext still works by default; SSLRequest deny + greeting CLIENT_SSL strip are unconditional, not policy-gated)");
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g1_tls_enforcement_off_plaintext_still_works() {
    support::require_mysql(UPSTREAM).await;
    let _setup = setup_tables(&[]).await;
    let cfg = TapConfig {
        log_events: false,
        event_channel_capacity: 8192,
        engine_safety: EngineSafetyConfig::default(),
        require_client_cert: false,
        ..Default::default()
    };
    let tap = start_tap_links(cfg, WorkerMode::Never).await;
    let mut conn = tap_conn(tap.addr).await;
    let one: i32 = conn.query_first("SELECT 1").await.unwrap().unwrap();
    assert_eq!(one, 1);
    let ver: Option<String> = conn.query_first("SELECT @@version").await.unwrap();
    let ver = ver.unwrap();
    println!("G1 RAW non-strict plaintext still works (version {ver}) — 257-test regression suite is the wider proof");
}
