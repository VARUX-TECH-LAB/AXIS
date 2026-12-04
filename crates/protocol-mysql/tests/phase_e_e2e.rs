//! Phase E - REAL-TRAFFIC E2E EVIDENCE (MySQL 8.4 Docker, 127.0.0.1:3307)
//!
//! Directive requirement: every claim = exact command + raw stdout + audit event.
//! Scenarios (evidence IDs used in the Faz E report):
//!   E1: engine resolution for InnoDB/MyISAM/MEMORY via dedicated introspection
//!       connection (service account) + synchronous cache invalidation on an
//!       ALTER TABLE seen through the tap.
//!   E2: BEGIN -> InnoDB INSERT -> MyISAM INSERT => escalation + mixed_detected.
//!   E3: BEGIN -> INSERT -> CREATE TABLE (implicit commit) -> ROLLBACK => row
//!       persists (rollback ineffective), dedicated implicit_commit_boundary event.
//!   E4: REQUIRE_APPROVAL holds: 0 bytes forwarded upstream until approval ALLOW
//!       (AtomicU64 counter); timeout => deny + close; reject => deny + conn alive.
//!
//! Tests self-skip (with printed reason) when the MySQL container is absent, and
//! create their own dedicated `axis_meta` introspection service account.
//!
//! phase5a effect-set invariants these tests are written against (the guard
//! fails closed rather than guessing, so an unprovable statement is held or
//! blocked no matter how permissive the policy is):
//!   * A write is only ALLOW-able when the introspection account can *prove*
//!     trigger and foreign-key visibility for the relation. Proving triggers
//!     needs a direct matching TRIGGER grant (global grants can be partially
//!     revoked); proving referential constraints needs a global SELECT with
//!     `partial_revokes = 0`. A minimally granted account therefore floors at
//!     REQUIRE_APPROVAL — see the E3A/E3C grant-missing tests.
//!   * While the introspection breaker is Open/HalfOpen no statement can obtain
//!     such a response, so *every* relation-referencing statement fails closed —
//!     reads included; only relation-free statements flow. A cached engine does
//!     not change that (unit-tested offline in
//!     `phase5a2_breaker_keeps_write_dependencies_unknown`) — see E2B.
//!   * `CatalogSnapshot::resolve` re-resolves authoritatively per statement,
//!     because only the response obtained for *that* statement may clear an
//!     unknown. The per-transaction engine memo therefore does not reduce
//!     INFORMATION_SCHEMA queries for writes — see E8.

mod support;

#[path = "support/audit.rs"]
mod audit_fixture;
#[path = "support/identity.rs"]
mod identity_fixture;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use mysql_async::prelude::*;
use mysql_async::Error as MyErr;
use protocol_mysql::approval::{ApprovalGate, ApprovalOutcome};
use protocol_mysql::audit::AuditEvent;
use protocol_mysql::engine_metadata::{EngineCategory, EngineMetadataResolver, EngineSafetyConfig};
use protocol_mysql::observed_event::ObservedEvent;
use protocol_mysql::tap::{relay_session_linked, TapConfig, TapSessionLinks};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const UPSTREAM: &str = "127.0.0.1:3307";
const DIRECT_URL: &str = "mysql://testuser:testpass@127.0.0.1:3307/testdb";
/// Account provisioning (CREATE USER / GRANT) needs WITH GRANT OPTION, which the
/// demo testuser does not have; the operator role provisions the service account
/// via root (verified against the real server in the repro run).
const SETUP_URL: &str = "mysql://root:root@127.0.0.1:3307/testdb";
const META_USER: &str = "axis_meta";
const META_PASS: &str = "axis_meta_pass_2026";

async fn direct_conn() -> mysql_async::Conn {
    let pool = mysql_async::Pool::new(DIRECT_URL);
    pool.get_conn().await.unwrap()
}

/// Create the E1(b) service account + phase tables (operator/root role). Idempotent.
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
    // Verification/observation connection runs as the regular app user.
    direct_conn().await
}

fn engine_cfg(ttl_secs: u64, approval_timeout_ms: u64) -> EngineSafetyConfig {
    EngineSafetyConfig {
        enabled: true,
        introspection_user: Some(META_USER.to_string()),
        introspection_password: Some(META_PASS.to_string()),
        cache_ttl: Duration::from_secs(ttl_secs),
        error_cache_ttl: Duration::from_secs(2),
        approval_timeout: Duration::from_millis(approval_timeout_ms),
        max_pending_approvals_per_connection: 8,
        breaker_failure_threshold: 3,
        breaker_cooldown_seconds: 30,
    }
}

#[allow(dead_code)]
fn engine_cfg_with_breaker(
    ttl_secs: u64,
    approval_timeout_ms: u64,
    breaker_threshold: u32,
    breaker_cooldown_secs: u64,
) -> EngineSafetyConfig {
    EngineSafetyConfig {
        enabled: true,
        introspection_user: Some(META_USER.to_string()),
        introspection_password: Some(META_PASS.to_string()),
        cache_ttl: Duration::from_secs(ttl_secs),
        error_cache_ttl: Duration::from_secs(2),
        approval_timeout: Duration::from_millis(approval_timeout_ms),
        max_pending_approvals_per_connection: 8,
        breaker_failure_threshold: breaker_threshold,
        breaker_cooldown_seconds: breaker_cooldown_secs,
    }
}

struct TapHandle {
    addr: std::net::SocketAddr,
    counter: Arc<std::sync::atomic::AtomicU64>,
    store: Arc<Mutex<Vec<AuditEvent>>>,
    /// Gate handle for evidence: a breaker deny must consume NO pending slot
    /// (E.2 O9 SPEC clause), asserted via `pending_count()`.
    gate: Arc<ApprovalGate>,
    _worker: tokio::task::JoinHandle<()>,
}

enum WorkerMode {
    ApproveAfter(u64),
    RejectAfter(u64),
    Never,
}

/// Start tap relay + audit-collecting approval worker.
async fn start_tap(cfg: TapConfig, mode: WorkerMode) -> TapHandle {
    let (host, port) = split_upstream();
    let resolver = EngineMetadataResolver::new(host, port, &cfg.engine_safety);
    start_tap_with_resolver(cfg, mode, resolver).await
}

fn split_upstream() -> (String, u16) {
    match UPSTREAM.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().unwrap()),
        None => (UPSTREAM.to_string(), 3306),
    }
}

/// Variant where the TEST supplies the resolver so cache/invalidation state can
/// be asserted from the test side (E1 evidence).
async fn start_tap_with_resolver(
    cfg: TapConfig,
    mode: WorkerMode,
    resolver: Arc<EngineMetadataResolver>,
) -> TapHandle {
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

    // Accept exactly one client (each test uses one connection).
    tokio::spawn(async move {
        let (client, peer) = listener.accept().await.unwrap();
        println!("[tap] client connected {}", peer);
        let upstream = TcpStream::connect(UPSTREAM).await.unwrap();
        let (obs_tx, _obs_rx) = mpsc::channel::<ObservedEvent>(8192);
        let _ = relay_session_linked(client, upstream, cfg, obs_tx, Some(links)).await;
        println!("[tap] relay session ended");
    });

    // Approval worker: consumes audit events, optionally resolves holds, stores all.
    let worker_store = Arc::clone(&store);
    let worker_gate = Arc::clone(&gate);
    let worker = tokio::spawn(async move {
        let mut rx = audit_rx;
        while let Some(ev) = rx.recv().await {
            match (&ev, &mode) {
                (
                    AuditEvent::ApprovalRequested { approval_id, .. },
                    WorkerMode::ApproveAfter(ms),
                ) => {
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
                (
                    AuditEvent::ApprovalRequested { approval_id, .. },
                    WorkerMode::RejectAfter(ms),
                ) => {
                    tokio::time::sleep(Duration::from_millis(*ms)).await;
                    if let Some(payload) = worker_gate.pending_payload(*approval_id) {
                        worker_gate
                            .resolve_bound(
                                *approval_id,
                                &payload.token(),
                                ApprovalOutcome::Rejected,
                                "fixture.operator",
                                identity_fixture::verified(&payload),
                            )
                            .await;
                    }
                }
                _ => {}
            }
            worker_store.lock().unwrap().push(ev);
        }
    });

    TapHandle {
        addr,
        counter,
        store,
        gate: Arc::clone(&gate),
        _worker: worker,
    }
}

fn tap_cfg(
    cfg: EngineSafetyConfig,
    allow_tables: &[&str],
    require_tables: &[&str],
    allow_ddl: bool,
) -> TapConfig {
    TapConfig {
        log_events: false,
        event_channel_capacity: 8192,
        engine_safety: cfg,
        test_allow_write_tables: allow_tables.iter().map(|s| s.to_string()).collect(),
        test_require_approval_write_tables: require_tables.iter().map(|s| s.to_string()).collect(),
        test_allow_ddl: allow_ddl,
        ..Default::default()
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

fn server_error(e: &MyErr) -> Option<(u16, String)> {
    if let MyErr::Server(se) = e {
        Some((se.code, se.message.clone()))
    } else {
        None
    }
}

// ---------------------------------------------------------------- E1 --------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e1_engine_resolution_and_sync_invalidation() {
    support::require_mysql(UPSTREAM).await;
    let mut setup = setup_tables(&[
        ("e1_inno", "InnoDB"),
        ("e1_myis", "MyISAM"),
        ("e1_mem", "MEMORY"),
    ])
    .await;

    // Dedicated AXIS-owned introspection connection (E1-a/b): service account.
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 3307, &engine_cfg(300, 30_000));
    let r_inno = resolver.resolve("testdb", "e1_inno").await;
    println!("E1 RAW resolve e1_inno: {:?}", r_inno);
    let r_myis = resolver.resolve("testdb", "e1_myis").await;
    println!("E1 RAW resolve e1_myis: {:?}", r_myis);
    let r_mem = resolver.resolve("testdb", "e1_mem").await;
    println!("E1 RAW resolve e1_mem: {:?}", r_mem);
    assert_eq!(r_inno.engine.as_deref(), Some("InnoDB"));
    assert_eq!(r_inno.category, EngineCategory::Transactional);
    assert_eq!(r_inno.source.as_str(), "introspection");
    assert_eq!(r_myis.engine.as_deref(), Some("MyISAM"));
    assert_eq!(r_myis.category, EngineCategory::NonTransactional);
    assert_eq!(r_mem.engine.as_deref(), Some("MEMORY"));
    assert_eq!(r_mem.category, EngineCategory::NonTransactional);

    // Cache hit on second lookup (E1-c).
    let again = resolver.resolve("testdb", "e1_inno").await;
    assert_eq!(again.source.as_str(), "cache");
    let st = resolver.stats();
    println!("E1 RAW stats after 4 lookups: {:?}", st);
    assert_eq!(st.cache_hits, 1);
    assert_eq!(st.introspection_queries, 3);

    // Tap-level flow: allowed INSERT populates cache through the tap, then
    // ALTER TABLE ... ENGINE= seen in traffic must invalidate synchronously.
    let mut setup = {
        let _ = &mut setup;
        setup
    };
    setup
        .query_drop("INSERT INTO e1_inno VALUES (1, 'e1')")
        .await
        .unwrap();

    let cfg = tap_cfg(engine_cfg(300, 30_000), &["e1_inno"], &[], true);
    // E1: the tap session must share the TEST's resolver so invalidation is
    // observable from the test side.
    let tap = start_tap_with_resolver(cfg, WorkerMode::Never, Arc::clone(&resolver)).await;
    let mut conn = tap_conn(tap.addr).await;
    // allowed InnoDB write -> engine resolved via tap session (cache hit)
    conn.query_drop("INSERT INTO e1_inno VALUES (2, 'via-tap')")
        .await
        .unwrap();
    let st_after_insert = resolver.stats();
    println!(
        "E1 RAW resolver stats (shared, after tap insert): {:?}",
        st_after_insert
    );

    // ALTER through the tap (test_allow_ddl) -> synchronous invalidation BEFORE
    // forward. The statement has to be one whose effect set the guard can
    // actually prove: `ALTER TABLE ... ENGINE=` parses to an
    // AlterTableOperation that the effect-set builder does not enumerate, so it
    // keeps Unknown(UnsupportedSyntax, Block) and floors at BLOCK
    // (`mysql_effects_unknown`) even under test_allow_ddl. It never reaches
    // upstream, so it cannot serve as E1(c) invalidation evidence. ADD COLUMN
    // is enumerated, so this DDL is allowed and the invalidation is real.
    conn.query_drop("ALTER TABLE e1_inno ADD COLUMN e1_extra VARCHAR(64)")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Post-ALTER resolution must be a FRESH introspection: the in-tap DDL
    // dropped the cached entry synchronously, so the warm 300s TTL cannot
    // serve it. The engine is unchanged — ADD COLUMN does not rebuild it.
    let post = resolver.resolve("testdb", "e1_inno").await;
    println!("E1 RAW resolve e1_inno after ALTER: {:?}", post);
    assert_eq!(post.engine.as_deref(), Some("InnoDB"));
    assert_eq!(post.source.as_str(), "introspection");

    let events = drain_events(&tap.store).await;
    let invs: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::EngineCacheInvalidated { .. }))
        .collect();
    println!("E1 RAW invalidation events: {:?}", invs);
    assert_eq!(
        invs.len(),
        1,
        "expected exactly one EngineCacheInvalidated event"
    );
    if let AuditEvent::EngineCacheInvalidated { schema, table } = invs[0] {
        assert_eq!(schema, "testdb");
        assert_eq!(table, "e1_inno");
    }

    // Double-check with the real server: the DDL really executed upstream.
    let column: Option<String> = setup
        .query_first(
            "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA='testdb' AND TABLE_NAME='e1_inno' AND COLUMN_NAME='e1_extra'",
        )
        .await
        .unwrap()
        .unwrap();
    println!(
        "E1 RAW server-side column added by the in-tap ALTER: {:?}",
        column
    );
    assert_eq!(column.as_deref(), Some("e1_extra"));
}

// ---------------------------------------------------------------- E2 --------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e2_mixed_engine_detection_in_one_transaction() {
    support::require_mysql(UPSTREAM).await;
    let mut setup = setup_tables(&[("e2_inno", "InnoDB"), ("e2_myis", "MyISAM")]).await;
    let cfg = tap_cfg(engine_cfg(300, 30_000), &["e2_inno", "e2_myis"], &[], false);
    let tap = start_tap(cfg, WorkerMode::ApproveAfter(250)).await;
    let mut conn = tap_conn(tap.addr).await;

    conn.query_drop("BEGIN").await.unwrap();
    conn.query_drop("INSERT INTO e2_inno VALUES (1, 'tx-innodb')")
        .await
        .unwrap();
    println!("E2 RAW: InnoDB insert completed (no escalation expected)");
    let started = std::time::Instant::now();
    conn.query_drop("INSERT INTO e2_myis VALUES (1, 'tx-myisam')")
        .await
        .unwrap();
    let elapsed = started.elapsed();
    println!(
        "E2 RAW: MyISAM insert completed after {:?} (held pending approval)",
        elapsed
    );
    assert!(
        elapsed >= Duration::from_millis(200),
        "MyISAM insert must have been held"
    );
    conn.query_drop("COMMIT").await.unwrap();

    let events = drain_events(&tap.store).await;
    let reqs: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ApprovalRequested { .. }))
        .collect();
    println!("E2 RAW approval requested events: {:?}", reqs);
    assert_eq!(reqs.len(), 1, "exactly one escalation: the MyISAM write");
    if let AuditEvent::ApprovalRequested { reason_code, .. } = reqs[0] {
        assert!(
            reason_code.contains("engine.nontransactional_write"),
            "{}",
            reason_code
        );
        assert!(
            reason_code.contains("engine.mixed_transaction"),
            "{}",
            reason_code
        );
    }
    let mixed: Vec<_> = events
        .iter()
        .filter(|e| {
            matches!(
                e,
                AuditEvent::EngineTransactionState {
                    mixed_detected: true,
                    ..
                }
            )
        })
        .collect();
    println!("E2 RAW mixed state events: {:?}", mixed);
    assert!(
        !mixed.is_empty(),
        "expected EngineTransactionState(mixed_detected=true)"
    );
    if let AuditEvent::EngineTransactionState { categories, .. } = mixed[0] {
        assert!(categories.contains(&"transactional".to_string()));
        assert!(categories.contains(&"non_transactional".to_string()));
    }
    let granted: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ApprovalGranted { .. }))
        .collect();
    assert_eq!(granted.len(), 1);

    // Real-DB effect: both rows committed.
    let n: i32 = setup
        .query_first("SELECT COUNT(*) FROM e2_myis")
        .await
        .unwrap()
        .unwrap();
    println!("E2 RAW e2_myis row count after COMMIT: {}", n);
    assert_eq!(n, 1);
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e2_single_engine_transaction_no_escalation() {
    support::require_mysql(UPSTREAM).await;
    let mut setup = setup_tables(&[("e2s_inno", "InnoDB")]).await;
    let cfg = tap_cfg(engine_cfg(300, 30_000), &["e2s_inno"], &[], false);
    let tap = start_tap(cfg, WorkerMode::Never).await;
    let mut conn = tap_conn(tap.addr).await;

    conn.query_drop("BEGIN").await.unwrap();
    conn.query_drop("INSERT INTO e2s_inno VALUES (1, 'a')")
        .await
        .unwrap();
    conn.query_drop("INSERT INTO e2s_inno VALUES (2, 'b')")
        .await
        .unwrap();
    conn.query_drop("COMMIT").await.unwrap();

    let events = drain_events(&tap.store).await;
    let reqs: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ApprovalRequested { .. }))
        .collect();
    println!("E2 RAW (single-engine) approval events: {:?}", reqs);
    assert!(reqs.is_empty(), "single-engine tx must NOT escalate");
    let n: i32 = setup
        .query_first("SELECT COUNT(*) FROM e2s_inno")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 2);
}

// ---------------------------------------------------------------- E3 --------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e3_implicit_commit_makes_rollback_ineffective() {
    support::require_mysql(UPSTREAM).await;
    let mut setup = setup_tables(&[("e3_inno", "InnoDB")]).await;
    // The e3 scenario COMMITs its marker table (that is the point of implicit
    // commit), so it must be cleared before every run.
    setup
        .query_drop("DROP TABLE IF EXISTS e3_marker")
        .await
        .unwrap();
    // DDL goes through: decision -> ALLOW via test_allow_ddl, then E3 flags the
    // implicit-commit boundary and E4 holds it until the worker approves.
    let cfg = tap_cfg(engine_cfg(300, 30_000), &["e3_inno"], &[], true);
    let tap = start_tap(cfg, WorkerMode::ApproveAfter(250)).await;
    let mut conn = tap_conn(tap.addr).await;

    conn.query_drop("BEGIN").await.unwrap();
    conn.query_drop("INSERT INTO e3_inno VALUES (7, 'before-ddl')")
        .await
        .unwrap();
    conn.query_drop("CREATE TABLE e3_marker (id INT)")
        .await
        .unwrap();
    println!("E3 RAW: CREATE TABLE executed (implicit commit crossed)");
    conn.query_drop("ROLLBACK").await.unwrap();
    println!("E3 RAW: ROLLBACK sent (must be ineffective for the INSERT)");

    let events = drain_events(&tap.store).await;
    let bounds: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ImplicitCommitBoundary { .. }))
        .collect();
    println!("E3 RAW implicit_commit_boundary events: {:?}", bounds);
    assert_eq!(bounds.len(), 1, "exactly one dedicated boundary event");
    if let AuditEvent::ImplicitCommitBoundary {
        statement_class,
        transaction_was_active,
        new_transaction_started,
        ..
    } = bounds[0]
    {
        assert_eq!(statement_class, "ddl");
        assert!(*transaction_was_active);
        assert!(!*new_transaction_started);
    }

    // Real-DB proof: the INSERT survived ROLLBACK.
    let present: i32 = setup
        .query_first("SELECT COUNT(*) FROM e3_inno WHERE id = 7")
        .await
        .unwrap()
        .unwrap();
    println!(
        "E3 RAW rows with id=7 after ROLLBACK: {} (rollback ineffective)",
        present
    );
    assert_eq!(
        present, 1,
        "INSERT must persist after ROLLBACK (implicit commit)"
    );
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e3_control_rollback_without_ddl_is_effective() {
    support::require_mysql(UPSTREAM).await;
    let mut setup = setup_tables(&[("e3c_inno", "InnoDB")]).await;
    let cfg = tap_cfg(engine_cfg(300, 30_000), &["e3c_inno"], &[], false);
    let tap = start_tap(cfg, WorkerMode::Never).await;
    let mut conn = tap_conn(tap.addr).await;

    conn.query_drop("BEGIN").await.unwrap();
    conn.query_drop("INSERT INTO e3c_inno VALUES (8, 'control')")
        .await
        .unwrap();
    conn.query_drop("ROLLBACK").await.unwrap();

    let events = drain_events(&tap.store).await;
    let bounds: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ImplicitCommitBoundary { .. }))
        .collect();
    assert!(
        bounds.is_empty(),
        "no boundary without implicit-commit statement"
    );
    let present: i32 = setup
        .query_first("SELECT COUNT(*) FROM e3c_inno WHERE id = 8")
        .await
        .unwrap()
        .unwrap();
    println!(
        "E3 RAW (control) rows with id=8 after ROLLBACK: {} (rollback effective)",
        present
    );
    assert_eq!(
        present, 0,
        "control: ROLLBACK must undo the INSERT when no DDL intervened"
    );
}

/// Empirical companion to E3: what does MySQL 8.4 actually do when the
/// implicit-commit statement FAILS after the pre-commit? The crate keeps the
/// session state unchanged (no advance on upstream ERR); the DB-side truth is
/// printed for the report (no hard assertion - this is measurement, per the
/// evidence-first rule).
#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e3b_empirical_implicit_commit_on_failed_ddl() {
    support::require_mysql(UPSTREAM).await;
    let mut setup = setup_tables(&[("e3b_inno", "InnoDB")]).await;
    setup
        .query_drop("DROP TABLE IF EXISTS e3b_marker")
        .await
        .unwrap();
    setup
        .query_drop("CREATE TABLE e3b_marker (id INT)")
        .await
        .unwrap();
    let cfg = tap_cfg(engine_cfg(300, 30_000), &["e3b_inno"], &[], true);
    let tap = start_tap(cfg, WorkerMode::ApproveAfter(250)).await;
    let mut conn = tap_conn(tap.addr).await;

    conn.query_drop("BEGIN").await.unwrap();
    conn.query_drop("INSERT INTO e3b_inno VALUES (9, 'before-failed-ddl')")
        .await
        .unwrap();
    let ddl_res = conn
        .query_drop("CREATE TABLE e3b_marker (id INT)") // already exists -> ERR
        .await;
    println!(
        "E3B RAW: failed CREATE TABLE result: {:?}",
        ddl_res.is_err()
    );
    assert!(ddl_res.is_err());
    conn.query_drop("ROLLBACK").await.unwrap();

    let events = drain_events(&tap.store).await;
    let bounds = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ImplicitCommitBoundary { .. }))
        .count();
    println!(
        "E3B RAW boundary events after failed DDL: {} (crate: no advance on ERR)",
        bounds
    );
    assert_eq!(
        bounds, 0,
        "crate invariant: no boundary event when upstream ERR"
    );

    let present: i32 = setup
        .query_first("SELECT COUNT(*) FROM e3b_inno WHERE id = 9")
        .await
        .unwrap()
        .unwrap();
    println!(
        "E3B RAW EMPIRICAL: row id=9 present after ROLLBACK following FAILED DDL: {} ({}; MySQL commits pre-statement)",
        present,
        if present == 1 { "committed despite ERR" } else { "not committed" }
    );
}

// ------------------------------------------------------- Faz E.1 blockers --

/// Blocker 1 (O4 closure): with engine_safety enabled, a multi-statement
/// COM_QUERY packet is hard-denied BY THE CRATE even under a permissive policy
/// shape (both tables covered by test_allow_write_tables). mysql_async always
/// negotiates CLIENT_MULTI_STATEMENTS, so this is a real multi-statement packet.
#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e1_hard_deny_multi_statement_packet() {
    support::require_mysql(UPSTREAM).await;
    let mut setup = setup_tables(&[("hd_inno", "InnoDB"), ("hd_myis", "MyISAM")]).await;
    // Permissive policy shape: BOTH statements would be allowed by overrides.
    let cfg = tap_cfg(engine_cfg(300, 30_000), &["hd_inno", "hd_myis"], &[], false);
    let tap = start_tap(cfg, WorkerMode::Never).await;
    let mut conn = tap_conn(tap.addr).await;

    conn.query_first::<i32, _>("SELECT 1")
        .await
        .unwrap()
        .unwrap();
    let c0 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);

    let err = conn
        .query_drop("INSERT INTO hd_inno VALUES (1, 'a'); INSERT INTO hd_myis VALUES (1, 'b')")
        .await
        .unwrap_err();
    let (code, message) = server_error(&err).expect("expected server ERR packet");
    println!(
        "E.1 RAW multi-statement hard-deny: code {} message: {}",
        code, message
    );
    assert_eq!(code, 1142);
    assert!(message.contains("engine safety"), "{}", message);
    assert!(
        message.contains("engine.multi_statement_hard_deny"),
        "{}",
        message
    );

    let c1 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    println!(
        "E.1 RAW multi-statement: bytes before {} after {} (delta {})",
        c0,
        c1,
        c1 - c0
    );
    assert_eq!(
        c1, c0,
        "0 bytes may reach upstream for a hard-denied packet"
    );

    // Neither table was touched (the whole packet was denied).
    let n: i32 = setup
        .query_first("SELECT (SELECT COUNT(*) FROM hd_inno) + (SELECT COUNT(*) FROM hd_myis)")
        .await
        .unwrap()
        .unwrap();
    println!(
        "E.1 RAW multi-statement: combined rows in both tables (must be 0): {}",
        n
    );
    assert_eq!(n, 0);

    // Connection stays alive after the hard-deny.
    assert_eq!(
        conn.query_first::<i32, _>("SELECT 1")
            .await
            .unwrap()
            .unwrap(),
        1
    );

    let events = drain_events(&tap.store).await;
    let denies: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::EngineSafetyHardDeny { .. }))
        .collect();
    println!("E.1 RAW hard-deny events: {:?}", denies);
    assert_eq!(denies.len(), 1);
    if let AuditEvent::EngineSafetyHardDeny {
        kind,
        statement_count,
        ..
    } = denies[0]
    {
        assert_eq!(kind, "multi_statement");
        assert_eq!(*statement_count, Some(2));
    }
}

/// Blocker 1 (O7 closure): WITH...UPDATE (Unsupported classification) is
/// hard-denied by the crate when engine_safety is enabled - it can never reach
/// upstream regardless of policy. The reason_code proves the hard-deny path ran
/// (policy reason would be "unsupported"/"default.block_unsupported").
#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e1_hard_deny_unsupported_statement() {
    support::require_mysql(UPSTREAM).await;
    let mut setup = setup_tables(&[("hd_u", "InnoDB")]).await;
    let cfg = tap_cfg(engine_cfg(300, 30_000), &[], &[], false);
    let tap = start_tap(cfg, WorkerMode::Never).await;
    let mut conn = tap_conn(tap.addr).await;
    // Baseline AFTER the handshake/auth: the counter counts every forwarded
    // byte, so the denied statement must add exactly 0.
    let c0 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    println!(
        "E.1 RAW unsupported: baseline after handshake: {} bytes",
        c0
    );

    let err = conn
        .query_drop("WITH x AS (SELECT 1) UPDATE hd_u SET id = 1")
        .await
        .unwrap_err();
    let (code, message) = server_error(&err).expect("expected server ERR packet");
    println!(
        "E.1 RAW unsupported hard-deny: code {} message: {}",
        code, message
    );
    assert_eq!(code, 1142);
    assert!(message.contains("engine safety"), "{}", message);
    assert!(
        message.contains("engine.unsupported_hard_deny"),
        "{}",
        message
    );

    let c1 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    println!(
        "E.1 RAW unsupported: bytes before {} after {} (delta {})",
        c0,
        c1,
        c1 - c0
    );
    assert_eq!(
        c1, c0,
        "0 bytes may reach upstream for a hard-denied statement"
    );

    let n: i32 = setup
        .query_first("SELECT COUNT(*) FROM hd_u")
        .await
        .unwrap()
        .unwrap();
    println!("E.1 RAW unsupported: hd_u rows (must be 0): {}", n);
    assert_eq!(n, 0);

    // Connection stays alive.
    assert_eq!(
        conn.query_first::<i32, _>("SELECT 1")
            .await
            .unwrap()
            .unwrap(),
        1
    );

    let events = drain_events(&tap.store).await;
    assert!(events.iter().any(|e| matches!(
        e,
        AuditEvent::EngineSafetyHardDeny { kind, .. } if kind == "unsupported_statement"
    )));
}

// ---------------------------------------------------------------- E4 --------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e4_policy_hold_zero_bytes_until_approval() {
    support::require_mysql(UPSTREAM).await;
    let mut setup = setup_tables(&[("e4_inno", "InnoDB")]).await;
    // Policy shape: write is first allowed (permissive rule), then a policy rule
    // requires approval for it.
    let cfg = tap_cfg(engine_cfg(300, 30_000), &["e4_inno"], &["e4_inno"], false);
    let tap = start_tap(cfg, WorkerMode::ApproveAfter(300)).await;
    let mut conn = tap_conn(tap.addr).await;

    conn.query_first::<i32, _>("SELECT 1")
        .await
        .unwrap()
        .unwrap();
    let c0 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    println!("E4 RAW: upstream bytes baseline after SELECT 1: {}", c0);

    let started = std::time::Instant::now();
    conn.query_drop("INSERT INTO e4_inno VALUES (1, 'policy-hold')")
        .await
        .unwrap();
    let elapsed = started.elapsed();
    println!("E4 RAW: INSERT completed after {:?} (held)", elapsed);
    assert!(elapsed >= Duration::from_millis(250));

    let c1 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    println!(
        "E4 RAW: upstream bytes after approved INSERT: {} (delta {})",
        c1,
        c1 - c0
    );

    let events = drain_events(&tap.store).await;
    let granted: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ApprovalGranted { .. }))
        .collect();
    assert_eq!(granted.len(), 1);
    if let AuditEvent::ApprovalGranted {
        upstream_bytes_before_forward,
        ..
    } = granted[0]
    {
        println!(
            "E4 RAW ApprovalGranted.upstream_bytes_before_forward = {} (must equal baseline {})",
            upstream_bytes_before_forward, c0
        );
        assert_eq!(
            *upstream_bytes_before_forward, c0,
            "0 bytes forwarded while held"
        );
    }
    let reqs: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ApprovalRequested { .. }))
        .collect();
    if let AuditEvent::ApprovalRequested { reason_code, .. } = reqs[0] {
        assert_eq!(reason_code, "policy.test_require_approval");
    }
    let n: i32 = setup
        .query_first("SELECT COUNT(*) FROM e4_inno")
        .await
        .unwrap()
        .unwrap();
    println!("E4 RAW e4_inno rows after approval: {}", n);
    assert_eq!(n, 1);
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e4_engine_escalation_hold_zero_bytes_myisam() {
    support::require_mysql(UPSTREAM).await;
    let mut setup = setup_tables(&[("e4_myis", "MyISAM")]).await;
    // MyISAM write allowed by rule, then engine-safety escalates (E4).
    let cfg = tap_cfg(engine_cfg(300, 30_000), &["e4_myis"], &[], false);
    let tap = start_tap(cfg, WorkerMode::ApproveAfter(300)).await;
    let mut conn = tap_conn(tap.addr).await;

    conn.query_first::<i32, _>("SELECT 1")
        .await
        .unwrap()
        .unwrap();
    let c0 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    conn.query_drop("INSERT INTO e4_myis VALUES (1, 'engine-hold')")
        .await
        .unwrap();
    let c1 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    println!(
        "E4 RAW (MyISAM): bytes before {} after {} (delta {})",
        c0,
        c1,
        c1 - c0
    );

    let events = drain_events(&tap.store).await;
    let granted: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ApprovalGranted { .. }))
        .collect();
    assert_eq!(granted.len(), 1);
    if let AuditEvent::ApprovalGranted {
        upstream_bytes_before_forward,
        ..
    } = granted[0]
    {
        assert_eq!(
            *upstream_bytes_before_forward, c0,
            "0 bytes forwarded while held"
        );
    }
    let reqs: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ApprovalRequested { .. }))
        .collect();
    if let AuditEvent::ApprovalRequested { reason_code, .. } = reqs[0] {
        assert!(
            reason_code.contains("engine.nontransactional_write"),
            "{}",
            reason_code
        );
    }
    let n: i32 = setup
        .query_first("SELECT COUNT(*) FROM e4_myis")
        .await
        .unwrap()
        .unwrap();
    println!("E4 RAW (MyISAM) rows after approval: {}", n);
    assert_eq!(n, 1);
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e4_timeout_denies_and_closes_connection() {
    support::require_mysql(UPSTREAM).await;
    let mut setup = setup_tables(&[("e4t_inno", "InnoDB")]).await;
    let cfg = tap_cfg(
        engine_cfg(300, 700), // approval timeout 700ms
        &["e4t_inno"],
        &["e4t_inno"],
        false,
    );
    let tap = start_tap(cfg, WorkerMode::Never).await; // nobody resolves
    let mut conn = tap_conn(tap.addr).await;

    conn.query_first::<i32, _>("SELECT 1")
        .await
        .unwrap()
        .unwrap();
    let c0 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    let err = conn
        .query_drop("INSERT INTO e4t_inno VALUES (1, 'timeout')")
        .await
        .unwrap_err();
    let (code, message) = server_error(&err).expect("expected server ERR packet");
    println!("E4 RAW timeout: err code {} message: {}", code, message);
    assert_eq!(code, 1142);
    assert!(message.contains("TIMEOUT"), "{}", message);
    let c1 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(c1, c0, "0 bytes may reach upstream on timeout path");

    // SPEC DECISION E4: connection is closed after timeout-deny.
    let next = conn.query_first::<i32, _>("SELECT 1").await;
    println!(
        "E4 RAW timeout: next query on same conn: {:?}",
        next.is_err()
    );
    assert!(
        next.is_err(),
        "connection must be closed after approval timeout"
    );

    let events = drain_events(&tap.store).await;
    let tos: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ApprovalTimeoutDenied { .. }))
        .collect();
    assert_eq!(tos.len(), 1);
    if let AuditEvent::ApprovalTimeoutDenied {
        connection_closed, ..
    } = tos[0]
    {
        assert!(*connection_closed);
    }
    let n: i32 = setup
        .query_first("SELECT COUNT(*) FROM e4t_inno")
        .await
        .unwrap()
        .unwrap();
    println!(
        "E4 RAW timeout: e4t_inno rows after timeout (must be 0): {}",
        n
    );
    assert_eq!(n, 0, "denied statement must never execute");
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e4_reject_denies_but_keeps_connection_alive() {
    support::require_mysql(UPSTREAM).await;
    let mut setup = setup_tables(&[("e4r_inno", "InnoDB")]).await;
    let cfg = tap_cfg(engine_cfg(300, 30_000), &["e4r_inno"], &["e4r_inno"], false);
    let tap = start_tap(cfg, WorkerMode::RejectAfter(150)).await;
    let mut conn = tap_conn(tap.addr).await;

    let err = conn
        .query_drop("INSERT INTO e4r_inno VALUES (1, 'rejected')")
        .await
        .unwrap_err();
    let (code, message) = server_error(&err).expect("expected server ERR packet");
    println!("E4 RAW reject: err code {} message: {}", code, message);
    assert_eq!(code, 1142);
    assert!(message.contains("REJECTED"), "{}", message);

    // Reject does NOT close the connection: next statement works.
    let ok: i32 = conn.query_first("SELECT 1").await.unwrap().unwrap();
    assert_eq!(ok, 1);
    println!("E4 RAW reject: SELECT 1 on same conn OK (connection alive)");

    let events = drain_events(&tap.store).await;
    assert!(events
        .iter()
        .any(|e| matches!(e, AuditEvent::ApprovalRejected { .. })));
    let n: i32 = setup
        .query_first("SELECT COUNT(*) FROM e4r_inno")
        .await
        .unwrap()
        .unwrap();
    println!("E4 RAW reject: e4r_inno rows (must be 0): {}", n);
    assert_eq!(n, 0);
}

// ---------------------------------------------------------------- E.2 (O9) Circuit Breaker ----
// Evidence tests for the introspection circuit breaker (Blocker 3, Faz E.2).
// Each test self-skips if the MySQL container is absent and uses a dedicated
// service account (axis_meta_brk_*) to avoid racing with other e2e tests that
// rely on axis_meta.

const BRK_USER_TRIP: &str = "axis_meta_brk_trip";
const BRK_PASS_TRIP: &str = "brk_trip_2026";
const BRK_USER_DENY: &str = "axis_meta_brk_deny";
const BRK_PASS_DENY: &str = "brk_deny_2026";
const BRK_USER_CACHE: &str = "axis_meta_brk_cache";
const BRK_PASS_CACHE: &str = "brk_cache_2026";
const BRK_USER_RECOV: &str = "axis_meta_brk_recov";
const BRK_PASS_RECOV: &str = "brk_recov_2026";

async fn ensure_brk_user(user: &str, pass: &str) {
    let pool = mysql_async::Pool::new(SETUP_URL);
    let mut conn = pool.get_conn().await.unwrap();
    conn.query_drop(format!(
        "CREATE USER IF NOT EXISTS '{user}'@'%' IDENTIFIED BY '{pass}'"
    ))
    .await
    .unwrap();
    conn.query_drop(format!("ALTER USER '{user}'@'%' IDENTIFIED BY '{pass}'"))
        .await
        .unwrap();
    conn.query_drop(format!("GRANT SELECT ON *.* TO '{user}'@'%'"))
        .await
        .unwrap();
    conn.query_drop(format!("GRANT TRIGGER ON testdb.* TO '{user}'@'%'"))
        .await
        .unwrap();
    drop(conn);
    pool.disconnect().await.ok();
}

async fn drop_brk_user(user: &str) {
    let pool = mysql_async::Pool::new(SETUP_URL);
    let mut conn = pool.get_conn().await.unwrap();
    let _ = conn
        .query_drop(format!("DROP USER IF EXISTS '{user}'@'%'"))
        .await;
    drop(conn);
    pool.disconnect().await.ok();
}

async fn kill_brk_connections(user: &str) {
    let pool = mysql_async::Pool::new(SETUP_URL);
    let mut conn = pool.get_conn().await.unwrap();
    let ids: Vec<u32> = conn
        .query_map(
            format!("SELECT ID FROM INFORMATION_SCHEMA.PROCESSLIST WHERE USER='{user}'"),
            |id: u32| id,
        )
        .await
        .unwrap_or_default();
    for id in ids {
        let _ = conn.query_drop(format!("KILL CONNECTION {id}")).await;
    }
    drop(conn);
    pool.disconnect().await.ok();
}

fn brk_engine_cfg(
    user: &str,
    pass: &str,
    ttl_secs: u64,
    approval_timeout_ms: u64,
    threshold: u32,
    cooldown_secs: u64,
) -> EngineSafetyConfig {
    EngineSafetyConfig {
        enabled: true,
        introspection_user: Some(user.to_string()),
        introspection_password: Some(pass.to_string()),
        cache_ttl: Duration::from_secs(ttl_secs),
        error_cache_ttl: Duration::from_secs(2),
        approval_timeout: Duration::from_millis(approval_timeout_ms),
        max_pending_approvals_per_connection: 8,
        breaker_failure_threshold: threshold,
        breaker_cooldown_seconds: cooldown_secs,
    }
}

async fn brk_setup_tables(specs: &[(&str, &str)]) -> mysql_async::Conn {
    let pool = mysql_async::Pool::new(SETUP_URL);
    let mut conn = pool.get_conn().await.unwrap();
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

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e2b_breaker_trip_and_health() {
    support::require_mysql(UPSTREAM).await;
    // Isolated breaker user for this test
    ensure_brk_user(BRK_USER_TRIP, BRK_PASS_TRIP).await;
    let _ = brk_setup_tables(&[
        ("e2b_trip1", "InnoDB"),
        ("e2b_trip2", "InnoDB"),
        ("e2b_trip3", "InnoDB"),
        ("e2b_trip4", "InnoDB"),
    ])
    .await;

    // Break the introspection backend AFTER tables exist.
    drop_brk_user(BRK_USER_TRIP).await;
    kill_brk_connections(BRK_USER_TRIP).await;
    // Give the server a moment to settle the drop
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Fresh resolver that has never succeeded (no pooled good connection)
    let cfg = brk_engine_cfg(BRK_USER_TRIP, BRK_PASS_TRIP, 300, 30_000, 3, 30);
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 3307, &cfg);

    // 3 distinct never-resolved tables -> 3 fresh Error -> trip on 3rd
    let r1 = resolver.resolve("testdb", "e2b_trip1").await;
    println!("E2B RAW trip r1 (fresh Error expected): {:?}", r1);
    assert_eq!(r1.source.as_str(), "error");
    assert_eq!(resolver.breaker_state().as_str(), "closed");

    let r2 = resolver.resolve("testdb", "e2b_trip2").await;
    println!("E2B RAW trip r2: {:?}", r2);
    assert_eq!(r2.source.as_str(), "error");
    assert_eq!(resolver.breaker_state().as_str(), "closed");

    let r3 = resolver.resolve("testdb", "e2b_trip3").await;
    println!("E2B RAW trip r3 (should trip): {:?}", r3);
    assert_eq!(r3.source.as_str(), "error");
    assert_eq!(resolver.breaker_state().as_str(), "open");
    assert!(resolver.breaker_is_open());

    let health = resolver.introspection_health_events();
    println!("E2B RAW trip health log: {:?}", health);
    assert_eq!(health.len(), 1, "exactly one Closed->Open");
    match &health[0] {
        AuditEvent::IntrospectionHealth {
            previous_state,
            new_state,
            consecutive_failures,
            reason,
        } => {
            assert_eq!(previous_state, "closed");
            assert_eq!(new_state, "open");
            assert_eq!(*consecutive_failures, 3);
            assert_eq!(reason, "failure_threshold_reached");
        }
        _ => panic!("unexpected health event"),
    }
    let json = health[0].to_json();
    println!("E2B RAW trip health JSON: {}", json);
    assert!(json.contains("IntrospectionHealth"));
    assert!(json.contains("failure_threshold_reached"));

    // While Open, next fresh table must be BreakerOpen with zero backend cost
    let st_before = resolver.stats();
    let r4 = resolver.resolve("testdb", "e2b_trip4").await;
    println!("E2B RAW trip r4 (BreakerOpen expected): {:?}", r4);
    assert_eq!(r4.source.as_str(), "error(breaker_open)");
    let st_after = resolver.stats();
    println!(
        "E2B RAW trip stats before {:?} after {:?}",
        st_before, st_after
    );
    assert_eq!(
        st_after.introspection_queries, st_before.introspection_queries,
        "BreakerOpen must not bump introspection_queries"
    );

    // Restore for other tests (and for the next breaker tests that use different users, not strictly needed)
    ensure_brk_user(BRK_USER_TRIP, BRK_PASS_TRIP).await;
    println!(
        "E2B RAW trip: restore done, breaker health recovered to Open (still open until probe)"
    );
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e2b_breaker_open_denies_write_zero_bytes_and_conn_alive() {
    support::require_mysql(UPSTREAM).await;
    ensure_brk_user(BRK_USER_DENY, BRK_PASS_DENY).await;
    let mut setup = brk_setup_tables(&[
        ("e2b_deny1", "InnoDB"),
        ("e2b_deny2", "InnoDB"),
        ("e2b_deny3", "InnoDB"),
        ("e2b_deny_target", "InnoDB"),
    ])
    .await;

    // Break backend before creating the tap's resolver (pool trap avoidance)
    drop_brk_user(BRK_USER_DENY).await;
    kill_brk_connections(BRK_USER_DENY).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let cfg = brk_engine_cfg(BRK_USER_DENY, BRK_PASS_DENY, 300, 30_000, 3, 30);
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 3307, &cfg);
    let tap_cfg_ = tap_cfg(cfg.clone(), &["e2b_deny_target"], &[], false);
    // Pre-trip the resolver via direct resolves (3 failures) so tap starts already Open
    let _ = resolver.resolve("testdb", "e2b_deny1").await;
    let _ = resolver.resolve("testdb", "e2b_deny2").await;
    let _ = resolver.resolve("testdb", "e2b_deny3").await;
    assert_eq!(resolver.breaker_state().as_str(), "open");
    println!(
        "E2B RAW deny: resolver pre-tripped to Open, health: {:?}",
        resolver.introspection_health_events()
    );

    let tap = start_tap_with_resolver(
        tap_cfg_,
        WorkerMode::Never,
        std::sync::Arc::clone(&resolver),
    )
    .await;
    let mut conn = tap_conn(tap.addr).await;
    // Baseline after handshake
    conn.query_first::<i32, _>("SELECT 1")
        .await
        .unwrap()
        .unwrap();
    let c0 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    println!(
        "E2B RAW deny: baseline upstream bytes after handshake: {}",
        c0
    );

    let err = conn
        .query_drop("INSERT INTO e2b_deny_target VALUES (1, 'blocked')")
        .await
        .unwrap_err();
    let (code, msg) = server_error(&err).expect("expected server ERR");
    println!("E2B RAW deny: write ERR code {} msg {}", code, msg);
    assert_eq!(code, 1142);
    assert!(
        msg.contains("engine.introspection_unavailable_fail_closed"),
        "deny message must contain SPEC string, got: {}",
        msg
    );

    let c1 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    println!(
        "E2B RAW deny: bytes before {} after {} delta {}",
        c0,
        c1,
        c1 - c0
    );
    assert_eq!(c1, c0, "0 bytes must reach upstream for breaker deny");

    // Connection must stay alive
    let ok: i32 = conn.query_first("SELECT 1").await.unwrap().unwrap();
    assert_eq!(ok, 1);
    println!("E2B RAW deny: SELECT 1 after deny OK (connection alive)");

    // DB must have 0 rows
    let n: i32 = setup
        .query_first("SELECT COUNT(*) FROM e2b_deny_target")
        .await
        .unwrap()
        .unwrap();
    println!("E2B RAW deny: e2b_deny_target rows (must be 0): {}", n);
    assert_eq!(n, 0);

    // Audit: IntrospectionFailClosedDeny present, ApprovalRequested absent, IntrospectionHealth present
    let events = drain_events(&tap.store).await;
    println!("E2B RAW deny: audit events: {:?}", events);
    let denies: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::IntrospectionFailClosedDeny { .. }))
        .collect();
    assert_eq!(denies.len(), 1, "expected one IntrospectionFailClosedDeny");
    let approves: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ApprovalRequested { .. }))
        .collect();
    assert!(
        approves.is_empty(),
        "breaker deny must NOT enter approval hold, got: {:?}",
        approves
    );
    // SPEC clause: "pending slot tuketilmez" - direct evidence via the gate.
    assert_eq!(
        tap.gate.pending_count(),
        0,
        "breaker deny must consume no pending approval slot"
    );
    println!(
        "E2B RAW deny: gate.pending_count() after deny = {} (must be 0, no slot consumed)",
        tap.gate.pending_count()
    );
    let healths: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::IntrospectionHealth { .. }))
        .collect();
    println!(
        "E2B RAW deny: IntrospectionHealth in tap audit: {:?}",
        healths
    );
    // The resolver's health log is authoritative; tap store may have it via set_audit_channel
    assert!(
        !resolver.introspection_health_events().is_empty(),
        "resolver health log must contain trip"
    );

    ensure_brk_user(BRK_USER_DENY, BRK_PASS_DENY).await;
}

/// O9 (c) revisited against the phase5a effect-set invariant. A *cached engine*
/// no longer means "statement may proceed": every statement that references a
/// catalog relation carries ViewResolutionRequired + DependencyClosureNotQueried
/// (writes also TriggerDependency), and only a response obtained for that very
/// statement may clear them. While the breaker is Open no such response exists,
/// so relation-referencing statements fail closed — reads included. Only
/// relation-free statements (`SELECT 1`) still flow. An *uncached* relation is
/// worse: it resolves to BreakerOpen and is denied outright by the breaker
/// without ever entering an approval hold.
#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e2b_breaker_open_fails_closed_for_relation_statements() {
    support::require_mysql(UPSTREAM).await;
    ensure_brk_user(BRK_USER_CACHE, BRK_PASS_CACHE).await;
    let mut setup = brk_setup_tables(&[
        ("e2b_cache_inno", "InnoDB"),
        ("e2b_cache_other1", "InnoDB"),
        ("e2b_cache_other2", "InnoDB"),
    ])
    .await;

    // Create resolver and pre-populate success cache for e2b_cache_inno
    let cfg = brk_engine_cfg(BRK_USER_CACHE, BRK_PASS_CACHE, 300, 30_000, 3, 30);
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 3307, &cfg);
    let r_ok = resolver.resolve("testdb", "e2b_cache_inno").await;
    println!(
        "E2B RAW cache: pre-resolve e2b_cache_inno (should be introspection): {:?}",
        r_ok
    );
    assert_eq!(r_ok.source.as_str(), "introspection");
    assert_eq!(r_ok.category, EngineCategory::Transactional);

    // Now break backend and kill the pooled connection so future fresh resolves fail
    drop_brk_user(BRK_USER_CACHE).await;
    kill_brk_connections(BRK_USER_CACHE).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Trip the breaker via three fresh failures (threshold 3). Pre-resolve succeeded so counter is 0.
    let _ = resolver.resolve("testdb", "e2b_cache_other1").await;
    let _ = resolver.resolve("testdb", "e2b_cache_other2").await;
    let _ = resolver.resolve("testdb", "e2b_cache_other3").await;
    println!(
        "E2B RAW cache: after 3 failures breaker state {:?}",
        resolver.breaker_state()
    );
    // With threshold 3, after 3 failures we should be Open; but we did 4 resolves, so check
    assert_eq!(resolver.breaker_state().as_str(), "open");

    // Start tap with this already-Open resolver; allow both tables so policy
    // does not pre-empt the breaker / effect-set behaviour under test.
    // RejectAfter keeps the approval hold deterministic and fast instead of
    // waiting out the 30s timeout (which would also close the connection).
    let tap_cfg_ = tap_cfg(
        cfg.clone(),
        &["e2b_cache_inno", "e2b_cache_other5"],
        &[],
        false,
    );
    let tap = start_tap_with_resolver(
        tap_cfg_,
        WorkerMode::RejectAfter(50),
        std::sync::Arc::clone(&resolver),
    )
    .await;
    let mut conn = tap_conn(tap.addr).await;

    // A relation-free read still flows while the breaker is Open.
    let v: i32 = conn.query_first("SELECT 1").await.unwrap().unwrap();
    println!("E2B RAW cache: relation-free read while Open: {}", v);
    assert_eq!(v, 1);

    // A read that references a relation does NOT flow: without an authoritative
    // response for this statement the guard cannot prove the target is a base
    // table rather than a view, so it fails closed into an approval hold.
    // RejectAfter makes that hold deterministic and keeps the connection alive.
    let c_read0 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    let err = conn
        .query_first::<i32, _>("SELECT COUNT(*) FROM e2b_cache_inno")
        .await
        .unwrap_err();
    let (code, msg) = server_error(&err).expect("expected ERR");
    let c_read1 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    println!(
        "E2B RAW cache: relation read while Open ERR {} {} (bytes delta {})",
        code,
        msg,
        c_read1 - c_read0
    );
    assert_eq!(code, 1142);
    assert!(
        msg.contains("approval REJECTED"),
        "a relation read must be held for approval while introspection is unavailable, got: {}",
        msg
    );
    assert!(
        msg.contains("mysql_effects_unknown"),
        "the hold must be the effect-set invariant, got: {}",
        msg
    );
    assert_eq!(
        c_read1, c_read0,
        "0 bytes may reach upstream while a read is held for approval"
    );

    // Uncached write while Open must be denied via the breaker itself: instant
    // ERR, no approval hold, connection stays alive. e2b_cache_other5 was not
    // created in setup; create it now (outside the tap) so the deny can only
    // come from the breaker and not from a missing table.
    {
        let pool = mysql_async::Pool::new(SETUP_URL);
        let mut c = pool.get_conn().await.unwrap();
        let _ = c
            .query_drop("CREATE TABLE IF NOT EXISTS e2b_cache_other5 (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB")
            .await;
        drop(c);
        pool.disconnect().await.ok();
    }
    let err = conn
        .query_drop("INSERT INTO e2b_cache_other5 VALUES (1, 'blocked')")
        .await
        .unwrap_err();
    let (code, msg) = server_error(&err).expect("expected ERR");
    println!(
        "E2B RAW cache: uncached write while Open ERR {} {}",
        code, msg
    );
    assert_eq!(code, 1142);
    assert!(msg.contains("engine.introspection_unavailable_fail_closed"));

    // phase5a2: a *cached engine* no longer lets a write through while the
    // breaker is Open. The engine is known, but the dependency closure
    // (triggers / referential writes) may only be cleared by a response
    // obtained for this very statement, and introspection is unavailable. The
    // write therefore floors at REQUIRE_APPROVAL and is held — proven here by
    // the explicit reject, by 0 bytes reaching upstream, and by the released
    // pending slot.
    let c0 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    let err = conn
        .query_drop("INSERT INTO e2b_cache_inno VALUES (1, 'via-cache')")
        .await
        .unwrap_err();
    let (code, msg) = server_error(&err).expect("expected ERR");
    let c1 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    println!(
        "E2B RAW cache: cached write while Open ERR {} {} (bytes before {} after {} delta {})",
        code,
        msg,
        c0,
        c1,
        c1 - c0
    );
    assert_eq!(code, 1142);
    assert!(
        msg.contains("approval REJECTED"),
        "a cached write while Open must be held for approval, got: {}",
        msg
    );
    assert!(
        msg.contains("mysql_effects_unknown"),
        "the hold must be the effect-set invariant, got: {}",
        msg
    );
    assert_eq!(
        c1, c0,
        "0 bytes may reach upstream while a write is held for approval"
    );
    assert_eq!(
        tap.gate.pending_count(),
        0,
        "a resolved (rejected) hold must release its pending slot"
    );

    let n: i32 = setup
        .query_first("SELECT COUNT(*) FROM e2b_cache_inno")
        .await
        .unwrap()
        .unwrap();
    println!(
        "E2B RAW cache: e2b_cache_inno rows after the held write (must be 0): {}",
        n
    );
    assert_eq!(n, 0);

    ensure_brk_user(BRK_USER_CACHE, BRK_PASS_CACHE).await;
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e2b_breaker_recovery_halfopen_to_closed() {
    support::require_mysql(UPSTREAM).await;
    ensure_brk_user(BRK_USER_RECOV, BRK_PASS_RECOV).await;
    let mut setup = brk_setup_tables(&[
        ("e2b_recov1", "InnoDB"),
        ("e2b_recov2", "InnoDB"),
        ("e2b_recov3", "InnoDB"),
        ("e2b_recov_probe", "InnoDB"),
        ("e2b_recov_after", "InnoDB"),
    ])
    .await;

    // Use short cooldown 2s for fast recovery
    let cfg = brk_engine_cfg(BRK_USER_RECOV, BRK_PASS_RECOV, 300, 30_000, 3, 2);
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 3307, &cfg);

    // Break and trip
    drop_brk_user(BRK_USER_RECOV).await;
    kill_brk_connections(BRK_USER_RECOV).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let _ = resolver.resolve("testdb", "e2b_recov1").await;
    let _ = resolver.resolve("testdb", "e2b_recov2").await;
    let _ = resolver.resolve("testdb", "e2b_recov3").await;
    assert_eq!(resolver.breaker_state().as_str(), "open");
    println!(
        "E2B RAW recov: tripped to Open, health: {:?}",
        resolver.introspection_health_events()
    );

    let health_before = resolver.introspection_health_events().len();

    // Restore backend BEFORE cooldown expires (still Open)
    ensure_brk_user(BRK_USER_RECOV, BRK_PASS_RECOV).await;
    // Kill any remaining dead pool connections? Not needed; next new connection will succeed with new creds.
    // Wait for cooldown to elapse (2s + margin)
    println!("E2B RAW recov: waiting for cooldown 2s...");
    tokio::time::sleep(Duration::from_millis(2200)).await;

    // Next fresh table triggers the dedicated health probe (SELECT 1).
    // Business request during HalfOpen still gets BreakerOpen, but health_probe succeeds and closes breaker.
    let first_after_cooldown = resolver.resolve("testdb", "e2b_recov_probe").await;
    println!(
        "E2B RAW recov: first after cooldown (triggers health_probe, should be BreakerOpen): {:?}",
        first_after_cooldown
    );
    assert_eq!(first_after_cooldown.source.as_str(), "error(breaker_open)");
    assert_eq!(resolver.breaker_state().as_str(), "closed");
    assert!(!resolver.breaker_is_open());

    // Second request after probe should succeed with real introspection (not breaker)
    let probe2 = resolver.resolve("testdb", "e2b_recov_after").await;
    println!(
        "E2B RAW recov: second after cooldown (should be introspection): {:?}",
        probe2
    );
    assert_ne!(probe2.source.as_str(), "error(breaker_open)");
    assert_eq!(probe2.source.as_str(), "introspection");

    let health_after = resolver.introspection_health_events();
    println!("E2B RAW recov: health after probe: {:?}", health_after);
    assert!(health_after.len() > health_before);
    // Find Open->HalfOpen and HalfOpen->Closed
    let has_halfopen = health_after.iter().any(|e| match e {
        AuditEvent::IntrospectionHealth {
            previous_state,
            new_state,
            reason,
            ..
        } => {
            previous_state == "open"
                && new_state == "half_open"
                && reason == "cooldown_elapsed_probe_allowed"
        }
        _ => false,
    });
    let has_recovered = health_after.iter().any(|e| match e {
        AuditEvent::IntrospectionHealth {
            previous_state,
            new_state,
            reason,
            consecutive_failures,
        } => {
            previous_state == "half_open"
                && new_state == "closed"
                && reason == "probe_success_recovered"
                && *consecutive_failures == 0
        }
        _ => false,
    });
    assert!(has_halfopen, "expected Open->HalfOpen in health log");
    assert!(
        has_recovered,
        "expected HalfOpen->Closed probe_success_recovered"
    );

    // After recovery, a new write via tap must flow (not denied)
    let tap_cfg_ = tap_cfg(cfg.clone(), &["e2b_recov_after"], &[], false);
    // Tap will share the same resolver which is now Closed, so probe already done; next writes should be normal
    let tap = start_tap_with_resolver(
        tap_cfg_,
        WorkerMode::Never,
        std::sync::Arc::clone(&resolver),
    )
    .await;
    let mut conn = tap_conn(tap.addr).await;
    conn.query_drop("INSERT INTO e2b_recov_after VALUES (1, 'after-recovery')")
        .await
        .unwrap();
    let n: i32 = setup
        .query_first("SELECT COUNT(*) FROM e2b_recov_after")
        .await
        .unwrap()
        .unwrap();
    println!(
        "E2B RAW recov: e2b_recov_after rows after recovery (must be 1): {}",
        n
    );
    assert_eq!(n, 1);

    // Also verify that a previously negative-cached table (e2b_recov1) now resolves via introspection after purge
    // After successful probe, negative cache should have been purged, so this should be introspection, not ErrorCached
    let r_after = resolver.resolve("testdb", "e2b_recov1").await;
    println!(
        "E2B RAW recov: resolve previously failed table after recovery: {:?}",
        r_after
    );
    // Since table exists, it should be introspection success, not cached error
    assert_eq!(r_after.source.as_str(), "introspection");

    ensure_brk_user(BRK_USER_RECOV, BRK_PASS_RECOV).await;
}

// ----------------- E.2 (O9) ek kanıt: Connection-Health vs Grant ayrımı + dedicated SELECT 1 probe
// (a) grant-missing TableNotVisible breaker'ı tetiklemez
// (b) gerçek ConnectionFailure hâlâ tetikler
// (c) recovery'de dedicated SELECT 1 probe, grant-missing ilk iş isteğinden bağımsız olarak Closed'a döndürür

const E3_A_USER: &str = "e3_a_user";
const E3_A_PASS: &str = "e3_a_pass_2026";
const E3_B_USER: &str = "e3_b_user";
const E3_B_PASS: &str = "e3_b_pass_2026";
const E3_C_USER: &str = "e3_c_user";
const E3_C_PASS: &str = "e3_c_pass_2026";

async fn ensure_e3_restricted_user(user: &str, pass: &str, visible_table: &str) {
    let pool = mysql_async::Pool::new(SETUP_URL);
    let mut conn = pool.get_conn().await.unwrap();
    conn.query_drop(format!("DROP USER IF EXISTS '{user}'@'%'"))
        .await
        .unwrap();
    conn.query_drop(format!("CREATE USER '{user}'@'%' IDENTIFIED BY '{pass}'"))
        .await
        .unwrap();
    conn.query_drop(format!(
        "GRANT SELECT ON testdb.{visible_table} TO '{user}'@'%'"
    ))
    .await
    .unwrap();
    drop(conn);
    pool.disconnect().await.ok();
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e3_breaker_grant_missing_does_not_trip() {
    support::require_mysql(UPSTREAM).await;
    // Setup: 10 distinct grant-missing tables + 1 visible
    let pool = mysql_async::Pool::new(SETUP_URL);
    let mut conn = pool.get_conn().await.unwrap();
    conn.query_drop("DROP TABLE IF EXISTS e3_a_visible")
        .await
        .unwrap();
    for i in 1..=10 {
        conn.query_drop(format!("DROP TABLE IF EXISTS e3_a_missing{i}"))
            .await
            .unwrap();
    }
    conn.query_drop(
        "CREATE TABLE e3_a_visible (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB",
    )
    .await
    .unwrap();
    for i in 1..=10 {
        conn.query_drop(format!(
            "CREATE TABLE e3_a_missing{i} (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB"
        ))
        .await
        .unwrap();
    }
    drop(conn);
    pool.disconnect().await.ok();
    ensure_e3_restricted_user(E3_A_USER, E3_A_PASS, "e3_a_visible").await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let cfg = brk_engine_cfg(E3_A_USER, E3_A_PASS, 300, 30_000, 3, 30);
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 3307, &cfg);

    // 10 distinct grant-missing tables, each should be TableNotVisible (Introspection, Unknown, engine None) and NOT trip
    for i in 1..=10 {
        let tbl = format!("e3_a_missing{i}");
        let r = resolver.resolve("testdb", &tbl).await;
        println!(
            "E3A RAW grant-missing {}: source={} category={:?} breaker={:?}",
            tbl,
            r.source.as_str(),
            r.category,
            resolver.breaker_state()
        );
        assert_eq!(r.category, EngineCategory::Unknown);
        assert!(
            matches!(
                r.source,
                protocol_mysql::engine_metadata::ResolutionSource::Introspection
                    | protocol_mysql::engine_metadata::ResolutionSource::Cache
            ),
            "TableNotVisible must be Introspection/Cache, got {}",
            r.source.as_str()
        );
        assert_eq!(
            resolver.breaker_state().as_str(),
            "closed",
            "grant-missing must not trip breaker for {}",
            tbl
        );
    }
    assert!(
        resolver.introspection_health_events().is_empty(),
        "no breaker transition for grant-missing, health: {:?}",
        resolver.introspection_health_events()
    );

    // Visible table still works and is transactional
    let r_vis = resolver.resolve("testdb", "e3_a_visible").await;
    println!("E3A RAW visible: {:?}", r_vis);
    assert_eq!(r_vis.category, EngineCategory::Transactional);
    assert_eq!(r_vis.source.as_str(), "introspection");

    // Via tap: the minimal-grant account (table-level SELECT only) can read the
    // engine, but it can prove neither trigger visibility (needs a matching
    // TRIGGER grant) nor referential completeness (needs a global SELECT with
    // partial_revokes = 0). The write is therefore held on the effect-set
    // invariant rather than flowing. That is the point of this test: an
    // unprovable dependency is a policy hold, NOT an introspection failure, so
    // the breaker must stay Closed and must not consume a pending slot.
    let tap_cfg_ = tap_cfg(cfg.clone(), &["e3_a_visible"], &[], false);
    let tap = start_tap_with_resolver(
        tap_cfg_,
        WorkerMode::RejectAfter(50),
        std::sync::Arc::clone(&resolver),
    )
    .await;
    let mut tap_conn = tap_conn(tap.addr).await;
    let c0 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    let err = tap_conn
        .query_drop("INSERT INTO e3_a_visible VALUES (1, 'a')")
        .await
        .unwrap_err();
    let (code, msg) = server_error(&err).expect("expected ERR");
    let c1 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    println!(
        "E3A RAW visible via tap held: ERR {} {} (bytes delta {})",
        code,
        msg,
        c1 - c0
    );
    assert_eq!(code, 1142);
    assert!(
        msg.contains("approval REJECTED"),
        "an unprovable dependency closure must hold the write, got: {}",
        msg
    );
    assert!(
        msg.contains("mysql_effects_unknown"),
        "the hold must be the effect-set invariant, got: {}",
        msg
    );
    assert_eq!(
        c1, c0,
        "0 bytes may reach upstream while the write is held for approval"
    );
    assert_eq!(
        tap.gate.pending_count(),
        0,
        "a resolved (rejected) hold must release its pending slot"
    );
    assert_eq!(
        resolver.breaker_state().as_str(),
        "closed",
        "an approval hold must not trip the introspection breaker"
    );
    let mut setup = direct_conn().await;
    let n: i32 = setup
        .query_first("SELECT COUNT(*) FROM e3_a_visible")
        .await
        .unwrap()
        .unwrap();
    println!(
        "E3A RAW visible via tap rows (held write must not land): {}",
        n
    );
    assert_eq!(n, 0);

    // Cleanup
    let pool2 = mysql_async::Pool::new(SETUP_URL);
    let mut conn2 = pool2.get_conn().await.unwrap();
    conn2
        .query_drop(format!("DROP USER IF EXISTS '{E3_A_USER}'@'%'"))
        .await
        .unwrap();
    for i in 1..=10 {
        let _ = conn2
            .query_drop(format!("DROP TABLE IF EXISTS e3_a_missing{i}"))
            .await;
    }
    let _ = conn2.query_drop("DROP TABLE IF EXISTS e3_a_visible").await;
    drop(conn2);
    pool2.disconnect().await.ok();
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e3_breaker_connection_failure_still_trips() {
    support::require_mysql(UPSTREAM).await;
    ensure_brk_user(E3_B_USER, E3_B_PASS).await;
    let mut setup = brk_setup_tables(&[
        ("e3_b_t1", "InnoDB"),
        ("e3_b_t2", "InnoDB"),
        ("e3_b_t3", "InnoDB"),
        ("e3_b_t4", "InnoDB"),
    ])
    .await;
    // Break connection
    drop_brk_user(E3_B_USER).await;
    kill_brk_connections(E3_B_USER).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let cfg = brk_engine_cfg(E3_B_USER, E3_B_PASS, 300, 30_000, 3, 30);
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 3307, &cfg);
    let r1 = resolver.resolve("testdb", "e3_b_t1").await;
    println!("E3B RAW connection failure r1: {:?}", r1);
    assert_eq!(r1.source.as_str(), "error");
    assert_eq!(resolver.breaker_state().as_str(), "closed");
    let r2 = resolver.resolve("testdb", "e3_b_t2").await;
    println!("E3B RAW r2: {:?}", r2);
    assert_eq!(r2.source.as_str(), "error");
    let r3 = resolver.resolve("testdb", "e3_b_t3").await;
    println!("E3B RAW r3 (should trip): {:?}", r3);
    assert_eq!(r3.source.as_str(), "error");
    assert_eq!(resolver.breaker_state().as_str(), "open");
    let health = resolver.introspection_health_events();
    println!("E3B RAW health after trip: {:?}", health);
    assert_eq!(health.len(), 1);
    assert_eq!(
        health[0].to_json().contains("failure_threshold_reached"),
        true
    );

    // While Open, next fresh table must be BreakerOpen
    let r4 = resolver.resolve("testdb", "e3_b_t4").await;
    println!("E3B RAW r4 BreakerOpen: {:?}", r4);
    assert_eq!(r4.source.as_str(), "error(breaker_open)");

    ensure_brk_user(E3_B_USER, E3_B_PASS).await;
    let _ = setup.query_first::<i32, _>("SELECT 1").await;
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e3_breaker_recovery_with_grant_missing_first_request() {
    support::require_mysql(UPSTREAM).await;
    // Setup: one visible, one grant-missing for the same user
    let pool = mysql_async::Pool::new(SETUP_URL);
    let mut conn = pool.get_conn().await.unwrap();
    conn.query_drop("DROP TABLE IF EXISTS e3_c_visible")
        .await
        .unwrap();
    conn.query_drop("DROP TABLE IF EXISTS e3_c_missing")
        .await
        .unwrap();
    conn.query_drop(
        "CREATE TABLE e3_c_visible (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB",
    )
    .await
    .unwrap();
    conn.query_drop(
        "CREATE TABLE e3_c_missing (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB",
    )
    .await
    .unwrap();
    drop(conn);
    pool.disconnect().await.ok();
    ensure_e3_restricted_user(E3_C_USER, E3_C_PASS, "e3_c_visible").await;
    // Need to also grant *.* for the connection-failure trip phase, then later restrict again.
    // For trip, we need the user to exist with full *.* so that dropping it causes ConnectionFailure.
    // So first ensure full grant for trip
    {
        let p = mysql_async::Pool::new(SETUP_URL);
        let mut c = p.get_conn().await.unwrap();
        c.query_drop(format!("DROP USER IF EXISTS '{E3_C_USER}'@'%'"))
            .await
            .unwrap();
        c.query_drop(format!(
            "CREATE USER '{E3_C_USER}'@'%' IDENTIFIED BY '{E3_C_PASS}'"
        ))
        .await
        .unwrap();
        c.query_drop(format!("GRANT SELECT ON *.* TO '{E3_C_USER}'@'%'"))
            .await
            .unwrap();
        drop(c);
        p.disconnect().await.ok();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    let cfg = brk_engine_cfg(E3_C_USER, E3_C_PASS, 300, 30_000, 3, 2);
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 3307, &cfg);

    // Trip via real ConnectionFailure (DROP USER)
    drop_brk_user(E3_C_USER).await;
    kill_brk_connections(E3_C_USER).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    for tbl in ["e3_c_visible", "e3_c_missing", "e3_c_trip3"] {
        {
            let p = mysql_async::Pool::new(SETUP_URL);
            let mut c = p.get_conn().await.unwrap();
            let _ = c
                .query_drop(format!(
                    "CREATE TABLE IF NOT EXISTS {tbl} (id INT PRIMARY KEY) ENGINE=InnoDB"
                ))
                .await;
            drop(c);
            p.disconnect().await.ok();
        }
        let _ = resolver.resolve("testdb", tbl).await;
    }
    assert_eq!(resolver.breaker_state().as_str(), "open");
    println!(
        "E3C RAW tripped to Open, health: {:?}",
        resolver.introspection_health_events()
    );

    // Restore with restricted grant (visible only, missing is still grant-missing) — connection becomes healthy again
    ensure_e3_restricted_user(E3_C_USER, E3_C_PASS, "e3_c_visible").await;
    // Also need to ensure the user can still do SELECT 1 (requires no table grant, just connection)
    tokio::time::sleep(Duration::from_millis(2200)).await;

    // First business request after cooldown is to grant-missing table, but dedicated health_probe (SELECT 1) should succeed and close breaker
    let first = resolver.resolve("testdb", "e3_c_missing").await;
    println!("E3C RAW first after cooldown (grant-missing, should be BreakerOpen but breaker closes): {:?}", first);
    assert_eq!(first.source.as_str(), "error(breaker_open)");
    assert_eq!(resolver.breaker_state().as_str(), "closed", "dedicated SELECT 1 probe must have closed breaker even though first business table was grant-missing");

    // Next request to visible table should succeed with real introspection (not breaker)
    let second = resolver.resolve("testdb", "e3_c_visible").await;
    println!(
        "E3C RAW second after cooldown (visible, should be introspection): {:?}",
        second
    );
    assert_ne!(second.source.as_str(), "error(breaker_open)");
    assert_eq!(second.category, EngineCategory::Transactional);

    // Via tap after recovery: the restricted account (table-level SELECT only)
    // still cannot prove trigger/FK visibility, so the write is held on the
    // effect-set invariant. Distinguishing the reason code IS the recovery
    // evidence: a still-open breaker would answer
    // engine.introspection_unavailable_fail_closed immediately and without any
    // approval hold, whereas a recovered breaker reaches the policy hold.
    let tap_cfg_ = tap_cfg(cfg.clone(), &["e3_c_visible"], &[], false);
    let tap = start_tap_with_resolver(
        tap_cfg_,
        WorkerMode::RejectAfter(50),
        std::sync::Arc::clone(&resolver),
    )
    .await;
    let mut tap_conn = tap_conn(tap.addr).await;
    let c0 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    let err = tap_conn
        .query_drop("INSERT INTO e3_c_visible VALUES (1, 'after-recovery')")
        .await
        .unwrap_err();
    let (code, msg) = server_error(&err).expect("expected ERR");
    let c1 = tap.counter.load(std::sync::atomic::Ordering::Relaxed);
    println!(
        "E3C RAW visible via tap after recovery held: ERR {} {} (bytes delta {})",
        code,
        msg,
        c1 - c0
    );
    assert_eq!(code, 1142);
    assert!(
        !msg.contains("engine.introspection_unavailable_fail_closed"),
        "a recovered breaker must not fail closed, got: {}",
        msg
    );
    assert!(
        msg.contains("approval REJECTED"),
        "the write must be held for approval, got: {}",
        msg
    );
    assert!(
        msg.contains("mysql_effects_unknown"),
        "the hold must be the effect-set invariant, got: {}",
        msg
    );
    assert_eq!(
        c1, c0,
        "0 bytes may reach upstream while the write is held for approval"
    );
    assert_eq!(
        resolver.breaker_state().as_str(),
        "closed",
        "the recovered breaker must stay closed through the hold"
    );
    let mut setup = direct_conn().await;
    let n: i32 = setup
        .query_first("SELECT COUNT(*) FROM e3_c_visible")
        .await
        .unwrap()
        .unwrap();
    println!(
        "E3C RAW visible via tap after recovery rows (held write must not land): {}",
        n
    );
    assert_eq!(n, 0);

    // Cleanup
    let pool2 = mysql_async::Pool::new(SETUP_URL);
    let mut conn2 = pool2.get_conn().await.unwrap();
    conn2
        .query_drop(format!("DROP USER IF EXISTS '{E3_C_USER}'@'%'"))
        .await
        .unwrap();
    let _ = conn2.query_drop("DROP TABLE IF EXISTS e3_c_visible").await;
    let _ = conn2.query_drop("DROP TABLE IF EXISTS e3_c_missing").await;
    let _ = conn2.query_drop("DROP TABLE IF EXISTS e3_c_trip3").await;
    drop(conn2);
    pool2.disconnect().await.ok();
}

// ----------------- Faz E.3 (O8-FRESH): out-of-band DDL write-freshness -----------------

/// (a) tap üzerinden seed write (cache'e InnoDB düşer) → (b) tap DIŞINDAN root
/// bağlantısıyla ALTER TABLE ... ENGINE=MyISAM (AXIS bu trafiği görmez) →
/// (c) TTL dolmadan risky write: O8-FRESH gereği karar TAZE metadata ile
/// verilir — MyISAM escalation (approval-önce-execute) tetiklenir. Staleness
/// kontrastı: aynı anda plain resolve() hâlâ stale Cache/InnoDB döndürür
/// (pencerenin varlığının ve yalnız write-path'te kapatıldığının kanıtı).
#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e8_oof_alter_visible_to_write_path() {
    support::require_mysql(UPSTREAM).await;
    let mut setup = setup_tables(&[("e8_inno", "InnoDB")]).await;

    // (a) tap üzerinden seed write: write-path fresh resolve -> I_S -> cache'e InnoDB
    let (host, port) = split_upstream();
    let resolver = EngineMetadataResolver::new(host, port, &engine_cfg(300, 30_000));
    let cfg = tap_cfg(engine_cfg(300, 30_000), &["e8_inno"], &[], false);
    let tap =
        start_tap_with_resolver(cfg, WorkerMode::ApproveAfter(250), Arc::clone(&resolver)).await;
    let mut conn = tap_conn(tap.addr).await;
    conn.query_first::<i32, _>("SELECT 1")
        .await
        .unwrap()
        .unwrap();
    conn.query_drop("INSERT INTO e8_inno VALUES (1, 'seed-via-tap')")
        .await
        .unwrap();
    let st_a = resolver.stats();
    println!(
        "E8 RAW (a) after tap seed write: introspection_queries={} (write-path fresh resolve)",
        st_a.introspection_queries
    );
    assert!(st_a.introspection_queries >= 1);

    // (b) tap DIŞI ALTER — AXIS bu trafiği hiç görmez
    {
        let pool = mysql_async::Pool::new(SETUP_URL);
        let mut root = pool.get_conn().await.unwrap();
        root.query_drop("ALTER TABLE e8_inno ENGINE=MyISAM")
            .await
            .unwrap();
        drop(root);
        pool.disconnect().await.ok();
    }
    println!("E8 RAW (b) out-of-band ALTER applied via root (invisible to tap)");

    // (c1) staleness kontrastı: plain resolve() hâlâ stale Cache/InnoDB
    let stale = resolver.resolve("testdb", "e8_inno").await;
    println!(
        "E8 RAW (c1) plain resolve (stale window): source={} category={:?}",
        stale.source.as_str(),
        stale.category
    );
    assert_eq!(stale.source.as_str(), "cache");
    assert_eq!(
        stale.category,
        EngineCategory::Transactional,
        "stale window: cache still says InnoDB after the OOF MyISAM conversion"
    );

    // (c2) TTL dolmadan risky write: O8-FRESH -> taze MyISAM -> escalation
    let started = std::time::Instant::now();
    conn.query_drop("INSERT INTO e8_inno VALUES (2, 'post-oof-alter')")
        .await
        .unwrap();
    println!(
        "E8 RAW (c2) risky write after OOF ALTER completed after {:?} (held for approval)",
        started.elapsed()
    );
    assert!(started.elapsed() >= Duration::from_millis(200));

    let events = drain_events(&tap.store).await;
    let reqs: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ApprovalRequested { .. }))
        .collect();
    println!("E8 RAW (c2) approval events: {:?}", reqs);
    assert_eq!(
        reqs.len(),
        1,
        "fresh MyISAM must escalate (a stale InnoDB decision would have flowed silently)"
    );
    if let AuditEvent::ApprovalRequested { reason_code, .. } = reqs[0] {
        assert!(
            reason_code.contains("engine.nontransactional_write"),
            "{}",
            reason_code
        );
    }

    // Fresh resolve cache'i güncelledi: artık MyISAM görünüyor.
    let post = resolver.resolve("testdb", "e8_inno").await;
    println!(
        "E8 RAW post-write plain resolve: source={} engine={:?}",
        post.source.as_str(),
        post.engine
    );
    assert_eq!(post.source.as_str(), "cache");
    assert_eq!(post.engine.as_deref(), Some("MyISAM"));

    // Gerçek DB: her iki write da execute edildi (ikincisi approval sonrası).
    let n: i32 = setup
        .query_first("SELECT COUNT(*) FROM e8_inno")
        .await
        .unwrap()
        .unwrap();
    println!("E8 RAW e8_inno rows (both writes executed): {}", n);
    assert_eq!(n, 2);

    let eng: Option<String> = setup
        .query_first(
            "SELECT ENGINE FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA='testdb' AND TABLE_NAME='e8_inno'",
        )
        .await
        .unwrap()
        .unwrap();
    println!("E8 RAW server-side engine after OOF ALTER: {:?}", eng);
    assert_eq!(eng.as_deref(), Some("MyISAM"));
}

/// (d) authoritative per-statement resolution: every write re-queries
/// INFORMATION_SCHEMA, inside a transaction as well as in autocommit.
///
/// This used to assert the opposite — that a second write to the same table in
/// the same transaction is served from a per-tx memo without re-querying. The
/// phase5a effect-set work superseded that: `CatalogSnapshot::resolve` clears a
/// dependency unknown only from a response obtained for *this* statement, so a
/// write always resolves authoritatively and the tap's engine loop is then
/// served from that same snapshot (`decision.catalog.engine_resolution`) rather
/// than from `fresh_memo`. The memo is still cleared at every transaction
/// boundary; it just no longer reduces I_S traffic for writes. Trading one
/// extra introspection query per write for a provable effect set is the
/// intended fail-closed direction, so the assertion follows the behaviour.
///
/// What must NOT change: a single-engine transaction still escalates to no
/// approval at all.
#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e8_tx_write_resolution_is_authoritative_per_statement() {
    support::require_mysql(UPSTREAM).await;
    let mut setup = setup_tables(&[("e8_tx_inno", "InnoDB")]).await;
    let (host, port) = split_upstream();
    let resolver = EngineMetadataResolver::new(host, port, &engine_cfg(300, 30_000));
    let cfg = tap_cfg(engine_cfg(300, 30_000), &["e8_tx_inno"], &[], false);
    let tap = start_tap_with_resolver(cfg, WorkerMode::Never, Arc::clone(&resolver)).await;
    let mut conn = tap_conn(tap.addr).await;

    conn.query_first::<i32, _>("SELECT 1")
        .await
        .unwrap()
        .unwrap();
    let q0 = resolver.stats().introspection_queries;

    conn.query_drop("BEGIN").await.unwrap();
    conn.query_drop("INSERT INTO e8_tx_inno VALUES (1, 'tx-w1')")
        .await
        .unwrap();
    let q1 = resolver.stats().introspection_queries;
    println!(
        "E8 RAW (d) tx write1: introspection_queries {} -> {} (authoritative resolve: +1)",
        q0, q1
    );
    assert_eq!(
        q1,
        q0 + 1,
        "first tx write must authoritatively resolve (exactly one I_S query)"
    );

    conn.query_drop("INSERT INTO e8_tx_inno VALUES (2, 'tx-w2')")
        .await
        .unwrap();
    let q2 = resolver.stats().introspection_queries;
    println!(
        "E8 RAW (d) tx write2: introspection_queries {} -> {} (authoritative again: +1)",
        q1, q2
    );
    assert_eq!(
        q2,
        q1 + 1,
        "a second write in the same tx must re-resolve authoritatively: only this statement's response may clear its dependency unknowns"
    );

    conn.query_drop("COMMIT").await.unwrap();

    // Kontrast: tx bitti — autocommit write da aynı şekilde authoritative çözülür.
    conn.query_drop("INSERT INTO e8_tx_inno VALUES (3, 'auto-after-commit')")
        .await
        .unwrap();
    let q3 = resolver.stats().introspection_queries;
    println!(
        "E8 RAW (d) autocommit write after COMMIT: introspection_queries {} -> {} (authoritative: +1)",
        q2, q3
    );
    assert_eq!(
        q3,
        q2 + 1,
        "after the tx ends the autocommit write re-resolves as well"
    );

    let n: i32 = setup
        .query_first("SELECT COUNT(*) FROM e8_tx_inno")
        .await
        .unwrap()
        .unwrap();
    println!("E8 RAW e8_tx_inno rows: {}", n);
    assert_eq!(n, 3);

    let events = drain_events(&tap.store).await;
    let reqs = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ApprovalRequested { .. }))
        .count();
    println!("E8 RAW (d) approval events (must be 0): {}", reqs);
    assert_eq!(reqs, 0, "single-engine transaction must not escalate");
}

/// Faz E.4 (O11): implicit-commit belirsizlik marker'ı. Implicit-commit sınıfı
/// bir statement (CREATE TABLE) aktif transaction içinde upstream ERR alırsa:
/// (pozitif) ImplicitCommitAmbiguous { assumed_transaction_active: true }emit
/// edilir, state DEĞİŞMEZ (O11-AMBIG); (negatif-A) sıradan bir failing INSERT
/// marker üretmez; (negatif-B) tx aktif DEĞİLKEN başarısız implicit-commit DDL
/// marker üretmez (belirsizlik yok). Empirik refakatçi: failed DDL sonrası
/// ROLLBACK etkisizdir (MySQL commit'i statement'tan ÖNCE yapar) — marker
/// tam olarak bu yanılgıyı forensik log'a işler.
#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn e11_ambiguous_marker_on_failed_implicit_commit() {
    support::require_mysql(UPSTREAM).await;
    let mut setup = setup_tables(&[
        ("e11_inno", "InnoDB"),
        ("e11_marker", "InnoDB"),
        ("e11_marker2", "InnoDB"),
    ])
    .await;
    // DDL upstream'e ulaşsın ve ORADA deterministik olarak reddedilsin
    // (duplicate table): test_allow_ddl=true. DDL aktif tx içinde E4 ile
    // hold edilir (engine.implicit_commit_in_tx) - worker ONAYLAR, statement
    // upstream'e gider ve ORADAKI ERR marker'ın tetiklediği yerdir.
    let cfg = tap_cfg(engine_cfg(300, 30_000), &["e11_inno"], &[], true);
    let tap = start_tap(cfg, WorkerMode::ApproveAfter(250)).await;
    let mut conn = tap_conn(tap.addr).await;

    // POZİTİF: aktif tx içinde başarısız implicit-commit DDL
    conn.query_drop("BEGIN").await.unwrap();
    conn.query_drop("INSERT INTO e11_inno VALUES (1, 'before-failed-ddl')")
        .await
        .unwrap();
    let ddl_res = conn.query_drop("CREATE TABLE e11_marker (id INT)").await; // exists -> ERR
    println!(
        "E11 RAW: failed CREATE TABLE inside active tx: err={:?}",
        ddl_res.is_err()
    );
    assert!(ddl_res.is_err());

    let events = drain_events(&tap.store).await;
    println!("E11 RAW ALL events so far: {:?}", events);
    let amb: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ImplicitCommitAmbiguous { .. }))
        .collect();
    println!("E11 RAW ambiguous events: {:?}", amb);
    assert_eq!(
        amb.len(),
        1,
        "exactly one ambiguity marker for the failed implicit-commit DDL"
    );
    if let AuditEvent::ImplicitCommitAmbiguous {
        assumed_transaction_active,
        reason,
        ..
    } = amb[0]
    {
        assert!(
            *assumed_transaction_active,
            "O11-AMBIG: state kept as active"
        );
        assert_eq!(reason, "commit_pre_statement_uncertain");
    }
    let bounds = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ImplicitCommitBoundary { .. }))
        .count();
    println!(
        "E11 RAW boundary events after failed DDL (crate invariant: 0): {}",
        bounds
    );
    assert_eq!(bounds, 0, "no state advance on upstream ERR");

    // NEGATİF A: sıradan failing INSERT marker ÜRETMEZ
    let ins_err = conn
        .query_drop("INSERT INTO e11_inno VALUES (1, 'dup')")
        .await;
    println!(
        "E11 RAW negative-A: failing INSERT err={:?}",
        ins_err.is_err()
    );
    assert!(ins_err.is_err());
    let events2 = drain_events(&tap.store).await;
    let amb2 = events2
        .iter()
        .filter(|e| matches!(e, AuditEvent::ImplicitCommitAmbiguous { .. }))
        .count();
    println!(
        "E11 RAW negative-A ambiguous events (must stay 1): {}",
        amb2
    );
    assert_eq!(amb2, 1, "ordinary failing INSERT must not emit the marker");

    // Empirik refakatçi (e3b deseni): failed DDL'in implicit commit'i
    // statement'tan ÖNCE gerçekleşti -> ROLLBACK etkisiz. Marker bu yanılgıyı
    // ("log rollback diyor, veri duruyor") forensiğe bildiren kayıttır.
    conn.query_drop("ROLLBACK").await.unwrap();
    let present: i32 = setup
        .query_first("SELECT COUNT(*) FROM e11_inno WHERE id = 1")
        .await
        .unwrap()
        .unwrap();
    println!(
        "E11 RAW EMPIRICAL: row id=1 present after ROLLBACK following failed DDL: {} (commit pre-statement; the marker discloses exactly this)",
        present
    );
    assert_eq!(present, 1);

    // NEGATİF B: tx AKTİF DEĞİLKEN başarısız implicit-commit DDL -> marker yok
    let ddl2 = conn.query_drop("CREATE TABLE e11_marker2 (id INT)").await; // exists -> ERR
    println!(
        "E11 RAW negative-B: failed CREATE TABLE with no active tx: err={:?}",
        ddl2.is_err()
    );
    assert!(ddl2.is_err());
    let events3 = drain_events(&tap.store).await;
    let amb3 = events3
        .iter()
        .filter(|e| matches!(e, AuditEvent::ImplicitCommitAmbiguous { .. }))
        .count();
    println!(
        "E11 RAW negative-B ambiguous events (must stay 1): {}",
        amb3
    );
    assert_eq!(
        amb3, 1,
        "failed implicit-commit DDL with NO active tx must not emit the marker"
    );
}
