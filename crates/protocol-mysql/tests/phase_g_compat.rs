//! FAZ G — Driver/ORM Compatibility (protocol-mysql)
//!
//! Kapsam disiplini: `axis-core` / `protocol-pg` / Faz A-F davranışına
//! DOKUNULMAZ. Bu dosya YALNIZCA kanıt testleri içerir: mevcut policy
//! kararlarını (LOAD DATA LOCAL block, INTO OUTFILE/DUMPFILE detection,
//! replikasyon reddi, COM_CHANGE_USER deny, pre-execution approval,
//! engine_safety_hard_deny) gevşetmez, gerçek client/ORM desenlerinin bu
//! kararlarla nasıl etkileştiğini KANITLAR.
//!
//! Dürüstlük kuralı: bu ortamda JVM/Go/.NET toolchain YOKTUR (Windows,
//! yalnızca Python + Node + Docker mevcut). Bu yüzden:
//!   - G3-Python (PyMySQL) GERÇEK driver ile uçtan uca kanıtlanır
//!     (`g3_pymysql_real_e2e` — python subprocess + tap + gerçek MySQL).
//!   - JDBC / Prisma / Go / .NET için GERÇEK driver koşturulmaz; bunun
//!     yerine driver'ların DOKÜMANTE startup/SQL desenleri birebir
//!     replay edilir (aynı SQL metni, aynı COM_QUERY/COM_STMT_PREPARE
//!     yolu, gerçek MySQL 8.4 + gerçek AXIS tap üzerinden). Her replay
//!     testi adında `replay` taşır ve raporda SYNTHETIC-REPLAY olarak
//!     işaretlenir — gerçek driver PASS'ı diye yutturulmaz.
//!   - `rewriteBatchedStatements` vs `allowMultiQueries` ayrımı açıkça
//!     pinlenir: rewrite tek-statement multi-value INSERT üretir (hard-deny
//!     YOK), allowMultiQueries `;` paket üretir (engine_safety açıkken
//!     hard-deny — bilinçli kısıt, bug değil).

mod support;

#[path = "support/audit.rs"]
mod audit_fixture;
#[path = "support/identity.rs"]
mod identity_fixture;

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mysql_async::prelude::*;
use mysql_async::Error as MyErr;
use protocol_mysql::approval::{ApprovalGate, ApprovalOutcome};
use protocol_mysql::audit::AuditEvent;
use protocol_mysql::classifier::{classify_mysql_sql, MysqlCategory};
use protocol_mysql::com_query::Decision;
use protocol_mysql::engine_metadata::{EngineCategory, EngineMetadataResolver, EngineSafetyConfig};
use protocol_mysql::engine_safety::engine_safety_hard_deny;
use protocol_mysql::implicit_commit::is_implicit_commit_statement;
use protocol_mysql::observed_event::ObservedEvent;
use protocol_mysql::prepared_enforce::{
    create_entry_from_prepare, decide_execute, decide_prepare_v2, ExecuteDecision,
    PREPARE_ONLY_ADMITTED,
};
use protocol_mysql::prepared_registry::PreparedRegistry;
use protocol_mysql::session::MySqlSessionState;
use protocol_mysql::tap::{relay_session_linked, TapConfig, TapSessionLinks};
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

fn engine_cfg_disabled() -> EngineSafetyConfig {
    EngineSafetyConfig {
        enabled: false,
        ..Default::default()
    }
}

fn engine_cfg_enabled(ttl_secs: u64, approval_timeout_ms: u64) -> EngineSafetyConfig {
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
    RejectAfter(u64),
    Never,
}

fn split_upstream() -> (String, u16) {
    match UPSTREAM.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().unwrap()),
        None => (UPSTREAM.to_string(), 3306),
    }
}

async fn start_tap(cfg: TapConfig, mode: WorkerMode) -> TapHandle {
    let (host, port) = split_upstream();
    let resolver = EngineMetadataResolver::new(host, port, &cfg.engine_safety);
    start_tap_with_resolver(cfg, mode, resolver).await
}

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
    // Üretim `relay_session` davranışı: engine_safety KAPALIYKEN links YOKTUR
    // (engine değerlendirmesi tamamen atlanır). Test harness da aynısını
    // yapar; aksi halde credential'sız resolver Unknown üretip yazmaları
    // hold'a sokar (30s timeout) — saf driver uyumu ölçülemez.
    // Audit gerektiren disabled-tap'ler için engine_safety AÇIK config
    // kullanılmalıdır (FileIo/CALL yolları engine'e girmez, audit korunur).
    let links_opt = if cfg.engine_safety.enabled {
        let signed_audit = audit_fixture::sink();
        Some(TapSessionLinks {
            resolver,
            gate: Arc::clone(&gate),
            upstream_forward_bytes: Arc::clone(&counter),
            audit_tx: Some(audit_tx),
            // A signed audit transport is mandatory for any tap that can hold
            // a statement for approval: without one `relay_session_linked`
            // warns "observations unsigned and approval resolution
            // fail-closed" and the hold can never be resolved, so an
            // ApproveAfter worker would just run out the approval timeout.
            audit_sink: Some(signed_audit.clone()),
            approval_writer: Some(signed_audit),
            config: cfg.engine_safety.clone(),
        })
    } else {
        None
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (client, peer) = listener.accept().await.unwrap();
        println!("[tap] client connected {peer}");
        let upstream = TcpStream::connect(UPSTREAM).await.unwrap();
        let (obs_tx, _obs_rx) = mpsc::channel::<ObservedEvent>(8192);
        let _ = relay_session_linked(client, upstream, cfg, obs_tx, links_opt).await;
        println!("[tap] relay session ended");
    });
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
                    // Approvals must be resolved *bound* to the held
                    // statement's token plus a verified operator identity —
                    // the same contract phase_e / phase_f / phase_g1 use. A
                    // bare `resolve()` is not attributable and the hold stays
                    // pending until it times out.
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
        gate,
        _worker: worker,
    }
}

/// HikariCP pool-init burst modeli: N paralel bağlantı aynı tap listener
/// üzerinden geçer (accept-loop). Tek-accept `start_tap` burada yetmez.
async fn start_tap_loop(
    cfg: TapConfig,
    max_conns: usize,
) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicU64>) {
    let counter = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counter_clone = Arc::clone(&counter);
    let cfg_clone = cfg.clone();
    tokio::spawn(async move {
        let mut served = 0usize;
        loop {
            if served >= max_conns {
                break;
            }
            let accept_res = listener.accept().await;
            let (client, _) = match accept_res {
                Ok(v) => v,
                Err(_) => break,
            };
            served += 1;
            let cfg_each = cfg_clone.clone();
            let counter_each = Arc::clone(&counter_clone);
            tokio::spawn(async move {
                let upstream = TcpStream::connect(UPSTREAM).await.unwrap();
                let (obs_tx, _obs_rx) = mpsc::channel::<ObservedEvent>(1024);
                let gate = Arc::new(ApprovalGate::new(
                    cfg_each.engine_safety.max_pending_approvals_per_connection,
                ));
                let (host, port) = split_upstream();
                let links = TapSessionLinks {
                    resolver: EngineMetadataResolver::new(host, port, &cfg_each.engine_safety),
                    gate,
                    upstream_forward_bytes: Arc::clone(&counter_each),
                    audit_tx: None,
                    audit_sink: None,
                    approval_writer: None,
                    config: cfg_each.engine_safety.clone(),
                };
                let use_links = if cfg_each.engine_safety.enabled {
                    Some(links)
                } else {
                    None
                };
                let _ = relay_session_linked(client, upstream, cfg_each, obs_tx, use_links).await;
            });
        }
    });
    (addr, counter)
}

fn tap_cfg_disabled() -> TapConfig {
    TapConfig {
        log_events: false,
        event_channel_capacity: 8192,
        engine_safety: engine_cfg_disabled(),
        ..Default::default()
    }
}

/// Like `tap_cfg_disabled`, but with the introspection service account
/// configured so a write's effect set can actually be *proven*.
///
/// Since the phase5a effect-set invariant a permissive-policy override is not
/// enough to let a write through: `decision_floor()` is monotonic, so an
/// unproven dependency closure floors the statement at REQUIRE_APPROVAL and the
/// `test_allow_write_tables` ALLOW can never win. The driver-compatibility
/// replays below model a permissive policy on top of real introspection, which
/// is what a deployed guard would have. Tests that deliberately exercise the
/// engine-safety-disabled profile keep using `tap_cfg_disabled`.
///
/// The approval timeout is 5s rather than the 30s production default so a
/// regression fails fast instead of stalling the serial live matrix.
fn tap_cfg_write_provable() -> TapConfig {
    TapConfig {
        log_events: false,
        event_channel_capacity: 8192,
        engine_safety: engine_cfg_enabled(300, 5_000),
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

fn uniq(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}_{}_{}", std::process::id(), nanos % 1_000_000_000)
}

// ---------------------------------------------------------------------------
// G0 unit: driver/ORM startup SQL matrisi — hiçbiri BLOCK/REQUIRE_APPROVAL'a
// takılmamalı (hepsi READ / SESSION_CONTROL / TRANSACTION_CONTROL => ALLOW).
// ---------------------------------------------------------------------------

/// Her driver/ORM'in bağlantı açılışında gönderdiği dokümante startup
/// sorguları. Kaynaklar: Connector/J `useConfigs`/handshake dokümantasyonu
/// (`SELECT @@session.*`, `SHOW VARIABLES/COLLATION`, `SET NAMES`),
/// HikariCP `connectionTestQuery` (`SELECT 1`), Prisma MySQL introspection
/// (`INFORMATION_SCHEMA`, `SHOW TABLES`, `DESCRIBE`, `SHOW CREATE TABLE`),
/// go-sql-driver DSN davranışı (`SET NAMES utf8mb4` default), MySqlConnector
/// (.NET) handshake (`SELECT CONNECTION_ID()`, `SHOW VARIABLES`),
/// PyMySQL (`SET NAMES`, `SELECT @@version`, `SELECT DATABASE()`).
/// Bu testte EXACT SQL metinleri pinlenir; e2e replay testleri aynı
/// metinleri gerçek tap üzerinden koşturur.
#[test]
fn g_unit_driver_startup_matrix() {
    use protocol_mysql::com_query::decide_com_query;
    let sess = MySqlSessionState::default();
    // (etiket, sql)
    let matrix: &[(&str, &str)] = &[
        // --- JDBC / Connector-J handshake + metadata ---
        ("jdbc/sel-version", "SELECT @@version"),
        ("jdbc/sel-version-comment", "SELECT @@version_comment"),
        (
            "jdbc/sel-session-vars",
            "SELECT @@session.auto_increment_increment AS auto_increment_increment, @@character_set_client AS character_set_client, @@character_set_connection AS character_set_connection, @@character_set_results AS character_set_results, @@character_set_server AS character_set_server, @@collation_connection AS collation_connection, @@sql_mode AS sql_mode, @@system_time_zone AS system_time_zone, @@time_zone AS time_zone, @@wait_timeout AS wait_timeout",
        ),
        ("jdbc/show-variables", "SHOW VARIABLES"),
        ("jdbc/show-variables-like", "SHOW VARIABLES LIKE 'max_allowed_packet'"),
        ("jdbc/show-collation", "SHOW COLLATION"),
        ("jdbc/set-names", "SET NAMES utf8mb4"),
        ("jdbc/select-1", "SELECT 1"),
        ("jdbc/select-db", "SELECT DATABASE()"),
        (
            "jdbc/set-tx-isolation",
            "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED",
        ),
        // --- HikariCP pool init / health ---
        ("hikari/select-1", "SELECT 1"),
        ("hikari/sel-version", "SELECT @@version"),
        ("hikari/set-names", "SET NAMES utf8mb4"),
        // --- Prisma introspection (db pull / migrate dev) ---
        (
            "prisma/is-tables",
            "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = DATABASE()",
        ),
        (
            "prisma/is-columns",
            "SELECT COLUMN_NAME, DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE()",
        ),
        ("prisma/show-tables", "SHOW TABLES"),
        ("prisma/show-full-tables", "SHOW FULL TABLES"),
        ("prisma/show-create", "SHOW CREATE TABLE `g_prisma`"),
        ("prisma/show-index", "SHOW INDEX FROM `g_prisma`"),
        ("prisma/sel-version", "SELECT @@version"),
        ("prisma/sel-db", "SELECT DATABASE()"),
        ("prisma/sel-lower-case", "SELECT @@lower_case_table_names"),
        // --- Python PyMySQL / mysqlclient ---
        ("py/set-names", "SET NAMES utf8mb4"),
        ("py/show-variables-like", "SHOW VARIABLES LIKE 'character_set_connection'"),
        ("py/sel-version", "SELECT @@version"),
        ("py/sel-db", "SELECT DATABASE()"),
        ("py/select-1", "SELECT 1"),
        // --- Go go-sql-driver/mysql ---
        ("go/set-names-default", "SET NAMES utf8mb4"),
        ("go/set-names-collate", "SET NAMES utf8mb4 COLLATE utf8mb4_bin"),
        ("go/set-autocommit", "SET autocommit=1"),
        ("go/select-1", "SELECT 1"),
        // --- .NET MySqlConnector ---
        ("dotnet/sel-conn-id", "SELECT CONNECTION_ID()"),
        ("dotnet/show-variables", "SHOW VARIABLES"),
        ("dotnet/set-sql-mode", "SET SESSION sql_mode='STRICT_TRANS_TABLES'"),
        ("dotnet/select-1", "SELECT 1"),
        ("dotnet/sel-db", "SELECT DATABASE()"),
        // --- txn/session kontrol (tüm driver'lar) ---
        ("txn/begin", "BEGIN"),
        ("txn/start-tx", "START TRANSACTION"),
        ("txn/commit", "COMMIT"),
        ("txn/rollback", "ROLLBACK"),
        ("sess/use", "USE testdb"),
    ];
    for (label, sql) in matrix {
        let cls = classify_mysql_sql(sql, "testdb")
            .unwrap_or_else(|e| panic!("G RAW classify failed {label}: {sql} -> {e}"));
        assert!(
            matches!(
                cls.category,
                MysqlCategory::Read
                    | MysqlCategory::SessionControl
                    | MysqlCategory::TransactionControl
            ),
            "G RAW startup {label} must be READ/SESSION/TXN, got {:?} for {sql}",
            cls.category
        );
        let mut payload = vec![0x03u8];
        payload.extend_from_slice(sql.as_bytes());
        let dec = decide_com_query(&payload, &sess, "testdb").unwrap();
        // Phase 5a.3 classifies the two system-catalog reads as metadata.
        // Keep the pinned startup SQL and its provenance line numbers intact.
        // The baseline policy allows every entry in this startup matrix.
        let expected = Decision::Allow;
        assert_eq!(
            dec.decision, expected,
            "G RAW startup {label} expected {expected:?}, got {:?} ({}) for {sql}",
            dec.decision, dec.reason_code
        );
        println!("G RAW startup {expected:?}: {label} => {sql}");
    }
    println!(
        "G RAW startup matrix: {} queries, decisions verified (0 BLOCK, 0 REQUIRE_APPROVAL)",
        matrix.len()
    );
}

// ---------------------------------------------------------------------------
// G0 unit: batch tek-statement vs multi-statement ayrımı (Faz F hard-deny).
// ---------------------------------------------------------------------------

#[test]
fn g_unit_batch_single_vs_multi_statement() {
    // rewriteBatchedStatements=true: tek statement, çoklu VALUES tuple.
    // `;` YOKTUR (string-dışı) => statement_count=1 => hard-deny YOK.
    let rewrite = "INSERT INTO g_batch VALUES (1, 'a'), (2, 'b'), (3, 'c')";
    let split_single = protocol_mysql::tokenizer::split_mysql_statements(rewrite, true);
    assert_eq!(split_single.len(), 1, "rewrite batch must be 1 statement");
    assert!(
        engine_safety_hard_deny(true, split_single.len(), MysqlCategory::Write).is_none(),
        "G RAW rewrite-batch single statement must NOT hard-deny"
    );
    println!("G RAW rewrite-batch: 1 statement, no hard-deny (correct: not accidentally blocked)");

    // allowMultiQueries=true: tek pakette `;` ile iki statement.
    // engine_safety AÇIKKEN crate hard-deny (policy-bağımsız, O4 kapanışı).
    let multi = "INSERT INTO g_batch VALUES (1, 'a'); INSERT INTO g_batch VALUES (2, 'b')";
    let split_multi = protocol_mysql::tokenizer::split_mysql_statements(multi, true);
    assert_eq!(split_multi.len(), 2, "multi-statement must split into 2");
    let deny = engine_safety_hard_deny(true, split_multi.len(), MysqlCategory::Write);
    assert_eq!(
        deny,
        Some("engine.multi_statement_hard_deny"),
        "G RAW multi-statement must hard-deny when engine_safety enabled"
    );
    // engine_safety KAPALIYKEN hard-deny YOKTUR (policy yolu karar verir).
    assert!(
        engine_safety_hard_deny(false, split_multi.len(), MysqlCategory::Write).is_none(),
        "G RAW multi-statement must NOT hard-deny when engine_safety disabled"
    );
    println!(
        "G RAW multi-statement: count=2, hard-deny iff engine_safety enabled (explicit friction)"
    );
}

// ---------------------------------------------------------------------------
// G0 unit: Prisma DDL migration'ları — REQUIRE_APPROVAL + implicit-commit.
// ---------------------------------------------------------------------------

#[test]
fn g_unit_prisma_ddl_implicit_commit_and_category() {
    use protocol_mysql::com_query::decide_com_query;
    let sess = MySqlSessionState::default();
    // Prisma `migrate dev` ürettiği tipik DDL'ler.
    let ddls = [
        "CREATE TABLE `Post` (`id` INT NOT NULL PRIMARY KEY, `title` VARCHAR(191) NOT NULL)",
        "ALTER TABLE `Post` ADD COLUMN `views` INT NOT NULL DEFAULT 0",
        "CREATE INDEX `Post_title_idx` ON `Post` (`title`)",
        "DROP TABLE IF EXISTS `_prisma_migrations`",
    ];
    for sql in ddls {
        let cls = classify_mysql_sql(sql, "testdb").unwrap();
        assert_eq!(
            cls.category,
            MysqlCategory::Ddl,
            "G RAW prisma DDL must be DDL: {sql}"
        );
        let mut payload = vec![0x03u8];
        payload.extend_from_slice(sql.as_bytes());
        let dec = decide_com_query(&payload, &sess, "testdb").unwrap();
        assert_eq!(
            dec.decision,
            Decision::RequireApproval,
            "G RAW prisma DDL must be REQUIRE_APPROVAL (default policy): {sql}"
        );
        // Faz E3: aktif tx içinde implicit-commit sınıfı.
        assert!(
            is_implicit_commit_statement(sql).is_some(),
            "G RAW prisma DDL must be implicit-commit class (E3): {sql}"
        );
        println!("G RAW prisma DDL REQUIRE_APPROVAL + implicit-commit ok: {sql}");
    }
    // Prepared DDL yolu (Faz 6.3B): PREPARE yalnızca PrepareOnly kabulü alır;
    // DDL policy'si EXECUTE'ta uygulanır ve baseline altında BLOCK verir.
    let mut prep = vec![0x16u8];
    prep.extend_from_slice("CREATE TABLE `Post` (`id` INT NOT NULL PRIMARY KEY)".as_bytes());
    let dec = decide_prepare_v2(&prep, &sess, "testdb").unwrap();
    assert_eq!(dec.decision, Decision::Allow);
    assert_eq!(dec.reason_code, PREPARE_ONLY_ADMITTED);
    let exec = execute_prepared(&dec.sql, 0, &sess);
    assert_eq!(exec.decision, Decision::Block);
    assert_eq!(exec.reason_code, "ddl_blocked_at_execute");
    println!("G RAW prepared DDL PREPARE PrepareOnly => EXECUTE BLOCK (Faz 6.3B)");
}

// ---------------------------------------------------------------------------
// G0 unit: Go interpolateParams açık/kapalı — farklı tespit yolları, aynı
// politika sonucu (default BLOCK). Faz C/F yollarını tetikler.
// ---------------------------------------------------------------------------

#[test]
fn g_unit_go_interpolate_vs_prepare_policy_paths() {
    use protocol_mysql::com_query::decide_com_query;
    let sess = MySqlSessionState::default();
    // interpolateParams=true: client-side interpolation => COM_QUERY text.
    let interpolated = "INSERT INTO g_go VALUES (1, 'alice')";
    let mut payload = vec![0x03u8];
    payload.extend_from_slice(interpolated.as_bytes());
    let dec = decide_com_query(&payload, &sess, "testdb").unwrap();
    assert_eq!(dec.category, MysqlCategory::Write);
    assert_eq!(
        dec.decision,
        Decision::Block,
        "G RAW go-interpolated COM_QUERY write must be BLOCK (default policy)"
    );
    println!("G RAW go interpolate=ON (COM_QUERY text) => WRITE/BLOCK (Faz C/F COM_QUERY path)");

    // interpolateParams=false: binary protocol => COM_STMT_PREPARE.
    let mut prep = vec![0x16u8];
    prep.extend_from_slice("INSERT INTO g_go VALUES (?, ?)".as_bytes());
    let pdec = decide_prepare_v2(&prep, &sess, "testdb").unwrap();
    assert_eq!(pdec.category, MysqlCategory::Write);
    assert_eq!(
        pdec.decision,
        Decision::Allow,
        "G RAW go-interpolated=OFF (PREPARE) write is PrepareOnly at PREPARE (Faz 6.3B)"
    );
    assert_eq!(pdec.reason_code, PREPARE_ONLY_ADMITTED);
    let edec = execute_prepared(&pdec.sql, 2, &sess);
    assert_eq!(
        edec.decision,
        Decision::Block,
        "G RAW go-interpolated=OFF write must be BLOCK at EXECUTE (default policy)"
    );
    assert_eq!(edec.reason_code, "write_blocked_at_execute");
    println!(
        "G RAW go interpolate=OFF (PREPARE binary) => PREPARE PrepareOnly, EXECUTE WRITE/BLOCK (Faz 6.3B)"
    );

    // Katalog bağımlılığı olan hazırlanan SELECT, EXECUTE'ta onay gerektirir.
    let mut prep_sel = vec![0x16u8];
    prep_sel.extend_from_slice("SELECT * FROM g_go WHERE id = ?".as_bytes());
    let sdec = decide_prepare_v2(&prep_sel, &sess, "testdb").unwrap();
    assert_eq!(sdec.decision, Decision::Allow);
    let sexec = execute_prepared(&sdec.sql, 1, &sess);
    assert_eq!(sexec.decision, Decision::RequireApproval);
    assert!(sexec
        .effects
        .unknown()
        .iter()
        .any(|effect| effect.reason == axis_contract::UnknownReason::ViewResolutionRequired));
    println!("G RAW prepared SELECT => PREPARE PrepareOnly, EXECUTE REQUIRE_APPROVAL");
}

// ---------------------------------------------------------------------------
// G0 unit: sürtünme matrisi policy pinleri (bug diye fixlenmez — raporlanır).
// ---------------------------------------------------------------------------

#[test]
fn g_unit_friction_matrix_policy_pins() {
    use protocol_mysql::com_query::decide_com_query;
    let sess = MySqlSessionState::default();
    let cases: &[(&str, &str, Decision, MysqlCategory)] = &[
        (
            "orm-stored-proc CALL",
            "CALL my_proc(1, 2)",
            Decision::RequireApproval,
            MysqlCategory::RoutineCall,
        ),
        (
            "bulk-loader LOAD DATA LOCAL",
            "LOAD DATA LOCAL INFILE '/tmp/bulk.csv' INTO TABLE g_bulk",
            Decision::Block,
            MysqlCategory::FileIo,
        ),
        (
            "export INTO OUTFILE",
            "SELECT * FROM g_bulk INTO OUTFILE '/tmp/out.txt'",
            Decision::Block,
            MysqlCategory::FileIo,
        ),
        (
            "export INTO DUMPFILE",
            "SELECT * FROM g_bulk INTO DUMPFILE '/tmp/out.bin'",
            Decision::Block,
            MysqlCategory::FileIo,
        ),
        (
            "cdc CHANGE REPLICATION SOURCE",
            "CHANGE REPLICATION SOURCE TO SOURCE_HOST='127.0.0.1'",
            Decision::Block,
            MysqlCategory::Replication,
        ),
        (
            "cdc START REPLICA",
            "START REPLICA",
            Decision::Block,
            MysqlCategory::Replication,
        ),
    ];
    for (label, sql, want_dec, want_cat) in cases {
        let cls = classify_mysql_sql(sql, "testdb").unwrap();
        assert_eq!(cls.category, *want_cat, "G RAW friction {label}");
        let mut payload = vec![0x03u8];
        payload.extend_from_slice(sql.as_bytes());
        let dec = decide_com_query(&payload, &sess, "testdb").unwrap();
        assert_eq!(dec.decision, *want_dec, "G RAW friction {label}: {sql}");
        println!(
            "G RAW friction pin ok: {label} => {:?}/{:?}",
            dec.decision, dec.category
        );
    }
    // COM_CHANGE_USER / COM_BINLOG_DUMP* komut seviyesi: is_replication_command.
    assert!(protocol_mysql::security::is_replication_command(
        protocol_mysql::command::CommandCode::BinlogDump
    ));
    assert!(protocol_mysql::security::is_replication_command(
        protocol_mysql::command::CommandCode::BinlogDumpGtid
    ));
    // Service-account ayrımı: introspection yokluğu Unknown (fail-closed),
    // client introspection SELECT'i ise READ/ALLOW — ayrı yollar, çakışma yok.
    assert_eq!(
        protocol_mysql::engine_metadata::engine_category("mystery-engine-xyz"),
        EngineCategory::Unknown
    );
    assert!(!EngineCategory::Unknown.is_rollback_safe());
    assert!(EngineCategory::Transactional.is_rollback_safe());
    println!("G RAW friction matrix pinned (6 SQL + command + engine-category)");
}

// ---------------------------------------------------------------------------
// G1 e2e replay: JDBC lifecycle (connect→auth→CRUD→Prepared→txn→close).
// mysql_async transport ile birebir SQL replay (SYNTHETIC-REPLAY, gerçek
// Connector/J değil — raporda açık beyan). engine_safety KAPALI: saf driver
// uyumu ölçülür (safety sürtünmesi G1-batch testinde izole).
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g1_jdbc_lifecycle_replay_e2e() {
    support::require_mysql(UPSTREAM).await;
    let table = uniq("g1_jdbc");
    let mut setup = setup_tables(&[(table.as_str(), "InnoDB")]).await;
    let mut cfg = tap_cfg_write_provable();
    cfg.test_allow_write_tables = vec![table.clone()];
    let tap = start_tap(cfg, WorkerMode::Never).await;
    let mut conn = tap_conn(tap.addr).await;
    println!("G1 RAW: connect+auth via tap OK (mysql_async handshake through AXIS)");

    // Pool/driver handshake sorguları (HikariCP init dahil).
    for sql in [
        "SET NAMES utf8mb4",
        "SELECT @@version",
        "SHOW VARIABLES LIKE 'max_allowed_packet'",
        "SELECT 1",
        "SELECT DATABASE()",
    ] {
        conn.query_drop(sql)
            .await
            .unwrap_or_else(|e| panic!("G1 RAW handshake {sql} must pass: {e:?}"));
        println!("G1 RAW handshake ALLOW ok: {sql}");
    }

    // Basic CRUD (COM_QUERY text; policy-allow override ile — default BLOCK
    // olurdu, bu policy kararıdır, bug değil; kontrast aşağıda).
    conn.query_drop(format!("INSERT INTO {table} VALUES (1, 'jdbc-alice')"))
        .await
        .unwrap();
    println!("G1 RAW CRUD INSERT ok (allow-override models permissive policy)");
    let n: i32 = conn
        .query_first(format!("SELECT COUNT(*) FROM {table} WHERE id = 1"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 1);
    println!("G1 RAW CRUD SELECT ok rows={n}");
    conn.query_drop(format!("UPDATE {table} SET note='jdbc-bob' WHERE id = 1"))
        .await
        .unwrap();
    println!("G1 RAW CRUD UPDATE ok");
    // PreparedStatement okuma yolu (binary protocol, SELECT => ALLOW).
    let stmt = conn.prep("SELECT ? + ?").await.unwrap();
    let sum: Option<f64> = conn.exec_first(&stmt, (20, 22)).await.unwrap();
    assert_eq!(sum, Some(42.0));
    println!("G1 RAW PreparedStatement SELECT ? + ? => 42 ok");
    // Prepared WRITE yolu: Faz C değişmezi — PREPARE'da BLOCK (sürtünme).
    let prep_write = conn
        .prep(format!("INSERT INTO {table} VALUES (?, ?)").as_str())
        .await;
    assert!(
        prep_write.is_err(),
        "G1 RAW prepared INSERT must BLOCK at PREPARE (Faz C invariant, explicit friction)"
    );
    println!("G1 RAW prepared INSERT BLOCK at PREPARE (documented friction, not fixed)");
    conn.close(stmt).await.unwrap();
    // Transaction commit + rollback.
    conn.query_drop("BEGIN").await.unwrap();
    conn.query_drop(format!("INSERT INTO {table} VALUES (2, 'tx-commit')"))
        .await
        .unwrap();
    conn.query_drop("COMMIT").await.unwrap();
    println!("G1 RAW transaction COMMIT ok");
    conn.query_drop("BEGIN").await.unwrap();
    conn.query_drop(format!("INSERT INTO {table} VALUES (3, 'tx-rollback')"))
        .await
        .unwrap();
    conn.query_drop("ROLLBACK").await.unwrap();
    let n3: i32 = conn
        .query_first(format!("SELECT COUNT(*) FROM {table} WHERE id = 3"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n3, 0);
    println!("G1 RAW transaction ROLLBACK ok (id=3 absent)");
    conn.query_drop(format!("DELETE FROM {table} WHERE id = 1"))
        .await
        .unwrap();
    println!("G1 RAW CRUD DELETE ok");
    drop(conn);
    println!("G1 RAW close ok");

    // Kontrast: override'sız tap'ta aynı INSERT default BLOCK (policy kararı).
    let tap2 = start_tap(tap_cfg_disabled(), WorkerMode::Never).await;
    let mut conn2 = tap_conn(tap2.addr).await;
    let err = conn2
        .query_drop(format!("INSERT INTO {table} VALUES (9, 'deny')"))
        .await
        .unwrap_err();
    let (code, msg) = server_error(&err).expect("expected server ERR");
    assert_eq!(code, 1142);
    assert!(msg.contains("BLOCKED"));
    println!("G1 RAW contrast: same INSERT without allow-override => BLOCK 1142 (policy, not bug)");
    // Gerçek DB etkisi: commit satırı var, rollback yok, delete uygulandı.
    let total: i32 = setup
        .query_first(format!("SELECT COUNT(*) FROM {table}"))
        .await
        .unwrap()
        .unwrap();
    println!("G1 RAW server-side total rows (must be 1: id=2 only): {total}");
    assert_eq!(total, 1);
}

// ---------------------------------------------------------------------------
// G1 e2e: HikariCP pool-init burst (5 paralel bağlantı, metadata sorguları).
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g1_hikari_pool_startup_burst_e2e() {
    support::require_mysql(UPSTREAM).await;
    const POOL: usize = 5;
    let (addr, _counter) = start_tap_loop(tap_cfg_disabled(), POOL).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut handles = Vec::new();
    for i in 0..POOL {
        handles.push(tokio::spawn(async move {
            let url = format!("mysql://testuser:testpass@{addr}/testdb");
            let pool = mysql_async::Pool::new(url.as_str());
            let mut conn = pool.get_conn().await.expect("pool conn");
            // HikariCP init: validation + metadata burst.
            conn.query_drop("SELECT 1").await.expect("SELECT 1");
            let ver: Option<String> = conn.query_first("SELECT @@version").await.expect("version");
            let ver = ver.unwrap();
            conn.query_drop("SET NAMES utf8mb4")
                .await
                .expect("set names");
            conn.query_drop("SHOW VARIABLES LIKE 'max_allowed_packet'")
                .await
                .expect("show vars");
            drop(conn);
            pool.disconnect().await.ok();
            println!("G1 RAW hikari pool conn {i} init burst ok (version {ver})");
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    println!(
        "G1 RAW hikari pool burst: {POOL}/{POOL} conns, all metadata queries passed (0 BLOCK)"
    );
}

// ---------------------------------------------------------------------------
// G1 e2e: batch — rewrite (tek statement) geçer, multi-statement hard-deny.
// engine_safety AÇIK (Faz F sözleşmesi). Bu, yanlışlıkla bloklama SORUSUNUN
// cevabıdır: rewrite bloklanmaz, allowMultiQueries bloklanır (bilinçli).
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g1_batch_rewrite_vs_multistatement_e2e() {
    support::require_mysql(UPSTREAM).await;
    let batch = uniq("g1_batch");
    let other = uniq("g1_batch2");
    let mut setup = setup_tables(&[(batch.as_str(), "InnoDB"), (other.as_str(), "InnoDB")]).await;
    let cfg = TapConfig {
        log_events: false,
        event_channel_capacity: 8192,
        engine_safety: engine_cfg_enabled(300, 30_000),
        test_allow_write_tables: vec![batch.clone(), other.clone()],
        test_require_approval_write_tables: Vec::new(),
        test_allow_ddl: false,
        ..Default::default()
    };
    let tap = start_tap(cfg, WorkerMode::Never).await;
    let mut conn = tap_conn(tap.addr).await;

    // rewriteBatchedStatements=true eşdeğeri: tek COM_QUERY, çoklu tuple.
    conn.query_drop(format!(
        "INSERT INTO {batch} VALUES (1, 'a'), (2, 'b'), (3, 'c')"
    ))
    .await
    .unwrap();
    println!("G1 RAW batch rewrite (single multi-value INSERT) => ALLOW+forward (not accidentally blocked)");
    let n: i32 = setup
        .query_first(format!("SELECT COUNT(*) FROM {batch}"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 3);

    // allowMultiQueries=true eşdeğeri: tek pakette `;` (mysql_async her
    // zaman CLIENT_MULTI_STATEMENTS negotiate eder => gerçek multi paket).
    conn.query_first::<i32, _>("SELECT 1")
        .await
        .unwrap()
        .unwrap();
    let c0 = tap.counter.load(std::sync::atomic::Ordering::SeqCst);
    let err = conn
        .query_drop(
            format!("INSERT INTO {batch} VALUES (4, 'd'); INSERT INTO {other} VALUES (4, 'e')")
                .as_str(),
        )
        .await
        .unwrap_err();
    let (code, msg) = server_error(&err).expect("expected server ERR");
    assert_eq!(code, 1142);
    assert!(
        msg.contains("engine.multi_statement_hard_deny"),
        "must be hard-deny, got: {msg}"
    );
    let c1 = tap.counter.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        c1, c0,
        "G1 RAW multi-statement hard-deny must forward 0 bytes"
    );
    println!("G1 RAW multi-statement => BLOCK engine.multi_statement_hard_deny, 0 bytes (explicit friction)");
    let events = drain_events(&tap.store).await;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AuditEvent::EngineSafetyHardDeny { kind, .. } if kind == "multi_statement"
        )),
        "expected EngineSafetyHardDeny(multi_statement), got: {events:?}"
    );
    println!("G1 RAW EngineSafetyHardDeny(multi_statement) audit present, conn alive");
    assert_eq!(
        conn.query_first::<i32, _>("SELECT 1")
            .await
            .unwrap()
            .unwrap(),
        1
    );
    // İkinci tabloya hiçbir şey yazılmadı (paketin tamamı deny).
    let n2: i32 = setup
        .query_first(format!("SELECT COUNT(*) FROM {other}"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n2, 0);
    println!("G1 RAW answer: rewriteBatchedStatements NOT blocked; allowMultiQueries IS hard-denied (engine_safety on)");
}

// ---------------------------------------------------------------------------
// G2 e2e replay: Prisma introspection (`db pull`) — client SELECT'leri ALLOW,
// service-account yoluyla çakışma YOK (ayrı bağlantı, ayrı credential).
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g2_prisma_introspection_replay_e2e() {
    support::require_mysql(UPSTREAM).await;
    let table = uniq("g2_prisma");
    let _setup = setup_tables(&[(table.as_str(), "InnoDB")]).await;
    let tap = start_tap(tap_cfg_disabled(), WorkerMode::Never).await;
    let mut conn = tap_conn(tap.addr).await;

    // Prisma `db pull` / `migrate dev --dry-run` introspection desenleri.
    let intros: Vec<String> = vec![
        "SELECT @@version".to_string(),
        "SELECT DATABASE()".to_string(),
        "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = DATABASE()"
            .to_string(),
        format!("SHOW CREATE TABLE `{table}`"),
        format!("SHOW INDEX FROM `{table}`"),
        "SHOW TABLES".to_string(),
        "SHOW FULL TABLES".to_string(),
        "SELECT @@lower_case_table_names".to_string(),
    ];
    for sql in &intros {
        let rows: Vec<mysql_async::Row> = conn
            .query(sql.as_str())
            .await
            .unwrap_or_else(|e| panic!("G2 RAW introspection must pass: {sql}: {e:?}"));
        println!("G2 RAW introspection ALLOW ok ({} rows): {sql}", rows.len());
    }
    // DESCRIBE formu — FAZ G.1.1 fix'iyle Read/ALLOW sınıfında (önceden
    // Unsupported → BLOCK 1142 idi; G-DESCRIBE maddesi kapandı).
    conn.query_drop(format!("DESCRIBE `{table}`").as_str())
        .await
        .unwrap_or_else(|e| panic!("G2 RAW DESCRIBE must pass after G.1.1 fix: {e:?}"));
    println!("G2 RAW DESCRIBE => ALLOW (G.1.1 fix verified e2e)");
    println!(
        "G2 RAW introspection: {} queries passed without BLOCK/REQUIRE_APPROVAL",
        intros.len()
    );

    // Ayrı-yol kanıtı: client introspection'ı READ/ALLOW iken, AXIS'in
    // storage-engine-metadata yolu AYRI service-account bağlantısıdır
    // (E1-a/b). Client credential'ı TAP'ta kullanılamaz; resolver kendi
    // bağlantısıyla aynı tabloyu çözer.
    let resolver =
        EngineMetadataResolver::new("127.0.0.1".into(), 3307, &engine_cfg_enabled(300, 30_000));
    let res = resolver.resolve("testdb", &table).await;
    println!("G2 RAW service-account resolve: {res:?}");
    assert_eq!(res.engine.as_deref(), Some("InnoDB"));
    assert_eq!(res.category, EngineCategory::Transactional);
    assert_eq!(res.source.as_str(), "introspection");
    println!("G2 RAW separate-paths proven: client introspection (READ/ALLOW) vs service-account resolve (introspection conn)");
}

// ---------------------------------------------------------------------------
// G2 e2e: Prisma migration DDL (`migrate dev`) — REQUIRE_APPROVAL hold +
// implicit-commit boundary (Faz E3 uyumu). engine_safety AÇIK.
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g2_prisma_migration_ddl_hold_and_boundary_e2e() {
    support::require_mysql(UPSTREAM).await;
    let table = uniq("g2_mig");
    let mut setup = setup_tables(&[(table.as_str(), "InnoDB")]).await;
    let mig = uniq("g2_mignew");
    let cfg = TapConfig {
        log_events: false,
        event_channel_capacity: 8192,
        engine_safety: engine_cfg_enabled(300, 30_000),
        test_allow_write_tables: vec![table.clone()],
        test_require_approval_write_tables: Vec::new(),
        test_allow_ddl: true,
        ..Default::default()
    };
    let tap = start_tap(cfg, WorkerMode::ApproveAfter(250)).await;
    let mut conn = tap_conn(tap.addr).await;

    // $transaction benzeri: BEGIN -> INSERT (parent) -> DDL (migration) ->
    // hold+approve -> boundary -> ROLLBACK etkisiz (implicit commit).
    conn.query_drop("BEGIN").await.unwrap();
    conn.query_drop(format!("INSERT INTO {table} VALUES (7, 'before-ddl')"))
        .await
        .unwrap();
    let started = std::time::Instant::now();
    conn.query_drop(format!("CREATE TABLE {mig} (id INT PRIMARY KEY)").as_str())
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(200),
        "G2 RAW migration DDL must have been held for approval"
    );
    println!("G2 RAW migration DDL held {elapsed:?} then approved (REQUIRE_APPROVAL path)");
    conn.query_drop("ROLLBACK").await.unwrap();
    let events = drain_events(&tap.store).await;
    let bounds: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ImplicitCommitBoundary { .. }))
        .collect();
    assert_eq!(
        bounds.len(),
        1,
        "G2 RAW exactly one ImplicitCommitBoundary, got: {bounds:?}"
    );
    println!("G2 RAW ImplicitCommitBoundary present (E3 compat): {bounds:?}");
    let present: i32 = setup
        .query_first(format!("SELECT COUNT(*) FROM {table} WHERE id = 7"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        present, 1,
        "G2 RAW INSERT must persist after ROLLBACK (implicit commit)"
    );
    println!("G2 RAW rollback ineffective after DDL (id=7 present) — Prisma migrate implicit-commit uyumu PASS");
    setup
        .query_drop(format!("DROP TABLE IF EXISTS {mig}"))
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------
// G2 e2e replay: Prisma nested-write + $transaction (tek-engine, escalation
// yok). engine_safety AÇIK + allow override.
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g2_prisma_nested_write_transaction_replay_e2e() {
    support::require_mysql(UPSTREAM).await;
    let parent = uniq("g2_parent");
    let child = uniq("g2_child");
    let mut setup = setup_tables(&[(parent.as_str(), "InnoDB"), (child.as_str(), "InnoDB")]).await;
    let cfg = TapConfig {
        log_events: false,
        event_channel_capacity: 8192,
        engine_safety: engine_cfg_enabled(300, 30_000),
        test_allow_write_tables: vec![parent.clone(), child.clone()],
        test_require_approval_write_tables: Vec::new(),
        test_allow_ddl: false,
        ..Default::default()
    };
    let tap = start_tap(cfg, WorkerMode::Never).await;
    let mut conn = tap_conn(tap.addr).await;

    // Prisma nested write: parent + child aynı $transaction içinde.
    conn.query_drop("BEGIN").await.unwrap();
    conn.query_drop(format!("INSERT INTO {parent} VALUES (1, 'p1')"))
        .await
        .unwrap();
    conn.query_drop(format!("INSERT INTO {child} VALUES (1, 'c1')"))
        .await
        .unwrap();
    conn.query_drop("COMMIT").await.unwrap();
    println!("G2 RAW nested write + $transaction COMMIT ok (2 tables, 1 tx)");
    let events = drain_events(&tap.store).await;
    let reqs = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::ApprovalRequested { .. }))
        .count();
    assert_eq!(
        reqs, 0,
        "G2 RAW single-engine nested tx must NOT escalate, got: {events:?}"
    );
    println!("G2 RAW 0 ApprovalRequested (single-engine InnoDB, no mixed escalation)");
    let np: i32 = setup
        .query_first(format!("SELECT COUNT(*) FROM {parent}"))
        .await
        .unwrap()
        .unwrap();
    let nc: i32 = setup
        .query_first(format!("SELECT COUNT(*) FROM {child}"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((np, nc), (1, 1));
    println!("G2 RAW server-side rows parent={np} child={nc}");
}

// ---------------------------------------------------------------------------
// G3 e2e GERÇEK: Python PyMySQL (senkron) — connect+CRUD+prepared-style+txn.
// Bu test GERÇEK bir Python uygulaması koşturur (subprocess), mysql_async
// Rust test client'ı DEĞİLDİR. Python betiği tap adresine bağlanır.
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g3_pymysql_real_e2e() {
    support::require_mysql(UPSTREAM).await;
    let table = uniq("g3_py");
    let mut setup = setup_tables(&[(table.as_str(), "InnoDB")]).await;
    let mut cfg = tap_cfg_write_provable();
    cfg.test_allow_write_tables = vec![table.clone()];
    let tap = start_tap(cfg, WorkerMode::Never).await;
    let tap_addr = tap.addr;

    // Gerçek Python betiği (PyMySQL senkron): startup sorguları + CRUD +
    // %s param + txn commit/rollback + close. Her adımda PRINT marker.
    let script = format!(
        r#"import pymysql, sys
TABLE = "{table}"
print("PY DBG connecting to 127.0.0.1:{port}", flush=True)
# NOT: AXIS tap v1 plaintext relay'dir (TLS bridge YOK). PyMySQL default
# PREFERRED SSL modu tap üzerinden handshake timeout'a düşer (OPEN ITEM
# G-TLS, raporda). Bu yüzden gerçek-driver kanıtı plaintext ile koşar.
conn = pymysql.connect(host='127.0.0.1', port={port}, user='testuser', password='testpass', database='testdb', autocommit=False, connect_timeout=8, read_timeout=8, write_timeout=8, charset='utf8mb4', ssl_disabled=True)
print("PY RAW connect+auth ok", flush=True)
cur = conn.cursor()
cur.execute("SET NAMES utf8mb4"); print("PY RAW SET NAMES ok", flush=True)
cur.execute("SELECT @@version"); print("PY RAW version:", cur.fetchone()[0], flush=True)
cur.execute("SHOW VARIABLES LIKE 'max_allowed_packet'"); print("PY RAW SHOW VARIABLES rows:", len(cur.fetchall()), flush=True)
cur.execute("SELECT 1"); assert cur.fetchone()[0] == 1; print("PY RAW SELECT 1 ok", flush=True)
cur.execute(f"INSERT INTO {{TABLE}} VALUES (1, 'py-alice')"); print("PY RAW INSERT ok", flush=True)
cur.execute(f"SELECT COUNT(*) FROM {{TABLE}} WHERE id = 1"); assert cur.fetchone()[0] == 1; print("PY RAW SELECT ok", flush=True)
cur.execute(f"SELECT * FROM {{TABLE}} WHERE id = %s", (1,)); row = cur.fetchone(); assert row[0] == 1; print("PY RAW prepared-style SELECT %s ok:", row, flush=True)
cur.execute(f"UPDATE {{TABLE}} SET note='py-bob' WHERE id = 1"); print("PY RAW UPDATE ok", flush=True)
conn.commit(); print("PY RAW COMMIT ok", flush=True)
cur.execute(f"INSERT INTO {{TABLE}} VALUES (2, 'py-tx-rollback')")
conn.rollback(); print("PY RAW ROLLBACK ok", flush=True)
cur.execute(f"SELECT COUNT(*) FROM {{TABLE}} WHERE id = 2"); assert cur.fetchone()[0] == 0; print("PY RAW rollback-effective ok", flush=True)
cur.execute(f"DELETE FROM {{TABLE}} WHERE id = 1"); conn.commit(); print("PY RAW DELETE+COMMIT ok", flush=True)
cur.close(); conn.close(); print("PY RAW close ok", flush=True)
print("PY REAL DRIVER PASS", flush=True)
"#,
        port = tap_addr.port()
    );
    let script_path = std::env::temp_dir().join(format!("g3_pymysql_{}.py", uniq("run")));
    std::fs::write(&script_path, script).unwrap();

    println!(
        "G3 RAW tap addr {tap_addr}, script {}",
        script_path.display()
    );
    let out = tokio::time::timeout(
        Duration::from_secs(25),
        tokio::process::Command::new("python")
            .arg(&script_path)
            .output(),
    )
    .await
    .expect("python subprocess timed out after 25s (tap handshake hang?)")
    .expect("python subprocess must run (PyMySQL real driver)");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    println!("G3 RAW pymysql stdout:\n{stdout}");
    println!("G3 RAW pymysql stderr:\n{stderr}");
    assert!(
        out.status.success(),
        "G3 RAW PyMySQL script must exit 0 (real driver through AXIS)"
    );
    assert!(
        stdout.contains("PY REAL DRIVER PASS"),
        "G3 RAW missing PASS marker, stdout: {stdout}"
    );
    for marker in [
        "PY RAW connect+auth ok",
        "PY RAW SET NAMES ok",
        "PY RAW SELECT 1 ok",
        "PY RAW INSERT ok",
        "PY RAW prepared-style SELECT %s ok",
        "PY RAW COMMIT ok",
        "PY RAW ROLLBACK ok",
        "PY RAW close ok",
    ] {
        assert!(stdout.contains(marker), "G3 RAW missing marker: {marker}");
    }
    let _ = std::fs::remove_file(&script_path);
    // Bağlantı kapanışı sonrası tap üzerinden yeni bağlantı + server-side etki.
    let total: i32 = setup
        .query_first(format!("SELECT COUNT(*) FROM {table}"))
        .await
        .unwrap()
        .unwrap();
    println!("G3 RAW server-side total rows after PyMySQL run (must be 0): {total}");
    assert_eq!(total, 0);
    println!(
        "G3 RAW PyMySQL REAL driver PASS (connect+CRUD+prepared-style+txn+close through AXIS)"
    );
}

// ---------------------------------------------------------------------------
// G3 e2e replay: Go interpolateParams ON (COM_QUERY) vs OFF (PREPARE binary).
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g3_go_modes_replay_e2e() {
    support::require_mysql(UPSTREAM).await;
    let table = uniq("g3_go");
    let mut setup = setup_tables(&[(table.as_str(), "InnoDB")]).await;
    // interpolateParams=true eşdeğeri: client-side interpolation => COM_QUERY.
    // go-sql-driver default `SET NAMES utf8mb4` de replay edilir.
    let mut cfg = tap_cfg_write_provable();
    cfg.test_allow_write_tables = vec![table.clone()];
    let tap = start_tap(cfg, WorkerMode::Never).await;
    let mut conn = tap_conn(tap.addr).await;
    conn.query_drop("SET NAMES utf8mb4").await.unwrap();
    println!("G3 RAW go DSN default SET NAMES utf8mb4 ok");
    conn.query_drop(format!("INSERT INTO {table} VALUES (1, 'interpolated')"))
        .await
        .unwrap();
    println!("G3 RAW go interpolate=ON (COM_QUERY interpolated) => forwarded with allow-override");
    let n: i32 = setup
        .query_first(format!("SELECT COUNT(*) FROM {table} WHERE id = 1"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 1);

    // interpolateParams=false eşdeğeri: binary PREPARE+EXECUTE.
    // Faz C değişmezi: yazma PREPARE'da BLOCK (hold'dan güçlü) — override
    // bile açamaz (COM_QUERY-only affordance). Bu BİLİNÇLİ sürtünmedir.
    let prep_res = conn
        .prep(format!("INSERT INTO {table} VALUES (?, ?)").as_str())
        .await;
    assert!(
        prep_res.is_err(),
        "G3 RAW go interpolate=OFF prepared INSERT must BLOCK at PREPARE"
    );
    let (code, msg) = server_error(&prep_res.unwrap_err()).expect("server ERR");
    assert_eq!(code, 1142);
    println!("G3 RAW go interpolate=OFF (PREPARE binary) => BLOCK 1142 at PREPARE: {msg}");
    // Okuma prepared: iki modda da ALLOW.
    let stmt = conn.prep("SELECT ? + ?").await.unwrap();
    let sum: Option<f64> = conn.exec_first(&stmt, (19, 23)).await.unwrap();
    assert_eq!(sum, Some(42.0));
    println!("G3 RAW prepared SELECT ok in both modes (42)");
    println!("G3 RAW go modes: ON(COM_QUERY text) vs OFF(PREPARE binary) trigger different Faz C/F paths, same default BLOCK for writes");
}

// ---------------------------------------------------------------------------
// G3 e2e replay: .NET MySqlConnector startup desenleri.
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g3_dotnet_startup_replay_e2e() {
    support::require_mysql(UPSTREAM).await;
    let table = uniq("g3_net");
    let mut setup = setup_tables(&[(table.as_str(), "InnoDB")]).await;
    let mut cfg = tap_cfg_write_provable();
    cfg.test_allow_write_tables = vec![table.clone()];
    let tap = start_tap(cfg, WorkerMode::Never).await;
    let mut conn = tap_conn(tap.addr).await;

    // MySqlConnector (.NET) açılış burst'u (dokümante desenler).
    for sql in [
        "SELECT CONNECTION_ID()",
        "SHOW VARIABLES",
        "SET SESSION sql_mode='STRICT_TRANS_TABLES'",
        "SELECT DATABASE()",
        "SELECT 1",
        "SET NAMES utf8mb4",
    ] {
        conn.query_drop(sql)
            .await
            .unwrap_or_else(|e| panic!("G3 RAW dotnet startup {sql} must pass: {e:?}"));
        println!("G3 RAW dotnet startup ALLOW ok: {sql}");
    }
    // .NET CRUD (text yolu, allow-override ile).
    conn.query_drop(format!("INSERT INTO {table} VALUES (1, 'dotnet')"))
        .await
        .unwrap();
    let stmt = conn.prep("SELECT ? + ?").await.unwrap();
    let sum: Option<f64> = conn.exec_first(&stmt, (40, 2)).await.unwrap();
    assert_eq!(sum, Some(42.0));
    println!("G3 RAW dotnet CRUD+prepared-SELECT ok (42)");
    conn.query_drop("BEGIN").await.unwrap();
    conn.query_drop(format!("INSERT INTO {table} VALUES (2, 'tx')"))
        .await
        .unwrap();
    conn.query_drop("ROLLBACK").await.unwrap();
    let n2: i32 = setup
        .query_first(format!("SELECT COUNT(*) FROM {table} WHERE id = 2"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n2, 0);
    println!("G3 RAW dotnet txn ROLLBACK ok; server-side rows=1 expected");
    let total: i32 = setup
        .query_first(format!("SELECT COUNT(*) FROM {table}"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(total, 1);
}

// ---------------------------------------------------------------------------
// G friction e2e (AÇIK MADDE, fix YOK): CALL default REQUIRE_APPROVAL,
// LOAD DATA LOCAL BLOCK, INTO OUTFILE BLOCK, replikasyon BLOCK — her biri
// 0 byte + bağlantı canlı (+ CALL için hold kanıtı).
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g_friction_call_and_fileio_e2e() {
    support::require_mysql(UPSTREAM).await;
    let table = uniq("g_fric");
    let _setup = setup_tables(&[(table.as_str(), "InnoDB")]).await;
    // CALL: default REQUIRE_APPROVAL => hold (worker onaylar) => upstream
    // ERR (procedure yok) ama HOLD kanıtlanır. Bu, ORM stored-proc
    // kullandığında her CALL'in operatör onayı gerektirdiğidir (sürtünme).
    // NOT: audit+hold için links gerekir => engine_safety AÇIK config
    // kullanılır (CALL RoutineCall olduğu için engine değerlendirmesine
    // girmez; audit/hold yolu aynıdır).
    let cfg = TapConfig {
        log_events: false,
        event_channel_capacity: 8192,
        engine_safety: engine_cfg_enabled(300, 30_000),
        ..Default::default()
    };
    let tap = start_tap(cfg, WorkerMode::ApproveAfter(200)).await;
    let mut conn = tap_conn(tap.addr).await;
    conn.query_first::<i32, _>("SELECT 1")
        .await
        .unwrap()
        .unwrap();
    let c0 = tap.counter.load(std::sync::atomic::Ordering::SeqCst);
    let started = std::time::Instant::now();
    let call_res = conn.query_drop("CALL g_nonexistent_proc()").await;
    let elapsed = started.elapsed();
    println!(
        "G RAW CALL result is_err={} elapsed={elapsed:?}",
        call_res.is_err()
    );
    assert!(
        elapsed >= Duration::from_millis(150),
        "G RAW CALL must have been held for approval (REQUIRE_APPROVAL friction)"
    );
    let events = drain_events(&tap.store).await;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AuditEvent::ApprovalRequested { reason_code, .. }
            if reason_code.contains("routine_call")
        )),
        "G RAW CALL must emit ApprovalRequested(routine_call...), got: {events:?}"
    );
    println!("G RAW CALL default REQUIRE_APPROVAL hold proven (ORM stored-proc friction, OPEN ITEM G-CALL)");
    let c1 = tap.counter.load(std::sync::atomic::Ordering::SeqCst);
    println!("G RAW CALL bytes before={c0} after={c1} (forwarded only after approval)");

    // FILE_IO: BLOCK, 0 byte, canlı (ayrı tap, Never worker — hold yok).
    // NOT: SecurityBlocked audit için links gerekir => engine_safety AÇIK
    // (FileIo BLOCK yolu engine'e girmez, audit korunur).
    let cfg2 = TapConfig {
        log_events: false,
        event_channel_capacity: 8192,
        engine_safety: engine_cfg_enabled(300, 30_000),
        ..Default::default()
    };
    let tap2 = start_tap(cfg2, WorkerMode::Never).await;
    let mut conn2 = tap_conn(tap2.addr).await;
    conn2
        .query_first::<i32, _>("SELECT 1")
        .await
        .unwrap()
        .unwrap();
    let b0 = tap2.counter.load(std::sync::atomic::Ordering::SeqCst);
    for sql in [
        format!("LOAD DATA LOCAL INFILE '/tmp/g_never.csv' INTO TABLE {table}"),
        format!("SELECT * FROM {table} INTO OUTFILE '/tmp/g_never_out.txt'"),
    ] {
        let err = conn2.query_drop(sql.as_str()).await.unwrap_err();
        let (code, msg) = server_error(&err).expect("server ERR");
        assert_eq!(code, 1142);
        assert!(msg.contains("BLOCKED"));
        println!("G RAW file-io BLOCK ok: {sql} => 1142");
    }
    let b1 = tap2.counter.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(b1, b0, "G RAW file-io BLOCKs must forward 0 bytes");
    assert_eq!(
        conn2
            .query_first::<i32, _>("SELECT 1")
            .await
            .unwrap()
            .unwrap(),
        1
    );
    let events2 = drain_events(&tap2.store).await;
    assert!(events2.iter().any(|e| matches!(
        e,
        AuditEvent::SecurityBlocked { kind, .. } if kind == "local_infile_upstream" || kind == "file_io"
    )));
    println!("G RAW LOAD DATA LOCAL + INTO OUTFILE BLOCK, 0 bytes, conn alive (bulk/export friction, OPEN ITEMS G-LOAD/G-OUTFILE)");
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn g_friction_replication_and_change_user_e2e() {
    support::require_mysql(UPSTREAM).await;
    let _setup = setup_tables(&[]).await;
    // NOT: 0-byte sayacı links'e bağlıdır => engine_safety AÇIK config
    // kullanılır (replication BLOCK yolu engine'e girmez).
    let cfg_repl = TapConfig {
        log_events: false,
        event_channel_capacity: 8192,
        engine_safety: engine_cfg_enabled(300, 30_000),
        ..Default::default()
    };
    let tap = start_tap(cfg_repl, WorkerMode::Never).await;
    let mut conn = tap_conn(tap.addr).await;
    conn.query_first::<i32, _>("SELECT 1")
        .await
        .unwrap()
        .unwrap();
    let c0 = tap.counter.load(std::sync::atomic::Ordering::SeqCst);
    for sql in [
        "CHANGE REPLICATION SOURCE TO SOURCE_HOST='127.0.0.1'",
        "START REPLICA",
    ] {
        let err = conn.query_drop(sql).await.unwrap_err();
        let (code, msg) = server_error(&err).expect("server ERR");
        assert_eq!(code, 1142);
        assert!(msg.contains("BLOCKED"));
        println!("G RAW replication SQL BLOCK ok: {sql}");
    }
    let c1 = tap.counter.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(c1, c0, "G RAW replication SQL must forward 0 bytes");
    assert_eq!(
        conn.query_first::<i32, _>("SELECT 1")
            .await
            .unwrap()
            .unwrap(),
        1
    );
    println!("G RAW replication reject (CDC friction, OPEN ITEM G-REPL) + conn alive");

    // COM_CHANGE_USER: synthetic paket (mysql_async public API YOK) — Faz D
    // desenindeki gibi handshake'li mock relay üzerinden deny pinlenir.
    // Burada e2e kapsamı: mock pair kur, 0x11 gönder, ERR 1047 + 0 byte.
    use protocol_mysql::framing::encode_packet;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
    let mock_upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_upstream_addr = mock_upstream_listener.local_addr().unwrap();
    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap_listener.local_addr().unwrap();
    let (obs_tx, _obs_rx) = mpsc::channel::<ObservedEvent>(64);
    tokio::spawn(async move {
        let (client, _) = tap_listener.accept().await.unwrap();
        let up = TcpStream::connect(mock_upstream_addr).await.unwrap();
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
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (up_tx, up_rx) = tokio::sync::oneshot::channel::<TcpStream>();
    tokio::spawn(async move {
        let (mut up, _) = mock_upstream_listener.accept().await.unwrap();
        let caps: u32 = 0x0000_FFFF | (0x0000_FFFF << 16);
        let lower = (caps & 0xFFFF) as u16;
        let upper = ((caps >> 16) & 0xFFFF) as u16;
        let mut hs = vec![0x0Au8];
        hs.extend_from_slice(b"8.4.11-mock\x00");
        hs.extend_from_slice(&[7, 0, 0, 0]);
        hs.extend_from_slice(&[1u8; 8]);
        hs.push(0x00);
        hs.extend_from_slice(&lower.to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0x02, 0x00]);
        hs.extend_from_slice(&upper.to_le_bytes());
        hs.push(21);
        hs.extend_from_slice(&[0u8; 10]);
        hs.extend_from_slice(&[1u8; 13]);
        hs.extend_from_slice(b"caching_sha2_password\x00");
        up.write_all(&encode_packet(&hs, 0)).await.unwrap();
        let mut hdr = [0u8; 4];
        up.read_exact(&mut hdr).await.unwrap();
        let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
        let mut payload = vec![0u8; len];
        up.read_exact(&mut payload).await.unwrap();
        let ok = vec![0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
        up.write_all(&encode_packet(&ok, 2)).await.unwrap();
        let _ = up_tx.send(up);
    });
    let mut client = TcpStream::connect(tap_addr).await.unwrap();
    let (_seq, _hs) = read_packet(&mut client).await;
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
    let (seq_ok, ok_payload) = read_packet(&mut client).await;
    assert_eq!(seq_ok, 2);
    assert_eq!(ok_payload[0], 0x00);
    let mut upstream = up_rx.await.unwrap();
    // COM_CHANGE_USER (0x11) minimal payload.
    let mut change_user = vec![0x11u8];
    change_user.extend_from_slice(b"testuser\x00");
    client
        .write_all(&encode_packet(&change_user, 0))
        .await
        .unwrap();
    let (seq, resp) = read_packet(&mut client).await;
    assert_eq!(
        resp[0], 0xFF,
        "G RAW COM_CHANGE_USER must be denied with ERR"
    );
    assert_eq!(seq, 1);
    let msg = String::from_utf8_lossy(&resp);
    assert!(msg.contains("COM_CHANGE_USER"), "got: {msg}");
    println!("G RAW COM_CHANGE_USER deny ok (driver must reconnect, OPEN ITEM G-CHGUSER)");
    let mut probe = vec![0u8; 64];
    let arrived = tokio::time::timeout(Duration::from_millis(300), upstream.read(&mut probe)).await;
    assert!(
        arrived.is_err(),
        "G RAW COM_CHANGE_USER must forward 0 bytes upstream"
    );
    println!("G RAW COM_CHANGE_USER 0 bytes upstream (pool reconnect friction documented)");
}

/// Faz 6.3B: registers an admitted PREPARE and evaluates one EXECUTE with
/// every parameter bound to NULL (the value cannot change the target).
fn execute_prepared(sql: &str, params: u16, sess: &MySqlSessionState) -> ExecuteDecision {
    let mut reg = PreparedRegistry::new(4);
    reg.insert(create_entry_from_prepare(1, sql.to_owned(), params, sess))
        .unwrap();
    let mut exec = vec![0x17u8];
    exec.extend_from_slice(&1u32.to_le_bytes());
    exec.push(0);
    exec.extend_from_slice(&1u32.to_le_bytes());
    if params > 0 {
        exec.extend(std::iter::repeat_n(0xffu8, usize::from(params).div_ceil(8)));
        exec.push(1);
        for _ in 0..params {
            exec.extend_from_slice(&[0x06, 0]);
        }
    }
    decide_execute(&exec, &reg, sess, "testdb").unwrap()
}
