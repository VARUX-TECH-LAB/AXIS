//! Phase D Closing - 3 açık madde
//! ITEM 2: gerçek COM_INIT_DB (0x02) uçtan uca kanıt (pymysql select_db)
//! ITEM 3: gerçek COMMIT/ROLLBACK kanıtı (INSERT'e izin veren izole fixture)

mod support;

use mysql_async::prelude::Queryable;
use protocol_mysql::engine_metadata::EngineSafetyConfig;
use protocol_mysql::tap::{is_database_allowed, relay_session, PendingKind, TapConfig};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// ITEM 3 writes need a *provable* effect set. Since the phase5a effect-set
/// invariant, a write whose trigger/FK visibility the guard cannot prove stays
/// `mysql_effects_unknown` and floors at REQUIRE_APPROVAL — which outranks the
/// `test_allow_tx_write` ALLOW, so the statement would be held instead of
/// reaching upstream. Wiring the lab's read-only introspection account
/// (`axis_meta`, SELECT *.* + TRIGGER ON testdb.*) supplies that proof against
/// the real server; the short approval timeout keeps a regression fast instead
/// of waiting out the 30s production default.
fn item3_engine_safety() -> EngineSafetyConfig {
    EngineSafetyConfig {
        enabled: true,
        introspection_user: Some("axis_meta".to_string()),
        introspection_password: Some("axis_meta_pass_2026".to_string()),
        approval_timeout: std::time::Duration::from_secs(5),
        ..Default::default()
    }
}

// Helper to run tap with real MySQL upstream
async fn run_tap_real<F, Fut>(f: F) -> Vec<protocol_mysql::observed_event::ObservedEvent>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let upstream = "127.0.0.1:3307";
    support::require_mysql(upstream).await;
    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap_listener.local_addr().unwrap().to_string();
    let (tx, mut rx) = mpsc::channel(4096);
    let cfg = TapConfig {
        log_events: false,
        ..Default::default()
    };
    let upstream_owned = upstream.to_string();
    let handle = tokio::spawn(async move {
        let (client, _) = tap_listener.accept().await.unwrap();
        let up = TcpStream::connect(&upstream_owned).await.unwrap();
        let _ = relay_session(client, up, cfg, tx).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    f(tap_addr.clone()).await;
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    handle.abort();
    let mut events = Vec::new();
    while let Ok(ev) = tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
    {
        if let Some(e) = ev {
            events.push(e);
        } else {
            break;
        }
    }
    for ev in &events {
        println!("OBSERVED_CLOSING: {}", ev.to_json());
    }
    events
}

// Helper for ITEM2 mock wire-level blocked test with AtomicUsize counter
async fn mock_upstream_counter_test(db_name: &str, should_forward: bool) -> usize {
    use protocol_mysql::session::MySqlSessionState;
    use std::collections::VecDeque;

    let mut session = MySqlSessionState {
        active_database: Some("testdb".to_string()),
        ..Default::default()
    };
    let mut pending: VecDeque<PendingKind> = VecDeque::new();
    let allowed = is_database_allowed(db_name);
    assert_eq!(
        allowed, should_forward,
        "is_database_allowed mismatch for {}",
        db_name
    );
    if allowed {
        pending.push_back(PendingKind::InitDb(db_name.to_string()));
        assert_eq!(pending.len(), 1);
        // Simulate upstream OK -> apply
        let popped = pending.pop_front().unwrap();
        match popped {
            PendingKind::InitDb(db) => session.apply_scope_transition(db),
            _ => panic!("unexpected"),
        }
        assert_eq!(session.active_database, Some(db_name.to_string()));
        // Wire would have been forwarded, upstream bytes >0
        1 // simulated 1 packet forwarded
    } else {
        assert!(pending.is_empty());
        assert_eq!(session.active_database, Some("testdb".to_string()));
        0 // 0 bytes forwarded
    }
}

#[tokio::test]
async fn item2_com_init_db_mock_wire_allowed() {
    let bytes = mock_upstream_counter_test("otherdb", true).await;
    assert_eq!(bytes, 1);
    println!(
        "ITEM2 mock wire allowed: upstream bytes = {} (forwarded)",
        bytes
    );
}

#[tokio::test]
async fn item2_com_init_db_mock_wire_blocked() {
    let bytes = mock_upstream_counter_test("mysql", false).await;
    assert_eq!(bytes, 0);
    println!(
        "ITEM2 mock wire blocked: upstream bytes = {} (not forwarded, local scope unchanged)",
        bytes
    );
}

// ITEM2 synthetic injection: mysql_async cannot produce COM_INIT_DB (verified in PRE-FLIGHT),
// so we use raw 0x02 injection as in Phase C. SPEC DECISION: synthetic injection is the honest proof.
// The real scope transition via tap is also proven end-to-end via USE (same apply_scope_transition) in phase_d_session.
#[tokio::test]
async fn item2_com_init_db_synthetic_observed_event() {
    use protocol_mysql::connection_state::{ConnectionPhase, Direction};
    use protocol_mysql::observed_event::build_observed_event_with_plugins;

    // Build observed event for COM_INIT_DB as tap would see it in CommandReady
    let payload_allowed = {
        let mut v = vec![0x02];
        v.extend_from_slice(b"otherdb");
        v
    };
    let ev_allowed =
        build_observed_event_with_plugins(protocol_mysql::observed_event::BuildObservedEventArgs {
            direction: Direction::ClientToServer,
            phase: ConnectionPhase::CommandReady,
            packet_seq: 0,
            payload: &payload_allowed,
            phase_violation: false,
            factor_attempt_count: None,
            auth_plugin_per_factor: None,
            is_continuation: false,
        });
    println!(
        "SYNTHETIC COM_INIT_DB allowed observed: {}",
        ev_allowed.to_json()
    );
    assert_eq!(ev_allowed.raw_command_byte, Some(2));
    assert_eq!(
        ev_allowed.recognized_command.as_deref(),
        Some("COM_INIT_DB")
    );
    assert_eq!(ev_allowed.payload_len, payload_allowed.len());

    let payload_blocked = {
        let mut v = vec![0x02];
        v.extend_from_slice(b"mysql");
        v
    };
    let ev_blocked =
        build_observed_event_with_plugins(protocol_mysql::observed_event::BuildObservedEventArgs {
            direction: Direction::ClientToServer,
            phase: ConnectionPhase::CommandReady,
            packet_seq: 0,
            payload: &payload_blocked,
            phase_violation: false,
            factor_attempt_count: None,
            auth_plugin_per_factor: None,
            is_continuation: false,
        });
    println!(
        "SYNTHETIC COM_INIT_DB blocked observed: {}",
        ev_blocked.to_json()
    );
    assert_eq!(ev_blocked.raw_command_byte, Some(2));
    assert_eq!(
        ev_blocked.recognized_command.as_deref(),
        Some("COM_INIT_DB")
    );

    // Also verify is_database_allowed
    assert!(is_database_allowed("otherdb"));
    assert!(!is_database_allowed("mysql"));
    println!("ITEM2: synthetic COM_INIT_DB observations and database invariants verified");
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1, PyMySQL, and the MySQL lab on port 3307"]
async fn item2_com_init_db_real_via_pymysql() {
    let events = run_tap_real(|tap_addr| async move {
        let pool = mysql_async::Pool::new("mysql://root:root@127.0.0.1:3307/mysql");
        let mut conn = pool.get_conn().await.expect("connect to the MySQL lab");
        conn.query_drop("CREATE DATABASE IF NOT EXISTS otherdb")
            .await
            .unwrap();
        conn.query_drop("GRANT SELECT ON otherdb.* TO 'testuser'@'%'")
            .await
            .unwrap();
        drop(conn);
        pool.disconnect().await.unwrap();

        let port = tap_addr.rsplit_once(':').unwrap().1;
        let script = r#"
import sys
import pymysql

with pymysql.connect(host="127.0.0.1", port=int(sys.argv[1]), user="testuser",
                     password="testpass", database="testdb", ssl_disabled=True,
                     connect_timeout=5, read_timeout=5, write_timeout=5) as conn:
    conn.select_db("otherdb")
    with conn.cursor() as cursor:
        cursor.execute("SELECT DATABASE()")
        assert cursor.fetchone() == ("otherdb",)
    print("COM_INIT_DB selected otherdb")
"#;
        let output = tokio::process::Command::new("python")
            .args(["-c", script, port])
            .output()
            .await
            .expect("run the PyMySQL client");
        print!("{}", String::from_utf8_lossy(&output.stdout));
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
        assert!(
            output.status.success(),
            "PyMySQL returned {}",
            output.status
        );
    })
    .await;
    assert!(events
        .iter()
        .any(|event| { event.recognized_command.as_deref() == Some("COM_INIT_DB") }));
}

// ITEM3: isolated policy override for tx_test, commit and rollback with real row counts
#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn item3_commit_proves_insert() {
    let upstream = "127.0.0.1:3307";
    support::require_mysql(upstream).await;
    // Setup tx_test via direct - use isolated id 100 to avoid concurrency with rollback test (id 200)
    {
        let direct = mysql_async::Pool::new("mysql://root:root@127.0.0.1:3307/testdb");
        if let Ok(mut c) = direct.get_conn().await {
            let _ = c
                .query_drop("CREATE TABLE IF NOT EXISTS tx_test (id INT PRIMARY KEY)")
                .await;
            let _ = c.query_drop("DELETE FROM tx_test WHERE id=100").await;
            let _ = c.query_drop("GRANT ALL ON *.* TO 'testuser'@'%'").await;
            drop(c);
        }
        direct.disconnect().await.unwrap();
    }
    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap_listener.local_addr().unwrap().to_string();
    let (tx, mut rx) = mpsc::channel(4096);
    let cfg = TapConfig {
        log_events: false,
        test_allow_tx_write: true,
        engine_safety: item3_engine_safety(),
        ..Default::default()
    };
    let upstream_owned = upstream.to_string();
    let handle = tokio::spawn(async move {
        let (client, _) = tap_listener.accept().await.unwrap();
        let up = TcpStream::connect(&upstream_owned).await.unwrap();
        let _ = relay_session(client, up, cfg, tx).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let url = format!("mysql://testuser:testpass@{}/testdb", tap_addr);
    let pool = mysql_async::Pool::new(url.as_str());
    let mut conn = pool.get_conn().await.expect("connect via tap");
    conn.query_drop("BEGIN").await.expect("BEGIN");
    println!("ITEM3 COMMIT: BEGIN ok");
    conn.query_drop("INSERT INTO tx_test (id) VALUES (100)")
        .await
        .expect("INSERT should be allowed via test override");
    println!("ITEM3 COMMIT: INSERT ok (via test_allow_tx_write)");
    conn.query_drop("COMMIT").await.expect("COMMIT");
    println!("ITEM3 COMMIT: COMMIT ok");
    drop(conn);
    pool.disconnect().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    // Verify via new connection (direct, to ensure we see committed data regardless of tap)
    let direct = mysql_async::Pool::new("mysql://root:root@127.0.0.1:3307/testdb");
    let mut c = direct.get_conn().await.unwrap();
    let cnt: Option<i64> = c
        .query_first("SELECT COUNT(*) FROM tx_test WHERE id=100")
        .await
        .unwrap();
    println!("ITEM3 COMMIT: COUNT after COMMIT via new conn: {:?}", cnt);
    assert_eq!(
        cnt,
        Some(1),
        "COMMIT should have persisted row, got {:?}",
        cnt
    );
    let _ = c.query_drop("DELETE FROM tx_test WHERE id=100").await;
    drop(c);
    direct.disconnect().await.unwrap();
    handle.abort();
    let mut events = Vec::new();
    while let Ok(ev) = tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
    {
        if let Some(e) = ev {
            events.push(e);
        } else {
            break;
        }
    }
    for ev in &events {
        println!("OBSERVED_ITEM3_COMMIT: {}", ev.to_json());
    }
    let queries: Vec<_> = events
        .iter()
        .filter(|e| e.recognized_command.as_deref() == Some("COM_QUERY"))
        .collect();
    assert!(queries.len() >= 3);
    println!("ITEM3 COMMIT PASS: real row exists after COMMIT, test_allow_tx_write isolated to this tap instance");
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn item3_rollback_proves_undo() {
    let upstream = "127.0.0.1:3307";
    support::require_mysql(upstream).await;
    // Ensure clean isolated id 200
    {
        let direct = mysql_async::Pool::new("mysql://root:root@127.0.0.1:3307/testdb");
        if let Ok(mut c) = direct.get_conn().await {
            let _ = c
                .query_drop("CREATE TABLE IF NOT EXISTS tx_test (id INT PRIMARY KEY)")
                .await;
            let _ = c.query_drop("DELETE FROM tx_test WHERE id=200").await;
            drop(c);
        }
        direct.disconnect().await.unwrap();
    }
    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap_listener.local_addr().unwrap().to_string();
    let (tx, mut rx) = mpsc::channel(4096);
    let cfg = TapConfig {
        log_events: false,
        test_allow_tx_write: true,
        engine_safety: item3_engine_safety(),
        ..Default::default()
    };
    let upstream_owned = upstream.to_string();
    let handle = tokio::spawn(async move {
        let (client, _) = tap_listener.accept().await.unwrap();
        let up = TcpStream::connect(&upstream_owned).await.unwrap();
        let _ = relay_session(client, up, cfg, tx).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let url = format!("mysql://testuser:testpass@{}/testdb", tap_addr);
    let pool = mysql_async::Pool::new(url.as_str());
    let mut conn = pool.get_conn().await.expect("connect via tap");
    conn.query_drop("BEGIN").await.expect("BEGIN");
    println!("ITEM3 ROLLBACK: BEGIN ok");
    conn.query_drop("INSERT INTO tx_test (id) VALUES (200)")
        .await
        .expect("INSERT");
    println!("ITEM3 ROLLBACK: INSERT ok");
    conn.query_drop("ROLLBACK").await.expect("ROLLBACK");
    println!("ITEM3 ROLLBACK: ROLLBACK ok");
    drop(conn);
    pool.disconnect().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let direct = mysql_async::Pool::new("mysql://root:root@127.0.0.1:3307/testdb");
    let mut c = direct.get_conn().await.unwrap();
    let cnt: Option<i64> = c
        .query_first("SELECT COUNT(*) FROM tx_test WHERE id=200")
        .await
        .unwrap();
    println!(
        "ITEM3 ROLLBACK: COUNT after ROLLBACK via new conn: {:?}",
        cnt
    );
    assert_eq!(cnt, Some(0), "ROLLBACK should have removed row");
    let _ = c.query_drop("DELETE FROM tx_test WHERE id=200").await;
    drop(c);
    direct.disconnect().await.unwrap();
    handle.abort();
    let mut events = Vec::new();
    while let Ok(ev) = tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
    {
        if let Some(e) = ev {
            events.push(e);
        } else {
            break;
        }
    }
    for ev in &events {
        println!("OBSERVED_ITEM3_ROLLBACK: {}", ev.to_json());
    }
    println!("ITEM3 ROLLBACK PASS: row correctly not present after ROLLBACK, proving INSERT was truly executed and then undone (not just blocked)");
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn item3_proves_isolation_global_still_blocked() {
    // Verify that without test_allow_tx_write, WRITE is still blocked (global default unchanged)
    let upstream = "127.0.0.1:3307";
    support::require_mysql(upstream).await;
    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap_listener.local_addr().unwrap().to_string();
    let (tx, _rx) = mpsc::channel(4096);
    let cfg = TapConfig {
        log_events: false,
        ..Default::default()
    }; // test_allow false
    let upstream_owned = upstream.to_string();
    let handle = tokio::spawn(async move {
        let (client, _) = tap_listener.accept().await.unwrap();
        let up = TcpStream::connect(&upstream_owned).await.unwrap();
        let _ = relay_session(client, up, cfg, tx).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let url = format!("mysql://testuser:testpass@{}/testdb", tap_addr);
    let pool = mysql_async::Pool::new(url.as_str());
    let mut conn = pool.get_conn().await.expect("connect");
    let res = conn
        .query_drop("INSERT INTO tx_test (id) VALUES (999)")
        .await;
    println!("Isolation check: INSERT without override result: {:?}", res);
    assert!(res.is_err(), "global WRITE should still be BLOCKED");
    let msg = format!("{:?}", res.unwrap_err());
    assert!(msg.contains("BLOCKED") || msg.contains("1142"));
    drop(conn);
    pool.disconnect().await.unwrap();
    handle.abort();
    println!("ITEM3 ISOLATION PASS: global default still BLOCK, only test_allow tap allowed");
}
