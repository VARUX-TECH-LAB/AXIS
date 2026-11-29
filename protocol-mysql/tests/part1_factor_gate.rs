//! Part I Gate: factor_attempt_count düzeltmesi doğrulaması
//! Üç hesap: t_single_fast (cached), t_single_cold (cold), t_two_factor (MFA)
//! Kabul: single fast/cold => factor 1, two_factor => factor 2 with plugin list

mod support;

use mysql_async::prelude::Queryable;
use protocol_mysql::tap::{relay_session, TapConfig};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

async fn run_via_tap(
    upstream: &str,
    user: &str,
    pass: &str,
    db: &str,
) -> (Vec<protocol_mysql::observed_event::ObservedEvent>, bool) {
    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap_listener.local_addr().unwrap();
    let (tx, mut rx) = mpsc::channel(2048);
    let cfg = TapConfig {
        log_events: false,
        ..Default::default()
    };
    let upstream_owned = upstream.to_string();
    let handle = tokio::spawn(async move {
        let (client, _) = tap_listener.accept().await.unwrap();
        let upstream_stream = tokio::net::TcpStream::connect(&upstream_owned)
            .await
            .unwrap();
        let _ = relay_session(client, upstream_stream, cfg, tx).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let url = format!("mysql://{}:{}@{}/{}", user, pass, tap_addr, db);
    let pool = mysql_async::Pool::new(url.as_str());
    let conn_res = pool.get_conn().await;
    let success = conn_res.is_ok();
    if let Ok(mut conn) = conn_res {
        let _: Option<i32> = conn.query_first("SELECT 1").await.unwrap_or(None);
        drop(conn);
        pool.disconnect().await.unwrap();
    } else {
        // still disconnect pool
        pool.disconnect().await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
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
    (events, success)
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn part1_single_fast() {
    let upstream = "127.0.0.1:3307";
    support::require_mysql(upstream).await;
    // Ensure t_single_fast exists and is cached (connect directly once)
    // Create via docker exec if not exists - we use direct mysql_async to create if needed
    // For now, assume docker exec already created; warm cache
    {
        let pool = mysql_async::Pool::new("mysql://root:root@127.0.0.1:3307/mysql");
        if let Ok(mut conn) = pool.get_conn().await {
            let _ = conn.query_drop("CREATE USER IF NOT EXISTS 't_single_fast'@'%' IDENTIFIED WITH caching_sha2_password BY 'pass1'").await;
            let _ = conn
                .query_drop("GRANT ALL ON *.* TO 't_single_fast'@'%'")
                .await;
            // warm cache
            drop(conn);
        }
        pool.disconnect().await.unwrap();
        // warm
        let pool2 = mysql_async::Pool::new("mysql://t_single_fast:pass1@127.0.0.1:3307/testdb");
        if let Ok(mut c) = pool2.get_conn().await {
            let _: Option<i32> = c.query_first("SELECT 1").await.unwrap();
            drop(c);
        }
        pool2.disconnect().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    let (events, success) = run_via_tap(upstream, "t_single_fast", "pass1", "testdb").await;
    assert!(success, "t_single_fast connect via tap failed");
    println!("=== t_single_fast RAW LOG ({} events) ===", events.len());
    for ev in &events {
        println!("{}", ev.to_json());
    }
    // Find auth events
    let auth_events: Vec<_> = events
        .iter()
        .filter(|e| e.connection_phase == "AuthInProgress")
        .collect();
    println!("AuthInProgress count: {}", auth_events.len());
    // Check factor count: should be 1
    let max_factor = events
        .iter()
        .filter_map(|e| e.factor_attempt_count)
        .max()
        .unwrap_or(0);
    println!("max factor_attempt_count: {}", max_factor);
    let plugins: Vec<_> = events
        .iter()
        .filter_map(|e| e.auth_plugin_per_factor.clone())
        .flatten()
        .collect();
    println!("plugins observed: {:?}", plugins);
    // For single factor, max should be 1
    assert_eq!(
        max_factor, 1,
        "t_single_fast factor should be 1, got {}",
        max_factor
    );
    // Check that all auth events have same plugin list len 1
    for ev in events.iter().filter(|e| e.auth_plugin_per_factor.is_some()) {
        assert_eq!(ev.auth_plugin_per_factor.as_ref().unwrap().len(), 1);
        assert_eq!(
            ev.auth_plugin_per_factor.as_ref().unwrap()[0],
            "caching_sha2_password"
        );
    }
    // Also ensure COM_QUERY observed
    assert!(events
        .iter()
        .any(|e| e.recognized_command.as_deref() == Some("COM_QUERY")));
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn part1_single_cold() {
    let upstream = "127.0.0.1:3307";
    support::require_mysql(upstream).await;
    // Recreate user to force cold (cache miss)
    {
        let pool = mysql_async::Pool::new("mysql://root:root@127.0.0.1:3307/mysql");
        if let Ok(mut conn) = pool.get_conn().await {
            let _ = conn
                .query_drop("DROP USER IF EXISTS 't_single_cold'@'%'")
                .await;
            let _ = conn.query_drop("CREATE USER 't_single_cold'@'%' IDENTIFIED WITH caching_sha2_password BY 'pass2'").await;
            let _ = conn
                .query_drop("GRANT ALL ON *.* TO 't_single_cold'@'%'")
                .await;
            drop(conn);
        }
        pool.disconnect().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    let (events, success) = run_via_tap(upstream, "t_single_cold", "pass2", "testdb").await;
    assert!(success, "t_single_cold connect failed");
    println!("=== t_single_cold RAW LOG ({} events) ===", events.len());
    for ev in &events {
        println!("{}", ev.to_json());
    }
    let max_factor = events
        .iter()
        .filter_map(|e| e.factor_attempt_count)
        .max()
        .unwrap_or(0);
    println!("max factor: {}", max_factor);
    assert_eq!(
        max_factor, 1,
        "t_single_cold factor should be 1 even with cold path (RSA), got {}",
        max_factor
    );
    // Cold path may have more server auth packets (RSA key exchange) but still same plugin
    for ev in events.iter().filter(|e| e.auth_plugin_per_factor.is_some()) {
        assert_eq!(ev.auth_plugin_per_factor.as_ref().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn part1_two_factor_synthetic() {
    // Synthetic MFA test: directly test ConnectionState with two distinct plugins
    let mut state = protocol_mysql::connection_state::ConnectionState::new();
    let handshake = b"\x0a5.7.0\x00\x01\x00\x00\x00\x01caching_sha2_password\x00".to_vec();
    state.observe_with_payload(
        protocol_mysql::connection_state::ConnectionEvent::ServerHandshake,
        &handshake,
    );
    state.observe(protocol_mysql::connection_state::ConnectionEvent::ClientHandshakeResponse);
    assert_eq!(state.factor_attempt_count, 1);
    assert_eq!(
        state.auth_plugin_per_factor(),
        vec!["caching_sha2_password"]
    );
    // Simulate server AuthSwitch to second factor sha256_password
    let mut switch = vec![0xFE];
    switch.extend_from_slice(b"sha256_password\x00");
    switch.extend_from_slice(b"seed");
    state.observe_with_payload(
        protocol_mysql::connection_state::ConnectionEvent::ServerAuthChallenge,
        &switch,
    );
    assert_eq!(state.factor_attempt_count, 2);
    assert_eq!(
        state.auth_plugin_per_factor(),
        vec!["caching_sha2_password", "sha256_password"]
    );
    // More data for same factor should not increment
    state.observe_with_payload(
        protocol_mysql::connection_state::ConnectionEvent::ServerAuthChallenge,
        &[0x01, 0x02],
    );
    assert_eq!(state.factor_attempt_count, 2);
    state.observe_with_payload(
        protocol_mysql::connection_state::ConnectionEvent::ClientAuthResponse,
        b"resp",
    );
    assert_eq!(state.factor_attempt_count, 2);
    // Success
    state.observe(protocol_mysql::connection_state::ConnectionEvent::ServerAuthSuccess);
    assert_eq!(
        state.phase(),
        protocol_mysql::connection_state::ConnectionPhase::CommandReady
    );
    println!(
        "Synthetic MFA: factor {} plugins {:?}",
        state.factor_attempt_count,
        state.auth_plugin_per_factor()
    );
    assert_eq!(state.factor_attempt_count, 2);
    assert_eq!(
        state.auth_plugin_per_factor(),
        vec!["caching_sha2_password", "sha256_password"]
    );
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL Community lab on port 3307"]
async fn part1_community_rejects_two_password_factors() {
    support::require_mysql("127.0.0.1:3307").await;
    let pool = mysql_async::Pool::new("mysql://root:root@127.0.0.1:3307/mysql");
    let mut conn = pool.get_conn().await.expect("connect to the MySQL lab");
    conn.query_drop("DROP USER IF EXISTS 't_two_factor'@'%'")
        .await
        .unwrap();
    let error = conn
        .query_drop("CREATE USER 't_two_factor'@'%' IDENTIFIED WITH caching_sha2_password BY 'pass1' AND IDENTIFIED WITH sha256_password BY 'pass2'")
        .await
        .expect_err("the Community lab must reject the unsupported second factor");
    assert!(
        matches!(&error, mysql_async::Error::Server(server) if server.code == 4052),
        "expected the MySQL MFA limitation (4052), got {error}"
    );
    println!("Community server rejected the second password factor: {error}");
    drop(conn);
    pool.disconnect().await.unwrap();
}
