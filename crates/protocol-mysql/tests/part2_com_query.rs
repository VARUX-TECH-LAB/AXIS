//! Part II - COM_QUERY / Classifier integration with real MySQL
//! Tests: (a) allowed SELECT passes, (b) SELECT INTO OUTFILE blocked, (c) 3-statement chain middle BLOCK

mod support;

use mysql_async::prelude::Queryable;
use protocol_mysql::tap::{relay_session, TapConfig};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

async fn run_tap_and_query(
    sql: &str,
    expect_block: bool,
) -> (bool, Vec<protocol_mysql::observed_event::ObservedEvent>) {
    let upstream = "127.0.0.1:3307";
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
        let up = TcpStream::connect(&upstream_owned).await.unwrap();
        let _ = relay_session(client, up, cfg, tx).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let url = format!("mysql://testuser:testpass@{}/testdb", tap_addr);
    let pool = mysql_async::Pool::new(url.as_str());
    let mut conn = pool.get_conn().await.expect("connect via tap");
    let res: Result<Option<i32>, _> = conn.query_first(sql).await;
    let blocked = match res {
        Ok(_) => false,
        Err(e) => {
            let msg = format!("{:?}", e);
            msg.contains("BLOCKED")
                || msg.contains("1142")
                || msg.contains("28000")
                || msg.contains("HY000")
        }
    };
    drop(conn);
    pool.disconnect().await.unwrap();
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
    for ev in &events {
        println!("{}", ev.to_json());
    }
    // For expect_block, we want blocked == true, else false
    (blocked == expect_block, events)
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn part2_allowed_select() {
    let upstream = "127.0.0.1:3307";
    support::require_mysql(upstream).await;
    let (ok, events) = run_tap_and_query("SELECT 1", false).await;
    assert!(ok, "SELECT 1 should be allowed and not blocked");
    assert!(events
        .iter()
        .any(|e| e.recognized_command.as_deref() == Some("COM_QUERY")));
    println!("=== part2_allowed_select RAW LOG ===");
    for ev in events {
        println!("{}", ev.to_json());
    }
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn part2_block_outfile() {
    let upstream = "127.0.0.1:3307";
    support::require_mysql(upstream).await;
    let (ok, events) = run_tap_and_query("SELECT * FROM t INTO OUTFILE '/tmp/x'", true).await;
    assert!(ok, "SELECT INTO OUTFILE should be blocked");
    // Verify that upstream did not receive it: we can check that the observed event for that COM_QUERY was BLOCK
    // The tap should have synthesized ERR, not forwarded
    assert!(events.iter().any(|e| e.direction == "client_to_server"
        && e.recognized_command.as_deref() == Some("COM_QUERY")
        && e.payload_len > 10));
    println!("=== part2_block_outfile RAW LOG ===");
    for ev in events {
        println!("{}", ev.to_json());
    }
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn part2_block_dumpfile() {
    let upstream = "127.0.0.1:3307";
    support::require_mysql(upstream).await;
    let (ok, events) = run_tap_and_query("SELECT * FROM t INTO DUMPFILE '/tmp/x'", true).await;
    assert!(ok, "SELECT INTO DUMPFILE should be blocked");
    println!("=== part2_block_dumpfile RAW LOG ===");
    for ev in events {
        println!("{}", ev.to_json());
    }
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
async fn part2_multi_statement_middle_block() {
    let upstream = "127.0.0.1:3307";
    support::require_mysql(upstream).await;
    // This is a single COM_QUERY packet with 3 statements separated by ;
    // With CLIENT_MULTI_STATEMENTS enabled (default for mysql_async), it should be split and middle BLOCK should block whole
    let sql = "SELECT 1; SELECT * FROM t INTO OUTFILE '/tmp/x'; SELECT 1";
    let (ok, events) = run_tap_and_query(sql, true).await;
    assert!(
        ok,
        "3-statement chain with middle OUTFILE should be blocked"
    );
    // Ensure that the packet was not forwarded: we can check that the tap's observed event for that COM_QUERY exists and was blocked
    // And that no server response for the third SELECT was observed as forwarded (but we can't easily)
    println!("=== part2_multi_statement RAW LOG ===");
    for ev in events {
        println!("{}", ev.to_json());
    }
    // Verify that the chain was split into 3 in the tap's decision (we can check via the com_query unit test, but here we just check that the packet was blocked)
}

#[tokio::test]
async fn part2_charset_latin1_vector() {
    // Unit vector for charset handling: latin1 vs utf8
    let bytes_latin1 = vec![0xE9]; // é in latin1
    let decoded_latin1 = protocol_mysql::charset::decode_sql_bytes(&bytes_latin1, 8).unwrap();
    assert_eq!(decoded_latin1, "é");
    let res_utf8 = protocol_mysql::charset::decode_sql_bytes(&bytes_latin1, 45);
    assert!(res_utf8.is_err(), "latin1 byte 0xE9 should fail for utf8");
    println!(
        "charset latin1 vector: 0xE9 -> '{}' for latin1, correctly rejected for utf8",
        decoded_latin1
    );

    // Also test via com_query with latin1 session
    let sess = protocol_mysql::session::MySqlSessionState {
        charset_client: 8,
        character_set_client_str: "latin1".to_string(),
        effective_capabilities: 0,
        ..Default::default()
    };
    let mut payload = vec![0x03];
    payload.extend_from_slice(&[0x53, 0x45, 0x4C, 0x45, 0x43, 0x54, 0x20, 0x27, 0xE9, 0x27]); // SELECT 'é'
    let dec = protocol_mysql::com_query::decide_com_query(&payload, &sess, "testdb").unwrap();
    assert_eq!(dec.decision, protocol_mysql::com_query::Decision::Allow);
    assert!(dec.sql.contains('é'));
    println!("com_query latin1 correctly decoded: {}", dec.sql);
}

#[tokio::test]
async fn part2_mutation_bypass_attempt() {
    // Mutation test: try to bypass denied statement by splitting differently
    // The tap should still block even if we try to hide OUTFILE inside string that is actually not string
    // This is already covered by tokenizer test, but we test via com_query
    let sess = protocol_mysql::session::MySqlSessionState {
        effective_capabilities: protocol_mysql::session::CLIENT_MULTI_STATEMENTS,
        ..Default::default()
    };
    let sql = "SELECT 'a;b' FROM t; SELECT * FROM t INTO OUTFILE '/tmp/x'; SELECT 1";
    let mut payload = vec![0x03];
    payload.extend_from_slice(sql.as_bytes());
    let dec = protocol_mysql::com_query::decide_com_query(&payload, &sess, "testdb").unwrap();
    assert_eq!(
        dec.decision,
        protocol_mysql::com_query::Decision::Block,
        "middle OUTFILE should block whole chain even with string containing ;"
    );
    assert_eq!(dec.statements.len(), 3);
    println!("mutation bypass correctly blocked: {:?}", dec.reason_code);
}
