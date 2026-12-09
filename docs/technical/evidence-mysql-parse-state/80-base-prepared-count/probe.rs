use std::{sync::Arc, time::Duration};
use mysql_async::{prelude::Queryable, Conn, Opts};
use protocol_mysql::{tap::{relay_session, TapConfig}, engine_metadata::EngineSafetyConfig};
use tokio::{net::{TcpListener, TcpStream}, sync::mpsc};
use varux_db_guard::audit::{logger::AuditLogger, mysql_transport::new_signed_audit};

#[tokio::main]
async fn main() {
    let evidence = std::path::PathBuf::from(std::env::args().nth(1).expect("evidence directory"));
    std::fs::create_dir_all(&evidence).unwrap();
    let mut admin = Conn::new(Opts::from_url("mysql://root:root@127.0.0.1:3307/testdb").unwrap()).await.unwrap();
    let facts: Option<(String,String,String)> = admin.query_first("SELECT VERSION(), @@GLOBAL.sql_mode, @@GLOBAL.init_connect").await.unwrap();
    println!("MYSQL_FACTS {}", serde_json::to_string(&facts).unwrap());
    for path in ["jdbc_lifecycle_replay", "go_modes_replay"] {
        let table = format!("countcheck_{}", uuid::Uuid::new_v4().simple());
        admin.query_drop(format!("CREATE TABLE {table} (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB")).await.unwrap();
        admin.query_drop(format!("INSERT INTO {table} VALUES (1, 'existing-row')")).await.unwrap();
        let before: u64 = admin.query_first(format!("SELECT COUNT(*) FROM {table}")).await.unwrap().unwrap();
        let wal = evidence.join(format!("{path}.wal"));
        let audit = new_signed_audit(Arc::new(AuditLogger::new(&wal).unwrap()), 1024, Duration::from_secs(2));
        let config = TapConfig {
            log_events: false,
            event_channel_capacity: 8192,
            engine_safety: EngineSafetyConfig {
                enabled: true,
                introspection_user: Some("axis_meta".into()),
                introspection_password: Some("axis_meta_pass_2026".into()),
                approval_timeout: Duration::from_secs(5),
                ..Default::default()
            },
            test_allow_write_tables: vec![table.clone()],
            audit_sink: Some(audit.clone()),
            approval_writer: Some(audit.clone()),
            ..Default::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut rx) = mpsc::channel(8192);
        let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });
        let relay = tokio::spawn(async move {
            let (client, _) = listener.accept().await.unwrap();
            let upstream = TcpStream::connect("127.0.0.1:3307").await.unwrap();
            relay_session(client, upstream, config, tx).await
        });
        let url = format!("mysql://testuser:testpass@{addr}/testdb");
        let mut conn = Conn::new(Opts::from_url(&url).unwrap()).await.unwrap();
        conn.query_drop("SET NAMES utf8mb4").await.unwrap();
        conn.query_drop("SELECT 1").await.unwrap();
        let sql = format!("INSERT INTO {table} VALUES (?, ?)");
        let stmt = conn.prep(&sql).await.unwrap();
        println!("PREPARE_OK path={path} sql={sql:?} statement_id={}", stmt.id());
        let result = conn.exec_drop(&stmt, (2, "prepared-check")).await;
        let after: u64 = admin.query_first(format!("SELECT COUNT(*) FROM {table}")).await.unwrap().unwrap();
        let error = result.as_ref().err().map(ToString::to_string);
        let blocked = matches!(&result, Err(mysql_async::Error::Server(e)) if e.code == 1142 && e.message.contains("write_blocked_at_execute"));
        let row = serde_json::json!({"path":path,"driver":"mysql_async replay, as in phase_g_compat","table":table,"sql":sql,"prepare_ok":true,"execute_blocked":blocked,"execute_error":error,"count_before":before,"count_after":after,"row_delta":after as i64-before as i64});
        std::fs::write(evidence.join(format!("{path}.json")), serde_json::to_string_pretty(&row).unwrap()).unwrap();
        println!("COUNT_CHECK {row}");
        if after != before || result.is_ok() {
            eprintln!("STOP: unexpected execution success or row change; table retained");
            std::process::exit(42);
        }
        assert!(blocked, "must receive the Execute-phase write deny: {error:?}");
        conn.close(stmt).await.unwrap();
        conn.disconnect().await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), relay).await.unwrap().unwrap().unwrap();
        drain.await.unwrap();
        audit.flush().await.unwrap();
        admin.query_drop(format!("DROP TABLE {table}")).await.unwrap();
    }
    admin.disconnect().await.unwrap();
}
