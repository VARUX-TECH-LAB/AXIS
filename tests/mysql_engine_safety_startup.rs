//! Exercise the shipped binary: config validation precedes listening, and an
//! explicit opt-out requires a verified signed WAL record before listening.
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use mysql_async::prelude::Queryable;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use varux_db_guard::audit::evidence_package::write_evidence_keypair_files;
use varux_db_guard::audit::signing::epoch_log_path_for_wal;
use varux_db_guard::audit::verifier::verify_audit_log_with_epochs;

struct Fixture {
    dir: PathBuf,
    port: u16,
}

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("axis612-startup-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        Self {
            dir,
            port: socket.local_addr().unwrap().port(),
        }
    }

    fn command(&self) -> Command {
        let keys = write_evidence_keypair_files(&self.dir.join("keys"), false).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_axis-mysql-tap"));
        command
            .current_dir(&self.dir)
            .args([format!("127.0.0.1:{}", self.port), "127.0.0.1:3307".into()])
            .arg(self.dir.join("audit.wal"))
            .arg(keys.private_key_path)
            .env_remove("AXIS_MYSQL_ENGINE_SAFETY")
            .env_remove("AXIS_MYSQL_INTROSPECTION_USER")
            .env_remove("AXIS_MYSQL_INTROSPECTION_PASSWORD")
            .env_remove("AXIS_MYSQL_APPROVAL_TTY")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    }

    fn verify_disabled_record(&self) {
        let wal = self.dir.join("audit.wal");
        let report = verify_audit_log_with_epochs(&wal, epoch_log_path_for_wal(&wal)).unwrap();
        assert!(report.ok, "{report:?}");
        let events: Vec<Value> = std::fs::read_to_string(wal)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            events
                .iter()
                .filter(|event| event["payload"]["event_type"] == "EngineSafetyDisabled")
                .count(),
            1
        );
        println!(
            "SIGNED_OPTOUT verified_events={} signature_verified=true",
            report.verified_events
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}

async fn listening(child: &mut Child, port: u16) -> String {
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut log = String::new();
        while let Some(line) = lines.next_line().await.unwrap() {
            log.push_str(&line);
            log.push('\n');
            if line.contains("listening on") {
                tokio::spawn(async move { while lines.next_line().await.unwrap().is_some() {} });
                loop {
                    if tokio::net::TcpStream::connect(("127.0.0.1", port))
                        .await
                        .is_ok()
                    {
                        return log;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
        panic!("binary exited before listening: {log}");
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn default_without_introspection_refuses_startup() {
    let fixture = Fixture::new();
    let output = fixture.command().output().await.unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("AXIS_MYSQL_INTROSPECTION_USER"), "{error}");
    assert!(error.contains("refusing to start"), "{error}");
    assert!(tokio::net::TcpStream::connect(("127.0.0.1", fixture.port))
        .await
        .is_err());
    assert!(!fixture.dir.join("audit.wal").exists());
}

#[tokio::test]
async fn explicit_off_warns_and_commits_signed_event_before_listening() {
    let fixture = Fixture::new();
    let mut child = fixture
        .command()
        .env("AXIS_MYSQL_ENGINE_SAFETY", "off")
        .spawn()
        .unwrap();
    let log = listening(&mut child, fixture.port).await;
    assert!(
        log.contains("WARN") && log.contains("MYSQL ENGINE SAFETY DISABLED"),
        "{log}"
    );
    fixture.verify_disabled_record();
    child.kill().await.unwrap();
    child.wait().await.unwrap();
}

#[tokio::test]
#[ignore = "requires disposable real MySQL 8.4 on 3307"]
async fn real_mysql_binary_default_denies_batch_and_explicit_off_allows_it() {
    let table = format!("phase612_startup_{}", uuid::Uuid::new_v4().simple());
    let mut admin = mysql_async::Conn::new(
        mysql_async::Opts::from_url("mysql://root:root@127.0.0.1:3307/testdb").unwrap(),
    )
    .await
    .unwrap();
    admin
        .query_drop(format!("CREATE TABLE {table} (id INT) ENGINE=InnoDB"))
        .await
        .unwrap();
    admin
        .query_drop(format!("INSERT INTO {table} VALUES (7)"))
        .await
        .unwrap();
    for enabled in [true, false] {
        let fixture = Fixture::new();
        let mut command = fixture.command();
        if enabled {
            command
                .env("AXIS_MYSQL_INTROSPECTION_USER", "axis_meta")
                .env("AXIS_MYSQL_INTROSPECTION_PASSWORD", "axis_meta_pass_2026");
        } else {
            command.env("AXIS_MYSQL_ENGINE_SAFETY", "off");
        }
        let mut child = command.spawn().unwrap();
        let log = listening(&mut child, fixture.port).await;
        if !enabled {
            assert!(log.contains("MYSQL ENGINE SAFETY DISABLED"));
            fixture.verify_disabled_record();
        }
        let opts = mysql_async::Opts::from_url(&format!(
            "mysql://testuser:testpass@127.0.0.1:{}/testdb",
            fixture.port
        ))
        .unwrap();
        let mut conn = mysql_async::Conn::new(opts).await.unwrap();
        let version: Option<String> = conn.query_first("SELECT @@version").await.unwrap();
        assert!(version.as_ref().unwrap().starts_with("8.4."));
        if enabled {
            let row: Option<u64> = conn
                .query_first(format!("SELECT id FROM {table}"))
                .await
                .unwrap();
            assert_eq!(row, Some(7));
            println!("MYSQL84 default_on=true configured_catalog_read=ALLOW");
        }
        let result = conn.query::<u64, _>("SELECT 1; SELECT 2").await;
        if enabled {
            let error = result.unwrap_err().to_string();
            assert!(
                error.contains("engine.multi_statement_hard_deny"),
                "{error}"
            );
            println!("MYSQL84 default_on=true version={version:?} batch=BLOCK reason={error}");
        } else {
            assert_eq!(result.unwrap(), [1]);
            println!("MYSQL84 explicit_off=true version={version:?} batch=ALLOW");
        }
        let alive: Option<u64> = conn.query_first("SELECT 1").await.unwrap();
        assert_eq!(alive, Some(1));
        conn.disconnect().await.unwrap();
        child.kill().await.unwrap();
        child.wait().await.unwrap();
    }
    admin
        .query_drop(format!("DROP TABLE {table}"))
        .await
        .unwrap();
    admin.disconnect().await.unwrap();
}
