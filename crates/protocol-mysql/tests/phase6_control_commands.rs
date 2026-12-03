//! Real MySQL 8.4 plus PyMySQL auth; synthetic command frames are intentional.
#[path = "support/audit.rs"]
mod audit_fixture;
mod support;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use protocol_mysql::approval::ApprovalGate;
use protocol_mysql::audit::AuditEvent;
use protocol_mysql::engine_metadata::EngineMetadataResolver;
use protocol_mysql::tap::{relay_session_linked, TapConfig, TapSessionLinks};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::mpsc;

async fn run(scenario: &str) {
    support::require_mysql("127.0.0.1:3307").await;
    let mut cfg = TapConfig::default();
    cfg.engine_safety.enabled = true;
    cfg.mysql_policy = protocol_mysql::policy_bridge::MysqlPolicyRuntime::from_engine(
        protocol_mysql::policy_bridge::MysqlPolicyEngine::from_bytes(
            br#"{"schema_version":"1.0","policy_version":"control-e2e-permissive","defaults":{"read":"ALLOW","write":"ALLOW","ddl":"ALLOW"},"write_rules":[]}"#,
        ).unwrap(),
    );
    let counter = Arc::new(AtomicU64::new(0));
    let (audit_tx, mut audit_rx) = mpsc::channel(128);
    let signed_audit = audit_fixture::sink();
    let links = TapSessionLinks {
        resolver: EngineMetadataResolver::new("127.0.0.1".to_owned(), 3307, &cfg.engine_safety),
        gate: Arc::new(ApprovalGate::new(8)),
        upstream_forward_bytes: counter.clone(),
        audit_tx: Some(audit_tx),
        audit_sink: Some(signed_audit.clone()),
        approval_writer: Some(signed_audit),
        config: cfg.engine_safety.clone(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let relay = tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let upstream = TcpStream::connect("127.0.0.1:3307").await.unwrap();
        let (tx, _rx) = mpsc::channel(1024);
        relay_session_linked(client, upstream, cfg, tx, Some(links))
            .await
            .unwrap();
    });
    let python = std::env::var("AXIS_TEST_PYTHON").unwrap_or_else(|_| "python3".to_owned());
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/phase6_control_commands.py");
    let mut child = Command::new(python)
        .arg(script)
        .arg(port.to_string())
        .arg(scenario)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut before = None;
    let mut measured = 0;
    let mut alive = false;
    while let Some(line) = tokio::time::timeout(Duration::from_secs(30), lines.next_line())
        .await
        .unwrap()
        .unwrap()
    {
        println!("MYSQL84 {scenario} {line}");
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        if value["before"].is_string() {
            assert!(before.is_none());
            before = Some((
                counter.load(Ordering::SeqCst),
                value["expected_bytes"].as_u64().unwrap(),
            ));
            input.write_all(b"go\n").await.unwrap();
        } else if let Some(command) = value["after"].as_str() {
            let (start, expected) = before.take().unwrap();
            let delta = counter.load(Ordering::SeqCst) - start;
            println!("WIRE {scenario} {command} upstream_bytes={delta} expected={expected}");
            assert_eq!(delta, expected, "{scenario}/{command}");
            measured += 1;
            input.write_all(b"go\n").await.unwrap();
        }
        alive |= value["tap_select_1"] == "alive";
    }
    assert!(child.wait().await.unwrap().success());
    assert_eq!(
        measured,
        if scenario.starts_with("set_option") {
            2
        } else {
            1
        }
    );
    assert!(alive);
    tokio::time::timeout(Duration::from_secs(5), relay)
        .await
        .unwrap()
        .unwrap();
    let mut events = Vec::new();
    while let Ok(event) = audit_rx.try_recv() {
        println!("AUDIT {}", event.to_json());
        events.push(event);
    }
    let command = match scenario {
        "process_kill" => "COM_PROCESS_KILL",
        "empty" => "EMPTY_OR_UNKNOWN",
        _ => "COM_SET_OPTION",
    };
    assert!(events.iter().any(|e| matches!(e, AuditEvent::ControlCommandDecision { command: actual, .. } if actual == command)));
}

#[tokio::test]
#[ignore = "requires AXIS_E2E=1, MySQL 8.4 on 3307, and PyMySQL 1.1.2"]
async fn process_kill_denied_victim_alive() {
    run("process_kill").await;
}
#[tokio::test]
#[ignore = "requires AXIS_E2E=1, MySQL 8.4 on 3307, and PyMySQL 1.1.2"]
async fn set_option_without_handshake_multi_still_denies_batch() {
    run("set_option_single").await;
}
#[tokio::test]
#[ignore = "requires AXIS_E2E=1, MySQL 8.4 on 3307, and PyMySQL 1.1.2"]
async fn set_option_with_handshake_multi_still_denies_batch() {
    run("set_option_multi").await;
}
#[tokio::test]
#[ignore = "requires AXIS_E2E=1, MySQL 8.4 on 3307, and PyMySQL 1.1.2"]
async fn empty_command_denied_zero_upstream_bytes() {
    run("empty").await;
}
