use std::fs;
use std::process::Command;

use serde_json::{json, Value};
use uuid::Uuid;
use varux_db_guard::audit::logger::{request_received_event, AuditLogger};
use varux_db_guard::audit::signing::epoch_log_path_for_wal;
use varux_db_guard::gate::classifier::{
    fingerprint_sql, normalize_sql, Operation, QueryType, ScopeEstimate, SqlTarget,
};
use varux_db_guard::gate::types::{ActorType, RequestContext};

#[test]
fn standalone_audit_verifier_passes_without_private_key_and_fails_after_tamper() {
    let dir = std::env::temp_dir().join(format!("axis-audit-verify-it-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).expect("create temp dir");
    let wal_path = dir.join("audit.wal");
    let epochs_path = epoch_log_path_for_wal(&wal_path);

    {
        let logger = AuditLogger::new(&wal_path).expect("audit logger");
        logger
            .log(request_received_event(&request_context(1)))
            .expect("event 1");
        logger
            .log(request_received_event(&request_context(2)))
            .expect("event 2");
    }

    let verifier =
        std::env::var("CARGO_BIN_EXE_axis-audit-verify").expect("CARGO_BIN_EXE_axis-audit-verify");
    let pass = Command::new(&verifier)
        .arg("--epochs")
        .arg(&epochs_path)
        .arg(&wal_path)
        .output()
        .expect("run verifier pass");
    assert!(
        pass.status.success(),
        "verifier should pass: stderr={}",
        String::from_utf8_lossy(&pass.stderr)
    );

    let mut events = read_events(&wal_path);
    events[1]["actor"] = json!("tampered-actor");
    write_events(&wal_path, &events);

    let fail = Command::new(&verifier)
        .arg("--epochs")
        .arg(&epochs_path)
        .arg(&wal_path)
        .output()
        .expect("run verifier fail");
    assert!(
        !fail.status.success(),
        "tampered WAL must fail verification"
    );
    assert!(String::from_utf8_lossy(&fail.stderr).contains("event_hash_mismatch"));

    let _ = fs::remove_dir_all(&dir);
}

fn request_context(index: usize) -> RequestContext {
    let sql = format!("INSERT INTO accounts(id, name) VALUES ({index}, 'alice')");
    let normalized = normalize_sql(&sql);
    RequestContext {
        request_id: Uuid::new_v4(),
        actor: format!("actor-{index}"),
        actor_type: Some(ActorType::Human),
        app: "integration-test".to_string(),
        tenant: "tenant-a".to_string(),
        role: "dba".to_string(),
        host: "localhost".to_string(),
        env: "prod".to_string(),
        session_id: None,
        prepared_statement: None,
        sql,
        sql_normalized: normalized.clone(),
        sql_fingerprint: fingerprint_sql(&normalized),
        query_type: QueryType::Write,
        operation: Operation::Insert,
        target: SqlTarget {
            db: Some("prod_main".to_string()),
            schema: Some("public".to_string()),
            table: Some("accounts".to_string()),
        },
        scope: ScopeEstimate::Single,
        risk_signals: vec!["prod_write".to_string()],
        params: None,
        trusted_context: None,
        identity_conflicts: Vec::new(),
    }
}

fn read_events(path: &std::path::Path) -> Vec<Value> {
    fs::read_to_string(path)
        .expect("read audit log")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("parse audit event"))
        .collect()
}

fn write_events(path: &std::path::Path, events: &[Value]) {
    let mut contents = String::new();
    for event in events {
        contents.push_str(&serde_json::to_string(event).expect("serialize event"));
        contents.push('\n');
    }
    fs::write(path, contents).expect("write audit log");
}
