use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::json;
use uuid::Uuid;
use varux_db_guard::audit::logger::{pg_hba_drift_detected_event, AuditLogger};
use varux_db_guard::audit::signing::epoch_log_path_for_wal;

#[test]
fn pg_hba_drift_event_is_signed_and_verifiable_by_standalone_verifier() {
    let dir = unique_temp_dir("axis-pg-hba-drift");
    fs::create_dir_all(&dir).expect("create temp dir");
    let wal_path = dir.join("audit.wal");
    let epochs_path = epoch_log_path_for_wal(&wal_path);

    let logger = AuditLogger::new(&wal_path).expect("audit logger");
    logger
        .log(pg_hba_drift_detected_event(
            "local",
            json!({
                "target_database": "prod_main",
                "target_user": "varux",
                "proxy_cidr": "10.2.0.0/24",
                "baseline_fingerprint": "before",
                "current_fingerprint": "after",
                "unsafe_findings": [{
                    "line_number": 1,
                    "reason": "auth_method_not_cert:trust",
                    "rule_identity": "line 1"
                }],
                "added_rule_identities": ["line 1"],
                "removed_rule_identities": [],
                "external_enforcement_boundary": "AXIS cannot force pg_hba.conf, firewall, security-group, or routing changes. It enforces its own TLS boundaries and detects/report bypass-permitting external configuration."
            }),
        ))
        .expect("write drift event");

    let event = first_event(&wal_path);
    assert_eq!(event["event_type"], json!("AXIS_PG_HBA_DRIFT_DETECTED"));
    assert!(event["key_id"].as_str().is_some());
    assert!(event["signature"].as_str().is_some());

    let verifier =
        std::env::var("CARGO_BIN_EXE_axis-audit-verify").expect("axis-audit-verify binary");
    let output = Command::new(verifier)
        .arg("--epochs")
        .arg(&epochs_path)
        .arg(&wal_path)
        .output()
        .expect("run verifier");
    assert!(
        output.status.success(),
        "verifier failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}

fn first_event(path: &Path) -> serde_json::Value {
    let contents = fs::read_to_string(path).expect("read WAL");
    serde_json::from_str(contents.lines().next().expect("first line")).expect("event JSON")
}

fn unique_temp_dir(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("{}-{}", prefix, Uuid::new_v4()))
}
