use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use varux_db_guard::audit::verifier::verify_audit_log_with_epochs;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/audit-historical-v0")
}

#[test]
fn historical_v0_from_unmodified_42af561_verifies_across_two_signing_epochs() {
    let dir = fixture_dir();
    for line in fs::read_to_string(dir.join("SHA256SUMS")).unwrap().lines() {
        let (expected, name) = line.split_once("  ").unwrap();
        let actual = format!("{:x}", Sha256::digest(fs::read(dir.join(name)).unwrap()));
        assert_eq!(actual, expected, "frozen historical bytes changed: {name}");
    }

    let report = verify_audit_log_with_epochs(dir.join("audit.log"), dir.join("epochs.log"))
        .expect("read historical fixture");
    assert!(report.ok, "historical chain failed: {report:?}");
    assert_eq!(report.total_events, 24);
    assert_eq!(report.verified_events, 24);
    assert_eq!(
        report.last_event_hash.as_deref(),
        Some("b73d6b132968309e1ffb088da4e4e9a101c2fdeb07b9570fe02acfbb3f03b8e0")
    );
    let events: Vec<Value> = fs::read_to_string(dir.join("audit.log"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let epochs: Vec<Value> = fs::read_to_string(dir.join("epochs.log"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(epochs.len(), 2);
    assert_eq!(events[0]["key_id"], epochs[0]["key_id"]);
    assert_eq!(events[12]["key_id"], epochs[1]["key_id"]);
    assert_eq!(events[12]["previous_hash"], events[11]["event_hash"]);
    assert_eq!(
        events
            .iter()
            .map(|e| e["key_id"].as_str().unwrap())
            .collect::<HashSet<_>>()
            .len(),
        2
    );
    assert!(events
        .iter()
        .all(|e| e.get("effective_policy_id").is_none() && e.get("build_commit").is_none()));
    println!(
        "historical_verified_events=24 signing_epochs=2 last_event_hash={}",
        report.last_event_hash.unwrap()
    );
}

fn verify_one_byte_change(needle: &[u8], offset_in_needle: usize, replacement: u8, code: &str) {
    let dir = fixture_dir();
    let source = fs::read(dir.join("audit.log")).unwrap();
    let mut changed = source.clone();
    let offset = source
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap()
        + offset_in_needle;
    assert_ne!(changed[offset], replacement);
    changed[offset] = replacement;
    assert_eq!(
        source.iter().zip(&changed).filter(|(a, b)| a != b).count(),
        1
    );
    // The negative case remains valid JSON, so rejection exercises integrity checks.
    for line in std::str::from_utf8(&changed).unwrap().lines() {
        serde_json::from_str::<Value>(line).unwrap();
    }
    let path = std::env::temp_dir().join(format!("axis-historical-tamper-{}.log", Uuid::new_v4()));
    fs::write(&path, changed).unwrap();
    let report = verify_audit_log_with_epochs(&path, dir.join("epochs.log"));
    fs::remove_file(&path).unwrap();
    let report = report.unwrap();
    assert!(!report.ok, "one-byte historical mutation was accepted");
    assert_eq!(report.error_code.as_deref(), Some(code));
    assert_eq!(report.broken_at_line, Some(1));
    println!("historical_one_byte_rejected offset={offset} code={code} line=1");
}

#[test]
fn historical_v0_rejects_one_changed_actor_byte() {
    verify_one_byte_change(b"historical-test-actor-1", 0, b'j', "event_hash_mismatch");
}

#[test]
fn historical_v0_rejects_one_changed_signature_byte() {
    let needle = b"\"signature\":\"";
    let source = fs::read(fixture_dir().join("audit.log")).unwrap();
    let offset = source
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap()
        + needle.len();
    let replacement = if source[offset] == b'A' { b'B' } else { b'A' };
    verify_one_byte_change(
        needle,
        needle.len(),
        replacement,
        "signature_verification_failed",
    );
}
