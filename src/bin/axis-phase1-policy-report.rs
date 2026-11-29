use std::path::PathBuf;

use chrono::Utc;
use serde_json::json;
use varux_db_guard::policy::manifest::{
    compute_sha256_hex, dry_run_activation_corpus, ActivePolicy, ActivePolicyMetadata,
};
use varux_db_guard::policy::validator::validate_policy_value;

fn main() -> anyhow::Result<()> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let policy_dir = root.join("policies");
    let mut reports = Vec::new();

    for name in [
        "prod_main.json",
        "prod_safety_baseline_v1.json",
        "gt_e2e_test.json",
    ] {
        let path = policy_dir.join(name);
        let bytes = std::fs::read(&path)?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)?;
        let validation = validate_policy_value(&value);
        let dry_run = if validation.valid {
            let policy: varux_db_guard::policy::loader::Policy =
                serde_json::from_value(value.clone())?;
            let version = policy.policy_version.clone();
            let active = ActivePolicy {
                policy,
                metadata: ActivePolicyMetadata {
                    manifest_version: 1,
                    policy_id: value
                        .get("policy_id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(name)
                        .to_string(),
                    policy_version: version,
                    policy_path: path.clone(),
                    policy_sha256: compute_sha256_hex(&bytes),
                    loaded_at: Utc::now(),
                    loaded_from_manifest: PathBuf::from("phase1-policy-report"),
                    environment: Some("production".to_string()),
                    previous_policy_version: None,
                    rollback_policy: None,
                    rollback_sha256: None,
                },
            };
            Some(dry_run_activation_corpus(&active, "prod_main"))
        } else {
            None
        };
        reports.push(json!({
            "file": name,
            "valid": validation.valid,
            "errors": validation.errors,
            "warnings": validation.warnings,
            "summary": validation.summary,
            "dry_run": dry_run,
        }));
    }

    println!("{}", serde_json::to_string_pretty(&reports)?);
    Ok(())
}
