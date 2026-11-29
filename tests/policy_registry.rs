use std::fs;
use std::path::PathBuf;

use varux_db_guard::policy::manifest::load_validated_active_policy;
use varux_db_guard::policy::validator::validate_policy_value;

#[test]
fn every_versioned_policy_file_passes_risk_signal_registry_validation() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let policies = root.join("policies");
    let mut checked = Vec::new();
    for name in [
        "prod_main.json",
        "prod_safety_baseline_v1.json",
        "gt_e2e_test.json",
    ] {
        let path = policies.join(name);
        let value = serde_json::from_slice(&fs::read(&path).expect("read policy"))
            .expect("parse policy JSON");
        let result = validate_policy_value(&value);
        assert!(
            result.valid,
            "{} registry validation errors: {:?}",
            path.display(),
            result.errors
        );
        checked.push(name);
    }
    assert_eq!(checked.len(), 3);

    load_validated_active_policy(
        &policies,
        &policies.join("policy_manifest.json"),
        "prod_main",
    )
    .expect("policy_manifest.json and active policy must validate");
}
