#[path = "support/pg_cutover_catalog.rs"]
mod pg_cutover_catalog;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::{json, Value};
use varux_db_guard::config::OperatingMode;
use varux_db_guard::gate::classifier::{analyze_sql, fingerprint_sql, normalize_sql_with_status};
use varux_db_guard::gate::types::RequestContext;
use varux_db_guard::pgwire::envelope::{
    build_envelope, classification_explain, PgwireSessionMetadata,
};
use varux_db_guard::pgwire::state::PgSessionState;
use varux_db_guard::policy::effective_policy::compute_effective_policy_id;
use varux_db_guard::policy::evaluator::{EvaluationResult, PolicyEvaluator};
use varux_db_guard::policy::loader::PolicyLoader;
use varux_db_guard::policy::manifest::{
    compute_sha256_hex, load_validated_active_policy, ActivePolicy,
};
use varux_db_guard::policy::validator::validate_policy_value;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn active_policy() -> ActivePolicy {
    load_validated_active_policy(
        &root().join("policies"),
        &root().join("policies/policy_manifest.json"),
        "prod_main",
    )
    .expect("load active policy for golden corpus")
}

fn corpus_cases(section: &str) -> Vec<Value> {
    let contents =
        fs::read_to_string(root().join("tests/fixtures/golden-decision-corpus/decisions.jsonl"))
            .expect("read golden decision corpus");
    contents
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("parse corpus JSONL"))
        .filter(|case| case["protocol"] == "postgresql" && case["section"] == section)
        .collect()
}

#[test]
fn golden_pg_preserved_behavior() {
    run_section("preserved_behavior");
}

#[test]
fn golden_pg_security_expectations() {
    run_section("security_expectation");
}

#[test]
fn golden_pg_unsupported_inputs_fail_closed() {
    run_section("unsupported_fail_closed");
}

fn run_section(section: &str) {
    let active = active_policy();
    let cases = corpus_cases(section);
    assert!(!cases.is_empty(), "missing PG corpus section {section}");

    let mut failures = Vec::new();
    for case in cases {
        let id = case["id"].as_str().expect("case id");
        let actual = if case["input"]["expect_privacy_normalization"] == true {
            replay_privacy_normalization(&case)
        } else if case["expected"]["load_error_code"].is_string() {
            replay_policy_validation(&case)
        } else if case["input"]["expect_classification_failure"] == true {
            replay_classification_failure(&case, &active)
        } else {
            replay_decision(&case, &active)
        };
        println!(
            "GOLDEN_PG id={id} section={section} comparison={} actual={actual}",
            if case["input"]["expect_current_mismatch"] == true {
                "documented_current_mismatch"
            } else {
                "exact"
            }
        );
        if case["input"]["expect_current_mismatch"] == true {
            let observed = case["input"]["observed_current_decision"]
                .as_str()
                .expect("observed current decision");
            if actual == case["expected"]
                || actual["decision"] != observed
                || actual["matched_rule"] != case["expected"]["matched_rule"]
            {
                failures.push(format!(
                    "{id}: expected documented current mismatch; security_expected={} actual={actual}",
                    case["expected"]
                ));
            }
        } else if actual != case["expected"] {
            failures.push(format!(
                "{id}: expected={} actual={}",
                case["expected"], actual
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "golden PG {section} failures:\n{}",
        failures.join("\n")
    );
}

fn replay_privacy_normalization(case: &Value) -> Value {
    let sql = case["input"]["raw_input"].as_str().expect("raw SQL");
    let normalization = normalize_sql_with_status(sql);
    let expected_text = serde_json::to_string(&case["expected"]).expect("serialize expected");
    for literal in [
        "axis_prepare_secret",
        "axis_view_secret",
        "axis_copy_secret",
        "axis_comment_secret",
    ] {
        assert!(
            !expected_text.contains(literal),
            "{} leaked literal {literal} in expected outputs",
            case["id"]
        );
    }
    json!({
        "decision": null,
        "policy_decision": null,
        "reason_code": "normalization_failed",
        "matched_rule": "normalizer.privacy_allowlist",
        "risk_level": null,
        "risk_signals": [],
        "sql_normalized": normalization.sql_normalized,
        "raw_sql_redacted": normalization.sql_normalized,
        "sql_fingerprint": fingerprint_sql(&normalization.sql_normalized),
        "policy_version": null,
        "load_error_code": null,
        "load_error_path": null,
        "normalization_failed": normalization.normalization_failed,
    })
}

fn replay_policy_validation(case: &Value) -> Value {
    let policy: Value = serde_json::from_str(
        case["input"]["raw_input"]
            .as_str()
            .expect("policy input string"),
    )
    .expect("policy input JSON");
    let result = validate_policy_value(&policy);
    let issue = result
        .errors
        .iter()
        .find(|issue| issue.code == case["expected"]["load_error_code"])
        .expect("expected policy validation issue");
    empty_expected(json!({
        "load_error_code": issue.code,
        "load_error_path": issue.path,
    }))
}

fn cutover_decision(
    evaluator: &axis_policy::evaluator::PolicyEvaluator<'_>,
    context: &RequestContext,
) -> EvaluationResult {
    let parsed = varux_db_guard::gate::pg_effects::extract_effects(&context.sql, "prod_main");
    let resolved = pg_cutover_catalog::resolver().resolve(&context.sql, &parsed);
    let refs = varux_db_guard::gate::pg_policy_bridge::referential_writes(&parsed, &resolved);
    varux_db_guard::gate::pg_policy_bridge::evaluate_effects_referential(
        evaluator,
        context,
        OperatingMode::Enforce,
        &resolved.effects,
        &refs,
    )
    .cutover
}

fn replay_decision(case: &Value, active: &ActivePolicy) -> Value {
    let sql = case["input"]["raw_input"].as_str().expect("raw SQL");
    let mut context: RequestContext =
        serde_json::from_value(case["input"]["request_context"].clone())
            .expect("stored RequestContext");
    let analysis = analyze_sql(sql, &context.env, "prod_main").expect("classify corpus SQL");
    context.sql = sql.to_string();
    context.sql_normalized = analysis.sql_normalized;
    context.sql_fingerprint = analysis.sql_fingerprint;
    context.query_type = analysis.query_type;
    context.operation = analysis.operation;
    context.target = analysis.target;
    context.scope = analysis.scope;
    context.risk_signals = analysis.risk_signals;

    let result = if let Some(policy_file) = case["input"]["policy_snapshot"]["policy_file"].as_str()
    {
        let path = root().join("policies").join(policy_file);
        let bytes = fs::read(&path).expect("read corpus policy file");
        let actual_hash = compute_sha256_hex(&bytes);
        if policy_file == "prod_safety_baseline_v1.json" {
            // This frozen corpus predates the approved 8B-0 policy addition.
            assert_eq!(
                case["input"]["policy_snapshot"]["policy_bundle_hash"],
                "a2bd758db07a6a35f539a0db6d83aa0e7b9b0b07dbeeae8c5bb606b8b676e3c8"
            );
            assert_eq!(actual_hash, active.policy_sha256());
        } else {
            assert_eq!(
                case["input"]["policy_snapshot"]["policy_bundle_hash"], actual_hash,
                "{} policy hash drift",
                case["id"]
            );
        }
        let policy = PolicyLoader::new(&path)
            .expect("policy loader")
            .load()
            .expect("load corpus policy");
        assert_eq!(
            case["input"]["policy_snapshot"]["policy_version"],
            policy.version()
        );
        cutover_decision(
            &axis_policy::evaluator::PolicyEvaluator::new(&policy),
            &context,
        )
    } else {
        assert_policy_snapshot(case, active);
        cutover_decision(
            &axis_policy::evaluator::PolicyEvaluator::new_active(active),
            &context,
        )
    };
    decision_expected(&context, &result)
}

#[test]
fn golden_pg_policy_rules_and_default_branches_are_covered() {
    const POLICY_RULE_EXEMPTIONS: &[(&str, &str)] = &[];
    const DEFAULT_BRANCH_EXEMPTIONS: &[(&str, &str)] = &[(
        "ddl",
        "all classifier-reachable PostgreSQL DDL shapes carry a DDL-kind signal matched by baseline/gt_e2e, while prod_main has a catch-all DDL rule",
    )];

    let mut required_rules = std::collections::BTreeSet::new();
    let mut default_branches = std::collections::BTreeSet::new();
    for entry in fs::read_dir(root().join("policies")).expect("read policies") {
        let path = entry.expect("policy entry").path();
        if path.extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        // This corpus proves PostgreSQL coverage. Protocol-specific MySQL
        // policies have their own golden corpus and must not create false PG
        // coverage requirements merely by sharing the policy directory.
        if path
            .file_name()
            .and_then(|value| value.to_str())
            .is_some_and(|name| name.starts_with("mysql_"))
        {
            continue;
        }
        let value: Value = serde_json::from_slice(&fs::read(&path).expect("read policy JSON"))
            .expect("parse policy JSON");
        let Some(rules) = value.get("write_rules").and_then(Value::as_array) else {
            continue;
        };
        for branch in value["defaults"]
            .as_object()
            .into_iter()
            .flat_map(|defaults| defaults.keys())
        {
            default_branches.insert(branch.to_string());
        }
        for rule in rules {
            if rule.get("enabled").and_then(Value::as_bool).unwrap_or(true) {
                required_rules.insert(
                    rule["id"]
                        .as_str()
                        .expect("enabled policy rule id")
                        .to_string(),
                );
            }
        }
    }

    let all_pg_cases: Vec<Value> = [
        "preserved_behavior",
        "security_expectation",
        "unsupported_fail_closed",
    ]
    .into_iter()
    .flat_map(corpus_cases)
    .collect();
    let mut covered_rules: std::collections::BTreeSet<String> = all_pg_cases
        .iter()
        .filter_map(|case| case["expected"]["matched_rule"].as_str())
        .map(ToString::to_string)
        .collect();
    // Supplement the frozen rows with a live assertion for the additive 8B-0 rule.
    let mut opaque_context: RequestContext = serde_json::from_value(
        corpus_cases("preserved_behavior")[0]["input"]["request_context"].clone(),
    )
    .expect("read control context");
    let sql = "SELECT purge_accounts()";
    let analysis = analyze_sql(sql, &opaque_context.env, "prod_main").unwrap();
    opaque_context.sql = sql.into();
    opaque_context.query_type = analysis.query_type;
    opaque_context.operation = analysis.operation;
    opaque_context.target = analysis.target;
    opaque_context.scope = analysis.scope;
    opaque_context.risk_signals = analysis.risk_signals;
    let active = active_policy();
    let opaque =
        PolicyEvaluator::new_active(&active).evaluate(&opaque_context, OperatingMode::Enforce);
    assert_eq!(
        opaque.decision,
        varux_db_guard::policy::types::Decision::RequireApproval
    );
    assert_eq!(opaque.matched_rule, "baseline.function.opaque_approval");
    covered_rules.insert(opaque.matched_rule);
    let exempt_rules: std::collections::BTreeSet<&str> =
        POLICY_RULE_EXEMPTIONS.iter().map(|(id, _)| *id).collect();
    let missing_rules: Vec<String> = required_rules
        .iter()
        .filter(|id| !covered_rules.contains(*id) && !exempt_rules.contains(id.as_str()))
        .cloned()
        .collect();

    let mut covered_defaults = std::collections::BTreeSet::new();
    for case in &all_pg_cases {
        if let Some(rule) = case["expected"]["matched_rule"].as_str() {
            if rule.contains("read") && rule.starts_with("default.") {
                covered_defaults.insert("read".to_string());
            }
            if rule.contains("write") && rule.starts_with("default.") {
                covered_defaults.insert("write".to_string());
            }
            if rule.contains("ddl") && rule.starts_with("default.") {
                covered_defaults.insert("ddl".to_string());
            }
        }
    }
    let exempt_defaults: std::collections::BTreeSet<&str> = DEFAULT_BRANCH_EXEMPTIONS
        .iter()
        .map(|(branch, _)| *branch)
        .collect();
    let missing_defaults: Vec<String> = default_branches
        .difference(&covered_defaults)
        .filter(|branch| !exempt_defaults.contains(branch.as_str()))
        .cloned()
        .collect();

    assert!(
        missing_rules.is_empty() && missing_defaults.is_empty(),
        "golden PG coverage gaps:\nmissing policy rules: {}\nmissing defaults: {}\npolicy exemptions: {}\ndefault exemptions: {}",
        missing_rules.join(", "),
        missing_defaults.join(", "),
        POLICY_RULE_EXEMPTIONS
            .iter()
            .map(|(id, reason)| format!("{id}: {reason}"))
            .collect::<Vec<_>>()
            .join(", "),
        DEFAULT_BRANCH_EXEMPTIONS
            .iter()
            .map(|(branch, reason)| format!("{branch}: {reason}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
}

#[test]
fn every_dangerous_wildcard_allow_warning_has_a_security_expectation() {
    let security = corpus_cases("security_expectation");
    let covered: std::collections::BTreeSet<&str> = security
        .iter()
        .filter(|case| case["baseline_status"] == "failed_before_phase1")
        .filter_map(|case| case["expected"]["matched_rule"].as_str())
        .collect();
    let mut warned = Vec::new();
    for file in [
        "prod_safety_baseline_v1.json",
        "gt_e2e_test.json",
        "prod_main.json",
    ] {
        let value: Value = serde_json::from_slice(
            &fs::read(root().join("policies").join(file)).expect("read policy"),
        )
        .expect("parse policy");
        let validation = validate_policy_value(&value);
        for warning in validation
            .warnings
            .iter()
            .filter(|issue| issue.code == "dangerous_wildcard_allow")
        {
            let index = warning
                .path
                .strip_prefix("write_rules[")
                .and_then(|value| value.strip_suffix(']'))
                .and_then(|value| value.parse::<usize>().ok())
                .expect("warning rule index");
            warned.push(
                value["write_rules"][index]["id"]
                    .as_str()
                    .expect("warned rule id")
                    .to_string(),
            );
        }
    }
    let missing: Vec<String> = warned
        .iter()
        .filter(|rule| !covered.contains(rule.as_str()))
        .cloned()
        .collect();
    // The baseline scoped UPDATE now requires approval and no longer warns as ALLOW.
    assert_eq!(warned.len(), 6, "warning inventory changed: {warned:?}");
    assert!(
        missing.is_empty(),
        "dangerous wildcard ALLOW rules missing security expectations: {}",
        missing.join(", ")
    );
}

fn replay_classification_failure(case: &Value, active: &ActivePolicy) -> Value {
    assert_policy_snapshot(case, active);
    let sql = case["input"]["raw_input"].as_str().expect("raw SQL");
    let metadata = PgwireSessionMetadata {
        session_id: "golden-session".to_string(),
        client_addr: "127.0.0.1:54321".to_string(),
        target_database: Some("prod_main".to_string()),
        unauthenticated_claimed_db_user: Some("golden-operator".to_string()),
        application_name_client_claimed: Some("golden-corpus".to_string()),
    };
    let failure = build_envelope(sql, &metadata, PgSessionState::Idle, "prod_main")
        .expect_err("corpus input must fail classification");
    let explain = classification_explain(
        &failure,
        active.version(),
        active.policy_id(),
        active.policy_sha256(),
    );
    let normalization = normalize_sql_with_status(sql);
    json!({
        "decision": explain.decision,
        "policy_decision": explain.decision,
        "reason_code": explain.reason_code,
        "matched_rule": explain.matched_rule,
        "risk_level": explain.risk_level,
        "risk_signals": failure.context.risk_signals,
        "sql_normalized": normalization.sql_normalized,
        "raw_sql_redacted": normalization.sql_normalized,
        "sql_fingerprint": fingerprint_sql(&normalization.sql_normalized),
        "policy_version": active.version(),
        "load_error_code": null,
        "load_error_path": null,
    })
}

fn assert_policy_snapshot(case: &Value, active: &ActivePolicy) {
    let snapshot = &case["input"]["policy_snapshot"];
    assert_eq!(snapshot["policy_id"], active.policy_id());
    assert_eq!(snapshot["policy_version"], active.version());
    const HISTORICAL_BUNDLE: &str =
        "a2bd758db07a6a35f539a0db6d83aa0e7b9b0b07dbeeae8c5bb606b8b676e3c8";
    assert_eq!(snapshot["policy_bundle_hash"], HISTORICAL_BUNDLE);
    // The frozen fixture records its generation-time identity. A classifier
    // invariant bump changes the live identity, not these historical bytes.
    assert_eq!(
        snapshot["effective_policy_id"],
        compute_effective_policy_id(
            HISTORICAL_BUNDLE,
            &["protocol-pg-invariants/1"],
            "axis-decision-engine/1",
            "0",
        )
    );
}

fn decision_expected(context: &RequestContext, result: &EvaluationResult) -> Value {
    let normalization = normalize_sql_with_status(&context.sql);
    json!({
        "decision": result.decision,
        "policy_decision": result.policy_decision,
        "reason_code": result.reason_code,
        "matched_rule": result.matched_rule,
        "risk_level": result.risk_level,
        "risk_signals": context.risk_signals,
        "sql_normalized": normalization.sql_normalized,
        "raw_sql_redacted": normalization.sql_normalized,
        "sql_fingerprint": fingerprint_sql(&normalization.sql_normalized),
        "policy_version": result.policy_version,
        "load_error_code": null,
        "load_error_path": null,
    })
}

fn empty_expected(extra: Value) -> Value {
    let mut value = json!({
        "decision": null,
        "policy_decision": null,
        "reason_code": null,
        "matched_rule": null,
        "risk_level": null,
        "risk_signals": [],
        "sql_normalized": null,
        "raw_sql_redacted": null,
        "sql_fingerprint": null,
        "policy_version": null,
        "load_error_code": null,
        "load_error_path": null,
    });
    value
        .as_object_mut()
        .expect("expected object")
        .extend(extra.as_object().expect("extra object").clone());
    value
}

#[test]
fn decision_path_is_deterministic_across_process_hash_seeds() {
    if std::env::var_os("AXIS_DETERMINISM_CHILD").is_some() {
        return;
    }
    let executable = std::env::current_exe().expect("current test executable");
    let mut baseline: Option<String> = None;
    for iteration in 0..20 {
        let output = Command::new(&executable)
            .arg("--exact")
            .arg("determinism_child_probe")
            .arg("--nocapture")
            .env("AXIS_DETERMINISM_CHILD", "1")
            .output()
            .unwrap_or_else(|error| panic!("spawn determinism child {iteration}: {error}"));
        assert!(
            output.status.success(),
            "determinism child {iteration} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("child stdout UTF-8");
        let line = stdout
            .lines()
            .find_map(|line| line.strip_prefix("AXIS_DETERMINISM_OUTPUT="))
            .unwrap_or_else(|| panic!("missing child output in iteration {iteration}: {stdout}"))
            .to_string();
        if let Some(expected) = &baseline {
            assert_eq!(
                line, *expected,
                "determinism drift at iteration {iteration}"
            );
        } else {
            baseline = Some(line);
        }
    }
}

#[test]
fn determinism_child_probe() {
    if std::env::var_os("AXIS_DETERMINISM_CHILD").is_none() {
        return;
    }
    let active = active_policy();
    let sql = "UPDATE accounts SET status = 'active' WHERE tenant_id = 'acme' AND id = 7";
    let analysis = analyze_sql(sql, "production", "prod_main").expect("determinism analysis");
    let context: RequestContext = serde_json::from_value(json!({
        "request_id": "00000000-0000-0000-0000-000000000000",
        "actor": "determinism-operator",
        "actor_type": "human",
        "app": "determinism-test",
        "tenant": "acme",
        "role": "dba",
        "host": "localhost",
        "env": "production",
        "session_id": "determinism-session",
        "sql": sql,
        "sql_normalized": analysis.sql_normalized,
        "sql_fingerprint": analysis.sql_fingerprint,
        "query_type": analysis.query_type,
        "operation": analysis.operation,
        "target": analysis.target,
        "scope": analysis.scope,
        "risk_signals": analysis.risk_signals,
        "params": null,
    }))
    .expect("determinism context");
    let result = PolicyEvaluator::new_active(&active).evaluate(&context, OperatingMode::Enforce);
    println!(
        "AXIS_DETERMINISM_OUTPUT={}",
        serde_json::to_string(&json!({
            "decision": result.decision,
            "reason_code": result.reason_code,
            "matched_rule": result.matched_rule,
            "explanation": result.explanation,
            "risk_signals": context.risk_signals,
        }))
        .expect("determinism JSON")
    );
}
