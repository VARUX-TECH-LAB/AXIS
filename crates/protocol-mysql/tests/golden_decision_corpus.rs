use std::fs;
use std::path::PathBuf;

use protocol_mysql::classifier::{classify_mysql_sql, MysqlCategory};
use protocol_mysql::prepared_enforce::fingerprint_sql;
use protocol_mysql::{decide_com_query, MySqlSessionState};
use serde_json::{json, Value};

fn corpus_cases(section: &str) -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/golden-decision-corpus/decisions.jsonl");
    fs::read_to_string(path)
        .expect("read shared golden decision corpus")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("parse corpus JSONL"))
        .filter(|case| case["protocol"] == "mysql" && case["section"] == section)
        .collect()
}

#[test]
fn golden_mysql_preserved_behavior() {
    run_section("preserved_behavior");
}

#[test]
fn golden_mysql_security_expectations() {
    run_section("security_expectation");
}

#[test]
fn golden_mysql_unsupported_inputs_fail_closed() {
    run_section("unsupported_fail_closed");
}

fn run_section(section: &str) {
    let cases = corpus_cases(section);
    assert!(!cases.is_empty(), "missing MySQL corpus section {section}");
    let mut failures = Vec::new();
    for case in cases {
        let id = case["id"].as_str().expect("case id");
        let sql = case["input"]["raw_input"].as_str().expect("raw SQL");
        let default_db = case["input"]["request_context"]["default_db"]
            .as_str()
            .expect("default database");
        let session = MySqlSessionState {
            charset_client: case["input"]["request_context"]["charset_client"]
                .as_u64()
                .expect("charset") as u8,
            ..Default::default()
        };
        let mut payload = vec![0x03];
        payload.extend_from_slice(sql.as_bytes());
        let decision = decide_com_query(&payload, &session, default_db)
            .unwrap_or_else(|error| panic!("{id} decision error: {error:?}"));
        let classification = classify_mysql_sql(&decision.sql, default_db)
            .unwrap_or_else(|error| panic!("{id} classification error: {error}"));
        let actual = json!({
            "decision": decision.decision.as_str(),
            "policy_decision": decision.decision.as_str(),
            "reason_code": decision.reason_code,
            "matched_rule": decision.matched_rule,
            "risk_level": null,
            "risk_signals": classification.risk_signals,
            "sql_normalized": classification.sql_normalized,
            "raw_sql_redacted": "<mysql-sql-redacted>",
            "sql_fingerprint": fingerprint_sql(&decision.sql),
            "policy_version": null,
            "load_error_code": null,
            "load_error_path": null,
        });
        let mut expected = case["expected"].clone();
        let decision_change = match id {
            "mysql-read-allow" => Some("REQUIRE_APPROVAL"),
            "mysql-unsupported-block" => Some("BLOCK"),
            _ => None,
        };
        if let Some(decision) = decision_change {
            use serde_json::Value::String;
            expected["decision"] = String(decision.to_owned());
            expected["policy_decision"] = String(decision.to_owned());
            expected["reason_code"] = String("mysql_effects_unknown".to_owned());
            expected["matched_rule"] = String("mysql.invariant.effect_set".to_owned());
        }
        println!("GOLDEN_MYSQL id={id} section={section} phase5a_delta={decision_change:?} actual={actual}");
        if actual != expected {
            failures.push(format!("{id}: expected={expected} actual={actual}"));
        }
    }
    assert!(
        failures.is_empty(),
        "golden MySQL {section} failures:\n{}",
        failures.join("\n")
    );
}

fn evaluate_policy_branch(category: MysqlCategory) -> &'static str {
    match category {
        MysqlCategory::Read => "read_allow",
        MysqlCategory::Write => "write_block",
        MysqlCategory::Ddl => "ddl_approval",
        MysqlCategory::Dcl => "dcl_approval",
        MysqlCategory::FileIo => "file_io_block",
        MysqlCategory::RoutineCall => "routine_call_approval",
        MysqlCategory::TransactionControl | MysqlCategory::SessionControl => "session_allow",
        MysqlCategory::Administrative
        | MysqlCategory::Replication
        | MysqlCategory::ProcessControl => "administrative_block",
        MysqlCategory::Unsupported => "unsupported_block",
    }
}

#[test]
fn golden_mysql_covers_every_evaluate_policy_branch_and_reachable_category() {
    const CATEGORY_EXEMPTIONS: &[(MysqlCategory, &str)] = &[(
        MysqlCategory::Administrative,
        "classifier.rs has no producer for MysqlCategory::Administrative; replication and process control still exercise the shared decision arm",
    )];
    let categories = [
        MysqlCategory::Read,
        MysqlCategory::Write,
        MysqlCategory::Ddl,
        MysqlCategory::Dcl,
        MysqlCategory::TransactionControl,
        MysqlCategory::SessionControl,
        MysqlCategory::Administrative,
        MysqlCategory::FileIo,
        MysqlCategory::RoutineCall,
        MysqlCategory::Replication,
        MysqlCategory::ProcessControl,
        MysqlCategory::Unsupported,
    ];
    let all_cases: Vec<Value> = [
        "preserved_behavior",
        "security_expectation",
        "unsupported_fail_closed",
    ]
    .into_iter()
    .flat_map(corpus_cases)
    .collect();
    let covered_categories: std::collections::BTreeSet<String> = all_cases
        .iter()
        .filter_map(|case| {
            serde_json::from_value::<MysqlCategory>(
                case["input"]["request_context"]["category"].clone(),
            )
            .ok()
        })
        .map(|category| category.as_str().to_string())
        .collect();
    let covered_branches: std::collections::BTreeSet<&str> = all_cases
        .iter()
        .filter_map(|case| {
            serde_json::from_value::<MysqlCategory>(
                case["input"]["request_context"]["category"].clone(),
            )
            .ok()
        })
        .map(evaluate_policy_branch)
        .collect();
    let exempt_categories: std::collections::BTreeSet<&str> = CATEGORY_EXEMPTIONS
        .iter()
        .map(|(category, _)| category.as_str())
        .collect();
    let required_branches: std::collections::BTreeSet<&str> = categories
        .iter()
        .copied()
        .map(evaluate_policy_branch)
        .collect();
    let missing_branches: Vec<&str> = required_branches
        .difference(&covered_branches)
        .copied()
        .collect();
    let missing_categories: Vec<&str> = categories
        .iter()
        .map(MysqlCategory::as_str)
        .filter(|category| {
            !covered_categories.contains(*category) && !exempt_categories.contains(*category)
        })
        .collect();

    assert!(
        missing_branches.is_empty() && missing_categories.is_empty(),
        "golden MySQL coverage gaps:\nmissing evaluate_policy branches: {}\nmissing reachable MysqlCategory variants: {}\nexplicit exemptions: {}",
        missing_branches.join(", "),
        missing_categories.join(", "),
        CATEGORY_EXEMPTIONS
            .iter()
            .map(|(category, reason)| format!("{}: {reason}", category.as_str()))
            .collect::<Vec<_>>()
            .join(", ")
    );
    assert_eq!(
        required_branches.len(),
        9,
        "evaluate_policy branch inventory changed"
    );
}
