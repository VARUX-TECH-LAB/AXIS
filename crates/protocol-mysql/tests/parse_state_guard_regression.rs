//! Static extractor checks using unchanged, previously captured Phase A SQL.
//! These strings are never sent to MySQL by this test.
use axis_contract::{Decision, Unknown, UnknownReason, UnknownSeverity};
use protocol_mysql::effects::extract_effects;

#[test]
fn phase_a_payloads_are_rejected_before_ast_extraction() {
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("fixtures/parse-state-guard-phase-a.json")).unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let effects = extract_effects(case["sql"].as_str().unwrap(), "testdb");
        assert_eq!(effects.decision_floor(), Decision::Block, "{id}");
        assert!(
            effects.effects().is_empty(),
            "{id}: raw-text guard must stop before AST extraction"
        );
        assert_eq!(
            effects.unknown(),
            &std::collections::BTreeSet::from([Unknown {
                reason: UnknownReason::UnsupportedSyntax,
                severity: UnknownSeverity::Block,
            }]),
            "{id}"
        );
    }
}
