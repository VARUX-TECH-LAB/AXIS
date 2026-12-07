use axis_contract::{Decision, Effect, EffectPair, EffectSet, EffectSource, Target, TargetKind};
use axis_policy::evaluator::PolicyEvaluator;
use axis_policy::loader::Policy;
use serde_json::json;
use varux_db_guard::config::OperatingMode;
use varux_db_guard::gate::classifier::analyze_sql;
use varux_db_guard::gate::pg_policy_bridge::{evaluate_effects_referential, ReferentialWrites};
use varux_db_guard::gate::types::RequestContext;

fn context(sql: &str) -> RequestContext {
    let a = analyze_sql(sql, "production", "db")
        .unwrap_or_else(|_| analyze_sql("SELECT 1", "production", "db").unwrap());
    serde_json::from_value(json!({"request_id":"00000000-0000-0000-0000-000000000000","actor":"test","app":"test","tenant":"acme","role":"app","host":"local","env":"production","sql":sql,"sql_normalized":a.sql_normalized,"sql_fingerprint":a.sql_fingerprint,"query_type":a.query_type,"operation":a.operation,"target":a.target,"scope":a.scope,"risk_signals":a.risk_signals,"params":null})).unwrap()
}
fn policy(rules: serde_json::Value) -> Policy {
    serde_json::from_value(json!({"schema_version":"1.0","version":"test","defaults":{"read":"ALLOW","write":"ALLOW","ddl":"ALLOW"},"write_rules":rules})).unwrap()
}
fn pair(name: &str, effect: Effect) -> EffectPair {
    EffectPair {
        target: Target {
            kind: TargetKind::Table,
            db: Some("db".into()),
            schema: Some("public".into()),
            name: Some(name.into()),
        },
        effect,
    }
}
fn set(pairs: Vec<EffectPair>) -> EffectSet {
    EffectSet::from_parts(
        pairs.into_iter().collect(),
        Default::default(),
        EffectSource::Catalog,
    )
}
#[test]
fn every_target_has_its_own_policy_projection() {
    let p = policy(
        json!([{"id":"deny_source","match":{"target":{"table":["secret"]}},"decision":"BLOCK","reason_code":"secret"}]),
    );
    let effects = set(vec![
        pair("dest", Effect::Write),
        pair("secret", Effect::Read),
    ]);
    let r = evaluate_effects_referential(
        &PolicyEvaluator::new(&p),
        &context("INSERT INTO dest SELECT * FROM secret"),
        OperatingMode::Enforce,
        &effects,
        &Default::default(),
    );
    println!("PROJECTED {r:?}");
    assert_eq!(r.ir.decision, Decision::Block);
}
#[test]
fn referential_writes_evaluate_update_and_delete() {
    for operation in ["UPDATE", "DELETE"] {
        let p = policy(
            json!([{"id":"child_action","match":{"operation":[operation],"target":{"table":["child"]}},"decision":"BLOCK","reason_code":"child_action"}]),
        );
        let effects = set(vec![
            pair("parent", Effect::Write),
            pair("child", Effect::Write),
        ]);
        let refs = ReferentialWrites::from([(Some("public".into()), Some("child".into()))]);
        let r = evaluate_effects_referential(
            &PolicyEvaluator::new(&p),
            &context("INSERT INTO parent VALUES(1)"),
            OperatingMode::Enforce,
            &effects,
            &refs,
        );
        println!("REFERENTIAL operation={operation} {r:?}");
        assert_eq!(r.ir.decision, Decision::Block);
    }
}
#[test]
fn red_and_unsupported_insert_with_select_are_hard_denied_after_allow_policy() {
    let p =
        policy(json!([{"id":"allow_all","match":{},"decision":"ALLOW","reason_code":"allow_all"}]));
    for sql in [
        "SELECT pg_read_file('/tmp/x')",
        "INSERT INTO dest WITH d AS (DELETE FROM parent RETURNING id) SELECT id FROM d",
    ] {
        // Deliberately permissive effects demonstrate the classifier invariant,
        // rather than depending on the extractor's independent blocking floor.
        let r = evaluate_effects_referential(
            &PolicyEvaluator::new(&p),
            &context(sql),
            OperatingMode::Enforce,
            &set(vec![pair("dest", Effect::Read)]),
            &Default::default(),
        );
        println!("HARD_DENY SQL={sql} {r:?}");
        assert_eq!(r.ir.decision, Decision::Block);
    }
}
#[test]
fn cutover_preserves_stricter_legacy_and_tightens_for_unknown_ir() {
    let p = policy(
        json!([{"id":"deny_parent","match":{"target":{"table":["parent"]}},"decision":"BLOCK","reason_code":"parent"}]),
    );
    let r = evaluate_effects_referential(
        &PolicyEvaluator::new(&p),
        &context("SELECT * FROM parent"),
        OperatingMode::Enforce,
        &set(vec![pair("other", Effect::Read)]),
        &Default::default(),
    );
    assert_eq!(r.legacy.decision, Decision::Block);
    assert_eq!(r.ir.decision, Decision::Allow);
    assert_eq!(r.cutover.decision, Decision::Block);
    let p = policy(json!([]));
    let ctx = context("SELECT opaque_fn()");
    let effects = varux_db_guard::gate::pg_effects::extract_effects(&ctx.sql, "db");
    let r = evaluate_effects_referential(
        &PolicyEvaluator::new(&p),
        &ctx,
        OperatingMode::Enforce,
        &effects,
        &Default::default(),
    );
    assert_eq!(r.legacy.decision, Decision::Allow);
    assert_eq!(r.cutover.decision, Decision::RequireApproval);
}
#[test]
fn all_twelve_policy_sites_use_the_bridge() {
    let session = include_str!("../src/pgwire/session.rs");
    let listener = include_str!("../src/gate/listener.rs");
    assert!(!session.contains("PolicyEvaluator::"));
    assert!(!listener
        .split("#[cfg(test)]")
        .next()
        .unwrap()
        .contains("PolicyEvaluator::"));
    assert_eq!(
        session
            .matches("self.evaluate_pg_context(&built.context, &active_policy)")
            .count(),
        7
    );
    assert_eq!(
        listener
            .matches("crate::gate::pg_policy_bridge::evaluate_pg(")
            .count(),
        3
    );
    assert!(session.contains("self.services.pg_catalog.as_deref()"));
    let preview = include_str!("../src/policy/dry_run.rs")
        .split("#[cfg(test)]")
        .next()
        .unwrap();
    assert_eq!(
        preview.matches("evaluator.evaluate(context, mode)").count(),
        1
    );
    assert!(preview.contains("Evaluation::PolicyOnly => evaluate_policy_only("));
    let manifest = include_str!("../src/policy/manifest.rs");
    let activation = manifest
        .split("pub fn dry_run_activation_corpus(")
        .nth(1)
        .unwrap()
        .split("pub fn active_policy_from_store_policy(")
        .next()
        .unwrap();
    assert!(activation.contains("dry_run_policy_only("));
    assert!(!activation.contains("dry_run_policy("));
    assert!(!activation.contains("evaluate_pg"));
    assert_eq!(
        preview
            .matches("crate::gate::pg_policy_bridge::evaluate_pg_with_evaluator(")
            .count(),
        2
    );
}
