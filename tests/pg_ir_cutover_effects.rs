use axis_contract::{Decision, Effect, TargetKind};
use varux_db_guard::gate::pg_effects::extract_effects;

fn relations(sql: &str, effect: Effect) -> Vec<String> {
    extract_effects(sql, "db")
        .effects()
        .iter()
        .filter(|p| p.target.kind == TargetKind::Relation && p.effect == effect)
        .filter_map(|p| p.target.name.clone())
        .collect()
}

#[test]
fn b1_cte_scope_does_not_hide_outer_relation() {
    assert_eq!(
        relations(
            "SELECT * FROM payments, (WITH payments AS (SELECT 1) SELECT * FROM payments) x",
            Effect::Read
        ),
        ["payments"]
    );
}

#[test]
fn b1_nested_with_and_reused_names() {
    assert_eq!(relations("WITH payments AS (SELECT * FROM source) SELECT * FROM payments, (WITH payments AS (SELECT * FROM inner_source) SELECT * FROM payments) x", Effect::Read), ["inner_source", "source"]);
    assert_eq!(relations("SELECT * FROM payments, (WITH a AS (WITH payments AS (SELECT 1) SELECT * FROM payments) SELECT * FROM a) x", Effect::Read), ["payments"]);
}

#[test]
fn b1_recursive_and_nonrecursive_visibility() {
    assert!(relations("WITH RECURSIVE payments AS (SELECT 1 AS id UNION ALL SELECT id+1 FROM payments WHERE id<3) SELECT * FROM payments", Effect::Read).is_empty());
    assert_eq!(
        relations(
            "WITH payments AS (SELECT * FROM payments) SELECT * FROM payments",
            Effect::Read
        ),
        ["payments"]
    );
    assert_eq!(
        relations(
            "WITH a AS (SELECT * FROM b), b AS (SELECT 1) SELECT * FROM a",
            Effect::Read
        ),
        ["b"]
    );
}

#[test]
fn b1_with_in_dml_preserves_write_and_outer_read() {
    let sql="UPDATE ledger SET amount=1 FROM payments, (WITH payments AS (SELECT 1) SELECT * FROM payments) x";
    assert_eq!(relations(sql, Effect::Read), ["payments"]);
    assert_eq!(relations(sql, Effect::Write), ["ledger"]);
    assert_eq!(
        relations(
            "WITH payments AS (SELECT 1) UPDATE payments SET amount=1",
            Effect::Write
        ),
        ["payments"]
    );
}

#[test]
fn b2_unqualified_schema_is_unresolved() {
    for sql in ["SELECT * FROM payments", "UPDATE payments SET amount=1"] {
        let ir = extract_effects(sql, "db");
        let p = ir
            .effects()
            .iter()
            .find(|p| p.target.kind == TargetKind::Relation)
            .unwrap();
        assert_eq!(p.target.schema, None);
    }
    assert_eq!(
        extract_effects("SELECT * FROM private.payments", "db")
            .effects()
            .iter()
            .next()
            .unwrap()
            .target
            .schema
            .as_deref(),
        Some("private")
    );
}

#[test]
fn b3_persistent_search_path_is_a_setting_effect() {
    for sql in [
        "ALTER DATABASE db SET search_path TO private,public",
        "ALTER ROLE app SET search_path TO private,public",
    ] {
        let ir = extract_effects(sql, "db");
        assert!(
            ir.effects()
                .iter()
                .any(|p| p.effect == Effect::SessionState),
            "{sql}: {ir:?}"
        );
        assert!(
            ir.decision_floor().severity() >= Decision::RequireApproval.severity(),
            "{sql}: {ir:?}"
        );
    }
}

#[test]
fn d_preflight_opaque_ir_floor_is_approval() {
    let sql = "SELECT purge_accounts()";
    let ir = extract_effects(sql, "prod_main");
    println!(
        "D_PREFLIGHT SQL={sql} IR={ir:?} FLOOR={:?}",
        ir.decision_floor()
    );
    assert_eq!(ir.decision_floor(), Decision::RequireApproval);
    assert!(ir
        .unknown()
        .iter()
        .any(|u| u.reason == axis_contract::UnknownReason::StoredRoutineBody));
}
