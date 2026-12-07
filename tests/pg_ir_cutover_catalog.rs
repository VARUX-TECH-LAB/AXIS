//! Live regressions for phase 8B-1c catalog proof boundaries.
use axis_contract::UnknownReason;
use varux_db_guard::gate::pg_catalog::{CatalogConfig, CatalogResolver, PgIntrospectionClient};
use varux_db_guard::gate::pg_effects::extract_effects;

fn check(sql: &str, reason: UnknownReason) {
    let conninfo = std::env::var("AXIS_PG_CUTOVER_TEST_CONNINFO")
        .expect("set dedicated fixture catalog conninfo");
    let resolver = CatalogResolver::new(
        Some(Box::new(PgIntrospectionClient::new(conninfo))),
        CatalogConfig::default(),
    );
    let result = resolver.resolve(sql, &extract_effects(sql, "axis_shadow"));
    println!("SQL={sql}\nRESULT={result:#?}");
    assert!(!result.catalog_failed, "live fixture unavailable");
    assert!(
        result.effects.unknown().iter().any(|u| u.reason == reason),
        "{reason:?} must survive catalog refinement"
    );
}

#[test]
#[ignore = "requires PG 18.7 phase 8B-1c fixture"]
fn a1_always_trigger_is_not_cleared() {
    check(
        "INSERT INTO public.always_target VALUES (1)",
        UnknownReason::TriggerDependency,
    );
}

#[test]
#[ignore = "requires PG 18.7 phase 8B-1c fixture"]
fn a2_cascade_child_trigger_is_not_cleared() {
    check(
        "DELETE FROM public.cascade_parent WHERE id=1",
        UnknownReason::TriggerDependency,
    );
}

#[test]
#[ignore = "requires PG 18.7 phase 8B-1c fixture"]
fn a2_cascade_child_rule_is_reported() {
    check(
        "DELETE FROM public.rule_parent WHERE id=1",
        UnknownReason::RewriteRule,
    );
}

#[test]
#[ignore = "requires PG 18.7 phase 8B-1c fixture"]
fn a3_foreign_inheritance_child_is_not_proven() {
    check(
        "SELECT * FROM public.foreign_parent",
        UnknownReason::DependencyClosureNotQueried,
    );
}
