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

#[test]
fn c_search_path_parser_preserves_identifiers_and_order() {
    use varux_db_guard::gate::pg_catalog::parse_session_search_path as parse;
    assert_eq!(
        parse("\"$user\", public", Some("app")),
        Some(vec!["pg_catalog".into(), "app".into(), "public".into()])
    );
    assert_eq!(
        parse("private, pg_catalog, public", Some("app")),
        Some(vec!["private".into(), "pg_catalog".into(), "public".into()])
    );
    assert_eq!(
        parse("\" a \", \"a\"\"b\"", Some("app")),
        Some(vec!["pg_catalog".into(), " a ".into(), "a\"b".into()])
    );
    for path in [
        "pg_temp,public",
        "pg_temp_42,public",
        "public; SELECT 1",
        "\"bad",
    ] {
        assert_eq!(parse(path, Some("app")), None, "{path}");
    }
    assert_eq!(parse("\"$user\",public", None), None);
}

#[test]
#[ignore = "requires PG 18.7 phase 8B-1c fixture"]
fn c_ordered_session_path_and_unknown_path_fail_closed() {
    let resolver = CatalogResolver::new(
        Some(Box::new(PgIntrospectionClient::new(
            std::env::var("AXIS_PG_CUTOVER_TEST_CONNINFO").unwrap(),
        ))),
        CatalogConfig::default(),
    );
    let sql = "SELECT * FROM accounts";
    for (path, expected) in [("private,public", "private"), ("public,private", "public")] {
        let result = resolver.resolve_for_session(
            sql,
            &extract_effects(sql, "axis_shadow"),
            Some(path),
            Some("axis_app"),
        );
        println!("PATH={path} RESULT={result:#?}");
        assert!(!result.catalog_failed);
        assert!(result
            .effects
            .effects()
            .iter()
            .any(|p| p.target.schema.as_deref() == Some(expected)));
    }
    // app lacks USAGE on hidden: it must skip hidden and bind public.
    let result = resolver.resolve_for_session(
        sql,
        &extract_effects(sql, "axis_shadow"),
        Some("hidden,public"),
        Some("axis_app"),
    );
    assert!(result
        .effects
        .effects()
        .iter()
        .any(|p| p.target.schema.as_deref() == Some("public")));
    for (sql, path) in [
        ("SELECT * FROM accounts", None),
        ("SELECT lower('X')", None),
        ("SELECT purge_accounts()", None),
        ("SELECT * FROM accounts", Some("pg_temp,public")),
    ] {
        let result = resolver.resolve_for_session(
            sql,
            &extract_effects(sql, "axis_shadow"),
            path,
            Some("axis_app"),
        );
        println!("UNKNOWN_PATH SQL={sql} RESULT={result:#?}");
        assert!(result
            .effects
            .unknown()
            .iter()
            .any(|u| u.reason == UnknownReason::SearchPathUnknown));
    }
    // Shadowing/SECDEF are resolved against the same path; no config fallback.
    for (sql, path, reason) in [
        (
            "SELECT lower('X')",
            "public",
            Some(UnknownReason::RoutineShadowing),
        ),
        ("SELECT lower('X')", "pg_catalog", None),
    ] {
        let result = resolver.resolve_for_session(
            sql,
            &extract_effects(sql, "axis_shadow"),
            Some(path),
            Some("axis_app"),
        );
        assert_eq!(
            result
                .effects
                .unknown()
                .iter()
                .any(|u| u.reason == UnknownReason::RoutineShadowing),
            reason.is_some()
        );
    }
}
