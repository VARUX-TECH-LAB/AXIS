//! Test backend facts, separate from production catalog configuration.
use super::pg_catalog::*;

struct TestCatalog {
    cascade: bool,
}
impl CatalogClient for TestCatalog {
    fn fetch(&self, _: &CatalogRequest) -> Result<CatalogSnapshot, CatalogError> {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..Default::default()
        };
        for name in [
            "accounts",
            "orders",
            "customer_feedback",
            "payments",
            "users",
        ] {
            snapshot.relations.insert(
                ("public".into(), name.into()),
                RelationInfo {
                    relkind: 'r',
                    relrowsecurity: false,
                    relforcerowsecurity: false,
                    triggers: vec![],
                    write_rules: vec![],
                    inherit_children: vec![],
                    fk_children: vec![],
                },
            );
        }
        if self.cascade {
            snapshot
                .relations
                .get_mut(&("public".into(), "orders".into()))
                .unwrap()
                .fk_children
                .push(FkChild {
                    child: ("public".into(), "payments".into()),
                    del: 'c',
                    upd: 'c',
                });
        }
        Ok(snapshot)
    }
    fn probe(&self) -> Result<(), CatalogError> {
        Ok(())
    }
}
pub(crate) fn resolver() -> std::sync::Arc<CatalogResolver> {
    std::sync::Arc::new(CatalogResolver::new(
        Some(Box::new(TestCatalog { cascade: false })),
        CatalogConfig::default(),
    ))
}
pub(crate) const PARAMETER_STATUS: &str = "\"$user\", public";
pub(crate) const ROLE: &str = "varux";

/// Only this fixture has an orders -> payments ON DELETE/UPDATE CASCADE edge.
pub(crate) fn cascade_resolver() -> std::sync::Arc<CatalogResolver> {
    std::sync::Arc::new(CatalogResolver::new(
        Some(Box::new(TestCatalog { cascade: true })),
        CatalogConfig::default(),
    ))
}

pub(crate) fn cascade_policy() -> crate::policy::loader::Policy {
    serde_json::from_value(serde_json::json!({
        "schema_version":"1.0", "policy_version":"cascade-proof",
        "defaults":{"read":"ALLOW","write":"ALLOW","ddl":"ALLOW"},
        "write_rules":[{"id":"deny_cascade_child", "match":{"target":{"table":["payments"]}},
            "decision":"BLOCK", "reason_code":"cascade_child_blocked"}]
    }))
    .unwrap()
}

pub(crate) fn proof_context(sql: &str) -> crate::gate::types::RequestContext {
    let a = super::classifier::analyze_sql(sql, "prod", "prod_main").unwrap();
    serde_json::from_value(serde_json::json!({
        "request_id": "00000000-0000-0000-0000-000000000000", "actor":"alice",
        "app":"unit-test", "tenant":"tenant-a", "role":"dba", "host":"localhost", "env":"prod",
        "sql":sql, "sql_normalized":a.sql_normalized, "sql_fingerprint":a.sql_fingerprint,
        "query_type":a.query_type, "operation":a.operation, "target":a.target,
        "scope":a.scope, "risk_signals":a.risk_signals
    }))
    .unwrap()
}

#[test]
fn prepared_pairs_final_decision_harness() {
    use crate::config::OperatingMode;
    use crate::gate::pg_effects::extract_effects;
    use crate::gate::pg_policy_bridge::{evaluate_effects_referential, referential_writes};
    use axis_contract::{PreparedCommandType, PreparedStatementContext};
    use axis_policy::evaluator::PolicyEvaluator;
    let policies = [
        cascade_policy(),
        serde_json::from_value(serde_json::json!({
            "schema_version":"1.0", "policy_version":"allow-all-proof",
            "defaults":{"read":"ALLOW","write":"ALLOW","ddl":"ALLOW"},"write_rules":[]
        }))
        .unwrap(),
    ];
    let mut looser = 0;
    let mut count = 0;
    let mut stricter = 0;
    for (policy_id, p) in policies.iter().enumerate() {
        for catalog in [
            resolver(),
            cascade_resolver(),
            std::sync::Arc::new(CatalogResolver::new(None, Default::default())),
        ] {
            for path in [Some(PARAMETER_STATUS), None] {
                for inner in ["DELETE FROM orders WHERE id=1", "DELETE FROM public.orders WHERE id=1",
                    "WITH d AS (DELETE FROM accounts RETURNING id) UPDATE accounts SET status='ok' WHERE id=7",
                    "SELECT * FROM orders"] {
                    for (phase, sql, command) in [
                        ("PREPARE", format!("PREPARE risky_delete AS {inner}"), PreparedCommandType::Prepare),
                        ("EXECUTE", inner.to_string(), PreparedCommandType::Execute)] {
                        let mut context = proof_context(&sql);
                        context.prepared_statement = Some(PreparedStatementContext::new(command));
                        let parsed = extract_effects(&sql, "prod_main");
                        let resolution = catalog.resolve_for_session(&sql, &parsed, path, Some(ROLE));
                        let refs = referential_writes(&parsed, &resolution);
                        let r = evaluate_effects_referential(&PolicyEvaluator::new(p), &context, OperatingMode::Enforce, &resolution.effects, &refs);
                        let class = match r.ir.decision.severity().cmp(&r.legacy.decision.severity()) {
                            std::cmp::Ordering::Less => {looser += 1; "ir_looser"},
                            std::cmp::Ordering::Greater => {stricter += 1; "ir_stricter"},
                            _ => "equal",
                        };
                        count += 1;
                        println!("PREPARED_PAIR policy={policy_id} phase={phase} class={class} legacy={:?} ir={:?} final={:?} catalog_failed={} path={path:?} sql={sql}", r.legacy.decision, r.ir.decision, r.cutover.decision, resolution.catalog_failed);
                    }
                }
            }
        }
    }
    println!("PREPARED_PAIR_SUMMARY count={count} ir_looser={looser} ir_stricter={stricter}");
    assert!(stricter > 0);
    assert_eq!(looser, 0);
}
