//! Test backend facts, separate from production catalog configuration.
use super::pg_catalog::*;

struct TestCatalog;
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
        Ok(snapshot)
    }
    fn probe(&self) -> Result<(), CatalogError> {
        Ok(())
    }
}
pub(crate) fn resolver() -> std::sync::Arc<CatalogResolver> {
    std::sync::Arc::new(CatalogResolver::new(
        Some(Box::new(TestCatalog)),
        CatalogConfig::default(),
    ))
}
pub(crate) const PARAMETER_STATUS: &str = "\"$user\", public";
pub(crate) const ROLE: &str = "varux";
