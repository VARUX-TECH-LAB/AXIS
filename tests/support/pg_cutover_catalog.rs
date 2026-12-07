//! Frozen facts for the PG golden fixture; the live harness uses the same
//! golden corpus relations. Missing objects remain unproven.
use varux_db_guard::gate::pg_catalog::*;
struct GoldenFixture;
impl CatalogClient for GoldenFixture {
    fn fetch(&self, _: &CatalogRequest) -> Result<CatalogSnapshot, CatalogError> {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..Default::default()
        };
        for name in [
            "accounts",
            "customer_feedback",
            "payments",
            "orders",
            "archived_accounts",
            "copied_accounts",
            "ai_created_records",
            "review_queue",
            "e2e_archive",
            "unsafe_e2e",
            "prod_archive",
            "secret_view",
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
        snapshot.shadowed_native_names.insert("lower".into());
        Ok(snapshot)
    }
    fn probe(&self) -> Result<(), CatalogError> {
        Ok(())
    }
}
pub fn resolver() -> CatalogResolver {
    if let Ok(socket) = std::env::var("AXIS_PG_CATALOG_SOCKET") {
        let port = std::env::var("AXIS_PG_CATALOG_PORT").unwrap_or_else(|_| "5499".into());
        let db = std::env::var("AXIS_PG_CATALOG_DB").expect("fixture database");
        let user = std::env::var("AXIS_PG_CATALOG_USER").expect("fixture catalog role");
        return CatalogResolver::new(
            Some(Box::new(PgIntrospectionClient::new(format!(
                "host={socket} port={port} dbname={db} user={user} connect_timeout=2"
            )))),
            CatalogConfig::default(),
        );
    }
    CatalogResolver::new(Some(Box::new(GoldenFixture)), CatalogConfig::default())
}
