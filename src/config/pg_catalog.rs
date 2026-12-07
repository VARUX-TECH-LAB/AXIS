//! Dedicated PG introspection configuration. Credentials are never serialized.
use crate::config::{ConfigError, OperatingMode};
use crate::gate::pg_catalog::{CatalogConfig, CatalogResolver, PgIntrospectionClient};
use crate::security::redaction::SecretString;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct PgCatalogConfig {
    pub connection: Option<SecretString>,
    pub read_cache_ttl_seconds: u64,
    pub statement_budget_ms: u64,
    pub breaker_failure_threshold: u32,
    pub breaker_cooldown_seconds: u64,
}
impl PgCatalogConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Ok(Self {
            connection: std::env::var("AXIS_PG_CATALOG_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(SecretString::new),
            read_cache_ttl_seconds: super::parse_u64_range(
                "AXIS_PG_CATALOG_READ_TTL_SECONDS",
                300,
                0,
                86400,
            )?,
            statement_budget_ms: super::parse_u64_range(
                "AXIS_PG_CATALOG_STATEMENT_BUDGET_MS",
                500,
                1,
                60000,
            )?,
            breaker_failure_threshold: super::parse_u32_range(
                "AXIS_PG_CATALOG_BREAKER_FAILURE_THRESHOLD",
                3,
                1,
                1000,
            )?,
            breaker_cooldown_seconds: super::parse_u64_range(
                "AXIS_PG_CATALOG_BREAKER_COOLDOWN_SECONDS",
                30,
                1,
                3600,
            )?,
        })
    }
    /// Called before listeners, pools or runtime services are created.
    pub fn validate_startup(&self, mode: OperatingMode) -> Result<(), ConfigError> {
        if matches!(mode, OperatingMode::Enforce) && self.connection.is_none() {
            return Err(ConfigError::InvalidRuntimeSetting {
                key:"AXIS_PG_CATALOG_URL".into(),
                message:"required in enforce mode: provide PostgreSQL connection information for a dedicated catalog-only LOGIN account via AXIS_PG_CATALOG_URL (host/port/dbname/user/password or service); do not use the application writer account".into(),
            });
        }
        if let Some(connection) = &self.connection {
            connection
                .expose_secret()
                .parse::<tokio_postgres::Config>()
                .map_err(|_| ConfigError::InvalidRuntimeSetting {
                    key: "AXIS_PG_CATALOG_URL".into(),
                    message: "invalid PostgreSQL catalog connection information".into(),
                })?;
        }
        Ok(())
    }
    pub fn resolver(&self) -> Arc<CatalogResolver> {
        let client = self.connection.as_ref().map(|s| {
            Box::new(PgIntrospectionClient::new(s.expose_secret().to_string()))
                as Box<dyn crate::gate::pg_catalog::CatalogClient>
        });
        Arc::new(CatalogResolver::new(
            client,
            CatalogConfig {
                read_cache_ttl: Duration::from_secs(self.read_cache_ttl_seconds),
                statement_budget: Duration::from_millis(self.statement_budget_ms),
                breaker_failure_threshold: self.breaker_failure_threshold,
                breaker_cooldown: Duration::from_secs(self.breaker_cooldown_seconds),
                // Production callers must supply a backend session signal.
                search_path_known: false,
                search_path: Vec::new(),
                ..Default::default()
            },
        ))
    }
}
