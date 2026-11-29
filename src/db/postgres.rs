use anyhow::Result;
use bb8::Pool;
use bb8_postgres::PostgresConnectionManager;
use serde_json::{json, Value};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use tokio::time::timeout;
use tokio_postgres::config::SslMode;
use tokio_postgres::{NoTls, SimpleQueryMessage};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::config::{Config, RuntimeProfile};
use crate::security::tls::build_upstream_tls_connector;

#[derive(Clone)]
pub enum DbPool {
    Plain(Pool<PostgresConnectionManager<NoTls>>),
    Tls(Pool<PostgresConnectionManager<MakeRustlsConnect>>),
}

pub type QueryExecutionResult = std::result::Result<(Vec<Value>, u64), DbExecutionError>;
pub type QueryExecutionFuture<'a> = Pin<Box<dyn Future<Output = QueryExecutionResult> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbExecutionErrorKind {
    NotForwarded,
    PoolExhausted,
    Timeout,
    Unknown,
}

#[derive(Debug)]
pub struct DbExecutionError {
    kind: DbExecutionErrorKind,
    timeout_ms: Option<u64>,
    acquire_timeout_ms: Option<u64>,
    source: anyhow::Error,
}

impl DbExecutionError {
    pub fn not_forwarded(source: impl Into<anyhow::Error>) -> Self {
        Self {
            kind: DbExecutionErrorKind::NotForwarded,
            timeout_ms: None,
            acquire_timeout_ms: None,
            source: source.into(),
        }
    }

    pub fn pool_exhausted(acquire_timeout_ms: u64, source: impl Into<anyhow::Error>) -> Self {
        Self {
            kind: DbExecutionErrorKind::PoolExhausted,
            timeout_ms: None,
            acquire_timeout_ms: Some(acquire_timeout_ms),
            source: source.into(),
        }
    }

    pub fn timeout(timeout_ms: u64, source: impl Into<anyhow::Error>) -> Self {
        Self {
            kind: DbExecutionErrorKind::Timeout,
            timeout_ms: Some(timeout_ms),
            acquire_timeout_ms: None,
            source: source.into(),
        }
    }

    pub fn unknown(source: impl Into<anyhow::Error>) -> Self {
        Self {
            kind: DbExecutionErrorKind::Unknown,
            timeout_ms: None,
            acquire_timeout_ms: None,
            source: source.into(),
        }
    }

    pub fn kind(&self) -> DbExecutionErrorKind {
        self.kind
    }

    pub fn timeout_ms(&self) -> Option<u64> {
        self.timeout_ms
    }

    pub fn acquire_timeout_ms(&self) -> Option<u64> {
        self.acquire_timeout_ms
    }
}

impl std::fmt::Display for DbExecutionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.source)
    }
}

impl std::error::Error for DbExecutionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.source()
    }
}

pub trait QueryExecutor: Send + Sync {
    fn execute<'a>(&'a self, sql: &'a str) -> QueryExecutionFuture<'a>;
}

#[derive(Clone)]
pub struct PostgresExecutor {
    pool: DbPool,
    query_timeout: Duration,
    query_timeout_ms: u64,
    acquire_timeout: Duration,
    acquire_timeout_ms: u64,
}

impl PostgresExecutor {
    pub fn new(pool: DbPool, config: &Config) -> Self {
        Self {
            pool,
            query_timeout: config.runtime.db_query_timeout(),
            query_timeout_ms: config.runtime.db_query_timeout_ms,
            acquire_timeout: config.runtime.db_pool_acquire_timeout(),
            acquire_timeout_ms: config.runtime.db_pool_acquire_timeout_ms,
        }
    }
}

impl QueryExecutor for PostgresExecutor {
    fn execute<'a>(&'a self, sql: &'a str) -> QueryExecutionFuture<'a> {
        Box::pin(async move {
            execute_query(
                &self.pool,
                sql,
                self.query_timeout,
                self.query_timeout_ms,
                self.acquire_timeout,
                self.acquire_timeout_ms,
            )
            .await
        })
    }
}

pub async fn create_pool(config: &Config) -> Result<DbPool> {
    let pg_config: tokio_postgres::Config =
        config.database_url.expose_secret().parse().map_err(|_| {
            anyhow::anyhow!("database_url_invalid: DATABASE_URL could not be parsed")
        })?;

    validate_upstream_pool_security(config.runtime.profile, &config.tls, &pg_config)?;

    if let Some(tls_connector) = build_upstream_tls_connector(&config.tls)? {
        let manager = PostgresConnectionManager::new(pg_config, tls_connector);
        let pool = timeout(
            config.runtime.db_connect_timeout(),
            Pool::builder()
                .max_size(config.runtime.db_pool_max_connections)
                .build(manager),
        )
        .await
        .map_err(|_| anyhow::anyhow!("database pool creation exceeded configured connect timeout"))?
        .map_err(anyhow::Error::new)?;
        Ok(DbPool::Tls(pool))
    } else {
        let manager = PostgresConnectionManager::new(pg_config, NoTls);
        let pool = timeout(
            config.runtime.db_connect_timeout(),
            Pool::builder()
                .max_size(config.runtime.db_pool_max_connections)
                .build(manager),
        )
        .await
        .map_err(|_| anyhow::anyhow!("database pool creation exceeded configured connect timeout"))?
        .map_err(anyhow::Error::new)?;
        Ok(DbPool::Plain(pool))
    }
}

fn validate_upstream_pool_security(
    profile: RuntimeProfile,
    tls: &crate::config::TlsConfig,
    pg_config: &tokio_postgres::Config,
) -> Result<()> {
    if profile != RuntimeProfile::Production {
        return Ok(());
    }
    if pg_config.get_ssl_mode() != SslMode::Require {
        anyhow::bail!(
            "database_upstream_tls_required: DATABASE_URL must set sslmode=require in production"
        );
    }
    if tls.upstream_ca_bundle_path.is_none() || !tls.upstream_client_auth_configured() {
        anyhow::bail!(
            "database_upstream_mtls_required: AXIS_TLS_UPSTREAM_CA_BUNDLE_PATH and AXIS_TLS_UPSTREAM_CLIENT_CERT_PATH/AXIS_TLS_UPSTREAM_CLIENT_KEY_PATH are required in production"
        );
    }
    Ok(())
}

pub async fn check_pool_connection(pool: &DbPool, connect_timeout: Duration) -> Result<()> {
    match pool {
        DbPool::Plain(pool) => {
            let _conn = timeout(connect_timeout, pool.get())
                .await
                .map_err(|_| anyhow::anyhow!("database startup connection check timed out"))??;
            drop(_conn);
        }
        DbPool::Tls(pool) => {
            let _conn = timeout(connect_timeout, pool.get())
                .await
                .map_err(|_| anyhow::anyhow!("database startup connection check timed out"))??;
            drop(_conn);
        }
    }
    Ok(())
}

pub async fn execute_query(
    pool: &DbPool,
    sql: &str,
    query_timeout: Duration,
    query_timeout_ms: u64,
    acquire_timeout: Duration,
    acquire_timeout_ms: u64,
) -> QueryExecutionResult {
    let messages = match pool {
        DbPool::Plain(pool) => {
            let client = match timeout(acquire_timeout, pool.get()).await {
                Ok(Ok(client)) => client,
                Ok(Err(error)) => {
                    return Err(DbExecutionError::not_forwarded(anyhow::Error::new(error)));
                }
                Err(_) => {
                    return Err(DbExecutionError::pool_exhausted(
                        acquire_timeout_ms,
                        anyhow::anyhow!("database connection pool acquire timeout"),
                    ));
                }
            };

            match timeout(query_timeout, client.simple_query(sql)).await {
                Ok(Ok(messages)) => messages,
                Ok(Err(error)) => return Err(DbExecutionError::unknown(anyhow::Error::new(error))),
                Err(_) => {
                    return Err(DbExecutionError::timeout(
                        query_timeout_ms,
                        anyhow::anyhow!("database operation exceeded configured timeout"),
                    ));
                }
            }
        }
        DbPool::Tls(pool) => {
            let client = match timeout(acquire_timeout, pool.get()).await {
                Ok(Ok(client)) => client,
                Ok(Err(error)) => {
                    return Err(DbExecutionError::not_forwarded(anyhow::Error::new(error)));
                }
                Err(_) => {
                    return Err(DbExecutionError::pool_exhausted(
                        acquire_timeout_ms,
                        anyhow::anyhow!("database connection pool acquire timeout"),
                    ));
                }
            };

            match timeout(query_timeout, client.simple_query(sql)).await {
                Ok(Ok(messages)) => messages,
                Ok(Err(error)) => return Err(DbExecutionError::unknown(anyhow::Error::new(error))),
                Err(_) => {
                    return Err(DbExecutionError::timeout(
                        query_timeout_ms,
                        anyhow::anyhow!("database operation exceeded configured timeout"),
                    ));
                }
            }
        }
    };

    rows_from_simple_messages(messages)
}

fn rows_from_simple_messages(messages: Vec<SimpleQueryMessage>) -> QueryExecutionResult {
    let mut rows = Vec::new();
    let mut command_count = 0;

    for message in messages {
        match message {
            SimpleQueryMessage::Row(row) => {
                let mut map = serde_json::Map::new();
                for (idx, column) in row.columns().iter().enumerate() {
                    let value = row.get(idx).map(|raw| json!(raw)).unwrap_or(Value::Null);
                    map.insert(column.name().to_string(), value);
                }
                rows.push(Value::Object(map));
            }
            SimpleQueryMessage::CommandComplete(count) => {
                command_count = count;
            }
            _ => {}
        }
    }

    let row_count = if rows.is_empty() {
        command_count
    } else {
        rows.len() as u64
    };

    Ok((rows, row_count))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::validate_upstream_pool_security;
    use crate::config::{RuntimeProfile, TlsConfig};

    fn tls_configured() -> TlsConfig {
        TlsConfig {
            require_client_cert: true,
            client_ca_bundle_path: None,
            server_cert_path: None,
            server_key_path: None,
            upstream_client_cert_path: Some(PathBuf::from("client.pem")),
            upstream_client_key_path: Some(PathBuf::from("client.key")),
            upstream_ca_bundle_path: Some(PathBuf::from("ca.pem")),
        }
    }

    #[test]
    fn production_dbpool_rejects_non_required_ssl_modes() {
        for connection in [
            "host=localhost sslmode=disable",
            "host=localhost sslmode=prefer",
        ] {
            let pg_config: tokio_postgres::Config = connection.parse().expect("PG config");
            let error = validate_upstream_pool_security(
                RuntimeProfile::Production,
                &tls_configured(),
                &pg_config,
            )
            .expect_err("production must reject TLS fallback modes");
            assert!(error.to_string().contains("database_upstream_tls_required"));
        }
    }

    #[test]
    fn production_dbpool_requires_explicit_ca_and_client_identity() {
        let pg_config: tokio_postgres::Config =
            "host=localhost sslmode=require".parse().expect("PG config");
        let missing = TlsConfig {
            require_client_cert: true,
            client_ca_bundle_path: None,
            server_cert_path: None,
            server_key_path: None,
            upstream_client_cert_path: None,
            upstream_client_key_path: None,
            upstream_ca_bundle_path: None,
        };
        let error =
            validate_upstream_pool_security(RuntimeProfile::Production, &missing, &pg_config)
                .expect_err("production must reject missing upstream mTLS material");
        assert!(error
            .to_string()
            .contains("database_upstream_mtls_required"));
    }

    #[test]
    fn production_dbpool_accepts_only_required_ssl_with_mtls_material() {
        let pg_config: tokio_postgres::Config =
            "host=localhost sslmode=require".parse().expect("PG config");
        validate_upstream_pool_security(RuntimeProfile::Production, &tls_configured(), &pg_config)
            .expect("explicit production mTLS policy");
    }
}
