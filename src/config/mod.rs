use std::env::{self, VarError};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::security::redaction::SecretString;

pub use axis_contract::OperatingMode;

pub mod audit;
pub mod pg_catalog;
pub mod policy;

pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_DB_QUERY_TIMEOUT_MS: u64 = 8_000;
pub const DEFAULT_DB_CONNECT_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_DB_POOL_MAX_CONNECTIONS: u32 = 10;
pub const DEFAULT_DB_POOL_ACQUIRE_TIMEOUT_MS: u64 = 3_000;
pub const DEFAULT_MAX_BODY_BYTES: usize = 1_048_576;
pub const DEFAULT_MAX_SQL_BYTES: usize = 262_144;
pub const MAX_BODY_BYTES_LIMIT: usize = 8 * 1_048_576;
pub const MAX_SQL_BYTES_LIMIT: usize = 1_048_576;
pub const DEFAULT_RATE_LIMIT_ENABLED: bool = true;
pub const DEFAULT_RATE_LIMIT_REQUESTS_PER_MINUTE: u32 = 120;
pub const DEFAULT_RATE_LIMIT_BURST: u32 = 30;
pub const DEFAULT_APPROVAL_TTL_SECONDS: u64 = 900;
pub const DEFAULT_APPROVAL_EXECUTING_STALE_SECONDS: u64 = 300;
pub const DEFAULT_PGWIRE_ENABLED: bool = false;
pub const DEFAULT_PGWIRE_LISTEN_ADDR: &str = "0.0.0.0:6544";
pub const DEFAULT_PGWIRE_BACKEND_ADDR: &str = "127.0.0.1:5432";
pub const DEFAULT_PGWIRE_LAB_MODE: bool = true;
pub const DEFAULT_PGWIRE_UNSUPPORTED_FAIL_CLOSED: bool = true;
pub const DEFAULT_PGWIRE_MAX_BATCH_ITEMS: usize = 256;
pub const DEFAULT_PG_HBA_CHECK_INTERVAL_MINUTES: u64 = 5;
pub const DEFAULT_PG_HBA_PROXY_CIDR: &str = "127.0.0.1/32";
pub const DEFAULT_AUDIT_CHECKPOINT_INTERVAL_EVENTS: u64 = 1_000;
pub const DEFAULT_AUDIT_CHECKPOINT_INTERVAL_MINUTES: u64 = 15;
pub const DEFAULT_AUDIT_CHECKPOINT_FAILURE_ALERT_THRESHOLD: u64 = 3;
pub const DEFAULT_AUDIT_CHECKPOINT_MAX_BACKOFF_SECONDS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    Disabled,
    JwtHs256,
}

impl FromStr for AuthMode {
    type Err = ConfigError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disabled" | "off" | "none" => Ok(Self::Disabled),
            "jwt_hs256" | "jwt-hs256" => Ok(Self::JwtHs256),
            _ => Err(ConfigError::InvalidAuthMode {
                value: raw.to_string(),
            }),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub mode: AuthMode,
    pub jwt_hs256_secret: Option<SecretString>,
    pub jwt_required: bool,
}

impl AuthConfig {
    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn disabled() -> Self {
        Self {
            mode: AuthMode::Disabled,
            jwt_hs256_secret: None,
            jwt_required: false,
        }
    }

    pub fn from_env() -> Result<Self, ConfigError> {
        let mode: AuthMode = env::var("AXIS_AUTH_MODE")
            .unwrap_or_else(|_| "disabled".to_string())
            .parse()?;
        let jwt_required = parse_bool("AXIS_JWT_REQUIRED", mode == AuthMode::JwtHs256)?;
        let jwt_hs256_secret = env::var("AXIS_JWT_HS256_SECRET")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .map(SecretString::new);

        if mode == AuthMode::JwtHs256 && jwt_hs256_secret.is_none() {
            return Err(ConfigError::InvalidRuntimeSetting {
                key: "AXIS_JWT_HS256_SECRET".to_string(),
                message: "is required when AXIS_AUTH_MODE=jwt_hs256".to_string(),
            });
        }

        if mode == AuthMode::Disabled && jwt_required {
            return Err(ConfigError::InvalidRuntimeSetting {
                key: "AXIS_JWT_REQUIRED".to_string(),
                message: "cannot be true when AXIS_AUTH_MODE=disabled".to_string(),
            });
        }

        Ok(Self {
            mode,
            jwt_hs256_secret,
            jwt_required,
        })
    }

    pub fn validate_for_profile(&self, profile: RuntimeProfile) -> Result<(), ConfigError> {
        if self.mode != AuthMode::JwtHs256 {
            return Ok(());
        }

        let secret = self
            .jwt_hs256_secret
            .as_ref()
            .filter(|secret| !secret.is_empty_trimmed())
            .ok_or_else(|| ConfigError::InvalidRuntimeSetting {
                key: "AXIS_JWT_HS256_SECRET".to_string(),
                message: "is required when AXIS_AUTH_MODE=jwt_hs256".to_string(),
            })?;

        if profile == RuntimeProfile::Production
            && weak_secret_value(secret.expose_secret(), SecretKind::JwtHs256)
        {
            return Err(ConfigError::InvalidRuntimeSetting {
                key: "AXIS_JWT_HS256_SECRET".to_string(),
                message: "must be a strong non-default value when AXIS_RUNTIME_PROFILE=production"
                    .to_string(),
            });
        }

        Ok(())
    }

    pub fn uses_local_demo_secret(&self) -> bool {
        self.mode == AuthMode::JwtHs256
            && self
                .jwt_hs256_secret
                .as_ref()
                .is_some_and(|secret| local_demo_secret_value(secret.expose_secret()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeProfile {
    Local,
    Production,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PgwireUpstreamTlsMode {
    Require,
    Disable,
}

impl FromStr for PgwireUpstreamTlsMode {
    type Err = ConfigError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "require" => Ok(Self::Require),
            "disable" => Ok(Self::Disable),
            _ => Err(ConfigError::InvalidRuntimeSetting {
                key: "AXIS_PGWIRE_UPSTREAM_TLS_MODE".to_string(),
                message: "must be either require or disable".to_string(),
            }),
        }
    }
}

impl FromStr for RuntimeProfile {
    type Err = ConfigError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(Self::Local),
            "production" => Ok(Self::Production),
            _ => Err(ConfigError::InvalidRuntimeProfile {
                value: raw.to_string(),
            }),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuntimeConfig {
    pub profile: RuntimeProfile,
    pub request_timeout_ms: u64,
    pub db_query_timeout_ms: u64,
    pub db_connect_timeout_ms: u64,
    pub db_pool_max_connections: u32,
    pub db_pool_acquire_timeout_ms: u64,
    pub max_body_bytes: usize,
    pub max_sql_bytes: usize,
    pub rate_limit_enabled: bool,
    pub rate_limit_requests_per_minute: u32,
    pub rate_limit_burst: u32,
    pub audit_export_requires_operator: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PgwireConfig {
    pub enabled: bool,
    pub listen_addr: SocketAddr,
    pub backend_addr: String,
    pub lab_mode: bool,
    pub unsupported_fail_closed: bool,
    pub max_batch_items: usize,
    pub upstream_tls_mode: PgwireUpstreamTlsMode,
    pub upstream_server_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub require_client_cert: bool,
    pub client_ca_bundle_path: Option<PathBuf>,
    pub server_cert_path: Option<PathBuf>,
    pub server_key_path: Option<PathBuf>,
    pub upstream_client_cert_path: Option<PathBuf>,
    pub upstream_client_key_path: Option<PathBuf>,
    pub upstream_ca_bundle_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct PgHbaConfig {
    pub proxy_cidr: String,
    pub enforce_baseline: bool,
    pub check_interval_minutes: u64,
}

#[derive(Debug, Clone)]
pub struct AuditCheckpointConfig {
    pub interval_events: u64,
    pub interval_minutes: u64,
    pub failure_alert_threshold: u64,
    pub max_backoff_seconds: u64,
    pub file_replica_path: Option<PathBuf>,
    pub webhook_url: Option<String>,
    pub webhook_bearer_token: Option<SecretString>,
}

#[derive(Debug)]
pub struct Config {
    pub listen_addr: SocketAddr,
    pub db_name: String,
    pub db_user: String,
    pub database_url: SecretString,
    pub policy_dir: PathBuf,
    pub policy_manifest_path: PathBuf,
    pub legacy_policy_path: PathBuf,
    pub policy_store_path: PathBuf,
    pub audit_wal_path: PathBuf,
    pub audit_log_path: PathBuf,
    pub audit_signing_key_path: Option<PathBuf>,
    pub audit_index_path: PathBuf,
    pub approval_db_path: PathBuf,
    pub approval_ttl_seconds: u64,
    pub approval_executing_stale_seconds: u64,
    pub operating_mode: OperatingMode,
    pub operator_token: Option<SecretString>,
    pub operator_identity_secret: Option<SecretString>,
    pub enable_policy_reload: bool,
    pub runtime: RuntimeConfig,
    pub auth: AuthConfig,
    pub pgwire: PgwireConfig,
    pub pg_catalog: pg_catalog::PgCatalogConfig,
    pub tls: TlsConfig,
    pub pg_hba: PgHbaConfig,
    pub audit_checkpoint: AuditCheckpointConfig,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid env var {key}: {source}")]
    InvalidVar {
        key: String,
        #[source]
        source: VarError,
    },
    #[error("invalid socket address in {key}: {source}")]
    AddrParse {
        key: String,
        #[source]
        source: std::net::AddrParseError,
    },
    #[error("invalid port number in {key}: {source}")]
    ParseInt {
        key: String,
        #[source]
        source: std::num::ParseIntError,
    },
    #[error("invalid boolean in {key}: {value}")]
    InvalidBool { key: String, value: String },
    #[error("invalid unsigned integer in {key}: {value}")]
    InvalidUnsigned { key: String, value: String },
    #[error("invalid {key}: {message}")]
    InvalidRuntimeSetting { key: String, message: String },
    #[error("invalid operating mode: {value}")]
    InvalidOperatingMode { value: String },
    #[error("invalid runtime profile: {value}")]
    InvalidRuntimeProfile { value: String },
    #[error("invalid auth mode: {value}")]
    InvalidAuthMode { value: String },
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let db_host = env::var("DB_HOST").unwrap_or_else(|_| "localhost".to_string());
        let db_port = parse_port("DB_PORT", 5432)?;
        let db_name = env::var("DB_NAME").unwrap_or_else(|_| "prod_main".to_string());
        let db_user = env::var("DB_USER").unwrap_or_else(|_| "varux".to_string());
        let db_pass = env::var("DB_PASS").unwrap_or_else(|_| "varux".to_string());
        let database_url = env::var("DATABASE_URL").unwrap_or_else(|_| {
            format!(
                "host={} port={} user={} password={} dbname={}",
                db_host, db_port, db_user, db_pass, db_name
            )
        });

        let policy_dir: PathBuf = env::var("AXIS_POLICY_DIR")
            .unwrap_or_else(|_| "./policies".to_string())
            .into();
        let policy_manifest_path: PathBuf = env::var("AXIS_POLICY_MANIFEST")
            .map(PathBuf::from)
            .unwrap_or_else(|_| policy_dir.join("policy_manifest.json"));

        let runtime = RuntimeConfig::from_env()?;
        let auth = AuthConfig::from_env()?;
        let tls = TlsConfig::from_env(runtime.profile)?;
        let pgwire = PgwireConfig::from_env(runtime.profile)?;
        let pg_hba = PgHbaConfig::from_env()?;
        let audit_checkpoint = AuditCheckpointConfig::from_env()?;
        let operator_token = env::var("AXIS_OPERATOR_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(SecretString::new);
        let operator_identity_secret = env::var("AXIS_OPERATOR_IDENTITY_SECRET")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(SecretString::new);
        validate_profile_secrets(
            runtime.profile,
            operator_token.as_ref().map(SecretString::expose_secret),
            operator_identity_secret
                .as_ref()
                .map(SecretString::expose_secret),
        )?;
        auth.validate_for_profile(runtime.profile)?;

        Ok(Config {
            listen_addr: parse_socket("LISTEN_ADDR", "0.0.0.0:6543")?,
            db_name,
            db_user,
            database_url: SecretString::new(database_url),
            policy_dir,
            policy_manifest_path,
            legacy_policy_path: env::var("POLICY_PATH")
                .unwrap_or_else(|_| "./policies/prod_main.json".to_string())
                .into(),
            policy_store_path: env::var("AXIS_POLICY_STORE_PATH")
                .unwrap_or_else(|_| "./data/policies".to_string())
                .into(),
            audit_wal_path: env_var_first(&["AXIS_AUDIT_WAL_PATH", "AUDIT_WAL_PATH"])
                .unwrap_or_else(|| "./audit.wal".to_string())
                .into(),
            audit_log_path: env_var_first(&["AXIS_AUDIT_LOG_PATH", "AUDIT_LOG_PATH"])
                .unwrap_or_else(|| "./audit.log".to_string())
                .into(),
            audit_signing_key_path: env_var_first(&["AXIS_AUDIT_SIGNING_KEY_PATH"])
                .map(PathBuf::from),
            audit_index_path: env::var("AUDIT_INDEX_PATH")
                .unwrap_or_else(|_| "./data/index/audit_index_v1.json".to_string())
                .into(),
            approval_db_path: env::var("AXIS_APPROVAL_STORE_PATH")
                .or_else(|_| env::var("AXIS_APPROVAL_DB_PATH"))
                .or_else(|_| env::var("APPROVAL_STORE_PATH").map(sqlite_path_from_legacy_store))
                .unwrap_or_else(|_| "./data/approvals.sqlite".to_string())
                .into(),
            approval_ttl_seconds: parse_u64_range(
                "AXIS_APPROVAL_TTL_SECONDS",
                DEFAULT_APPROVAL_TTL_SECONDS,
                1,
                86_400,
            )?,
            approval_executing_stale_seconds: parse_u64_range(
                "AXIS_APPROVAL_EXECUTING_STALE_SECONDS",
                DEFAULT_APPROVAL_EXECUTING_STALE_SECONDS,
                1,
                86_400,
            )?,
            operating_mode: {
                let value = env::var("OPERATING_MODE").unwrap_or_else(|_| "enforce".to_string());
                value
                    .parse()
                    .map_err(|_| ConfigError::InvalidOperatingMode { value })?
            },
            operator_token,
            operator_identity_secret,
            enable_policy_reload: parse_bool("AXIS_ENABLE_POLICY_RELOAD", false)?,
            runtime,
            auth,
            pgwire,
            pg_catalog: pg_catalog::PgCatalogConfig::from_env()?,
            tls,
            pg_hba,
            audit_checkpoint,
        })
    }

    /// Resolves the effective audit signing key path for the current runtime.
    /// Priority: explicit `AXIS_AUDIT_SIGNING_KEY_PATH` > `AXIS_AUDIT_SIGNING_KEY_SRC` > local default candidates.
    /// For `production` profile this returns `None` if no explicit path is configured, preserving fail-closed.
    pub fn resolved_audit_signing_key_path(&self) -> Option<PathBuf> {
        if let Some(path) = self.audit_signing_key_path.clone() {
            return Some(path);
        }
        if let Some(src) = env_var_first(&["AXIS_AUDIT_SIGNING_KEY_SRC"]).map(PathBuf::from) {
            if src.exists() {
                return Some(src);
            }
        }
        if self.runtime.profile != RuntimeProfile::Local {
            return None;
        }
        default_local_audit_signing_key_candidates()
            .into_iter()
            .find(|candidate| candidate.exists())
    }

    pub fn local_secret_warnings(&self) -> Vec<&'static str> {
        if self.runtime.profile != RuntimeProfile::Local {
            return Vec::new();
        }

        let mut warnings = Vec::new();
        if self
            .operator_token
            .as_ref()
            .is_some_and(|token| local_demo_secret_value(token.expose_secret()))
        {
            warnings.push(
                "AXIS_OPERATOR_TOKEN is a local/demo credential; production profile rejects local or default tokens.",
            );
        }
        if self.auth.uses_local_demo_secret() {
            warnings.push(
                "AXIS_JWT_HS256_SECRET is configured for local/demo JWT validation only; production must use a strong managed secret or external identity.",
            );
        }
        if !self.tls.require_client_cert {
            warnings.push(
                "AXIS_TLS_REQUIRE_CLIENT_CERT=false is allowed only for local development; production rejects disabled client-certificate enforcement.",
            );
        }
        warnings
    }
}

impl RuntimeConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let profile: RuntimeProfile = env::var("AXIS_RUNTIME_PROFILE")
            .unwrap_or_else(|_| "local".to_string())
            .parse()?;
        let audit_export_requires_operator_default = profile == RuntimeProfile::Production;
        let config = Self {
            profile,
            request_timeout_ms: parse_u64_range(
                "AXIS_REQUEST_TIMEOUT_MS",
                DEFAULT_REQUEST_TIMEOUT_MS,
                1,
                300_000,
            )?,
            db_query_timeout_ms: parse_u64_range(
                "AXIS_DB_QUERY_TIMEOUT_MS",
                DEFAULT_DB_QUERY_TIMEOUT_MS,
                1,
                300_000,
            )?,
            db_connect_timeout_ms: parse_u64_range(
                "AXIS_DB_CONNECT_TIMEOUT_MS",
                DEFAULT_DB_CONNECT_TIMEOUT_MS,
                1,
                300_000,
            )?,
            db_pool_max_connections: parse_u32_range(
                "AXIS_DB_POOL_MAX_CONNECTIONS",
                DEFAULT_DB_POOL_MAX_CONNECTIONS,
                1,
                512,
            )?,
            db_pool_acquire_timeout_ms: parse_u64_range(
                "AXIS_DB_POOL_ACQUIRE_TIMEOUT_MS",
                DEFAULT_DB_POOL_ACQUIRE_TIMEOUT_MS,
                1,
                300_000,
            )?,
            max_body_bytes: parse_usize_range(
                "AXIS_MAX_BODY_BYTES",
                DEFAULT_MAX_BODY_BYTES,
                1,
                MAX_BODY_BYTES_LIMIT,
            )?,
            max_sql_bytes: parse_usize_range(
                "AXIS_MAX_SQL_BYTES",
                DEFAULT_MAX_SQL_BYTES,
                1,
                MAX_SQL_BYTES_LIMIT,
            )?,
            rate_limit_enabled: parse_bool("AXIS_RATE_LIMIT_ENABLED", DEFAULT_RATE_LIMIT_ENABLED)?,
            rate_limit_requests_per_minute: parse_u32_range(
                "AXIS_RATE_LIMIT_REQUESTS_PER_MINUTE",
                DEFAULT_RATE_LIMIT_REQUESTS_PER_MINUTE,
                1,
                1_000_000,
            )?,
            rate_limit_burst: parse_u32_range(
                "AXIS_RATE_LIMIT_BURST",
                DEFAULT_RATE_LIMIT_BURST,
                1,
                1_000_000,
            )?,
            audit_export_requires_operator: parse_bool(
                "AXIS_AUDIT_EXPORT_REQUIRES_OPERATOR",
                audit_export_requires_operator_default,
            )?,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn request_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.request_timeout_ms)
    }

    pub fn db_query_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.db_query_timeout_ms)
    }

    pub fn db_connect_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.db_connect_timeout_ms)
    }

    pub fn db_pool_acquire_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.db_pool_acquire_timeout_ms)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.max_sql_bytes > self.max_body_bytes {
            return Err(ConfigError::InvalidRuntimeSetting {
                key: "AXIS_MAX_SQL_BYTES".to_string(),
                message: "must be less than or equal to AXIS_MAX_BODY_BYTES".to_string(),
            });
        }

        if self.request_timeout_ms <= self.db_query_timeout_ms {
            return Err(ConfigError::InvalidRuntimeSetting {
                key: "AXIS_REQUEST_TIMEOUT_MS".to_string(),
                message: "must be greater than AXIS_DB_QUERY_TIMEOUT_MS so DB timeout can report execution state first".to_string(),
            });
        }

        if self.rate_limit_burst > self.rate_limit_requests_per_minute {
            return Err(ConfigError::InvalidRuntimeSetting {
                key: "AXIS_RATE_LIMIT_BURST".to_string(),
                message: "must be less than or equal to AXIS_RATE_LIMIT_REQUESTS_PER_MINUTE"
                    .to_string(),
            });
        }

        Ok(())
    }
}

impl PgwireConfig {
    pub fn from_env(profile: RuntimeProfile) -> Result<Self, ConfigError> {
        let upstream_tls_mode = env::var("AXIS_PGWIRE_UPSTREAM_TLS_MODE")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "require".to_string())
            .parse()?;
        let config = Self {
            enabled: parse_bool("AXIS_PGWIRE_ENABLED", DEFAULT_PGWIRE_ENABLED)?,
            listen_addr: parse_socket("AXIS_PGWIRE_LISTEN_ADDR", DEFAULT_PGWIRE_LISTEN_ADDR)?,
            backend_addr: env::var("AXIS_PGWIRE_BACKEND_ADDR")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| DEFAULT_PGWIRE_BACKEND_ADDR.to_string()),
            lab_mode: parse_bool("AXIS_PGWIRE_LAB_MODE", DEFAULT_PGWIRE_LAB_MODE)?,
            unsupported_fail_closed: parse_bool(
                "AXIS_PGWIRE_UNSUPPORTED_FAIL_CLOSED",
                DEFAULT_PGWIRE_UNSUPPORTED_FAIL_CLOSED,
            )?,
            max_batch_items: parse_usize_range(
                "AXIS_PGWIRE_MAX_BATCH_ITEMS",
                DEFAULT_PGWIRE_MAX_BATCH_ITEMS,
                1,
                10_000,
            )?,
            upstream_tls_mode,
            upstream_server_name: env::var("AXIS_PGWIRE_UPSTREAM_SERVER_NAME")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
        };
        config.validate(profile)?;
        Ok(config)
    }

    fn validate(&self, profile: RuntimeProfile) -> Result<(), ConfigError> {
        if self.enabled
            && self.upstream_tls_mode == PgwireUpstreamTlsMode::Disable
            && profile == RuntimeProfile::Production
        {
            return Err(ConfigError::InvalidRuntimeSetting {
                key: "AXIS_PGWIRE_UPSTREAM_TLS_MODE".to_string(),
                message: "cannot be disable when AXIS_RUNTIME_PROFILE=production".to_string(),
            });
        }
        if self.enabled
            && self.upstream_tls_mode == PgwireUpstreamTlsMode::Disable
            && !self.lab_mode
        {
            return Err(ConfigError::InvalidRuntimeSetting {
                key: "AXIS_PGWIRE_UPSTREAM_TLS_MODE".to_string(),
                message: "disable is allowed only when AXIS_PGWIRE_LAB_MODE=true".to_string(),
            });
        }
        if self.enabled
            && self.upstream_tls_mode == PgwireUpstreamTlsMode::Require
            && self.upstream_server_name.is_none()
        {
            return Err(ConfigError::InvalidRuntimeSetting {
                key: "AXIS_PGWIRE_UPSTREAM_SERVER_NAME".to_string(),
                message: "is required when native pgwire upstream TLS is required".to_string(),
            });
        }
        Ok(())
    }
}

impl TlsConfig {
    pub fn from_env(profile: RuntimeProfile) -> Result<Self, ConfigError> {
        let require_client_cert_default = profile == RuntimeProfile::Production;
        let config = Self {
            require_client_cert: parse_bool(
                "AXIS_TLS_REQUIRE_CLIENT_CERT",
                require_client_cert_default,
            )?,
            client_ca_bundle_path: env_path("AXIS_TLS_CLIENT_CA_BUNDLE_PATH"),
            server_cert_path: env_path("AXIS_TLS_SERVER_CERT_PATH"),
            server_key_path: env_path("AXIS_TLS_SERVER_KEY_PATH"),
            upstream_client_cert_path: env_path("AXIS_TLS_UPSTREAM_CLIENT_CERT_PATH"),
            upstream_client_key_path: env_path("AXIS_TLS_UPSTREAM_CLIENT_KEY_PATH"),
            upstream_ca_bundle_path: env_path("AXIS_TLS_UPSTREAM_CA_BUNDLE_PATH"),
        };
        config.validate(profile)?;
        Ok(config)
    }

    pub fn upstream_client_auth_configured(&self) -> bool {
        self.upstream_client_cert_path.is_some() || self.upstream_client_key_path.is_some()
    }

    fn validate(&self, profile: RuntimeProfile) -> Result<(), ConfigError> {
        if profile == RuntimeProfile::Production && !self.require_client_cert {
            return Err(ConfigError::InvalidRuntimeSetting {
                key: "AXIS_TLS_REQUIRE_CLIENT_CERT".to_string(),
                message: "cannot be false when AXIS_RUNTIME_PROFILE=production".to_string(),
            });
        }

        validate_path_pair(
            "AXIS_TLS_SERVER_CERT_PATH",
            self.server_cert_path.as_ref(),
            "AXIS_TLS_SERVER_KEY_PATH",
            self.server_key_path.as_ref(),
        )?;
        validate_path_pair(
            "AXIS_TLS_UPSTREAM_CLIENT_CERT_PATH",
            self.upstream_client_cert_path.as_ref(),
            "AXIS_TLS_UPSTREAM_CLIENT_KEY_PATH",
            self.upstream_client_key_path.as_ref(),
        )?;

        Ok(())
    }
}

impl PgHbaConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let proxy_cidr = env::var("AXIS_PG_HBA_PROXY_CIDR")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| DEFAULT_PG_HBA_PROXY_CIDR.to_string());
        proxy_cidr
            .parse::<IpNet>()
            .map_err(|_| ConfigError::InvalidRuntimeSetting {
                key: "AXIS_PG_HBA_PROXY_CIDR".to_string(),
                message: "must be a valid IPv4 or IPv6 CIDR".to_string(),
            })?;

        Ok(Self {
            proxy_cidr,
            enforce_baseline: parse_bool("AXIS_ENFORCE_PG_HBA_BASELINE", false)?,
            check_interval_minutes: parse_u64_range(
                "AXIS_PG_HBA_CHECK_INTERVAL_MINUTES",
                DEFAULT_PG_HBA_CHECK_INTERVAL_MINUTES,
                1,
                24 * 60,
            )?,
        })
    }
}

impl AuditCheckpointConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let webhook_url = env::var("AXIS_AUDIT_CHECKPOINT_WEBHOOK_URL")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        if let Some(url) = webhook_url.as_ref() {
            let parsed =
                reqwest::Url::parse(url).map_err(|_| ConfigError::InvalidRuntimeSetting {
                    key: "AXIS_AUDIT_CHECKPOINT_WEBHOOK_URL".to_string(),
                    message: "must be a valid URL".to_string(),
                })?;
            if parsed.scheme() != "https" && parsed.scheme() != "http" {
                return Err(ConfigError::InvalidRuntimeSetting {
                    key: "AXIS_AUDIT_CHECKPOINT_WEBHOOK_URL".to_string(),
                    message: "must use https, or http only for local tests".to_string(),
                });
            }
        }

        Ok(Self {
            interval_events: parse_u64_range(
                "AXIS_AUDIT_CHECKPOINT_INTERVAL_EVENTS",
                DEFAULT_AUDIT_CHECKPOINT_INTERVAL_EVENTS,
                1,
                1_000_000,
            )?,
            interval_minutes: parse_u64_range(
                "AXIS_AUDIT_CHECKPOINT_INTERVAL_MINUTES",
                DEFAULT_AUDIT_CHECKPOINT_INTERVAL_MINUTES,
                1,
                24 * 60,
            )?,
            failure_alert_threshold: parse_u64_range(
                "AXIS_AUDIT_CHECKPOINT_FAILURE_ALERT_THRESHOLD",
                DEFAULT_AUDIT_CHECKPOINT_FAILURE_ALERT_THRESHOLD,
                1,
                1_000_000,
            )?,
            max_backoff_seconds: parse_u64_range(
                "AXIS_AUDIT_CHECKPOINT_MAX_BACKOFF_SECONDS",
                DEFAULT_AUDIT_CHECKPOINT_MAX_BACKOFF_SECONDS,
                1,
                86_400,
            )?,
            file_replica_path: env_path("AXIS_AUDIT_CHECKPOINT_FILE_REPLICA_PATH"),
            webhook_url,
            webhook_bearer_token: env::var("AXIS_AUDIT_CHECKPOINT_WEBHOOK_BEARER_TOKEN")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .map(SecretString::new),
        })
    }
}

fn env_path(key: &str) -> Option<PathBuf> {
    env::var(key)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn validate_path_pair(
    first_key: &str,
    first: Option<&PathBuf>,
    second_key: &str,
    second: Option<&PathBuf>,
) -> Result<(), ConfigError> {
    match (first, second) {
        (Some(_), Some(_)) | (None, None) => Ok(()),
        (Some(_), None) => Err(ConfigError::InvalidRuntimeSetting {
            key: second_key.to_string(),
            message: format!("is required when {first_key} is set"),
        }),
        (None, Some(_)) => Err(ConfigError::InvalidRuntimeSetting {
            key: first_key.to_string(),
            message: format!("is required when {second_key} is set"),
        }),
    }
}

fn parse_port(key: &str, default: u16) -> Result<u16, ConfigError> {
    match env::var(key) {
        Ok(val) => val.parse::<u16>().map_err(|source| ConfigError::ParseInt {
            key: key.to_string(),
            source,
        }),
        Err(VarError::NotPresent) => Ok(default),
        Err(source) => Err(ConfigError::InvalidVar {
            key: key.to_string(),
            source,
        }),
    }
}

fn env_var_first(keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| env::var(key).ok().filter(|value| !value.trim().is_empty()))
}

fn parse_socket(key: &str, default: &str) -> Result<SocketAddr, ConfigError> {
    let raw = env::var(key).unwrap_or_else(|_| default.to_string());
    raw.parse().map_err(|source| ConfigError::AddrParse {
        key: key.to_string(),
        source,
    })
}

fn parse_bool(key: &str, default: bool) -> Result<bool, ConfigError> {
    match env::var(key) {
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err(ConfigError::InvalidBool {
                key: key.to_string(),
                value,
            }),
        },
        Err(VarError::NotPresent) => Ok(default),
        Err(source) => Err(ConfigError::InvalidVar {
            key: key.to_string(),
            source,
        }),
    }
}

fn parse_u64_range(key: &str, default: u64, min: u64, max: u64) -> Result<u64, ConfigError> {
    match env::var(key) {
        Ok(value) => {
            let parsed = value
                .trim()
                .parse::<u64>()
                .map_err(|_| ConfigError::InvalidUnsigned {
                    key: key.to_string(),
                    value: value.clone(),
                })?;
            if parsed < min || parsed > max {
                return Err(ConfigError::InvalidRuntimeSetting {
                    key: key.to_string(),
                    message: format!("must be between {min} and {max}"),
                });
            }
            Ok(parsed)
        }
        Err(VarError::NotPresent) => Ok(default),
        Err(source) => Err(ConfigError::InvalidVar {
            key: key.to_string(),
            source,
        }),
    }
}

fn parse_u32_range(key: &str, default: u32, min: u32, max: u32) -> Result<u32, ConfigError> {
    let parsed = parse_u64_range(key, default as u64, min as u64, max as u64)?;
    Ok(parsed as u32)
}

fn parse_usize_range(
    key: &str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize, ConfigError> {
    let parsed = parse_u64_range(key, default as u64, min as u64, max as u64)?;
    Ok(parsed as usize)
}

fn sqlite_path_from_legacy_store(value: String) -> String {
    let path = PathBuf::from(value);
    if path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("jsonl"))
    {
        path.with_extension("sqlite").display().to_string()
    } else {
        path.display().to_string()
    }
}

pub fn default_local_audit_signing_key_candidates() -> Vec<PathBuf> {
    // Cross-platform, repo-relative, gitignored locations.
    // Priority mirrors Docker entrypoint (SRC -> staged copy) and local dev.
    // `AXIS_AUDIT_SIGNING_KEY_SRC` is checked separately before this list.
    vec![
        PathBuf::from("keys/axis-evidence-ed25519.private.json"),
        PathBuf::from("keys/axis-audit-signing.private.json"),
        PathBuf::from("keys-src/axis-evidence-ed25519.private.json"),
        PathBuf::from("data/audit-signing-private.json"),
        PathBuf::from("data/keys/axis-audit-signing.private.json"),
        PathBuf::from("./axis-audit-signing.private.json"),
    ]
}

fn validate_profile_secrets(
    profile: RuntimeProfile,
    operator_token: Option<&str>,
    operator_identity_secret: Option<&str>,
) -> Result<(), ConfigError> {
    if profile != RuntimeProfile::Production {
        return Ok(());
    }

    let token = operator_token.ok_or_else(|| ConfigError::InvalidRuntimeSetting {
        key: "AXIS_OPERATOR_TOKEN".to_string(),
        message: "is required when AXIS_RUNTIME_PROFILE=production".to_string(),
    })?;

    if weak_secret_value(token, SecretKind::OperatorToken) {
        return Err(ConfigError::InvalidRuntimeSetting {
            key: "AXIS_OPERATOR_TOKEN".to_string(),
            message: "must be a strong non-default value when AXIS_RUNTIME_PROFILE=production"
                .to_string(),
        });
    }

    if operator_identity_secret
        .is_some_and(|secret| weak_secret_value(secret, SecretKind::OperatorToken))
    {
        return Err(ConfigError::InvalidRuntimeSetting {
            key: "AXIS_OPERATOR_IDENTITY_SECRET".to_string(),
            message: "must be a strong non-default value when AXIS_RUNTIME_PROFILE=production"
                .to_string(),
        });
    }

    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum SecretKind {
    JwtHs256,
    OperatorToken,
}

fn weak_secret_value(value: &str, kind: SecretKind) -> bool {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.len() < 32 {
        return true;
    }

    if matches!(
        normalized.as_str(),
        "changeme"
            | "change-me"
            | "change_me"
            | "demo"
            | "demo-secret"
            | "demo_secret"
            | "test"
            | "test-secret"
            | "test_secret"
            | "default"
            | "operator-token"
            | "password"
            | "secret"
            | "123456"
            | "varux"
            | "axis"
    ) {
        return true;
    }

    let weak_fragments = match kind {
        SecretKind::JwtHs256 => [
            "changeme",
            "change-me",
            "change_before_production",
            "change-before-production",
            "default",
            "password",
            "secret",
            "demo",
            "test",
            "local",
        ],
        SecretKind::OperatorToken => [
            "changeme",
            "change-me",
            "change_before_production",
            "change-before-production",
            "default",
            "password",
            "secret",
            "demo",
            "test",
            "local",
        ],
    };

    weak_fragments
        .iter()
        .any(|fragment| normalized.contains(fragment))
}

fn local_demo_secret_value(value: &str) -> bool {
    let normalized = value.trim().to_ascii_lowercase();
    normalized.contains("local")
        || normalized.contains("demo")
        || normalized.contains("dev-only")
        || normalized.contains("local-only")
        || normalized.contains("change-me")
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::sync::{Mutex, OnceLock};

    use super::{AuthConfig, AuthMode, ConfigError, RuntimeConfig, RuntimeProfile};

    const RUNTIME_KEYS: &[&str] = &[
        "AXIS_RUNTIME_PROFILE",
        "AXIS_OPERATOR_TOKEN",
        "AXIS_OPERATOR_IDENTITY_SECRET",
        "AXIS_AUTH_MODE",
        "AXIS_JWT_HS256_SECRET",
        "AXIS_JWT_REQUIRED",
        "AXIS_REQUEST_TIMEOUT_MS",
        "AXIS_DB_QUERY_TIMEOUT_MS",
        "AXIS_DB_CONNECT_TIMEOUT_MS",
        "AXIS_DB_POOL_MAX_CONNECTIONS",
        "AXIS_DB_POOL_ACQUIRE_TIMEOUT_MS",
        "AXIS_MAX_BODY_BYTES",
        "AXIS_MAX_SQL_BYTES",
        "AXIS_RATE_LIMIT_ENABLED",
        "AXIS_RATE_LIMIT_REQUESTS_PER_MINUTE",
        "AXIS_RATE_LIMIT_BURST",
        "AXIS_AUDIT_EXPORT_REQUIRES_OPERATOR",
        "AXIS_PGWIRE_MAX_BATCH_ITEMS",
        "AXIS_PGWIRE_ENABLED",
        "AXIS_PGWIRE_LISTEN_ADDR",
        "AXIS_PGWIRE_BACKEND_ADDR",
        "AXIS_PGWIRE_LAB_MODE",
        "AXIS_PGWIRE_UNSUPPORTED_FAIL_CLOSED",
        "AXIS_PGWIRE_UPSTREAM_TLS_MODE",
        "AXIS_PGWIRE_UPSTREAM_SERVER_NAME",
        "AXIS_TLS_REQUIRE_CLIENT_CERT",
        "AXIS_TLS_CLIENT_CA_BUNDLE_PATH",
        "AXIS_TLS_SERVER_CERT_PATH",
        "AXIS_TLS_SERVER_KEY_PATH",
        "AXIS_TLS_UPSTREAM_CLIENT_CERT_PATH",
        "AXIS_TLS_UPSTREAM_CLIENT_KEY_PATH",
        "AXIS_TLS_UPSTREAM_CA_BUNDLE_PATH",
        "AXIS_PG_HBA_PROXY_CIDR",
        "AXIS_ENFORCE_PG_HBA_BASELINE",
        "AXIS_PG_HBA_CHECK_INTERVAL_MINUTES",
        "AXIS_AUDIT_CHECKPOINT_INTERVAL_EVENTS",
        "AXIS_AUDIT_CHECKPOINT_INTERVAL_MINUTES",
        "AXIS_AUDIT_CHECKPOINT_FAILURE_ALERT_THRESHOLD",
        "AXIS_AUDIT_CHECKPOINT_MAX_BACKOFF_SECONDS",
        "AXIS_AUDIT_CHECKPOINT_FILE_REPLICA_PATH",
        "AXIS_AUDIT_CHECKPOINT_WEBHOOK_URL",
        "AXIS_AUDIT_CHECKPOINT_WEBHOOK_BEARER_TOKEN",
    ];

    #[test]
    fn production_rejects_weak_operator_identity_secret() {
        let error = super::validate_profile_secrets(
            RuntimeProfile::Production,
            Some("production-operator-token-32-bytes-minimum-value"),
            Some("weak"),
        )
        .expect_err("weak identity proof secret must fail");
        assert!(matches!(
            error,
            ConfigError::InvalidRuntimeSetting { ref key, .. }
                if key == "AXIS_OPERATOR_IDENTITY_SECRET"
        ));
        super::validate_profile_secrets(
            RuntimeProfile::Production,
            Some("production-operator-token-32-bytes-minimum-value"),
            Some("4f8a2c7d9e1b6a3054c8f2d7a9e1b603"),
        )
        .expect("strong identity proof secret accepted");
    }

    fn env_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    fn clear_runtime_env() {
        for key in RUNTIME_KEYS {
            env::remove_var(key);
        }
    }

    #[test]
    fn runtime_config_defaults_are_valid() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();

        let config = RuntimeConfig::from_env().expect("runtime config");

        assert_eq!(config.profile, RuntimeProfile::Local);
        assert_eq!(config.request_timeout_ms, 10_000);
        assert_eq!(config.db_query_timeout_ms, 8_000);
        assert_eq!(config.db_connect_timeout_ms, 5_000);
        assert_eq!(config.db_pool_max_connections, 10);
        assert_eq!(config.db_pool_acquire_timeout_ms, 3_000);
        assert_eq!(config.max_body_bytes, 1_048_576);
        assert_eq!(config.max_sql_bytes, 262_144);
    }

    #[test]
    fn pgwire_config_parses_batch_size_bound() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();

        let default_config =
            super::PgwireConfig::from_env(RuntimeProfile::Local).expect("pgwire config");
        assert_eq!(default_config.max_batch_items, 256);
        assert_eq!(
            default_config.upstream_tls_mode,
            super::PgwireUpstreamTlsMode::Require
        );

        env::set_var("AXIS_PGWIRE_MAX_BATCH_ITEMS", "32");
        let overridden =
            super::PgwireConfig::from_env(RuntimeProfile::Local).expect("pgwire config override");
        assert_eq!(overridden.max_batch_items, 32);

        env::set_var("AXIS_PGWIRE_MAX_BATCH_ITEMS", "0");
        assert!(super::PgwireConfig::from_env(RuntimeProfile::Local).is_err());
        clear_runtime_env();
    }

    #[test]
    fn pgwire_upstream_tls_mode_is_fail_closed() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();

        let unset = super::PgwireConfig::from_env(RuntimeProfile::Local)
            .expect("unset mode defaults to require");
        assert_eq!(
            unset.upstream_tls_mode,
            super::PgwireUpstreamTlsMode::Require
        );

        env::set_var("AXIS_PGWIRE_UPSTREAM_TLS_MODE", "   ");
        let blank = super::PgwireConfig::from_env(RuntimeProfile::Local)
            .expect("blank mode defaults to require");
        assert_eq!(
            blank.upstream_tls_mode,
            super::PgwireUpstreamTlsMode::Require
        );

        env::set_var("AXIS_PGWIRE_UPSTREAM_TLS_MODE", "sometimes");
        assert!(matches!(
            super::PgwireConfig::from_env(RuntimeProfile::Local),
            Err(ConfigError::InvalidRuntimeSetting { ref key, .. })
                if key == "AXIS_PGWIRE_UPSTREAM_TLS_MODE"
        ));
        clear_runtime_env();
    }

    #[test]
    fn pgwire_upstream_tls_disable_is_local_lab_only() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_PGWIRE_ENABLED", "true");
        env::set_var("AXIS_PGWIRE_UPSTREAM_TLS_MODE", "disable");

        let local_lab = super::PgwireConfig::from_env(RuntimeProfile::Local)
            .expect("explicit local lab disable");
        assert_eq!(
            local_lab.upstream_tls_mode,
            super::PgwireUpstreamTlsMode::Disable
        );

        env::set_var("AXIS_PGWIRE_LAB_MODE", "false");
        assert!(super::PgwireConfig::from_env(RuntimeProfile::Local).is_err());

        env::set_var("AXIS_PGWIRE_LAB_MODE", "true");
        assert!(super::PgwireConfig::from_env(RuntimeProfile::Production).is_err());
        clear_runtime_env();
    }

    #[test]
    fn auth_config_defaults_to_disabled() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();

        let config = AuthConfig::from_env().expect("auth config");

        assert_eq!(config.mode, AuthMode::Disabled);
        assert!(!config.jwt_required);
        assert!(config.jwt_hs256_secret.is_none());
    }

    #[test]
    fn auth_config_requires_secret_for_hs256_mode() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_AUTH_MODE", "jwt_hs256");

        let error = AuthConfig::from_env().expect_err("missing JWT secret must fail");
        assert!(matches!(
            error,
            ConfigError::InvalidRuntimeSetting { ref key, .. }
                if key == "AXIS_JWT_HS256_SECRET"
        ));

        env::set_var("AXIS_JWT_HS256_SECRET", "unit-test-secret");
        let config = AuthConfig::from_env().expect("jwt config");
        assert_eq!(config.mode, AuthMode::JwtHs256);
        assert!(config.jwt_required);
        assert_eq!(
            config
                .jwt_hs256_secret
                .as_ref()
                .map(|secret| secret.expose_secret()),
            Some("unit-test-secret")
        );
        clear_runtime_env();
    }

    #[test]
    fn runtime_config_accepts_valid_timeout_pool_and_size_overrides() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_REQUEST_TIMEOUT_MS", "15000");
        env::set_var("AXIS_DB_QUERY_TIMEOUT_MS", "9000");
        env::set_var("AXIS_DB_CONNECT_TIMEOUT_MS", "4000");
        env::set_var("AXIS_DB_POOL_MAX_CONNECTIONS", "12");
        env::set_var("AXIS_DB_POOL_ACQUIRE_TIMEOUT_MS", "2500");
        env::set_var("AXIS_MAX_BODY_BYTES", "524288");
        env::set_var("AXIS_MAX_SQL_BYTES", "131072");

        let config = RuntimeConfig::from_env().expect("runtime config");

        assert_eq!(config.request_timeout_ms, 15_000);
        assert_eq!(config.db_query_timeout_ms, 9_000);
        assert_eq!(config.db_connect_timeout_ms, 4_000);
        assert_eq!(config.db_pool_max_connections, 12);
        assert_eq!(config.db_pool_acquire_timeout_ms, 2_500);
        assert_eq!(config.max_body_bytes, 524_288);
        assert_eq!(config.max_sql_bytes, 131_072);
        clear_runtime_env();
    }

    #[test]
    fn runtime_config_rejects_invalid_timeout_values() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_REQUEST_TIMEOUT_MS", "not-a-number");

        let error = RuntimeConfig::from_env().expect_err("invalid timeout must fail");

        assert!(matches!(error, ConfigError::InvalidUnsigned { .. }));
        clear_runtime_env();
    }

    #[test]
    fn runtime_config_rejects_request_timeout_not_greater_than_db_timeout() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_REQUEST_TIMEOUT_MS", "1000");
        env::set_var("AXIS_DB_QUERY_TIMEOUT_MS", "1000");

        let error = RuntimeConfig::from_env().expect_err("timeout ordering must fail");

        assert!(matches!(error, ConfigError::InvalidRuntimeSetting { .. }));
        clear_runtime_env();
    }

    #[test]
    fn runtime_config_rejects_pool_and_size_overrides_outside_bounds() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_DB_POOL_MAX_CONNECTIONS", "0");
        assert!(RuntimeConfig::from_env().is_err());

        clear_runtime_env();
        env::set_var("AXIS_MAX_SQL_BYTES", "10485760");
        assert!(RuntimeConfig::from_env().is_err());

        clear_runtime_env();
    }

    #[test]
    fn runtime_config_rejects_invalid_rate_limit_settings() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_RATE_LIMIT_REQUESTS_PER_MINUTE", "10");
        env::set_var("AXIS_RATE_LIMIT_BURST", "20");

        let error = RuntimeConfig::from_env().expect_err("burst over rpm must fail");

        assert!(matches!(error, ConfigError::InvalidRuntimeSetting { .. }));
        clear_runtime_env();
    }

    #[test]
    fn production_profile_requires_strong_operator_token() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_RUNTIME_PROFILE", "production");

        let missing = super::Config::from_env().expect_err("missing token must fail");
        assert!(matches!(
            missing,
            ConfigError::InvalidRuntimeSetting { ref key, .. } if key == "AXIS_OPERATOR_TOKEN"
        ));

        env::set_var("AXIS_OPERATOR_TOKEN", "changeme");
        let weak = super::Config::from_env().expect_err("weak token must fail");
        assert!(matches!(
            weak,
            ConfigError::InvalidRuntimeSetting { ref key, .. } if key == "AXIS_OPERATOR_TOKEN"
        ));

        env::set_var(
            "AXIS_OPERATOR_TOKEN",
            "production-token-32-bytes-minimum-value",
        );
        let config = super::Config::from_env().expect("strong production token accepted");
        assert_eq!(config.runtime.profile, RuntimeProfile::Production);
        assert!(config.runtime.audit_export_requires_operator);
        clear_runtime_env();
    }

    #[test]
    fn production_jwt_hs256_rejects_weak_secret() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_RUNTIME_PROFILE", "production");
        env::set_var(
            "AXIS_OPERATOR_TOKEN",
            "production-operator-token-32-bytes-minimum-value",
        );
        env::set_var("AXIS_AUTH_MODE", "jwt_hs256");
        env::set_var("AXIS_JWT_HS256_SECRET", "demo-secret");

        let error = super::Config::from_env().expect_err("weak jwt secret must fail");

        assert!(matches!(
            error,
            ConfigError::InvalidRuntimeSetting { ref key, .. }
                if key == "AXIS_JWT_HS256_SECRET"
        ));
        clear_runtime_env();
    }

    #[test]
    fn production_jwt_hs256_accepts_strong_secret() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_RUNTIME_PROFILE", "production");
        env::set_var(
            "AXIS_OPERATOR_TOKEN",
            "production-operator-token-32-bytes-minimum-value",
        );
        env::set_var("AXIS_AUTH_MODE", "jwt_hs256");
        env::set_var(
            "AXIS_JWT_HS256_SECRET",
            "jwt-prod-64-bytes-random-looking-value-1234567890abcdef",
        );

        let config = super::Config::from_env().expect("strong jwt secret accepted");

        assert_eq!(config.auth.mode, AuthMode::JwtHs256);
        assert!(config.auth.jwt_required);
        clear_runtime_env();
    }

    #[test]
    fn production_rejects_enterprise_local_operator_token() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_RUNTIME_PROFILE", "production");
        env::set_var(
            "AXIS_OPERATOR_TOKEN",
            "axis-enterprise-local-operator-token-000000000000",
        );

        let error = super::Config::from_env().expect_err("local operator token must fail");

        assert!(matches!(
            error,
            ConfigError::InvalidRuntimeSetting { ref key, .. }
                if key == "AXIS_OPERATOR_TOKEN"
        ));
        clear_runtime_env();
    }

    #[test]
    fn local_profile_allows_labeled_demo_secrets() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_RUNTIME_PROFILE", "local");
        env::set_var(
            "AXIS_OPERATOR_TOKEN",
            "axis-reviewer-local-operator-token-000000000000",
        );
        env::set_var("AXIS_AUTH_MODE", "jwt_hs256");
        env::set_var(
            "AXIS_JWT_HS256_SECRET",
            "axis-enterprise-local-jwt-demo-secret-000000000000",
        );

        let config = super::Config::from_env().expect("local demo config accepted");

        assert_eq!(config.runtime.profile, RuntimeProfile::Local);
        assert_eq!(config.auth.mode, AuthMode::JwtHs256);
        assert_eq!(config.local_secret_warnings().len(), 3);
        clear_runtime_env();
    }

    #[test]
    fn production_profile_cannot_disable_client_certificate_enforcement() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_RUNTIME_PROFILE", "production");
        env::set_var(
            "AXIS_OPERATOR_TOKEN",
            "production-operator-token-32-bytes-minimum-value",
        );
        env::set_var("AXIS_TLS_REQUIRE_CLIENT_CERT", "false");

        let error = super::Config::from_env().expect_err("production mTLS disable must fail");

        assert!(matches!(
            error,
            ConfigError::InvalidRuntimeSetting { ref key, .. }
                if key == "AXIS_TLS_REQUIRE_CLIENT_CERT"
        ));
        clear_runtime_env();
    }

    #[test]
    fn tls_config_rejects_unpaired_upstream_cert_and_key() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_TLS_UPSTREAM_CLIENT_CERT_PATH", "client.pem");

        let error = super::TlsConfig::from_env(RuntimeProfile::Local)
            .expect_err("unpaired upstream key must fail");

        assert!(matches!(
            error,
            ConfigError::InvalidRuntimeSetting { ref key, .. }
                if key == "AXIS_TLS_UPSTREAM_CLIENT_KEY_PATH"
        ));
        clear_runtime_env();
    }

    #[test]
    fn pg_hba_config_validates_cidr_and_interval() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_PG_HBA_PROXY_CIDR", "10.2.0.0/24");
        env::set_var("AXIS_PG_HBA_CHECK_INTERVAL_MINUTES", "2");

        let config = super::PgHbaConfig::from_env().expect("pg_hba config");
        assert_eq!(config.proxy_cidr, "10.2.0.0/24");
        assert_eq!(config.check_interval_minutes, 2);

        env::set_var("AXIS_PG_HBA_PROXY_CIDR", "not-cidr");
        assert!(super::PgHbaConfig::from_env().is_err());

        clear_runtime_env();
        env::set_var("AXIS_PG_HBA_CHECK_INTERVAL_MINUTES", "0");
        assert!(super::PgHbaConfig::from_env().is_err());
        clear_runtime_env();
    }

    #[test]
    fn audit_checkpoint_config_validates_intervals_and_url() {
        let _guard = env_lock().lock().unwrap();
        clear_runtime_env();
        env::set_var("AXIS_AUDIT_CHECKPOINT_INTERVAL_EVENTS", "2");
        env::set_var("AXIS_AUDIT_CHECKPOINT_INTERVAL_MINUTES", "3");
        env::set_var(
            "AXIS_AUDIT_CHECKPOINT_WEBHOOK_URL",
            "https://anchor.example.test/hook",
        );

        let config = super::AuditCheckpointConfig::from_env().expect("checkpoint config");
        assert_eq!(config.interval_events, 2);
        assert_eq!(config.interval_minutes, 3);
        assert_eq!(
            config.webhook_url.as_deref(),
            Some("https://anchor.example.test/hook")
        );

        env::set_var("AXIS_AUDIT_CHECKPOINT_INTERVAL_EVENTS", "0");
        assert!(super::AuditCheckpointConfig::from_env().is_err());

        clear_runtime_env();
        env::set_var("AXIS_AUDIT_CHECKPOINT_WEBHOOK_URL", "not a url");
        assert!(super::AuditCheckpointConfig::from_env().is_err());
        clear_runtime_env();
    }
}
