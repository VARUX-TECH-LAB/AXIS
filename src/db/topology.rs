//! GET /db/topology — read-only database topology map for the control plane.
//!
//! Operator-facing diagnostics: what databases does this AXIS deployment
//! actually reach, what do their catalogs look like, and is every configured
//! transport healthy? Sections are fail-soft — a broken probe degrades its own
//! section to `status: "unavailable"` instead of failing the endpoint.
//!
//! Security: responses never echo connection URLs or credentials. Host/port,
//! database names and server metadata only. The endpoint sits behind the same
//! `require_request_auth` middleware as every other non-health route.
//!
//! MySQL section is opt-in via `AXIS_MYSQL_TOPOLOGY_URL` (e.g. the axis_meta
//! introspection service account against the proxied MySQL instance). No URL
//! is ever reflected back — only reachability and catalog shape.

use std::env;
use std::str::FromStr;
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use serde_json::{json, Value};
use tokio::time::timeout;
use tokio_postgres::config::Host;
use tokio_postgres::SimpleQueryMessage;

use crate::config::{PgwireConfig, RuntimeProfile, TlsConfig};
use crate::security::tls::build_upstream_tls_connector;

const TOPOLOGY_CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const TOPOLOGY_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const MYSQL_TOPOLOGY_TIMEOUT: Duration = Duration::from_secs(6);

pub async fn handler() -> Response {
    let profile = runtime_profile_from_env();
    let (postgres, pgwire, mysql) = tokio::join!(
        probe_postgres(profile),
        probe_pgwire(profile),
        probe_mysql()
    );

    (
        StatusCode::OK,
        Json(json!({
            "generated_at": chrono::Utc::now().to_rfc3339(),
            "profile": format!("{profile:?}").to_ascii_lowercase(),
            "postgres": postgres,
            "pgwire": pgwire,
            "mysql": mysql,
        })),
    )
        .into_response()
}

fn runtime_profile_from_env() -> RuntimeProfile {
    env::var("AXIS_RUNTIME_PROFILE")
        .ok()
        .and_then(|raw| RuntimeProfile::from_str(raw.trim()).ok())
        .unwrap_or(RuntimeProfile::Local)
}

// ---------------------------------------------------------------- Postgres --

async fn probe_postgres(profile: RuntimeProfile) -> Value {
    let database_url = match env::var("DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => url,
        _ => {
            // Mirror Config::from_env's DB_* composition.
            let host = env::var("DB_HOST").unwrap_or_else(|_| "localhost".to_string());
            let port = env::var("DB_PORT").unwrap_or_else(|_| "5432".to_string());
            let user = env::var("DB_USER").unwrap_or_else(|_| "varux".to_string());
            let pass = env::var("DB_PASS").unwrap_or_else(|_| "varux".to_string());
            let name = env::var("DB_NAME").unwrap_or_else(|_| "prod_main".to_string());
            format!("host={host} port={port} user={user} password={pass} dbname={name}")
        }
    };
    let pg_config: tokio_postgres::Config = match database_url.parse() {
        Ok(config) => config,
        Err(_) => return pg_unavailable("database_url_invalid"),
    };

    let tls_connector = match TlsConfig::from_env(profile) {
        Ok(tls) => build_upstream_tls_connector(&tls).unwrap_or(None),
        Err(_) => None,
    };

    // The TLS and plain arms yield differently-typed connection streams, so
    // they are matched separately and reduced to a Client + tls flag.
    let (client, use_tls) = match tls_connector {
        Some(connector) => {
            match timeout(TOPOLOGY_CONNECT_TIMEOUT, pg_config.connect(connector)).await {
                Ok(Ok((client, connection))) => {
                    tokio::spawn(async move {
                        let _ = connection.await;
                    });
                    (client, true)
                }
                Ok(Err(_)) => return pg_unavailable("postgres_connect_failed"),
                Err(_) => return pg_unavailable("postgres_connect_timeout"),
            }
        }
        None => match timeout(
            TOPOLOGY_CONNECT_TIMEOUT,
            pg_config.connect(tokio_postgres::NoTls),
        )
        .await
        {
            Ok(Ok((client, connection))) => {
                tokio::spawn(async move {
                    let _ = connection.await;
                });
                (client, false)
            }
            Ok(Err(_)) => return pg_unavailable("postgres_connect_failed"),
            Err(_) => return pg_unavailable("postgres_connect_timeout"),
        },
    };

    let host = pg_config
        .get_hosts()
        .first()
        .map(|host| match host {
            Host::Tcp(hostname) => hostname.clone(),
            // Host::Unix only exists on unix targets; on Windows the enum is
            // just Tcp, so the match stays exhaustive without a wildcard.
            #[cfg(unix)]
            Host::Unix(path) => path.to_string_lossy().into_owned(),
        })
        .unwrap_or_default();
    let port = pg_config.get_ports().first().copied().unwrap_or(5432);

    let server_version = pg_first_cell(&client, "SELECT version()").await;
    let databases = query_databases(&client).await;
    let current_context = pg_first_cell(
        &client,
        "SELECT current_database() || ' / ' || current_user",
    )
    .await;
    let own_db_name = pg_first_cell(&client, "SELECT current_database()").await;
    let db_size_bytes =
        pg_first_cell(&client, "SELECT pg_database_size(current_database())::text").await;
    let table_count = pg_first_cell(
        &client,
        "SELECT count(*)::text FROM information_schema.tables \
         WHERE table_schema NOT IN ('pg_catalog','information_schema')",
    )
    .await;
    let activity = query_activity(&client).await;

    json!({
        "status": "ok",
        "tls": use_tls,
        "host": host,
        "port": port,
        "database": pg_config.get_dbname().unwrap_or(""),
        "user": pg_config.get_user().unwrap_or(""),
        "server_version": server_version,
        "current_context": current_context,
        "own_database": own_db_name,
        "own_database_size_bytes": db_size_bytes.and_then(|value| value.parse::<u64>().ok()),
        "user_table_count": table_count.and_then(|value| value.parse::<i64>().ok()),
        "databases": databases,
        "activity": activity,
    })
}

/// Run a simple query and reduce the result to owned text cells. Every cell of
/// a simple-query row is text, so `Option<&str>` covers NULLs uniformly.
async fn pg_query_texts(
    client: &tokio_postgres::Client,
    sql: &str,
) -> Option<Vec<Vec<Option<String>>>> {
    let messages = timeout(TOPOLOGY_QUERY_TIMEOUT, client.simple_query(sql))
        .await
        .ok()?
        .ok()?;
    let mut rows = Vec::new();
    for message in messages {
        if let SimpleQueryMessage::Row(row) = message {
            let mut cells = Vec::with_capacity(row.columns().len());
            for idx in 0..row.columns().len() {
                let cell: Option<&str> = row.get(idx);
                cells.push(cell.map(|value| value.to_string()));
            }
            rows.push(cells);
        }
    }
    Some(rows)
}

async fn pg_first_cell(client: &tokio_postgres::Client, sql: &str) -> Option<String> {
    pg_query_texts(client, sql)
        .await?
        .into_iter()
        .next()?
        .into_iter()
        .next()?
}

async fn query_databases(client: &tokio_postgres::Client) -> Value {
    let sql = "SELECT datname, datallowconn::text, pg_encoding_to_char(encoding) \
               FROM pg_database WHERE NOT datistemplate ORDER BY datname";
    match pg_query_texts(client, sql).await {
        Some(rows) => {
            // Contract (control-plane types/topology.ts): `postgres.databases`
            // is a plain array. An empty array is the fail-soft degradation
            // the UI renders as "catalog not readable".
            json!(rows
                .iter()
                .map(|cells| {
                    json!({
                        "name": cells.first().and_then(|c| c.clone()).unwrap_or_default(),
                        "allow_conn": cells.get(1).and_then(|c| c.as_deref())
                            .map(|v| v == "t" || v == "true").unwrap_or(false),
                        "encoding": cells.get(2).and_then(|c| c.clone()).unwrap_or_default(),
                    })
                })
                .collect::<Vec<Value>>())
        }
        None => json!([]),
    }
}

async fn query_activity(client: &tokio_postgres::Client) -> Value {
    let sql = "SELECT count(*)::text AS total, \
               (count(*) FILTER (WHERE state = 'active'))::text AS active \
               FROM pg_stat_activity";
    match pg_query_texts(client, sql).await {
        Some(rows) if !rows.is_empty() => {
            let total = rows[0]
                .first()
                .and_then(|c| c.clone())
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            let active = rows[0]
                .get(1)
                .and_then(|c| c.clone())
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            json!({ "status": "ok", "total_connections": total, "active_connections": active })
        }
        Some(_) => json!({ "status": "unavailable", "error_kind": "activity_query_empty" }),
        None => json!({ "status": "unavailable", "error_kind": "activity_query_failed" }),
    }
}

fn pg_unavailable(error_kind: &str) -> Value {
    json!({ "status": "unavailable", "error_kind": error_kind })
}

// ------------------------------------------------------------------ pgwire --

async fn probe_pgwire(profile: RuntimeProfile) -> Value {
    match PgwireConfig::from_env(profile) {
        Ok(config) => json!({
            "status": if config.enabled { "ok" } else { "disabled" },
            "enabled": config.enabled,
            "listen_addr": config.listen_addr.to_string(),
            "backend_addr": config.backend_addr,
            "lab_mode": config.lab_mode,
            "unsupported_fail_closed": config.unsupported_fail_closed,
            "upstream_tls_mode": format!("{:?}", config.upstream_tls_mode).to_ascii_lowercase(),
        }),
        Err(_) => json!({ "status": "unavailable", "error_kind": "pgwire_config_invalid" }),
    }
}

// -------------------------------------------------------------------- MySQL --

async fn probe_mysql() -> Value {
    use mysql_async::prelude::Queryable;

    let url = match env::var("AXIS_MYSQL_TOPOLOGY_URL") {
        Ok(url) if !url.trim().is_empty() => url,
        _ => {
            return json!({
                "status": "not_configured",
                "hint": "set AXIS_MYSQL_TOPOLOGY_URL to enable the MySQL section"
            })
        }
    };
    let opts = match mysql_async::Opts::from_url(&url) {
        Ok(opts) => opts,
        Err(_) => {
            // Never echo the URL back: it may embed the service-account password.
            return json!({ "status": "unavailable", "error_kind": "mysql_url_invalid" });
        }
    };
    let host = opts.ip_or_hostname().to_string();
    let port = opts.tcp_port();
    let user = opts.user().unwrap_or("").to_string();

    let probe = async {
        let pool = mysql_async::Pool::new(opts);
        let result = async {
            let mut conn = pool.get_conn().await?;
            let version_row: Option<Option<String>> =
                conn.query_first("SELECT VERSION()").await?;
            let version: Option<String> = version_row.flatten();
            let databases: Vec<String> = conn
                .query(
                    "SELECT SCHEMA_NAME FROM information_schema.schemata \
                     WHERE SCHEMA_NAME NOT IN ('information_schema','performance_schema') \
                     ORDER BY SCHEMA_NAME",
                )
                .await
                .unwrap_or_default();
            let engines: Vec<(Option<String>, i64)> = conn
                .query(
                    "SELECT ENGINE, COUNT(*) \
                     FROM information_schema.tables \
                     WHERE TABLE_SCHEMA NOT IN ('mysql','sys','information_schema','performance_schema') \
                     GROUP BY ENGINE ORDER BY COUNT(*) DESC",
                )
                .await
                .unwrap_or_default();
            Ok::<_, mysql_async::Error>((version, databases, engines))
        }
        .await;
        // Best-effort teardown: a failed disconnect must not fail the probe.
        let _ = pool.disconnect().await;
        result
    };

    match timeout(MYSQL_TOPOLOGY_TIMEOUT, probe).await {
        Ok(Ok((version, databases, engines))) => {
            let engine_items: Vec<Value> = engines
                .into_iter()
                .map(|(engine, count)| {
                    json!({
                        "engine": engine.unwrap_or_else(|| "VIEW_OR_UNSPECIFIED".to_string()),
                        "table_count": count,
                    })
                })
                .collect();
            json!({
                "status": "ok",
                "host": host,
                "port": port,
                "user": user,
                "server_version": version,
                "databases": databases,
                "engines": engine_items,
            })
        }
        Ok(Err(_)) => json!({ "status": "unavailable", "error_kind": "mysql_probe_failed" }),
        Err(_) => json!({ "status": "unavailable", "error_kind": "mysql_probe_timeout" }),
    }
}
