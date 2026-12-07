use varux_db_guard::{
    approval, audit, config, db, gate, pgwire, policy, runtime, security, session,
};

use std::sync::{Arc, Mutex, RwLock};

use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::get;
use axum::{routing::post, Router};
use chrono::Utc;
use config::Config;
use dotenvy::dotenv;
use policy::manifest::{dry_run_activation_corpus, load_validated_active_policy};
use policy::store::{PolicyStore, PolicyVersionSource};
use runtime::logs::{
    RuntimeLogCategory, RuntimeLogDraft, RuntimeLogLevel, RuntimeLogStore,
    DEFAULT_RUNTIME_LOG_CAPACITY,
};
use runtime::{RateLimiter, RuntimeMetrics};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Load .env before any environment variable reads.
    dotenv().ok();
    tracing_subscriber::fmt::init();

    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    // Analytics is not part of the open developer preview. Reject its CLI
    // explicitly instead of silently ignoring the command.
    let cli_command: &[String] = if cli_args.first().map(String::as_str) == Some("axis") {
        &cli_args[1..]
    } else {
        &cli_args[..]
    };
    if cli_command.first().map(String::as_str) == Some("analytics") {
        anyhow::bail!(
            "analytics is not included in the AXIS open developer preview; see the README scope section"
        );
    }

    let config = Config::from_env()?;
    config.pg_catalog.validate_startup(config.operating_mode)?;
    let pg_catalog = config.pg_catalog.resolver();
    let pgwire_config = config.pgwire.clone();
    let tls_config = config.tls.clone();
    let runtime_config = config.runtime.clone();
    let prepared_pgwire = if pgwire_config.enabled {
        let upstream_connector = Arc::new(pgwire::upstream::PgwireUpstreamConnector::from_config(
            &pgwire_config,
            &tls_config,
        )?);
        let listener =
            pgwire::listener::prepare_listener(pgwire_config.clone(), &tls_config).await?;
        Some((listener, upstream_connector))
    } else {
        None
    };
    let runtime_logs = Arc::new(RuntimeLogStore::new(DEFAULT_RUNTIME_LOG_CAPACITY));
    for warning in config.local_secret_warnings() {
        tracing::warn!(warning = %warning, "local demo secret configured");
        runtime_logs.append(RuntimeLogDraft::new(
            RuntimeLogLevel::Warn,
            RuntimeLogCategory::System,
            warning,
        ));
    }
    let runtime_metrics = Arc::new(RuntimeMetrics::default());
    let rate_limiter = Arc::new(RateLimiter::default());
    tracing::debug!(
        legacy_policy_path = %config.legacy_policy_path.display(),
        "POLICY_PATH is deprecated; startup policy is loaded from AXIS_POLICY_MANIFEST"
    );

    let audit_signing_key_path_buf = match config.resolved_audit_signing_key_path() {
        Some(path) => path,
        None => {
            if config.runtime.profile == config::RuntimeProfile::Local {
                ensure_local_audit_signing_key_for_main()?
            } else {
                anyhow::bail!("AXIS_AUDIT_SIGNING_KEY_PATH is required for live audit signing");
            }
        }
    };
    let audit_signing_key_path = audit_signing_key_path_buf.as_path();
    let audit_logger = match audit::logger::AuditLogger::with_projection_and_signing_key_path(
        &config.audit_wal_path,
        Some(&config.audit_log_path),
        audit_signing_key_path,
    ) {
        Ok(logger) => Arc::new(logger),
        Err(error) => {
            tracing::error!(
                error = %error,
                audit_wal_path = %config.audit_wal_path.display(),
                audit_projection_path = %config.audit_log_path.display(),
                remediation_hint = "Local lab only: stop AXIS, back up audit.wal/audit.log if needed, reset only intentional lab audit files, restart, and rerun smoke. Do not reset production evidence.",
                "AXIS audit storage failed startup validation; failing closed"
            );
            return Err(error);
        }
    };
    audit_logger.enable_checkpoints(audit::checkpoint::CheckpointConfig {
        interval_events: config.audit_checkpoint.interval_events,
        interval_minutes: config.audit_checkpoint.interval_minutes,
        failure_alert_threshold: config.audit_checkpoint.failure_alert_threshold,
        max_backoff_seconds: config.audit_checkpoint.max_backoff_seconds,
        file_replica_path: config.audit_checkpoint.file_replica_path.clone(),
        webhook_url: config.audit_checkpoint.webhook_url.clone(),
        webhook_bearer_token: config
            .audit_checkpoint
            .webhook_bearer_token
            .as_ref()
            .map(|token| token.expose_secret().to_string()),
    })?;

    let active_policy = match load_validated_active_policy(
        &config.policy_dir,
        &config.policy_manifest_path,
        &config.db_name,
    ) {
        Ok(active_policy) => active_policy,
        Err(error) => {
            let _ = audit_logger.log(audit::logger::policy_activation_failed_event(
                &config.policy_manifest_path,
                error.reason_code(),
                error.matched_rule(),
                &error.to_string(),
            ));
            return Err(error.into());
        }
    };
    let startup_dry_run = dry_run_activation_corpus(&active_policy, &config.db_name);
    if startup_dry_run.passed {
        audit_logger.log(audit::logger::policy_dry_run_passed_event(
            &active_policy.metadata,
            startup_dry_run.total_cases,
        ))?;
        let mut draft = RuntimeLogDraft::new(
            RuntimeLogLevel::Info,
            RuntimeLogCategory::Policy,
            "Policy dry-run passed",
        );
        draft.policy_id = Some(active_policy.policy_id().to_string());
        draft.policy_version = Some(active_policy.version().to_string());
        draft.policy_sha256 = Some(active_policy.policy_sha256().to_string());
        draft.metadata.insert(
            "total_cases".to_string(),
            startup_dry_run.total_cases.to_string(),
        );
        runtime_logs.append(draft);
    }
    audit_logger.log(audit::logger::policy_loaded_event(&active_policy.metadata))?;
    let mut policy_loaded_log = RuntimeLogDraft::new(
        RuntimeLogLevel::Info,
        RuntimeLogCategory::Policy,
        "Policy loaded",
    );
    policy_loaded_log.policy_id = Some(active_policy.policy_id().to_string());
    policy_loaded_log.policy_version = Some(active_policy.version().to_string());
    policy_loaded_log.policy_sha256 = Some(active_policy.policy_sha256().to_string());
    runtime_logs.append(policy_loaded_log);

    let mut startup_log = RuntimeLogDraft::new(
        RuntimeLogLevel::Info,
        RuntimeLogCategory::Runtime,
        "AXIS runtime started",
    );
    startup_log.metadata.insert(
        "operating_mode".to_string(),
        format!("{:?}", config.operating_mode).to_ascii_lowercase(),
    );
    runtime_logs.append(startup_log);

    let policy_store = Arc::new(PolicyStore::new(&config.policy_store_path)?);
    if policy_store.load_active_policy()?.is_none() {
        policy_store
            .initialize_active(&active_policy.policy, PolicyVersionSource::ExistingConfig)?;
    }

    let approval_store = Arc::new(approval::store::ApprovalStore::with_options_and_audit(
        &config.approval_db_path,
        config.approval_ttl_seconds as i64,
        config.approval_executing_stale_seconds as i64,
        &audit_logger,
    )?);
    for stale in approval_store.recover_stale_executing()? {
        let explain = stale.original_explain();
        let _ = audit_logger.log(audit::logger::approval_stale_execution_event(
            &stale.context,
            &stale.approval_id,
            &explain,
            false,
        ));
        let _ = audit_logger.log(audit::logger::approval_stale_execution_event(
            &stale.context,
            &stale.approval_id,
            &explain,
            true,
        ));
    }

    // Create DB pool and force a real connection at startup (avoids bb8 timeout masking).
    let db_pool = db::postgres::create_pool(&config).await?;
    db::postgres::check_pool_connection(&db_pool, config.runtime.db_connect_timeout()).await?;
    let pg_hba_baseline = match security::pg_hba::load_and_analyze_pg_hba(
        &db_pool,
        &config.runtime,
        &config.db_name,
        &config.db_user,
        &config.pg_hba.proxy_cidr,
    )
    .await
    {
        Ok(analysis) => {
            if analysis.is_safe() {
                tracing::info!(
                    fingerprint = %analysis.fingerprint,
                    proxy_cidr = %analysis.proxy_cidr,
                    "pg_hba baseline inspection found no bypass-permitting relevant rules"
                );
            } else {
                tracing::warn!(
                    fingerprint = %analysis.fingerprint,
                    unsafe_findings = analysis.unsafe_findings.len(),
                    "pg_hba baseline inspection found bypass-permitting relevant rules"
                );
                let mut draft = RuntimeLogDraft::new(
                    RuntimeLogLevel::Warn,
                    RuntimeLogCategory::Audit,
                    "pg_hba baseline inspection found bypass-permitting relevant rules",
                );
                draft.error_code = Some(security::pg_hba::PG_HBA_UNSAFE_RULE.to_string());
                draft.severity = Some("security_critical".to_string());
                draft
                    .metadata
                    .insert("fingerprint".to_string(), analysis.fingerprint.clone());
                draft.metadata.insert(
                    "unsafe_findings".to_string(),
                    analysis.unsafe_findings.len().to_string(),
                );
                if let Ok(recommendation) = security::pg_hba::generate_pg_hba_recommendation(
                    &config.db_name,
                    &config.db_user,
                    &config.pg_hba.proxy_cidr,
                ) {
                    if let Some(rule) = recommendation.lines().next() {
                        draft
                            .metadata
                            .insert("recommended_rule".to_string(), rule.to_string());
                    }
                }
                runtime_logs.append(draft);
                if config.pg_hba.enforce_baseline {
                    anyhow::bail!(
                        "pg_hba_baseline_unsafe: AXIS_ENFORCE_PG_HBA_BASELINE=true and {} unsafe relevant pg_hba rule(s) were detected",
                        analysis.unsafe_findings.len()
                    );
                }
            }
            Some(analysis)
        }
        Err(error) => {
            tracing::warn!(
                error = %error,
                "pg_hba baseline inspection failed; database role likely needs privilege to read pg_hba_file_rules"
            );
            let mut draft = RuntimeLogDraft::new(
                RuntimeLogLevel::Warn,
                RuntimeLogCategory::Audit,
                "pg_hba baseline inspection failed",
            );
            draft.error_code = Some("pg_hba_file_rules_unavailable".to_string());
            draft.severity = Some("warning".to_string());
            runtime_logs.append(draft);
            if config.pg_hba.enforce_baseline {
                anyhow::bail!(
                    "pg_hba_baseline_unavailable: AXIS_ENFORCE_PG_HBA_BASELINE=true but pg_hba_file_rules could not be inspected: {error}"
                );
            }
            None
        }
    };
    if let Some(baseline) = pg_hba_baseline {
        security::pg_hba::spawn_pg_hba_drift_monitor(
            db_pool.clone(),
            config.runtime.clone(),
            config.db_name.clone(),
            config.db_user.clone(),
            config.pg_hba.proxy_cidr.clone(),
            format!("{:?}", config.runtime.profile).to_ascii_lowercase(),
            config.pg_hba.check_interval_minutes,
            baseline,
            audit_logger.clone(),
            runtime_logs.clone(),
        );
    }

    let app_state = gate::listener::AppState {
        policy: Arc::new(RwLock::new(Arc::new(active_policy))),
        policy_store,
        policy_dir: config.policy_dir.clone(),
        policy_manifest_path: config.policy_manifest_path.clone(),
        enable_policy_reload: config.enable_policy_reload,
        audit_logger,
        // Audit visibility reads the WAL, which is the validated source of truth.
        // The JSONL projection is best-effort operator convenience only.
        audit_log_path: config.audit_wal_path.clone(),
        audit_index: Arc::new(audit::index::AuditIndexManager::new(
            config.audit_index_path.clone(),
        )),
        runtime_logs,
        approval_store,
        session_store: Arc::new(session::store::SessionStore::new()),
        db_executor: Arc::new(db::postgres::PostgresExecutor::new(db_pool, &config)),
        operating_mode: config.operating_mode,
        pg_catalog: Some(pg_catalog.clone()),
        default_db: config.db_name.clone(),
        operator_token: config.operator_token.clone(),
        operator_identity_secret: config.operator_identity_secret.clone(),
        evidence_signing: audit::evidence_bundle::EvidenceSigningConfig::from_env(),
        started_at: Utc::now(),
        runtime_config,
        auth_config: config.auth.clone(),
        metrics: runtime_metrics,
        rate_limiter,
        audit_cache: Arc::new(Mutex::new(gate::listener::AuditCache::default())),
    };

    if let Some((prepared_listener, upstream_connector)) = prepared_pgwire {
        let pgwire_services = pgwire::PgwireServices {
            policy: app_state.policy.clone(),
            audit_logger: app_state.audit_logger.clone(),
            approval_store: app_state.approval_store.clone(),
            operating_mode: app_state.operating_mode,
            pg_catalog: app_state.pg_catalog.clone(),
            default_db: app_state.default_db.clone(),
            max_sql_bytes: app_state.runtime_config.max_sql_bytes,
            max_batch_items: pgwire_config.max_batch_items,
            cancel_registry: Arc::new(pgwire::cancel::CancelRegistry::new()),
        };
        tokio::spawn(async move {
            if let Err(error) = pgwire::listener::run_listener(
                prepared_listener,
                pgwire_services,
                upstream_connector,
            )
            .await
            {
                tracing::error!(error = %error, "PG wire lab listener stopped");
            }
        });
    }

    let app = Router::new()
        .route("/query", post(gate::listener::handle_query))
        .route("/approvals", get(gate::listener::list_approvals))
        .route(
            "/approvals/:approval_id/sql",
            get(gate::listener::reveal_approval_sql),
        )
        .route(
            "/approvals/:approval_id/resolve",
            post(gate::listener::resolve_approval),
        )
        .route(
            "/audit/events",
            get(gate::listener::list_audit_evidence_events),
        )
        .route(
            "/audit/events/:event_id",
            get(gate::listener::get_audit_evidence_event),
        )
        .route(
            "/audit/trace",
            get(gate::listener::get_audit_decision_trace),
        )
        .route("/audit/verify", get(gate::listener::verify_audit_evidence))
        .route("/audit/export", get(gate::listener::export_audit_evidence))
        .route("/audit", get(gate::listener::list_audit_events))
        .route("/audit/:event_hash", get(gate::listener::get_audit_event))
        .route("/runtime/stats", get(gate::listener::runtime_stats))
        .route("/runtime/metrics", get(gate::listener::runtime_metrics))
        .route("/metrics", get(gate::listener::prometheus_metrics))
        .route("/logs", get(gate::listener::list_runtime_logs))
        .route("/policy", get(gate::listener::get_policy))
        .route("/policy/status", get(gate::listener::policy_status))
        .route("/policy/validate", post(gate::listener::validate_policy))
        .route("/policy/diff", post(gate::listener::diff_policy))
        .route("/policy/dry-run", post(gate::listener::dry_run_policy))
        .route(
            "/policy/candidates",
            post(gate::listener::create_policy_candidate),
        )
        .route(
            "/policy/versions",
            get(gate::listener::list_policy_versions),
        )
        .route(
            "/policy/versions/:version",
            get(gate::listener::get_policy_version),
        )
        .route("/policy/activate", post(gate::listener::activate_policy))
        .route("/policy/rollback", post(gate::listener::rollback_policy))
        .route("/evidence/verify", get(gate::listener::verify_evidence))
        .route("/db/topology", get(db::topology::handler))
        .route("/health", get(gate::listener::health))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            gate::listener::require_request_auth,
        ))
        .layer(DefaultBodyLimit::max(config.runtime.max_body_bytes))
        .with_state(app_state);

    let listener = tokio::net::TcpListener::bind(config.listen_addr).await?;
    tracing::info!("Listening on {}", config.listen_addr);
    axum::serve(listener, app).await?;

    Ok(())
}

fn ensure_local_audit_signing_key_for_main() -> anyhow::Result<std::path::PathBuf> {
    for candidate in config::default_local_audit_signing_key_candidates() {
        if candidate.exists() {
            tracing::info!(
                key_path = %candidate.display(),
                "using existing local audit signing key"
            );
            return Ok(candidate);
        }
    }
    let default_dir = std::path::Path::new("keys");
    let outcome = audit::evidence_package::write_evidence_keypair_files(default_dir, false)
        .map_err(|error| {
            anyhow::anyhow!(
                "failed to generate local audit signing key at {}: {error}",
                default_dir.display()
            )
        })?;
    tracing::warn!(
        key_path = %outcome.private_key_path.display(),
        "generated new local audit signing key for development; gitignored, do not use in production"
    );
    Ok(outcome.private_key_path)
}
