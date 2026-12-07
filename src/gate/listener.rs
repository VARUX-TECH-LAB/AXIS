use std::{
    collections::HashMap,
    path::{Path as FsPath, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use axum::{
    extract::{rejection::JsonRejection, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Json, Response},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::task::spawn_blocking;
use uuid::Uuid;

use crate::approval::store::{
    ApprovalDecision, ApprovalRecord, ApprovalRetryProof, ApprovalStatus, ApprovalStore,
};
use crate::audit::evidence_bundle::{
    build_evidence_bundle_v1, EvidenceBundleError, EvidenceBundlePolicy, EvidenceSigningConfig,
};
use crate::audit::http::AuditLogPathProvider;
use crate::audit::index::{
    fallback_export_from_wal, fallback_page_from_wal, AuditIndexError, AuditIndexManager,
    AuditIndexStatusSummary,
};
use crate::audit::logger::{
    approval_execution_attempted_event, approval_execution_failed_event,
    approval_execution_succeeded_event, approval_resolved_state_event,
    approval_retry_blocked_event, approval_sql_reveal_denied_event, approval_sql_revealed_event,
    create_audit_event, query_blocked_event, request_received_event, response_sent_event,
    AuditEventType, AuditIntegrityHealth, AuditLogger, AUDIT_STORAGE_CORRUPT,
    AUDIT_STORAGE_UNAVAILABLE, EXECUTION_CONFIRMED_EVIDENCE_FAILED, EXECUTION_RESULT_UNKNOWN,
    RESULT_EVIDENCE_COMMIT_FAILED,
};
use crate::audit::reader::{
    decode_audit_cursor, find_audit_event, find_audit_event_detail, normalize_limit,
    read_recent_audit_events_tail, summarize_audit_log, AuditEventDetail, AuditEventView,
    AuditEventsPage, AuditEvidenceFilters, AuditEvidenceReadError, AuditLogSummary,
    AuditReadResult, DecisionCounts, MAX_AUDIT_LIMIT,
};
use crate::audit::trace::{
    build_decision_trace, DecisionTraceLookup, DEFAULT_TRACE_LIMIT, MAX_TRACE_LIMIT,
};
use crate::audit::verifier::{
    verify_audit_evidence_explorer_log, verify_audit_signatures, verify_evidence_log,
    AuditEvidenceExplorerVerification, AuditSignatureVerificationReport,
    EvidenceVerificationReport,
};
use crate::config::{AuthConfig, AuthMode, OperatingMode, RuntimeConfig, RuntimeProfile};
use crate::db::postgres::{DbExecutionErrorKind, QueryExecutor};
use crate::errors::{safe_public_reason, AxisErrorBody, AxisErrorCode, AxisErrorResponse};
use crate::gate::classifier::{
    analyze_sql, fingerprint_sql, normalize_sql, ClassificationError, Operation, QueryType,
    ScopeEstimate, SqlAnalysis, SqlTarget,
};
use crate::gate::enforcer::{EnforcementOutcome, Enforcer};
use crate::gate::types::{ActorType, QueryRequest, RequestContext};
use crate::policy::evaluator::Decision;
use crate::policy::lifecycle::{
    ActivatePolicyRequest, ActivatePolicyResponse, CreatePolicyCandidateRequest,
    CreatePolicyCandidateResponse, PolicyPayload, PolicyVersionDetail, PolicyVersionResponse,
    PolicyVersionsResponse, RollbackPolicyRequest, RollbackPolicyResponse,
};
use crate::policy::loader::{Policy, PolicyDefaults};
use crate::policy::manifest::{
    active_policy_from_store_policy, dry_run_activation_corpus, ActivePolicy, ActivePolicyMetadata,
    PolicyIntegrityError,
};
use crate::policy::store::{hash_policy, PolicyStore, PolicyStoreError, PolicyVersionSource};
use crate::policy::types::{DecisionClassification, DecisionExplain, RiskLevel};
use crate::policy::validator::{validate_policy as validate_loaded_policy, validate_policy_value};
use crate::policy::{
    diff::diff_policies,
    dry_run::{
        dry_run_policy_with_catalog as preview_policy_decision, PolicyDryRunMode,
        PolicyDryRunPayload, PreviewCatalog,
    },
};
use crate::runtime::logs::{
    RuntimeLogCategory, RuntimeLogDraft, RuntimeLogLevel, RuntimeLogListQuery, RuntimeLogStore,
};
use crate::runtime::{RateLimitDecision, RateLimiter, RuntimeMetrics};
use crate::security::auth::{
    authenticate_query_request, detect_identity_conflicts, AuthError, AuthErrorKind,
};
use crate::security::operator_identity::verify_operator_identity_proof;
use crate::security::redaction::SecretString;
use crate::session::parser::{parse_prepared_command, PreparedCommand, PreparedParseError};
use crate::session::store::{
    validate_prepared_statement_name, validate_session_id, SessionStore, SessionStoreError,
};
use crate::session::types::{
    PreparedCommandType, PreparedStatementContext, PreparedStatementRecord,
};

const MAX_IDENTITY_FIELD_BYTES: usize = 256;
const MAX_HOST_FIELD_BYTES: usize = 512;
const MAX_ENV_FIELD_BYTES: usize = 64;

#[derive(Debug, Serialize)]
pub struct QueryResponse {
    pub decision: Decision,
    pub policy_decision: Decision,
    pub reason: String,
    pub reason_code: String,
    pub matched_rule: String,
    pub message: String,
    pub risk_level: RiskLevel,
    pub explanation: String,
    pub classification: DecisionClassification,
    pub rows: Vec<serde_json::Value>,
    pub row_count: u64,
    pub request_id: String,
    pub approval_id: Option<String>,
    pub policy_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
    pub sql_fingerprint: String,
    pub actor_type: Option<ActorType>,
    pub audit_event_id: Option<String>,
    pub execution_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_mode: Option<String>,
    pub operating_mode: OperatingMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prepared_statement: Option<PreparedStatementContext>,
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<AxisErrorBody>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity_state: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ResolveApprovalRequest {
    pub actor: String,
    pub decision: ApprovalDecision,
    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CachedAuditSummary {
    summary: AuditLogSummary,
    cached_at: Instant,
}

#[derive(Debug, Clone)]
pub struct CachedVerification {
    report: AuditEvidenceExplorerVerification,
    cached_at: Instant,
}

#[derive(Debug, Clone)]
pub struct CachedEvidenceReport {
    report: crate::audit::verifier::EvidenceVerificationReport,
    cached_at: Instant,
}

#[derive(Debug, Clone)]
pub struct CachedAuditEvents {
    limit: usize,
    result: AuditReadResult,
    cached_at: Instant,
}

#[derive(Default)]
pub struct AuditCache {
    summary: Option<CachedAuditSummary>,
    verification: Option<CachedVerification>,
    evidence_report: Option<CachedEvidenceReport>,
    audit_events: Option<CachedAuditEvents>,
    summary_refreshing: bool,
    verification_refreshing: bool,
    evidence_report_refreshing: bool,
    audit_events_refreshing: bool,
}

const AUDIT_CACHE_TTL: Duration = Duration::from_secs(5);

impl AuditCache {
    fn get_summary(&self) -> Option<AuditLogSummary> {
        self.summary.as_ref().and_then(|c| {
            if c.cached_at.elapsed() < AUDIT_CACHE_TTL {
                Some(c.summary.clone())
            } else {
                None
            }
        })
    }

    fn get_stale_summary(&self) -> Option<AuditLogSummary> {
        self.summary.as_ref().map(|cached| cached.summary.clone())
    }

    fn set_summary(&mut self, summary: AuditLogSummary) {
        self.summary = Some(CachedAuditSummary {
            summary,
            cached_at: Instant::now(),
        });
        self.summary_refreshing = false;
    }

    fn start_summary_refresh_if_stale(&mut self) -> bool {
        let stale = self
            .summary
            .as_ref()
            .is_some_and(|cached| cached.cached_at.elapsed() >= AUDIT_CACHE_TTL);
        if stale {
            self.start_summary_refresh()
        } else {
            false
        }
    }

    fn start_summary_refresh(&mut self) -> bool {
        if !self.summary_refreshing {
            self.summary_refreshing = true;
            true
        } else {
            false
        }
    }

    fn finish_summary_refresh(&mut self, summary: Option<AuditLogSummary>) {
        if let Some(summary) = summary {
            self.summary = Some(CachedAuditSummary {
                summary,
                cached_at: Instant::now(),
            });
        }
        self.summary_refreshing = false;
    }

    fn get_verification(&self) -> Option<AuditEvidenceExplorerVerification> {
        self.verification.as_ref().and_then(|c| {
            if c.cached_at.elapsed() < AUDIT_CACHE_TTL {
                Some(c.report.clone())
            } else {
                None
            }
        })
    }

    fn get_stale_verification(&self) -> Option<AuditEvidenceExplorerVerification> {
        self.verification
            .as_ref()
            .map(|cached| cached.report.clone())
    }

    fn set_verification(&mut self, report: AuditEvidenceExplorerVerification) {
        self.verification = Some(CachedVerification {
            report,
            cached_at: Instant::now(),
        });
        self.verification_refreshing = false;
    }

    fn start_verification_refresh_if_stale(&mut self) -> bool {
        let stale = self
            .verification
            .as_ref()
            .is_some_and(|cached| cached.cached_at.elapsed() >= AUDIT_CACHE_TTL);
        if stale {
            self.start_verification_refresh()
        } else {
            false
        }
    }

    fn start_verification_refresh(&mut self) -> bool {
        if !self.verification_refreshing {
            self.verification_refreshing = true;
            true
        } else {
            false
        }
    }

    fn finish_verification_refresh(&mut self, report: Option<AuditEvidenceExplorerVerification>) {
        if let Some(report) = report {
            self.verification = Some(CachedVerification {
                report,
                cached_at: Instant::now(),
            });
        }
        self.verification_refreshing = false;
    }

    fn get_evidence_report(&self) -> Option<crate::audit::verifier::EvidenceVerificationReport> {
        self.evidence_report.as_ref().and_then(|c| {
            if c.cached_at.elapsed() < AUDIT_CACHE_TTL {
                Some(c.report.clone())
            } else {
                None
            }
        })
    }

    fn get_stale_evidence_report(
        &self,
    ) -> Option<crate::audit::verifier::EvidenceVerificationReport> {
        self.evidence_report
            .as_ref()
            .map(|cached| cached.report.clone())
    }

    fn set_evidence_report(&mut self, report: crate::audit::verifier::EvidenceVerificationReport) {
        self.evidence_report = Some(CachedEvidenceReport {
            report,
            cached_at: Instant::now(),
        });
        self.evidence_report_refreshing = false;
    }

    fn start_evidence_report_refresh_if_stale(&mut self) -> bool {
        let stale = self
            .evidence_report
            .as_ref()
            .is_some_and(|cached| cached.cached_at.elapsed() >= AUDIT_CACHE_TTL);
        if stale {
            self.start_evidence_report_refresh()
        } else {
            false
        }
    }

    fn start_evidence_report_refresh(&mut self) -> bool {
        if !self.evidence_report_refreshing {
            self.evidence_report_refreshing = true;
            true
        } else {
            false
        }
    }

    fn finish_evidence_report_refresh(
        &mut self,
        report: Option<crate::audit::verifier::EvidenceVerificationReport>,
    ) {
        if let Some(report) = report {
            self.evidence_report = Some(CachedEvidenceReport {
                report,
                cached_at: Instant::now(),
            });
        }
        self.evidence_report_refreshing = false;
    }

    fn get_audit_events(&self, limit: usize) -> Option<AuditReadResult> {
        self.audit_events.as_ref().and_then(|cached| {
            if cached.limit == limit && cached.cached_at.elapsed() < AUDIT_CACHE_TTL {
                Some(cached.result.clone())
            } else {
                None
            }
        })
    }

    fn get_stale_audit_events(&self, limit: usize) -> Option<AuditReadResult> {
        self.audit_events
            .as_ref()
            .filter(|cached| cached.limit == limit)
            .map(|cached| cached.result.clone())
    }

    fn set_audit_events(&mut self, limit: usize, result: AuditReadResult) {
        self.audit_events = Some(CachedAuditEvents {
            limit,
            result,
            cached_at: Instant::now(),
        });
        self.audit_events_refreshing = false;
    }

    fn start_audit_events_refresh_if_stale(&mut self, limit: usize) -> bool {
        let stale = self.audit_events.as_ref().is_some_and(|cached| {
            cached.limit == limit && cached.cached_at.elapsed() >= AUDIT_CACHE_TTL
        });
        if stale && !self.audit_events_refreshing {
            self.audit_events_refreshing = true;
            true
        } else {
            false
        }
    }

    fn finish_audit_events_refresh(&mut self, limit: usize, result: Option<AuditReadResult>) {
        if let Some(result) = result {
            self.audit_events = Some(CachedAuditEvents {
                limit,
                result,
                cached_at: Instant::now(),
            });
        }
        self.audit_events_refreshing = false;
    }
}

fn spawn_summary_refresh(cache: Arc<Mutex<AuditCache>>, audit_log_path: PathBuf) {
    tokio::spawn(async move {
        let refreshed = match spawn_blocking(move || summarize_audit_log(&audit_log_path)).await {
            Ok(Ok(summary)) => Some(summary),
            Ok(Err(error)) => {
                tracing::warn!(error = %error, "background audit summary refresh failed");
                None
            }
            Err(error) => {
                tracing::warn!(error = %error, "background audit summary task failed");
                None
            }
        };
        cache.lock().unwrap().finish_summary_refresh(refreshed);
    });
}

fn spawn_verification_refresh(cache: Arc<Mutex<AuditCache>>, audit_log_path: PathBuf) {
    tokio::spawn(async move {
        let refreshed =
            match spawn_blocking(move || verify_audit_evidence_explorer_log(&audit_log_path)).await
            {
                Ok(report) => Some(report),
                Err(error) => {
                    tracing::warn!(error = %error, "background audit verification task failed");
                    None
                }
            };
        cache.lock().unwrap().finish_verification_refresh(refreshed);
    });
}

fn spawn_evidence_report_refresh(cache: Arc<Mutex<AuditCache>>, audit_log_path: PathBuf) {
    tokio::spawn(async move {
        let refreshed = match spawn_blocking(move || verify_evidence_log(&audit_log_path)).await {
            Ok(Ok(report)) => Some(report),
            Ok(Err(error)) => {
                tracing::warn!(error = %error, "background evidence verification refresh failed");
                None
            }
            Err(error) => {
                tracing::warn!(error = %error, "background evidence verification task failed");
                None
            }
        };
        cache
            .lock()
            .unwrap()
            .finish_evidence_report_refresh(refreshed);
    });
}

fn spawn_audit_events_refresh(
    cache: Arc<Mutex<AuditCache>>,
    audit_log_path: PathBuf,
    limit: usize,
    summary: Option<AuditLogSummary>,
) {
    tokio::spawn(async move {
        let refreshed = match spawn_blocking(move || {
            read_recent_audit_events_tail(&audit_log_path, limit, summary)
        })
        .await
        {
            Ok(Ok(result)) => Some(result),
            Ok(Err(error)) => {
                tracing::warn!(error = %error, "background audit events refresh failed");
                None
            }
            Err(error) => {
                tracing::warn!(error = %error, "background audit events task failed");
                None
            }
        };
        cache
            .lock()
            .unwrap()
            .finish_audit_events_refresh(limit, refreshed);
    });
}

fn runtime_summary_from_logger(state: &AppState) -> Option<AuditLogSummary> {
    if state.audit_logger.path() != state.audit_log_path.as_path() {
        return None;
    }
    let snapshot = state.audit_logger.runtime_snapshot();
    snapshot.wal_unchanged.then(|| AuditLogSummary {
        path: crate::security::redaction::REDACTED.to_string(),
        exists: true,
        event_count: snapshot.event_count,
        malformed_count: 0,
        last_event_hash: snapshot.last_event_hash,
        decisions: DecisionCounts::default(),
    })
}

fn audit_explorer_verification_from_logger(
    state: &AppState,
) -> Option<AuditEvidenceExplorerVerification> {
    if state.audit_logger.path() != state.audit_log_path.as_path() {
        return None;
    }
    let snapshot = state.audit_logger.runtime_snapshot();
    snapshot
        .wal_unchanged
        .then(|| AuditEvidenceExplorerVerification {
            status: "verified".to_string(),
            verification_scope: "chain_continuity_and_event_hash".to_string(),
            events_checked: snapshot.event_count,
            first_event_id: None,
            last_event_id: None,
            last_event_hash: snapshot.last_event_hash,
            broken_at: None,
            reason: None,
            verified_at: Utc::now().to_rfc3339(),
        })
}

fn wal_matches_runtime(state: &AppState) -> bool {
    state.audit_logger.path() == state.audit_log_path.as_path()
        && state.audit_logger.runtime_snapshot().wal_unchanged
}

#[derive(Clone)]
pub struct AppState {
    pub policy: Arc<RwLock<Arc<ActivePolicy>>>,
    pub policy_store: Arc<PolicyStore>,
    #[allow(
        dead_code,
        reason = "the resolved policy directory is retained in application state for controlled reload diagnostics; it does not enable reload"
    )]
    pub policy_dir: PathBuf,
    #[allow(
        dead_code,
        reason = "the validated manifest path is retained for controlled reload diagnostics; it does not enable reload"
    )]
    pub policy_manifest_path: PathBuf,
    pub enable_policy_reload: bool,
    pub audit_logger: Arc<AuditLogger>,
    pub audit_log_path: PathBuf,
    pub audit_index: Arc<AuditIndexManager>,
    pub runtime_logs: Arc<RuntimeLogStore>,
    pub approval_store: Arc<ApprovalStore>,
    pub session_store: Arc<SessionStore>,
    pub db_executor: Arc<dyn QueryExecutor>,
    pub operating_mode: OperatingMode,
    pub pg_catalog: Option<Arc<crate::gate::pg_catalog::CatalogResolver>>,
    // Only the fake HTTP backend can inject ParameterStatus. Production has
    // no verified execution-connection path and continues to pass None.
    #[cfg(test)]
    pub pg_test_session: Option<(&'static str, &'static str)>,
    pub default_db: String,
    pub operator_token: Option<SecretString>,
    pub operator_identity_secret: Option<SecretString>,
    pub evidence_signing: EvidenceSigningConfig,
    pub started_at: DateTime<Utc>,
    pub runtime_config: RuntimeConfig,
    pub auth_config: AuthConfig,
    pub metrics: Arc<RuntimeMetrics>,
    pub rate_limiter: Arc<RateLimiter>,
    pub audit_cache: Arc<Mutex<AuditCache>>,
}

struct RequestLatencyGuard {
    metrics: Arc<RuntimeMetrics>,
    started_at: Instant,
}

impl RequestLatencyGuard {
    fn start(metrics: Arc<RuntimeMetrics>) -> Self {
        Self {
            metrics,
            started_at: Instant::now(),
        }
    }
}

impl Drop for RequestLatencyGuard {
    fn drop(&mut self) {
        self.metrics
            .record_request_latency(self.started_at.elapsed());
    }
}

impl AuditLogPathProvider for AppState {
    fn audit_log_path(&self) -> &FsPath {
        self.audit_logger.path()
    }
}

#[derive(Debug, Deserialize)]
pub struct AuditListQuery {
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct AuditListResponse {
    pub ok: bool,
    pub events: Vec<AuditEventView>,
    pub count: usize,
    pub limit: usize,
    pub malformed_count: usize,
    pub order: &'static str,
}

#[derive(Debug, Serialize)]
pub struct AuditEventResponse {
    pub ok: bool,
    pub event: AuditEventView,
}

#[derive(Debug, Serialize)]
pub struct AuditEventDetailResponse {
    pub event: AuditEventDetail,
}

#[derive(Debug, Serialize)]
pub struct RuntimeStatsResponse {
    pub ok: bool,
    pub service: &'static str,
    pub status: &'static str,
    pub timestamp: String,
    pub uptime_seconds: i64,
    pub operating_mode: OperatingMode,
    pub audit: AuditLogSummary,
    pub policy: PolicyStatusResponse,
    pub approvals: ApprovalStats,
    pub decisions: DecisionCounts,
}

#[derive(Debug, Serialize)]
pub struct RuntimeMetricsResponse {
    pub status: &'static str,
    pub uptime_seconds: i64,
    pub requests: crate::runtime::RuntimeMetricsSnapshot,
    pub decisions: crate::runtime::RuntimeDecisionMetricsSnapshot,
    pub errors: crate::runtime::RuntimeErrorMetricsSnapshot,
    pub limits: RuntimeMetricsLimits,
    pub policy: RuntimeMetricsPolicy,
    pub audit: RuntimeMetricsAudit,
    pub audit_index: AuditIndexStatusSummary,
}

#[derive(Debug, Serialize)]
pub struct RuntimeMetricsLimits {
    pub request_timeout_ms: u64,
    pub db_query_timeout_ms: u64,
    pub db_pool_max_connections: u32,
    pub max_body_bytes: usize,
    pub max_sql_bytes: usize,
}

#[derive(Debug, Serialize)]
pub struct RuntimeMetricsPolicy {
    pub policy_id: Option<String>,
    pub policy_version: Option<String>,
    pub policy_sha256: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RuntimeMetricsAudit {
    pub last_verification_status: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct VerificationQuery {
    pub depth: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerificationDepth {
    Chain,
    Full,
}

impl VerificationDepth {
    fn parse(raw: Option<&str>) -> Result<Self, &'static str> {
        match raw.unwrap_or("chain").trim().to_ascii_lowercase().as_str() {
            "chain" => Ok(Self::Chain),
            "full" | "signature" => Ok(Self::Full),
            _ => Err("depth must be one of: chain, signature, full"),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Chain => "chain",
            Self::Full => "full",
        }
    }
}

#[derive(Debug, Serialize)]
struct SignatureVerificationFields {
    verification_depth_requested: &'static str,
    chain_verified: bool,
    signature_verification_performed: bool,
    signature_verified: Option<bool>,
    signatures_checked: usize,
    key_ids: Vec<String>,
    first_invalid_signature_sequence_number: Option<u64>,
    signature_error_code: Option<String>,
    signature_error: Option<String>,
}

impl SignatureVerificationFields {
    fn new(
        depth: VerificationDepth,
        chain_verified: bool,
        signature: Option<AuditSignatureVerificationReport>,
    ) -> Self {
        let performed = signature.is_some();
        Self {
            verification_depth_requested: depth.as_str(),
            chain_verified,
            signature_verification_performed: performed,
            signature_verified: signature.as_ref().map(|report| report.signature_verified),
            signatures_checked: signature
                .as_ref()
                .map_or(0, |report| report.signatures_checked),
            key_ids: signature
                .as_ref()
                .map_or_else(Vec::new, |report| report.key_ids.clone()),
            first_invalid_signature_sequence_number: signature
                .as_ref()
                .and_then(|report| report.first_invalid_signature_sequence_number),
            signature_error_code: signature
                .as_ref()
                .and_then(|report| report.signature_error_code.clone()),
            signature_error: signature.and_then(|report| report.signature_error),
        }
    }
}

#[derive(Debug, Serialize)]
struct AuditVerificationHttpResponse {
    #[serde(flatten)]
    chain: AuditEvidenceExplorerVerification,
    #[serde(flatten)]
    signature: SignatureVerificationFields,
}

#[derive(Debug, Serialize)]
struct EvidenceVerificationHttpResponse {
    #[serde(flatten)]
    chain: EvidenceVerificationReport,
    #[serde(flatten)]
    signature: SignatureVerificationFields,
}

#[derive(Debug, Serialize)]
pub struct ApprovalStats {
    pub pending: usize,
}

#[derive(Debug, Serialize)]
pub struct PolicyResponse {
    pub ok: bool,
    pub policy: Policy,
    pub version: String,
    pub policy_id: String,
    pub policy_sha256: String,
    pub path: String,
    pub manifest_path: String,
    pub rules_count: usize,
    pub operating_mode: OperatingMode,
    pub active_hash: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PolicyStatusResponse {
    pub ok: bool,
    pub loaded: bool,
    pub version: String,
    pub policy_id: String,
    pub policy_sha256: String,
    pub path: String,
    pub manifest_path: String,
    pub policy_dir: String,
    pub integrity: String,
    pub manifest_loaded: bool,
    pub reload_enabled: bool,
    pub rules_count: usize,
    pub active_version: String,
    pub active_hash: Option<String>,
    pub candidate_count: usize,
    pub last_activated_at: Option<String>,
    pub last_validation: PolicyStatusValidation,
    pub store: PolicyStatusStore,
    pub operator_auth_enabled: bool,
}

#[derive(Debug, Serialize)]
pub struct PolicyStatusValidation {
    pub valid: bool,
    pub warnings_count: usize,
    pub errors_count: usize,
}

#[derive(Debug, Serialize)]
pub struct PolicyStatusStore {
    pub path: String,
    pub versions_count: usize,
}

pub async fn health(State(state): State<AppState>) -> impl IntoResponse {
    let audit_integrity = state.audit_logger.integrity_snapshot();
    let audit_wal_status = if audit_integrity.health == AuditIntegrityHealth::Critical {
        match audit_integrity
            .last_failure
            .as_ref()
            .map(|failure| failure.reason_code.as_str())
        {
            Some(AUDIT_STORAGE_CORRUPT) => "corrupt",
            Some(AUDIT_STORAGE_UNAVAILABLE) => "unavailable",
            _ => "unhealthy",
        }
    } else if state.audit_logger.ensure_writable().is_ok() {
        "healthy"
    } else {
        "unavailable"
    };
    let policy = active_policy_arc(&state);

    Json(json!({
        "status": "ok",
        "service": "varux-db-guard",
        "policy": {
            "policy_id": policy.policy_id(),
            "policy_version": policy.version(),
            "policy_sha256": policy.policy_sha256(),
            "manifest_loaded": true,
            "integrity": "valid",
        },
        "audit_wal": {
            "status": audit_wal_status,
            "source": "wal",
        },
        "audit_jsonl_projection": {
            "health": state.audit_logger.projection_health(),
            "source": "projection",
        },
        "audit_integrity": audit_integrity,
        "auth": {
            "mode": auth_mode_label(state.auth_config.mode),
            "jwt_required": state.auth_config.jwt_required,
        },
        "evidence_signing": evidence_signing_health(&state.evidence_signing),
    }))
}

pub async fn list_audit_events(
    State(state): State<AppState>,
    Query(query): Query<AuditListQuery>,
) -> axum::response::Response {
    let limit = normalize_limit(query.limit);
    if wal_matches_runtime(&state) {
        if let Some(result) = state.audit_cache.lock().unwrap().get_audit_events(limit) {
            return audit_list_response(result);
        }
    }

    let stale = if wal_matches_runtime(&state) {
        let mut cache = state.audit_cache.lock().unwrap();
        let stale = cache.get_stale_audit_events(limit);
        let refresh = stale
            .as_ref()
            .is_some_and(|_| cache.start_audit_events_refresh_if_stale(limit));
        let summary = refresh.then(|| cache.get_stale_summary()).flatten();
        stale.map(|result| (result, refresh, summary))
    } else {
        None
    };
    if let Some((result, refresh, summary)) = stale {
        if refresh {
            spawn_audit_events_refresh(
                state.audit_cache.clone(),
                state.audit_log_path.clone(),
                limit,
                summary,
            );
        }
        return audit_list_response(result);
    }

    let summary = state.audit_cache.lock().unwrap().get_stale_summary();
    let audit_log_path = state.audit_log_path.clone();
    let result = match spawn_blocking(move || {
        read_recent_audit_events_tail(&audit_log_path, limit, summary)
    })
    .await
    {
        Ok(Ok(result)) => result,
        _ => {
            return structured_error_for_state(
                &state,
                "audit_unavailable",
                json!({ "reason": "audit_read_failed" }),
                None,
                "/audit",
                "GET",
            );
        }
    };
    state
        .audit_cache
        .lock()
        .unwrap()
        .set_audit_events(limit, result.clone());
    audit_list_response(result)
}

fn audit_list_response(result: AuditReadResult) -> axum::response::Response {
    Json(AuditListResponse {
        ok: true,
        events: result.events,
        count: result.count,
        limit: result.limit,
        malformed_count: result.malformed_count,
        order: "newest_first",
    })
    .into_response()
}

pub async fn get_audit_event(
    Path(event_hash): Path<String>,
    State(state): State<AppState>,
) -> axum::response::Response {
    match find_audit_event(&state.audit_log_path, &event_hash) {
        Ok(Some(event)) => Json(AuditEventResponse { ok: true, event }).into_response(),
        Ok(None) => structured_error_for_state(
            &state,
            "audit_event_not_found",
            json!({ "event_hash": event_hash }),
            None,
            "/audit/:event_hash",
            "GET",
        ),
        Err(_) => structured_error_for_state(
            &state,
            "audit_unavailable",
            json!({ "reason": "audit_read_failed" }),
            None,
            "/audit/:event_hash",
            "GET",
        ),
    }
}

pub async fn list_audit_evidence_events(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> axum::response::Response {
    let (filters, limit, cursor_offset) = match parse_audit_events_query(&params) {
        Ok(parsed) => parsed,
        Err(response) => return response,
    };

    match state
        .audit_index
        .query_audit_index(&state.audit_log_path, &filters, limit, cursor_offset)
    {
        Ok(page) => Json::<AuditEventsPage>(page).into_response(),
        Err(error @ AuditIndexError::WalInvalid { .. }) => audit_index_error_response(error),
        Err(_) => match fallback_page_from_wal(
            &state.audit_log_path,
            &filters,
            limit,
            cursor_offset,
            state.audit_index.fallback_status(),
        ) {
            Ok(page) => Json::<AuditEventsPage>(page).into_response(),
            Err(error) => audit_read_error_response(error),
        },
    }
}

pub async fn get_audit_evidence_event(
    Path(event_id): Path<String>,
    State(state): State<AppState>,
) -> axum::response::Response {
    if event_id.trim().is_empty() || event_id.len() > 256 {
        return audit_api_error(
            StatusCode::BAD_REQUEST,
            "invalid_audit_filter",
            "Audit event id is invalid.",
            json!({}),
        );
    }

    match state
        .audit_index
        .lookup_event_by_id(&state.audit_log_path, &event_id)
    {
        Ok(Some(event)) => Json(AuditEventDetailResponse { event }).into_response(),
        Ok(None) => audit_api_error(
            StatusCode::NOT_FOUND,
            "audit_event_not_found",
            "Audit event was not found.",
            json!({}),
        ),
        Err(error @ AuditIndexError::WalInvalid { .. }) => audit_index_error_response(error),
        Err(_) => match find_audit_event_detail(&state.audit_log_path, &event_id) {
            Ok(Some(event)) => Json(AuditEventDetailResponse { event }).into_response(),
            Ok(None) => audit_api_error(
                StatusCode::NOT_FOUND,
                "audit_event_not_found",
                "Audit event was not found.",
                json!({}),
            ),
            Err(error) => audit_read_error_response(error),
        },
    }
}

pub async fn get_audit_decision_trace(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> axum::response::Response {
    let (lookup, limit) = match parse_decision_trace_query(&params) {
        Ok(parsed) => parsed,
        Err((code, details)) => {
            return structured_error_for_state(&state, code, details, None, "/audit/trace", "GET");
        }
    };

    match build_decision_trace(&state.audit_log_path, &lookup, limit) {
        Ok(Some(trace)) => Json(trace).into_response(),
        Ok(None) => {
            let code = if lookup.is_approval_lookup() {
                "approval_not_found"
            } else {
                "audit_event_not_found"
            };
            structured_error_for_state(
                &state,
                code,
                json!({
                    "lookup_type": lookup.lookup_type(),
                    "lookup_value": lookup.value(),
                }),
                None,
                "/audit/trace",
                "GET",
            )
        }
        Err(error) => structured_error_for_state(
            &state,
            error.code().as_str(),
            error.details(),
            None,
            "/audit/trace",
            "GET",
        ),
    }
}

pub async fn verify_audit_evidence(
    State(state): State<AppState>,
    Query(query): Query<VerificationQuery>,
) -> axum::response::Response {
    let depth = match VerificationDepth::parse(query.depth.as_deref()) {
        Ok(depth) => depth,
        Err(reason) => {
            return structured_error_for_state(
                &state,
                "invalid_query_parameter",
                json!({ "parameter": "depth", "reason": reason }),
                None,
                "/audit/verify",
                "GET",
            );
        }
    };

    if depth == VerificationDepth::Full {
        let audit_log_path = state.audit_log_path.clone();
        let result = spawn_blocking(move || {
            (
                verify_audit_evidence_explorer_log(&audit_log_path),
                verify_audit_signatures(&audit_log_path),
            )
        })
        .await;
        return match result {
            Ok((chain, Ok(signature))) => {
                audit_verification_http_response(&state, depth, chain, Some(signature))
            }
            Ok((_, Err(error))) => structured_error_for_state(
                &state,
                "audit_verify_failed",
                json!({ "reason": error.to_string() }),
                None,
                "/audit/verify",
                "GET",
            ),
            Err(_) => structured_error_for_state(
                &state,
                "audit_verify_failed",
                json!({ "reason": "audit_verification_task_failed" }),
                None,
                "/audit/verify",
                "GET",
            ),
        };
    }

    if wal_matches_runtime(&state) {
        if let Some(report) = state.audit_cache.lock().unwrap().get_verification() {
            return audit_verification_http_response(&state, depth, report, None);
        }
    }

    let stale = if wal_matches_runtime(&state) {
        let mut cache = state.audit_cache.lock().unwrap();
        let stale = cache.get_stale_verification();
        let refresh = stale
            .as_ref()
            .is_some_and(|_| cache.start_verification_refresh_if_stale());
        stale.map(|report| (report, refresh))
    } else {
        None
    };
    if let Some((report, refresh)) = stale {
        if refresh {
            spawn_verification_refresh(state.audit_cache.clone(), state.audit_log_path.clone());
        }
        return audit_verification_http_response(&state, depth, report, None);
    }

    if let Some(report) = audit_explorer_verification_from_logger(&state) {
        if state
            .audit_cache
            .lock()
            .unwrap()
            .start_verification_refresh()
        {
            spawn_verification_refresh(state.audit_cache.clone(), state.audit_log_path.clone());
        }
        return audit_verification_http_response(&state, depth, report, None);
    }

    let audit_log_path = state.audit_log_path.clone();
    let report =
        match spawn_blocking(move || verify_audit_evidence_explorer_log(&audit_log_path)).await {
            Ok(report) => report,
            Err(_) => AuditEvidenceExplorerVerification {
                status: "error".to_string(),
                verification_scope: "chain_continuity_and_event_hash".to_string(),
                events_checked: 0,
                first_event_id: None,
                last_event_id: None,
                last_event_hash: None,
                broken_at: None,
                reason: Some("audit_verification_task_failed".to_string()),
                verified_at: Utc::now().to_rfc3339(),
            },
        };

    state
        .audit_cache
        .lock()
        .unwrap()
        .set_verification(report.clone());

    audit_verification_http_response(&state, depth, report, None)
}

fn audit_verification_http_response(
    state: &AppState,
    depth: VerificationDepth,
    chain: AuditEvidenceExplorerVerification,
    signature: Option<AuditSignatureVerificationReport>,
) -> axum::response::Response {
    let chain_verified = chain.status == "verified";
    state.metrics.record_audit_verification(chain_verified);
    Json(AuditVerificationHttpResponse {
        chain,
        signature: SignatureVerificationFields::new(depth, chain_verified, signature),
    })
    .into_response()
}

#[axum::debug_handler]
pub async fn export_audit_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> axum::response::Response {
    if state.runtime_config.audit_export_requires_operator {
        if let Some(response) = require_operator_token(&state, &headers) {
            return response;
        }
    }

    let (filters, limit) = match parse_audit_export_query(&params) {
        Ok(parsed) => parsed,
        Err(response) => return response,
    };

    let verification = {
        let cached = if wal_matches_runtime(&state) {
            state.audit_cache.lock().unwrap().get_verification()
        } else {
            None
        };
        if let Some(verification) = cached {
            verification
        } else if let Some(verification) = audit_explorer_verification_from_logger(&state) {
            if state
                .audit_cache
                .lock()
                .unwrap()
                .start_verification_refresh()
            {
                spawn_verification_refresh(state.audit_cache.clone(), state.audit_log_path.clone());
            }
            verification
        } else {
            let audit_log_path = state.audit_log_path.clone();
            let report =
                match spawn_blocking(move || verify_audit_evidence_explorer_log(&audit_log_path))
                    .await
                {
                    Ok(report) => report,
                    Err(_) => AuditEvidenceExplorerVerification {
                        status: "error".to_string(),
                        verification_scope: "chain_continuity_and_event_hash".to_string(),
                        events_checked: 0,
                        first_event_id: None,
                        last_event_id: None,
                        last_event_hash: None,
                        broken_at: None,
                        reason: Some("audit_verification_task_failed".to_string()),
                        verified_at: Utc::now().to_rfc3339(),
                    },
                };
            state
                .audit_cache
                .lock()
                .unwrap()
                .set_verification(report.clone());
            report
        }
    };

    let active_policy = active_policy_arc(&state);
    let policy = EvidenceBundlePolicy {
        policy_id: Some(active_policy.policy_id().to_string()),
        policy_version: Some(active_policy.version().to_string()),
        policy_sha256: Some(active_policy.policy_sha256().to_string()),
        manifest_loaded: true,
        integrity: "valid".to_string(),
    };
    let environment = active_policy.metadata.environment.clone();
    let filter_value = audit_export_filters_response(&filters, limit);

    let events =
        match state
            .audit_index
            .export_candidates_from_index(&state.audit_log_path, &filters, limit)
        {
            Ok(events) => Ok(events),
            Err(error @ AuditIndexError::WalInvalid { .. }) => {
                return audit_index_error_response(error);
            }
            Err(_) => fallback_export_from_wal(&state.audit_log_path, &filters, limit),
        };

    match events {
        Ok(events) => match build_evidence_bundle_v1(
            events,
            filter_value,
            verification,
            policy,
            environment,
            &state.evidence_signing,
        ) {
            Ok(bundle) => Json(bundle).into_response(),
            Err(error) => evidence_bundle_error_response(error),
        },
        Err(error) => audit_read_error_response_with_code(error, "audit_export_failed"),
    }
}

#[expect(
    clippy::result_large_err,
    reason = "existing API returns structured failure context; boxing/refactor deferred to avoid changing error semantics during Round 6"
)]
fn parse_audit_events_query(
    params: &HashMap<String, String>,
) -> Result<(AuditEvidenceFilters, usize, usize), axum::response::Response> {
    let filters = parse_audit_filters(params, false)?;
    let limit = parse_audit_limit(params.get("limit"))?;
    let cursor_offset = match params
        .get("cursor")
        .filter(|value| !value.trim().is_empty())
    {
        Some(cursor) => decode_audit_cursor(cursor).ok_or_else(|| {
            audit_api_error(
                StatusCode::BAD_REQUEST,
                "invalid_pagination_cursor",
                "Audit pagination cursor is invalid.",
                json!({}),
            )
        })?,
        None => 0,
    };

    Ok((filters, limit, cursor_offset))
}

fn parse_decision_trace_query(
    params: &HashMap<String, String>,
) -> Result<(DecisionTraceLookup, usize), (&'static str, serde_json::Value)> {
    let lookup_values = [
        ("event_hash", optional_query_string(params, "event_hash")),
        ("event_id", optional_query_string(params, "event_id")),
        ("request_id", optional_query_string(params, "request_id")),
        ("approval_id", optional_query_string(params, "approval_id")),
    ];
    let provided: Vec<_> = lookup_values
        .iter()
        .filter_map(|(key, value)| value.as_ref().map(|value| (*key, value.clone())))
        .collect();

    if provided.is_empty() {
        return Err((
            "invalid_query_parameter",
            json!({
                "reason": "exactly_one_lookup_key_required",
                "field": "event_hash|event_id|request_id|approval_id",
            }),
        ));
    }
    if provided.len() > 1 {
        return Err((
            "invalid_query_parameter",
            json!({
                "reason": "multiple_lookup_keys",
                "field": "event_hash|event_id|request_id|approval_id",
            }),
        ));
    }

    let (key, value) = provided.into_iter().next().expect("one lookup key");
    let lookup = match key {
        "event_hash" => {
            if !is_valid_event_hash(&value) {
                return Err((
                    "invalid_query_parameter",
                    json!({
                        "reason": "malformed_event_hash",
                        "event_hash": value,
                    }),
                ));
            }
            DecisionTraceLookup::EventHash(value)
        }
        "event_id" => DecisionTraceLookup::EventId(validate_trace_identifier(key, value)?),
        "request_id" => DecisionTraceLookup::RequestId(validate_trace_identifier(key, value)?),
        "approval_id" => DecisionTraceLookup::ApprovalId(validate_trace_identifier(key, value)?),
        _ => unreachable!("known lookup key"),
    };

    let limit = parse_trace_limit(params.get("limit"))?;
    Ok((lookup, limit))
}

fn validate_trace_identifier(
    field: &'static str,
    value: String,
) -> Result<String, (&'static str, serde_json::Value)> {
    if value.trim().is_empty() || value.len() > 256 {
        return Err((
            "invalid_query_parameter",
            json!({
                "reason": "invalid_identifier",
                "field": field,
            }),
        ));
    }
    Ok(value)
}

fn parse_trace_limit(value: Option<&String>) -> Result<usize, (&'static str, serde_json::Value)> {
    let Some(value) = value.filter(|value| !value.trim().is_empty()) else {
        return Ok(DEFAULT_TRACE_LIMIT);
    };
    let limit = value.parse::<usize>().map_err(|_| {
        (
            "invalid_query_parameter",
            json!({
                "reason": "invalid_limit",
                "limit": value,
            }),
        )
    })?;
    if limit == 0 || limit > MAX_TRACE_LIMIT {
        return Err((
            "invalid_query_parameter",
            json!({
                "reason": "limit_out_of_range",
                "limit": value,
            }),
        ));
    }
    Ok(limit)
}

fn is_valid_event_hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[expect(
    clippy::result_large_err,
    reason = "existing API returns structured failure context; boxing/refactor deferred to avoid changing error semantics during Round 6"
)]
fn parse_audit_export_query(
    params: &HashMap<String, String>,
) -> Result<(AuditEvidenceFilters, usize), axum::response::Response> {
    let format = params
        .get("format")
        .map(|value| value.trim())
        .unwrap_or("json");
    if !format.eq_ignore_ascii_case("json") {
        return Err(audit_api_error(
            StatusCode::BAD_REQUEST,
            "invalid_audit_filter",
            "Only JSON audit evidence export is supported.",
            json!({ "format": format }),
        ));
    }

    let filters = parse_audit_filters(params, true)?;
    let limit = parse_audit_limit(params.get("limit"))?;
    Ok((filters, limit))
}

fn audit_export_filters_response(
    filters: &AuditEvidenceFilters,
    limit: usize,
) -> serde_json::Value {
    let mut response = filters.as_response_value();
    if let Some(object) = response.as_object_mut() {
        object.insert("limit".to_string(), json!(limit));
    }
    response
}

#[expect(
    clippy::result_large_err,
    reason = "existing API returns structured failure context; boxing/refactor deferred to avoid changing error semantics during Round 6"
)]
fn parse_audit_filters(
    params: &HashMap<String, String>,
    include_event_id: bool,
) -> Result<AuditEvidenceFilters, axum::response::Response> {
    let from = parse_audit_timestamp(params.get("from"), "from")?;
    let to = parse_audit_timestamp(params.get("to"), "to")?;
    if let (Some(from), Some(to)) = (from, to) {
        if from > to {
            return Err(audit_api_error(
                StatusCode::BAD_REQUEST,
                "invalid_audit_filter",
                "Audit filter 'from' must be earlier than or equal to 'to'.",
                json!({}),
            ));
        }
    }

    Ok(AuditEvidenceFilters {
        actor: optional_query_string(params, "actor"),
        tenant: optional_query_string(params, "tenant"),
        env: optional_query_string(params, "env"),
        decision: optional_query_string(params, "decision"),
        risk: optional_query_string(params, "risk"),
        policy_id: optional_query_string(params, "policy_id"),
        approval_id: optional_query_string(params, "approval_id"),
        event_type: optional_query_string(params, "event_type"),
        event_id: include_event_id
            .then(|| optional_query_string(params, "event_id"))
            .flatten(),
        from,
        to,
    })
}

#[expect(
    clippy::result_large_err,
    reason = "existing API returns structured failure context; boxing/refactor deferred to avoid changing error semantics during Round 6"
)]
fn parse_audit_limit(value: Option<&String>) -> Result<usize, axum::response::Response> {
    let Some(value) = value.filter(|value| !value.trim().is_empty()) else {
        return Ok(normalize_limit(None));
    };

    let limit = value.parse::<usize>().map_err(|_| {
        audit_api_error(
            StatusCode::BAD_REQUEST,
            "invalid_audit_filter",
            "Audit limit must be a positive integer.",
            json!({ "limit": value }),
        )
    })?;
    if limit == 0 {
        return Err(audit_api_error(
            StatusCode::BAD_REQUEST,
            "invalid_audit_filter",
            "Audit limit must be greater than zero.",
            json!({ "limit": value }),
        ));
    }

    Ok(limit.min(MAX_AUDIT_LIMIT))
}

#[expect(
    clippy::result_large_err,
    reason = "existing API returns structured failure context; boxing/refactor deferred to avoid changing error semantics during Round 6"
)]
fn parse_audit_timestamp(
    value: Option<&String>,
    field: &str,
) -> Result<Option<DateTime<Utc>>, axum::response::Response> {
    let Some(value) = value.filter(|value| !value.trim().is_empty()) else {
        return Ok(None);
    };

    DateTime::parse_from_rfc3339(value)
        .map(|timestamp| Some(timestamp.with_timezone(&Utc)))
        .map_err(|_| {
            audit_api_error(
                StatusCode::BAD_REQUEST,
                "invalid_audit_filter",
                "Audit timestamp filters must be RFC3339 strings.",
                json!({ "field": field }),
            )
        })
}

fn optional_query_string(params: &HashMap<String, String>, key: &str) -> Option<String> {
    params
        .get(key)
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

fn audit_read_error_response(error: AuditEvidenceReadError) -> axum::response::Response {
    let code = match &error {
        AuditEvidenceReadError::Read { .. } => "audit_unavailable",
        AuditEvidenceReadError::Parse { .. } => "audit_wal_corrupt",
    };
    audit_api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        code,
        error.safe_message(),
        error.details(),
    )
}

fn audit_read_error_response_with_code(
    error: AuditEvidenceReadError,
    code: &str,
) -> axum::response::Response {
    let status = match &error {
        AuditEvidenceReadError::Read { .. } | AuditEvidenceReadError::Parse { .. } => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    audit_api_error(status, code, error.safe_message(), error.details())
}

fn audit_index_error_response(error: AuditIndexError) -> axum::response::Response {
    let (code, message) = match error {
        AuditIndexError::WalInvalid { .. } => (
            "audit_wal_corrupt",
            "Audit WAL verification failed; derived index cannot be used safely.",
        ),
        AuditIndexError::Corrupt { .. } | AuditIndexError::WalMismatch { .. } => {
            ("audit_index_corrupt", "Derived audit index is corrupt.")
        }
        _ => (
            "audit_index_rebuild_failed",
            "Derived audit index is unavailable.",
        ),
    };
    audit_api_error(StatusCode::SERVICE_UNAVAILABLE, code, message, json!({}))
}

fn evidence_bundle_error_response(error: EvidenceBundleError) -> axum::response::Response {
    audit_api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        error.code(),
        error.safe_message(),
        error.details(),
    )
}

fn audit_api_error(
    status: StatusCode,
    code: &str,
    message: &str,
    details: serde_json::Value,
) -> axum::response::Response {
    let _ = (status, message);
    structured_error(code, details)
}

fn structured_error(code: &str, details: serde_json::Value) -> axum::response::Response {
    structured_error_with_request_id(code, details, None)
}

fn structured_error_with_request_id(
    code: &str,
    details: serde_json::Value,
    request_id: Option<String>,
) -> axum::response::Response {
    let code = AxisErrorCode::from_public_code(code);
    (
        code.status(),
        Json(AxisErrorResponse::new(code, request_id, Some(details))),
    )
        .into_response()
}

fn structured_error_for_state(
    state: &AppState,
    code: &str,
    details: serde_json::Value,
    request_id: Option<String>,
    endpoint: &str,
    method: &str,
) -> axum::response::Response {
    let code = AxisErrorCode::from_public_code(code);
    record_axis_error(state, code, request_id.as_deref(), endpoint, method);
    (
        code.status(),
        Json(AxisErrorResponse::new(code, request_id, Some(details))),
    )
        .into_response()
}

fn record_axis_error(
    state: &AppState,
    code: AxisErrorCode,
    request_id: Option<&str>,
    endpoint: &str,
    method: &str,
) {
    state.metrics.record_error(code);
    let mut draft = RuntimeLogDraft::new(
        runtime_log_level_for_axis_error(code),
        runtime_log_category_for_axis_error(code),
        code.message(),
    );
    draft.request_id = request_id.map(ToString::to_string);
    draft.reason = Some(code.as_str().to_string());
    draft.error_code = Some(code.as_str().to_string());
    draft.severity = Some(code.severity().as_str().to_string());
    draft.operator_action = Some(code.operator_action().to_string());
    draft
        .metadata
        .insert("endpoint".to_string(), endpoint.to_string());
    draft
        .metadata
        .insert("method".to_string(), method.to_string());
    draft
        .metadata
        .insert("category".to_string(), code.category().as_str().to_string());
    state.runtime_logs.append(draft);
}

fn record_query_response_error(
    state: &AppState,
    response: &QueryResponse,
    endpoint: &'static str,
    method: &'static str,
) {
    if let Some(error) = response.error.as_ref() {
        record_axis_error(
            state,
            error.code,
            error.request_id.as_deref(),
            endpoint,
            method,
        );
    }
}

fn runtime_log_level_for_axis_error(code: AxisErrorCode) -> RuntimeLogLevel {
    match code.severity() {
        crate::errors::AxisErrorSeverity::Info => RuntimeLogLevel::Info,
        crate::errors::AxisErrorSeverity::Warning => RuntimeLogLevel::Warn,
        crate::errors::AxisErrorSeverity::Error
        | crate::errors::AxisErrorSeverity::Critical
        | crate::errors::AxisErrorSeverity::SecurityCritical => RuntimeLogLevel::Error,
    }
}

fn runtime_log_category_for_axis_error(code: AxisErrorCode) -> RuntimeLogCategory {
    match code.category() {
        crate::errors::AxisErrorCategory::Request => RuntimeLogCategory::Runtime,
        crate::errors::AxisErrorCategory::Sql => RuntimeLogCategory::Query,
        crate::errors::AxisErrorCategory::Policy => RuntimeLogCategory::Policy,
        crate::errors::AxisErrorCategory::Approval => RuntimeLogCategory::Approval,
        crate::errors::AxisErrorCategory::Audit | crate::errors::AxisErrorCategory::AuditIndex => {
            RuntimeLogCategory::Audit
        }
        crate::errors::AxisErrorCategory::Database => RuntimeLogCategory::Runtime,
        crate::errors::AxisErrorCategory::Auth => RuntimeLogCategory::System,
        crate::errors::AxisErrorCategory::Runtime => RuntimeLogCategory::Runtime,
        crate::errors::AxisErrorCategory::Config => RuntimeLogCategory::System,
        crate::errors::AxisErrorCategory::Evidence => RuntimeLogCategory::Audit,
        crate::errors::AxisErrorCategory::Internal => RuntimeLogCategory::Runtime,
    }
}

pub async fn runtime_stats(State(state): State<AppState>) -> axum::response::Response {
    if wal_matches_runtime(&state) {
        if let Some(audit) = state.audit_cache.lock().unwrap().get_summary() {
            return runtime_stats_response(&state, audit);
        }
    }

    let stale = if wal_matches_runtime(&state) {
        let mut cache = state.audit_cache.lock().unwrap();
        let stale = cache.get_stale_summary();
        let refresh = stale
            .as_ref()
            .is_some_and(|_| cache.start_summary_refresh_if_stale());
        stale.map(|summary| (summary, refresh))
    } else {
        None
    };
    if let Some((audit, refresh)) = stale {
        if refresh {
            spawn_summary_refresh(state.audit_cache.clone(), state.audit_log_path.clone());
        }
        return runtime_stats_response(&state, audit);
    }

    if let Some(audit) = runtime_summary_from_logger(&state) {
        if state.audit_cache.lock().unwrap().start_summary_refresh() {
            spawn_summary_refresh(state.audit_cache.clone(), state.audit_log_path.clone());
        }
        return runtime_stats_response(&state, audit);
    }

    let audit_log_path = state.audit_log_path.clone();
    let audit = match spawn_blocking(move || summarize_audit_log(&audit_log_path)).await {
        Ok(Ok(summary)) => summary,
        _ => {
            return structured_error_for_state(
                &state,
                "runtime_unhealthy",
                json!({ "reason": "runtime_stats_failed" }),
                None,
                "/runtime/stats",
                "GET",
            );
        }
    };

    // Cache the result
    state.audit_cache.lock().unwrap().set_summary(audit.clone());

    runtime_stats_response(&state, audit)
}

fn runtime_stats_response(state: &AppState, audit: AuditLogSummary) -> axum::response::Response {
    let timestamp = Utc::now();
    let uptime_seconds = (timestamp - state.started_at).num_seconds().max(0);
    let status = if state.audit_logger.ensure_writable().is_ok() {
        "healthy"
    } else {
        "degraded"
    };

    let decisions = audit.decisions.clone();
    Json(RuntimeStatsResponse {
        ok: true,
        service: "axis",
        status,
        timestamp: timestamp.to_rfc3339(),
        uptime_seconds,
        operating_mode: state.operating_mode,
        audit,
        policy: policy_status_for_state(state),
        approvals: ApprovalStats {
            pending: state
                .approval_store
                .list()
                .iter()
                .filter(|approval| approval.status == ApprovalStatus::Pending)
                .count(),
        },
        decisions,
    })
    .into_response()
}

pub async fn runtime_metrics(State(state): State<AppState>) -> axum::response::Response {
    let timestamp = Utc::now();
    let active_policy = active_policy_arc(&state);

    // Try cache first for verification
    let verification = {
        let cached = state.audit_cache.lock().unwrap().get_verification();
        if let Some(v) = cached {
            v
        } else {
            // Cache miss: compute in spawn_blocking
            let audit_log_path = state.audit_log_path.clone();
            let report =
                match spawn_blocking(move || verify_audit_evidence_explorer_log(&audit_log_path))
                    .await
                {
                    Ok(report) => report,
                    Err(_) => AuditEvidenceExplorerVerification {
                        status: "error".to_string(),
                        verification_scope: "chain_continuity_and_event_hash".to_string(),
                        events_checked: 0,
                        first_event_id: None,
                        last_event_id: None,
                        last_event_hash: None,
                        broken_at: None,
                        reason: Some("audit_verification_task_failed".to_string()),
                        verified_at: Utc::now().to_rfc3339(),
                    },
                };
            state
                .audit_cache
                .lock()
                .unwrap()
                .set_verification(report.clone());
            report
        }
    };

    let audit_index = state.audit_index.status(&state.audit_log_path);

    Json(RuntimeMetricsResponse {
        status: "ok",
        uptime_seconds: (timestamp - state.started_at).num_seconds().max(0),
        requests: state.metrics.requests_snapshot(),
        decisions: state.metrics.decisions_snapshot(),
        errors: state.metrics.errors_snapshot(),
        limits: RuntimeMetricsLimits {
            request_timeout_ms: state.runtime_config.request_timeout_ms,
            db_query_timeout_ms: state.runtime_config.db_query_timeout_ms,
            db_pool_max_connections: state.runtime_config.db_pool_max_connections,
            max_body_bytes: state.runtime_config.max_body_bytes,
            max_sql_bytes: state.runtime_config.max_sql_bytes,
        },
        policy: RuntimeMetricsPolicy {
            policy_id: Some(active_policy.policy_id().to_string()),
            policy_version: Some(active_policy.version().to_string()),
            policy_sha256: Some(active_policy.policy_sha256().to_string()),
        },
        audit: RuntimeMetricsAudit {
            last_verification_status: verification.status,
        },
        audit_index,
    })
    .into_response()
}

pub async fn prometheus_metrics(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> axum::response::Response {
    if let Some(response) = require_operator_token(&state, &headers) {
        return response;
    }

    let runtime = state.metrics.requests_snapshot();
    let prometheus = state.metrics.prometheus_snapshot();
    let audit = state.audit_logger.runtime_snapshot();
    let approvals = state.approval_store.list();
    let pending = approvals
        .iter()
        .filter(|record| record.status == ApprovalStatus::Pending)
        .count();
    let expired = approvals
        .iter()
        .filter(|record| record.status == ApprovalStatus::Expired)
        .count();
    let policy = active_policy_arc(&state);
    let uptime = (Utc::now() - state.started_at).num_milliseconds().max(0) as f64 / 1_000.0;

    let mut output = String::new();
    output.push_str("# HELP axis_decisions_total Policy decisions by outcome and matched rule.\n");
    output.push_str("# TYPE axis_decisions_total counter\n");
    for ((decision, rule), count) in &prometheus.decisions_by_rule {
        output.push_str(&format!(
            "axis_decisions_total{{decision=\"{}\",rule=\"{}\"}} {}\n",
            prometheus_label(decision),
            prometheus_label(rule),
            count
        ));
    }
    output.push_str("# HELP axis_request_duration_seconds Query request latency.\n");
    output.push_str("# TYPE axis_request_duration_seconds histogram\n");
    for (index, upper_bound) in crate::runtime::REQUEST_LATENCY_BUCKETS_SECONDS
        .iter()
        .enumerate()
    {
        output.push_str(&format!(
            "axis_request_duration_seconds_bucket{{le=\"{}\"}} {}\n",
            upper_bound, prometheus.request_latency_bucket_counts[index]
        ));
    }
    output.push_str(&format!(
        "axis_request_duration_seconds_bucket{{le=\"+Inf\"}} {}\n",
        prometheus.request_latency_count
    ));
    output.push_str(&format!(
        "axis_request_duration_seconds_sum {:.6}\naxis_request_duration_seconds_count {}\n",
        prometheus.request_latency_sum_seconds, prometheus.request_latency_count
    ));
    output.push_str("# HELP axis_audit_events Current number of events in the audit WAL.\n");
    output.push_str("# TYPE axis_audit_events gauge\n");
    output.push_str(&format!("axis_audit_events {}\n", audit.event_count));
    output.push_str("# HELP axis_audit_verification_performed Whether an explicit chain verification has completed.\n");
    output.push_str("# TYPE axis_audit_verification_performed gauge\n");
    output.push_str(&format!(
        "axis_audit_verification_performed {}\n",
        u8::from(prometheus.audit_verification_performed)
    ));
    output.push_str("# HELP axis_audit_last_verification_success Result of the last explicit chain verification.\n");
    output.push_str("# TYPE axis_audit_last_verification_success gauge\n");
    output.push_str(&format!(
        "axis_audit_last_verification_success {}\n",
        u8::from(prometheus.last_chain_verified)
    ));
    output.push_str("# HELP axis_audit_chain_integrity Runtime WAL continuity state.\n");
    output.push_str("# TYPE axis_audit_chain_integrity gauge\n");
    output.push_str(&format!(
        "axis_audit_chain_integrity {}\n",
        u8::from(audit.wal_unchanged)
    ));
    output.push_str("# HELP axis_approval_queue_depth Pending approvals.\n");
    output.push_str("# TYPE axis_approval_queue_depth gauge\n");
    output.push_str(&format!("axis_approval_queue_depth {}\n", pending));
    output.push_str("# HELP axis_approvals Current approvals by queue state.\n");
    output.push_str("# TYPE axis_approvals gauge\n");
    output.push_str(&format!(
        "axis_approvals{{state=\"pending\"}} {}\naxis_approvals{{state=\"expired\"}} {}\n",
        pending, expired
    ));
    output.push_str("# HELP axis_rate_limited_total Requests rejected with HTTP 429.\n");
    output.push_str("# TYPE axis_rate_limited_total counter\n");
    output.push_str(&format!(
        "axis_rate_limited_total {}\n",
        runtime.rate_limited
    ));
    output.push_str("# HELP axis_uptime_seconds Process uptime.\n");
    output.push_str("# TYPE axis_uptime_seconds gauge\n");
    output.push_str(&format!("axis_uptime_seconds {:.3}\n", uptime));
    output.push_str("# HELP axis_policy_info Active policy identity.\n");
    output.push_str("# TYPE axis_policy_info gauge\n");
    output.push_str(&format!(
        "axis_policy_info{{version=\"{}\",policy_id=\"{}\"}} 1\n",
        prometheus_label(policy.version()),
        prometheus_label(policy.policy_id())
    ));

    let mut response = output.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    response
}

fn prometheus_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('"', "\\\"")
}

pub async fn list_runtime_logs(
    State(state): State<AppState>,
    Query(query): Query<RuntimeLogListQuery>,
) -> axum::response::Response {
    match state.runtime_logs.list_from_query(&query) {
        Ok(response) => Json(response).into_response(),
        Err(error) => structured_error_for_state(
            &state,
            "invalid_query_parameter",
            json!({
                "reason": error.message(),
                "source": "runtime",
            }),
            None,
            "/logs",
            "GET",
        ),
    }
}

pub async fn get_policy(State(state): State<AppState>) -> impl IntoResponse {
    let active = active_policy_arc(&state);
    Json(PolicyResponse {
        ok: true,
        policy: active.policy.clone(),
        version: active.version().to_string(),
        policy_id: active.policy_id().to_string(),
        policy_sha256: active.policy_sha256().to_string(),
        path: redacted_path(),
        manifest_path: redacted_path(),
        rules_count: active.policy.write_rules.len(),
        operating_mode: state.operating_mode,
        active_hash: state
            .policy_store
            .active_record()
            .ok()
            .flatten()
            .map(|record| record.hash),
    })
}

pub async fn policy_status(State(state): State<AppState>) -> impl IntoResponse {
    Json(policy_status_for_state(&state))
}

pub async fn validate_policy(Json(payload): Json<PolicyPayload>) -> impl IntoResponse {
    Json(validate_policy_value(&payload.policy))
}

pub async fn diff_policy(
    State(state): State<AppState>,
    Json(payload): Json<PolicyPayload>,
) -> axum::response::Response {
    let validation = validate_policy_value(&payload.policy);
    if !validation.valid {
        return structured_error_for_state(
            &state,
            "policy_validation_failed",
            json!({ "reason": "candidate_policy_invalid", "validation": validation }),
            None,
            "/policy/diff",
            "POST",
        );
    }

    let candidate: Policy = match serde_json::from_value(payload.policy) {
        Ok(policy) => policy,
        Err(_) => {
            return structured_error_for_state(
                &state,
                "policy_manifest_invalid",
                json!({ "reason": "policy_parse_failed" }),
                None,
                "/policy/diff",
                "POST",
            );
        }
    };

    let current = active_policy_arc(&state);
    Json(diff_policies(&current.policy, &candidate)).into_response()
}

pub async fn dry_run_policy(
    State(state): State<AppState>,
    Json(payload): Json<PolicyDryRunPayload>,
) -> axum::response::Response {
    if let Err(err) = validate_dry_run_request(&payload.request, state.runtime_config.max_sql_bytes)
    {
        return structured_error_for_state(
            &state,
            err.reason_code,
            json!({ "reason": safe_public_reason(&err.message) }),
            None,
            "/policy/dry-run",
            "POST",
        );
    }

    let mode = payload.mode;
    let request = payload.request;
    let candidate_policy = payload.policy;

    let result = match mode {
        PolicyDryRunMode::Current => {
            let active = active_policy_arc(&state);
            let mut result = preview_policy_decision(
                &active.policy,
                &mode,
                request,
                state.operating_mode,
                &state.default_db,
                PreviewCatalog {
                    resolver: state.pg_catalog.as_deref(),
                    parameter_status: http_session_parameters(&state).0,
                    role: http_session_parameters(&state).1,
                },
            );
            result.policy_id = Some(active.policy_id().to_string());
            result.policy_sha256 = Some(active.policy_sha256().to_string());
            result
        }
        PolicyDryRunMode::Candidate => {
            let Some(candidate_value) = candidate_policy.as_ref() else {
                return structured_error_for_state(
                    &state,
                    "missing_required_field",
                    json!({ "field": "policy", "reason": "policy_required_for_candidate_mode" }),
                    None,
                    "/policy/dry-run",
                    "POST",
                );
            };
            let validation = validate_policy_value(candidate_value);
            if !validation.valid {
                return structured_error_for_state(
                    &state,
                    "policy_validation_failed",
                    json!({ "reason": "candidate_policy_invalid", "validation": validation }),
                    None,
                    "/policy/dry-run",
                    "POST",
                );
            }
            match serde_json::from_value::<Policy>(candidate_value.clone()) {
                Ok(policy) => preview_policy_decision(
                    &policy,
                    &mode,
                    request,
                    state.operating_mode,
                    &state.default_db,
                    PreviewCatalog {
                        resolver: state.pg_catalog.as_deref(),
                        parameter_status: http_session_parameters(&state).0,
                        role: http_session_parameters(&state).1,
                    },
                ),
                Err(_) => {
                    return structured_error_for_state(
                        &state,
                        "policy_manifest_invalid",
                        json!({ "reason": "policy_parse_failed" }),
                        None,
                        "/policy/dry-run",
                        "POST",
                    );
                }
            }
        }
    };

    Json(result).into_response()
}

pub async fn create_policy_candidate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreatePolicyCandidateRequest>,
) -> axum::response::Response {
    if let Some(response) = require_operator_token(&state, &headers) {
        return response;
    }

    match state.policy_store.create_candidate(
        &request.policy,
        request.note,
        PolicyVersionSource::FileUpload,
    ) {
        Ok((candidate, validation)) => Json(CreatePolicyCandidateResponse {
            ok: true,
            candidate,
            validation,
        })
        .into_response(),
        Err(error) => policy_store_error_response(error),
    }
}

pub async fn list_policy_versions(State(state): State<AppState>) -> axum::response::Response {
    match state.policy_store.list_versions() {
        Ok(versions) => {
            let active_version = state
                .policy_store
                .active_record()
                .ok()
                .flatten()
                .map(|record| record.version);
            Json(PolicyVersionsResponse {
                ok: true,
                active_version,
                versions,
            })
            .into_response()
        }
        Err(error) => policy_store_error_response(error),
    }
}

pub async fn get_policy_version(
    Path(version): Path<String>,
    State(state): State<AppState>,
) -> axum::response::Response {
    match state.policy_store.read_version(&version) {
        Ok(stored) => match serde_json::to_value(&stored.policy) {
            Ok(policy) => Json(PolicyVersionResponse {
                ok: true,
                version: PolicyVersionDetail {
                    record: stored.record,
                    policy,
                    validation: stored.validation,
                },
            })
            .into_response(),
            Err(_) => structured_error_for_state(
                &state,
                "internal_error",
                json!({ "reason": "policy_version_serialize_failed" }),
                None,
                "/policy/versions/:version",
                "GET",
            ),
        },
        Err(error) => policy_store_error_response(error),
    }
}

pub async fn activate_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ActivatePolicyRequest>,
) -> axum::response::Response {
    if let Some(response) = require_operator_token(&state, &headers) {
        return response;
    }

    if let Err(response) = validate_store_policy_activation_candidate(&state, &request.candidate_id)
    {
        return response;
    }

    match state.policy_store.activate_candidate(
        &request.candidate_id,
        &request.expected_hash,
        request.note,
    ) {
        Ok(outcome) => {
            let active = match active_policy_from_store_policy(
                outcome.policy,
                outcome.active.id.clone(),
                outcome.active.hash.clone(),
                state.policy_store.active_path(),
            ) {
                Ok(active) => active,
                Err(error) => return policy_integrity_error_response(error),
            };
            if let Err(_error) = swap_active_policy(&state, active) {
                return structured_error_for_state(
                    &state,
                    "policy_activation_failed",
                    json!({ "reason": "active_policy_swap_failed" }),
                    None,
                    "/policy/activate",
                    "POST",
                );
            }

            Json(ActivatePolicyResponse {
                ok: true,
                activated: true,
                previous_version: outcome.previous.map(|record| record.version),
                active_version: outcome.active.version,
                hash: outcome.active.hash,
                warnings: outcome.validation.warnings,
            })
            .into_response()
        }
        Err(error) => policy_store_error_response(error),
    }
}

pub async fn rollback_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<RollbackPolicyRequest>,
) -> axum::response::Response {
    if let Some(response) = require_operator_token(&state, &headers) {
        return response;
    }

    if let Err(response) = validate_store_policy_activation_candidate(&state, &request.version) {
        return response;
    }

    match state
        .policy_store
        .rollback(&request.version, &request.expected_hash, request.note)
    {
        Ok(outcome) => {
            let active = match active_policy_from_store_policy(
                outcome.policy,
                outcome.active.id.clone(),
                outcome.active.hash.clone(),
                state.policy_store.active_path(),
            ) {
                Ok(active) => active,
                Err(error) => return policy_integrity_error_response(error),
            };
            if let Err(_error) = swap_active_policy(&state, active) {
                return structured_error_for_state(
                    &state,
                    "policy_rollback_failed",
                    json!({ "reason": "active_policy_swap_failed" }),
                    None,
                    "/policy/rollback",
                    "POST",
                );
            }

            Json(RollbackPolicyResponse {
                ok: true,
                rolled_back: true,
                previous_version: outcome.previous.map(|record| record.version),
                active_version: outcome.active.version,
                hash: outcome.active.hash,
            })
            .into_response()
        }
        Err(error) => policy_store_error_response(error),
    }
}

pub async fn verify_evidence(
    State(state): State<AppState>,
    Query(query): Query<VerificationQuery>,
) -> axum::response::Response {
    let depth = match VerificationDepth::parse(query.depth.as_deref()) {
        Ok(depth) => depth,
        Err(reason) => {
            return structured_error_for_state(
                &state,
                "invalid_query_parameter",
                json!({ "parameter": "depth", "reason": reason }),
                None,
                "/evidence/verify",
                "GET",
            );
        }
    };

    if depth == VerificationDepth::Full {
        let audit_log_path = state.audit_log_path.clone();
        let result = spawn_blocking(move || {
            (
                verify_evidence_log(&audit_log_path),
                verify_audit_signatures(&audit_log_path),
            )
        })
        .await;
        return match result {
            Ok((Ok(mut chain), Ok(signature))) => {
                chain.verification_depth = "full_hash_and_signature".to_string();
                evidence_verification_http_response(&state, depth, chain, Some(signature))
            }
            Ok((Err(error), _)) | Ok((_, Err(error))) => structured_error_for_state(
                &state,
                "audit_verify_failed",
                json!({ "reason": error.to_string() }),
                None,
                "/evidence/verify",
                "GET",
            ),
            Err(_) => structured_error_for_state(
                &state,
                "audit_verify_failed",
                json!({ "reason": "audit_verification_task_failed" }),
                None,
                "/evidence/verify",
                "GET",
            ),
        };
    }

    if wal_matches_runtime(&state) {
        if let Some(report) = state.audit_cache.lock().unwrap().get_evidence_report() {
            return evidence_verification_http_response(&state, depth, report, None);
        }
    }

    let stale = if wal_matches_runtime(&state) {
        let mut cache = state.audit_cache.lock().unwrap();
        let stale = cache.get_stale_evidence_report();
        let refresh = stale
            .as_ref()
            .is_some_and(|_| cache.start_evidence_report_refresh_if_stale());
        stale.map(|report| (report, refresh))
    } else {
        None
    };
    if let Some((report, refresh)) = stale {
        if refresh {
            spawn_evidence_report_refresh(state.audit_cache.clone(), state.audit_log_path.clone());
        }
        return evidence_verification_http_response(&state, depth, report, None);
    }

    let audit_log_path = state.audit_log_path.clone();
    let report = match spawn_blocking(move || verify_evidence_log(&audit_log_path)).await {
        Ok(Ok(report)) => report,
        _ => {
            return structured_error_for_state(
                &state,
                "audit_verify_failed",
                json!({ "reason": "audit_verification_task_failed" }),
                None,
                "/evidence/verify",
                "GET",
            );
        }
    };

    // Cache the result
    state
        .audit_cache
        .lock()
        .unwrap()
        .set_evidence_report(report.clone());

    evidence_verification_http_response(&state, depth, report, None)
}

fn evidence_verification_http_response(
    state: &AppState,
    depth: VerificationDepth,
    chain: EvidenceVerificationReport,
    signature: Option<AuditSignatureVerificationReport>,
) -> axum::response::Response {
    let chain_verified = chain.valid;
    state.metrics.record_audit_verification(chain_verified);
    Json(EvidenceVerificationHttpResponse {
        chain,
        signature: SignatureVerificationFields::new(depth, chain_verified, signature),
    })
    .into_response()
}

fn policy_status_for_state(state: &AppState) -> PolicyStatusResponse {
    let active = active_policy_arc(state);
    let validation = validate_loaded_policy(&active.policy);
    let active_record = state.policy_store.active_record().ok().flatten();
    let versions_count = state.policy_store.versions_count().unwrap_or(0);
    let candidate_count = state.policy_store.candidate_count().unwrap_or(0);
    let active_hash = active_record
        .as_ref()
        .map(|record| record.hash.clone())
        .or_else(|| hash_policy(&active.policy).ok());
    let last_activated_at = active_record
        .as_ref()
        .and_then(|record| record.activated_at)
        .map(|timestamp| timestamp.to_rfc3339());

    PolicyStatusResponse {
        ok: true,
        loaded: true,
        version: active.version().to_string(),
        policy_id: active.policy_id().to_string(),
        policy_sha256: active.policy_sha256().to_string(),
        path: redacted_path(),
        manifest_path: redacted_path(),
        policy_dir: redacted_path(),
        integrity: "valid".to_string(),
        manifest_loaded: true,
        reload_enabled: state.enable_policy_reload,
        rules_count: active.policy.write_rules.len(),
        active_version: active.version().to_string(),
        active_hash,
        candidate_count,
        last_activated_at,
        last_validation: PolicyStatusValidation {
            valid: validation.valid,
            warnings_count: validation.warnings.len(),
            errors_count: validation.errors.len(),
        },
        store: PolicyStatusStore {
            path: redacted_path(),
            versions_count,
        },
        operator_auth_enabled: state.operator_token.is_some(),
    }
}

fn redacted_path() -> String {
    crate::security::redaction::REDACTED.to_string()
}

fn active_policy_arc(state: &AppState) -> Arc<ActivePolicy> {
    match state.policy.read() {
        Ok(policy) => policy.clone(),
        Err(error) => {
            tracing::error!(error = %error, "active policy lock is poisoned; attempting store reload");
            match state.policy_store.load_active_policy() {
                Ok(Some(policy)) => {
                    let (policy_id, policy_hash) = state
                        .policy_store
                        .active_record()
                        .ok()
                        .flatten()
                        .map(|record| (record.id, record.hash))
                        .unwrap_or_else(|| {
                            (
                                "policy-store-recovered".to_string(),
                                hash_policy(&policy).unwrap_or_else(|_| "unavailable".to_string()),
                            )
                        });
                    Arc::new(
                        active_policy_from_store_policy(
                            policy,
                            policy_id,
                            policy_hash,
                            state.policy_store.active_path(),
                        )
                        .unwrap_or_else(|_| fail_closed_policy()),
                    )
                }
                Ok(None) | Err(_) => Arc::new(fail_closed_policy()),
            }
        }
    }
}

fn swap_active_policy(state: &AppState, policy: ActivePolicy) -> Result<(), String> {
    let mut guard = match state.policy.write() {
        Ok(guard) => guard,
        Err(error) => {
            tracing::error!(error = %error, "active policy lock is poisoned; replacing inner policy fail-safe");
            error.into_inner()
        }
    };
    *guard = Arc::new(policy);
    Ok(())
}

fn fail_closed_policy() -> ActivePolicy {
    let policy = Policy {
        schema_version: "1.0".to_string(),
        policy_version: "fail_closed_policy_unavailable".to_string(),
        defaults: PolicyDefaults {
            read: Some(Decision::Allow),
            write: Decision::Block,
            ddl: Decision::Block,
        },
        write_rules: vec![],
        risk_tags: vec![],
    };
    ActivePolicy {
        policy,
        metadata: ActivePolicyMetadata {
            manifest_version: 1,
            policy_id: "fail-closed".to_string(),
            policy_version: "fail_closed_policy_unavailable".to_string(),
            policy_path: PathBuf::from("unavailable"),
            policy_sha256: "unavailable".to_string(),
            loaded_at: Utc::now(),
            loaded_from_manifest: PathBuf::from("unavailable"),
            environment: None,
            previous_policy_version: None,
            rollback_policy: None,
            rollback_sha256: None,
        },
    }
}

fn append_query_decision_log(
    state: &AppState,
    context: &RequestContext,
    decision: Decision,
    explain: &DecisionExplain,
    approval_id: Option<&str>,
) {
    state
        .metrics
        .record_decision_with_rule(decision, &explain.matched_rule);
    let mut draft = RuntimeLogDraft::new(
        runtime_level_for_decision(decision, explain.risk_level),
        RuntimeLogCategory::Query,
        "Query decision emitted",
    );
    draft.request_id = Some(context.request_id.to_string());
    draft.actor = Some(context.actor.clone());
    draft.app = Some(context.app.clone());
    draft.tenant = Some(context.tenant.clone());
    draft.role = Some(context.role.clone());
    draft.host = Some(context.host.clone());
    draft.env = Some(context.env.clone());
    draft.decision = Some(decision_label(decision).to_string());
    draft.risk = Some(risk_label(explain.risk_level).to_string());
    draft.classification = Some(classification_label(context));
    draft.reason = Some(explain.reason_code.clone());
    draft.matched_rule = Some(explain.matched_rule.clone());
    draft.sql_fingerprint = Some(context.sql_fingerprint.clone());
    draft.policy_id = explain.policy_id.clone();
    draft.policy_version = Some(explain.policy_version.clone());
    draft.policy_sha256 = explain.policy_sha256.clone();
    draft.approval_id = approval_id.map(ToString::to_string);
    state.runtime_logs.append(draft);
}

fn append_approval_created_log(
    state: &AppState,
    context: &RequestContext,
    explain: &DecisionExplain,
    approval_id: &str,
) {
    let mut draft = RuntimeLogDraft::new(
        RuntimeLogLevel::Warn,
        RuntimeLogCategory::Approval,
        "Approval created",
    );
    draft.request_id = Some(context.request_id.to_string());
    draft.actor = Some(context.actor.clone());
    draft.app = Some(context.app.clone());
    draft.tenant = Some(context.tenant.clone());
    draft.role = Some(context.role.clone());
    draft.host = Some(context.host.clone());
    draft.env = Some(context.env.clone());
    draft.decision = Some("REQUIRE_APPROVAL".to_string());
    draft.risk = Some(risk_label(explain.risk_level).to_string());
    draft.reason = Some(explain.reason_code.clone());
    draft.matched_rule = Some(explain.matched_rule.clone());
    draft.sql_fingerprint = Some(context.sql_fingerprint.clone());
    draft.policy_id = explain.policy_id.clone();
    draft.policy_version = Some(explain.policy_version.clone());
    draft.policy_sha256 = explain.policy_sha256.clone();
    draft.approval_id = Some(approval_id.to_string());
    state.runtime_logs.append(draft);
}

fn append_approval_resolution_log(
    state: &AppState,
    record: &crate::approval::store::ApprovalRecord,
    approved: bool,
    resolved_by: &str,
    reason: &str,
) {
    let mut draft = RuntimeLogDraft::new(
        if approved {
            RuntimeLogLevel::Info
        } else {
            RuntimeLogLevel::Warn
        },
        RuntimeLogCategory::Approval,
        if approved {
            "Approval resolved"
        } else {
            "Approval rejected"
        },
    );
    draft.request_id = Some(record.request_id.clone());
    draft.actor = Some(record.context.actor.clone());
    draft.app = Some(record.context.app.clone());
    draft.tenant = Some(record.context.tenant.clone());
    draft.role = Some(record.context.role.clone());
    draft.host = Some(record.context.host.clone());
    draft.env = Some(record.context.env.clone());
    draft.decision = Some(if approved { "ALLOW" } else { "BLOCK" }.to_string());
    draft.risk = Some(risk_label(record.risk_level).to_string());
    draft.reason = Some(reason.to_string());
    draft.matched_rule = Some(record.matched_rule.clone());
    draft.sql_fingerprint = Some(record.context.sql_fingerprint.clone());
    draft.policy_id = record.policy_id.clone();
    draft.policy_version = Some(record.policy_version.clone());
    draft.policy_sha256 = record.policy_sha256.clone();
    draft.approval_id = Some(record.approval_id.clone());
    draft
        .metadata
        .insert("resolved_by".to_string(), resolved_by.to_string());
    draft.metadata.insert(
        "status".to_string(),
        if approved { "approved" } else { "rejected" }.to_string(),
    );
    state.runtime_logs.append(draft);
}

fn append_runtime_error_log(
    state: &AppState,
    message: impl Into<String>,
    request_id: Option<String>,
    reason: Option<String>,
) {
    let code = reason
        .as_deref()
        .map(AxisErrorCode::from_public_code)
        .unwrap_or(AxisErrorCode::InternalError);
    state.metrics.record_error(code);
    let mut draft = RuntimeLogDraft::new(
        runtime_log_level_for_axis_error(code),
        runtime_log_category_for_axis_error(code),
        message.into(),
    );
    draft.request_id = request_id;
    draft.reason = Some(code.as_str().to_string());
    draft.error_code = Some(code.as_str().to_string());
    draft.severity = Some(code.severity().as_str().to_string());
    draft.operator_action = Some(code.operator_action().to_string());
    draft
        .metadata
        .insert("category".to_string(), code.category().as_str().to_string());
    if let Some(reason) = reason {
        draft.metadata.insert("reason_alias".to_string(), reason);
    }
    state.runtime_logs.append(draft);
}

fn runtime_level_for_decision(decision: Decision, risk_level: RiskLevel) -> RuntimeLogLevel {
    if risk_level == RiskLevel::Critical {
        return RuntimeLogLevel::Error;
    }
    match decision {
        Decision::Allow => RuntimeLogLevel::Info,
        Decision::Block | Decision::RequireApproval => RuntimeLogLevel::Warn,
    }
}

fn decision_label(decision: Decision) -> &'static str {
    match decision {
        Decision::Allow => "ALLOW",
        Decision::Block => "BLOCK",
        Decision::RequireApproval => "REQUIRE_APPROVAL",
    }
}

fn risk_label(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Low => "LOW",
        RiskLevel::Medium => "MEDIUM",
        RiskLevel::High => "HIGH",
        RiskLevel::Critical => "CRITICAL",
    }
}

fn classification_label(context: &RequestContext) -> String {
    format!(
        "{}/{}/{}",
        json_enum_label(&context.operation),
        json_enum_label(&context.query_type),
        json_enum_label(&context.scope)
    )
}

fn json_enum_label<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value)
        .unwrap_or_else(|_| "\"unknown\"".to_string())
        .trim_matches('"')
        .to_ascii_lowercase()
}

fn auth_mode_label(mode: AuthMode) -> &'static str {
    match mode {
        AuthMode::Disabled => "disabled",
        AuthMode::JwtHs256 => "jwt_hs256",
    }
}

fn evidence_signing_health(signing: &EvidenceSigningConfig) -> serde_json::Value {
    if signing.enabled {
        json!({
            "signature_status": "configured",
            "signature_algorithm": "ed25519",
            "kid": signing.key_id.clone(),
        })
    } else {
        json!({
            "signature_status": "disabled",
            "signature_algorithm": "none",
            "kid": serde_json::Value::Null,
        })
    }
}

fn rate_limit_key_for_query(request: &QueryRequest) -> String {
    let actor = request.actor.trim();
    if !actor.is_empty() {
        format!("actor:{actor}")
    } else {
        "fallback:query".to_string()
    }
}

fn log_oversized_sql_rejection(state: &AppState, request: QueryRequest) {
    let policy = active_policy_arc(state);
    let request_id = Uuid::new_v4();
    let env = request.env.clone().unwrap_or_else(|| "unknown".to_string());
    let context = rejected_context_with_sql(
        request_id,
        request,
        env,
        &state.default_db,
        "[redacted: sql_too_large]".to_string(),
        None,
    );
    let explain = operational_explain(
        &context,
        Decision::Block,
        "sql_too_large",
        "request.validation",
        policy.version(),
        RiskLevel::Critical,
        "SQL payload exceeds AXIS limit.",
    )
    .with_policy_integrity(policy.policy_id(), policy.policy_sha256());

    let _ = state.audit_logger.log(request_received_event(&context));
    let _ = state.audit_logger.log(create_audit_event(
        &context,
        AuditEventType::DecisionMade,
        Some(Decision::Block),
        Some(Decision::Block),
        Some("sql_too_large".to_string()),
        Some(policy.version().to_string()),
        Some(&explain),
        vec!["request_rejected".to_string()],
        json!({ "error": "sql_too_large" }),
    ));
    let _ = state.audit_logger.log(query_blocked_event(
        &context,
        Decision::Block,
        Decision::Block,
        "sql_too_large",
        policy.version(),
        &explain,
        413,
    ));
    let _ = state.audit_logger.log(response_sent_event(
        &context,
        Decision::Block,
        Decision::Block,
        "sql_too_large",
        policy.version(),
        &explain,
        413,
        None,
    ));
    append_query_decision_log(state, &context, Decision::Block, &explain, None);
}

pub async fn handle_query(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<QueryRequest>, JsonRejection>,
) -> axum::response::Response {
    let _latency_guard = RequestLatencyGuard::start(state.metrics.clone());
    state.metrics.record_request();
    state.metrics.record_query_request();

    let Json(mut request) = match payload {
        Ok(payload) => payload,
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return structured_error_for_state(
                &state,
                "request_body_too_large",
                json!({ "limit_bytes": state.runtime_config.max_body_bytes }),
                None,
                "/query",
                "POST",
            );
        }
        Err(_) => {
            return structured_error_for_state(
                &state,
                "invalid_json",
                json!({}),
                None,
                "/query",
                "POST",
            );
        }
    };

    if let Err(response) = authenticate_and_apply_query_context(&state, &headers, &mut request) {
        return response;
    }

    if request.sql.len() > state.runtime_config.max_sql_bytes {
        log_oversized_sql_rejection(&state, request);
        return structured_error_for_state(
            &state,
            "sql_too_large",
            json!({ "limit_bytes": state.runtime_config.max_sql_bytes }),
            None,
            "/query",
            "POST",
        );
    }

    if let RateLimitDecision::Limited {
        retry_after_seconds,
    } = state
        .rate_limiter
        .check(rate_limit_key_for_query(&request), &state.runtime_config)
    {
        state.metrics.record_rate_limited();
        return structured_error_for_state(
            &state,
            "rate_limited",
            json!({ "retry_after_seconds": retry_after_seconds }),
            None,
            "/query",
            "POST",
        );
    }

    match tokio::time::timeout(
        state.runtime_config.request_timeout(),
        handle_query_parsed(state.clone(), request),
    )
    .await
    {
        Ok(response) => response,
        Err(_) => {
            state.metrics.record_request_timeout();
            structured_error_for_state(
                &state,
                "request_timeout",
                json!({ "timeout_ms": state.runtime_config.request_timeout_ms }),
                None,
                "/query",
                "POST",
            )
        }
    }
}

#[expect(
    clippy::result_large_err,
    reason = "existing API returns structured failure context; boxing/refactor deferred to avoid changing error semantics during Round 6"
)]
fn authenticate_and_apply_query_context(
    state: &AppState,
    headers: &HeaderMap,
    request: &mut QueryRequest,
) -> Result<(), axum::response::Response> {
    match authenticate_query_request(&state.auth_config, headers) {
        Ok(Some(trusted)) => {
            let conflicts = detect_identity_conflicts(request, &trusted);
            request.actor = trusted.actor.clone();
            request.actor_type = trusted.actor_type;
            request.app = trusted.app.clone();
            request.tenant = trusted.tenant.clone();
            request.role = trusted.role.clone();
            request.host = trusted.host.clone();
            request.env = Some(trusted.environment.clone());
            request.identity_conflicts = conflicts;
            request.trusted_context = Some(trusted);
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(error) => Err(query_auth_error(state, error)),
    }
}

fn query_auth_error(state: &AppState, error: AuthError) -> axum::response::Response {
    let code = match error.kind {
        AuthErrorKind::Required => "request_auth_required",
        AuthErrorKind::Invalid => "request_auth_invalid",
    };
    structured_error_for_state(
        state,
        code,
        json!({ "reason": error.reason }),
        None,
        "/query",
        "POST",
    )
}

pub async fn require_request_auth(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if path == "/health" || path == "/metrics" {
        return next.run(request).await;
    }
    // Production fail-closed: no endpoint except /health may bypass auth.
    // If runtime profile is Production and auth is Disabled, every non-health request is rejected.
    if state.auth_config.mode == AuthMode::Disabled
        && state.runtime_config.profile == RuntimeProfile::Production
    {
        return structured_error_for_state(
            &state,
            "request_auth_required",
            json!({ "reason": "production_auth_required" }),
            None,
            path,
            request.method().as_str(),
        )
        .into_response();
    }
    let headers = request.headers();
    match authenticate_query_request(&state.auth_config, headers) {
        Ok(Some(_)) => next.run(request).await,
        Ok(None) => {
            // Ok(None) only occurs when AuthMode::Disabled (Local profile allowed to stay open).
            // If jwt_required is somehow true while Ok(None), treat as missing token -> 401.
            if state.auth_config.jwt_required {
                return structured_error_for_state(
                    &state,
                    "request_auth_required",
                    json!({ "reason": "missing_bearer_token" }),
                    None,
                    path,
                    request.method().as_str(),
                )
                .into_response();
            }
            next.run(request).await
        }
        Err(error) => {
            let code = match error.kind {
                AuthErrorKind::Required => "request_auth_required",
                AuthErrorKind::Invalid => "request_auth_invalid",
            };
            structured_error_for_state(
                &state,
                code,
                json!({ "reason": error.reason }),
                None,
                path,
                request.method().as_str(),
            )
            .into_response()
        }
    }
}

// HTTP production proof remains absent (see PHASE8B1C_REPORT §11).
fn http_session_parameters(_state: &AppState) -> (Option<&str>, Option<&str>) {
    #[cfg(test)]
    if let Some((path, role)) = _state.pg_test_session {
        return (Some(path), Some(role));
    }
    (None, None)
}

async fn handle_query_parsed(state: AppState, request: QueryRequest) -> axum::response::Response {
    let policy = active_policy_arc(&state);
    let request_id = Uuid::new_v4();
    if let Err(err) = validate_query_request(&request, state.runtime_config.max_sql_bytes) {
        let env = request.env.clone().unwrap_or_else(|| "unknown".to_string());
        let context = rejected_context(request_id, request, env, &state.default_db);
        let explain = request_rejected_explain(&context, &err, policy.version())
            .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
        let _ = state.audit_logger.log(request_received_event(&context));
        let _ = state.audit_logger.log(create_audit_event(
            &context,
            AuditEventType::DecisionMade,
            Some(Decision::Block),
            Some(Decision::Block),
            Some(err.reason_code.to_string()),
            Some(policy.version().to_string()),
            Some(&explain),
            vec!["request_rejected".to_string()],
            json!({
                "error": err.message.clone(),
            }),
        ));
        let _ = state.audit_logger.log(query_blocked_event(
            &context,
            Decision::Block,
            Decision::Block,
            err.reason_code,
            policy.version(),
            &explain,
            err.status.as_u16(),
        ));
        let _ = state.audit_logger.log(response_sent_event(
            &context,
            Decision::Block,
            Decision::Block,
            err.reason_code,
            policy.version(),
            &explain,
            err.status.as_u16(),
            None,
        ));

        append_query_decision_log(&state, &context, Decision::Block, &explain, None);
        return structured_error_for_state(
            &state,
            err.reason_code,
            json!({
                "reason": safe_public_reason(&err.message),
                "request_id": context.request_id.to_string(),
            }),
            Some(context.request_id.to_string()),
            "/query",
            "POST",
        );
    }

    let env = request.env.clone().expect("validated request env");

    match parse_prepared_command(&request.sql) {
        Ok(PreparedCommand::NotPreparedCommand) => {}
        Ok(command) => {
            return handle_prepared_command(&state, policy, request_id, request, env, command)
                .await
                .into_response();
        }
        Err(err) => {
            return handle_prepared_parse_error(&state, policy, request_id, request, env, err)
                .await
                .into_response();
        }
    }

    let analysis = match analyze_sql(&request.sql, &env, &state.default_db) {
        Ok(analysis) => analysis,
        Err(err) => {
            let context = rejected_context(request_id, request, env, &state.default_db);
            let explain = classification_explain(&context, &err, policy.version())
                .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
            let _ = state.audit_logger.log(request_received_event(&context));
            let _ = state.audit_logger.log(create_audit_event(
                &context,
                AuditEventType::DecisionMade,
                Some(Decision::Block),
                Some(Decision::Block),
                Some(classification_reason_code(&err)),
                Some(policy.version().to_string()),
                Some(&explain),
                vec!["sql_rejected".to_string()],
                json!({
                    "error": classification_reason_code(&err),
                }),
            ));
            let _ = state.audit_logger.log(query_blocked_event(
                &context,
                Decision::Block,
                Decision::Block,
                &classification_reason_code(&err),
                policy.version(),
                &explain,
                400,
            ));
            let _ = state.audit_logger.log(response_sent_event(
                &context,
                Decision::Block,
                Decision::Block,
                &classification_reason_code(&err),
                policy.version(),
                &explain,
                400,
                None,
            ));

            append_query_decision_log(&state, &context, Decision::Block, &explain, None);
            return structured_error_for_state(
                &state,
                &classification_reason_code(&err),
                json!({
                    "reason": explain.explanation.clone(),
                    "request_id": context.request_id.to_string(),
                }),
                Some(context.request_id.to_string()),
                "/query",
                "POST",
            );
        }
    };

    let retry_approval_id = request
        .approval_id
        .clone()
        .filter(|approval_id| !approval_id.trim().is_empty());

    let context = RequestContext {
        request_id,
        actor: request.actor,
        actor_type: request.actor_type,
        app: request.app,
        tenant: request.tenant,
        role: request.role,
        host: request.host,
        env,
        session_id: request.session_id,
        prepared_statement: None,
        sql: request.sql,
        sql_normalized: analysis.sql_normalized,
        sql_fingerprint: analysis.sql_fingerprint,
        query_type: analysis.query_type,
        operation: analysis.operation,
        target: analysis.target,
        scope: analysis.scope,
        risk_signals: analysis.risk_signals,
        params: request.params,
        trusted_context: request.trusted_context,
        identity_conflicts: request.identity_conflicts,
    };

    let _ = state.audit_logger.log(request_received_event(&context));

    // HTTP has no connection affinity or verified backend session path.
    let evaluation = crate::gate::pg_policy_bridge::evaluate_pg(
        &context,
        &policy,
        state.operating_mode,
        state.pg_catalog.as_deref(),
        http_session_parameters(&state).0,
        http_session_parameters(&state).1,
    );
    let policy_decision = evaluation.policy_decision;
    let reason_code = evaluation.reason_code.clone();
    let evaluation_explain = evaluation.explain();

    if let Some(approval_id) = retry_approval_id {
        return handle_approval_retry(&state, policy, context, evaluation, approval_id).await;
    }

    let enforcer = Enforcer::new(
        state.db_executor.clone(),
        state.audit_logger.clone(),
        state.approval_store.clone(),
        policy.clone(),
    );

    let outcome = match enforcer.enforce(&context, evaluation).await {
        Ok(outcome) => outcome,
        Err(_error) => {
            let explain = operational_explain(
                &context,
                Decision::Block,
                "policy_evaluation_error",
                "default.fail_closed",
                policy.version(),
                RiskLevel::Critical,
                "Internal policy enforcement error caused the request to fail closed.",
            )
            .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
            let response = response_for_explain(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                vec![],
                0,
                None,
                Some("internal_error".to_string()),
            );
            append_runtime_error_log(
                &state,
                "Policy enforcement failed closed",
                Some(context.request_id.to_string()),
                Some("policy_evaluation_error".to_string()),
            );
            append_query_decision_log(&state, &context, Decision::Block, &explain, None);
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(response)).into_response();
        }
    };

    match outcome {
        EnforcementOutcome::Executed { rows, row_count } => {
            let audit_event_id = state
                .audit_logger
                .log(response_sent_event(
                    &context,
                    Decision::Allow,
                    policy_decision,
                    &reason_code,
                    policy.version(),
                    &evaluation_explain,
                    200,
                    None,
                ))
                .ok();
            let mut response = response_for_explain(
                &context,
                policy_decision,
                &evaluation_explain,
                state.operating_mode,
                rows,
                row_count,
                None,
                None,
            );
            response.audit_event_id = audit_event_id;
            append_query_decision_log(&state, &context, Decision::Allow, &evaluation_explain, None);
            (StatusCode::OK, Json(response)).into_response()
        }
        EnforcementOutcome::Blocked {
            decision,
            reason_code,
            explain,
        } => {
            let audit_event_id = state
                .audit_logger
                .log(response_sent_event(
                    &context,
                    decision,
                    policy_decision,
                    &reason_code,
                    policy.version(),
                    &explain,
                    403,
                    None,
                ))
                .ok();
            let error_code = query_error_code_for_block_reason(&reason_code)
                .as_str()
                .to_string();
            let mut response = response_for_explain(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                vec![],
                0,
                None,
                Some(error_code),
            );
            response.audit_event_id = audit_event_id;
            append_query_decision_log(&state, &context, decision, &explain, None);
            record_query_response_error(&state, &response, "/query", "POST");
            (StatusCode::FORBIDDEN, Json(response)).into_response()
        }
        EnforcementOutcome::ExecutionUnknown {
            reason_code,
            explain,
        } => {
            let audit_event_id = state
                .audit_logger
                .log(response_sent_event(
                    &context,
                    Decision::Allow,
                    policy_decision,
                    &reason_code,
                    policy.version(),
                    &explain,
                    500,
                    None,
                ))
                .ok();
            let mut response = response_for_explain_with_message_and_error_details(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                vec![],
                0,
                None,
                Some("execution_state_unknown".to_string()),
                None,
                "Execution result is unknown; durable evidence was recorded".to_string(),
            );
            response.audit_event_id = audit_event_id;
            append_runtime_error_log(
                &state,
                "Execution result unknown",
                Some(context.request_id.to_string()),
                Some(reason_code.clone()),
            );
            append_query_decision_log(&state, &context, Decision::Allow, &explain, None);
            (StatusCode::INTERNAL_SERVER_ERROR, Json(response)).into_response()
        }
        EnforcementOutcome::ExecutionConfirmedEvidenceFailed { row_count, explain } => {
            let response = response_for_integrity_failure(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                row_count,
                None,
            );
            append_runtime_error_log(
                &state,
                "Execution evidence commit failed",
                Some(context.request_id.to_string()),
                Some(RESULT_EVIDENCE_COMMIT_FAILED.to_string()),
            );
            append_query_decision_log(&state, &context, Decision::Allow, &explain, None);
            (StatusCode::INTERNAL_SERVER_ERROR, Json(response)).into_response()
        }
        EnforcementOutcome::ApprovalRequired {
            approval_id,
            reason_code,
            explain,
        } => {
            let audit_event_id = state
                .audit_logger
                .log(response_sent_event(
                    &context,
                    Decision::RequireApproval,
                    policy_decision,
                    &reason_code,
                    policy.version(),
                    &explain,
                    202,
                    Some(&approval_id),
                ))
                .ok();
            let mut response = response_for_explain(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                vec![],
                0,
                Some(approval_id),
                None,
            );
            response.audit_event_id = audit_event_id;
            response.execution_status = "NOT_EXECUTED".to_string();
            response.retry_mode = Some("submit_same_request_with_approval_id".to_string());
            let approval_id = response.approval_id.clone().unwrap_or_default();
            append_query_decision_log(
                &state,
                &context,
                Decision::RequireApproval,
                &explain,
                Some(&approval_id),
            );
            append_approval_created_log(&state, &context, &explain, &approval_id);
            (StatusCode::ACCEPTED, Json(response)).into_response()
        }
        EnforcementOutcome::DbPoolExhausted {
            reason_code,
            explain,
            acquire_timeout_ms,
        } => {
            let _ = state.audit_logger.log(response_sent_event(
                &context,
                Decision::Block,
                policy_decision,
                &reason_code,
                policy.version(),
                &explain,
                503,
                None,
            ));
            state.metrics.record_pool_acquire_failure();
            append_runtime_error_log(
                &state,
                "Database pool exhausted",
                Some(context.request_id.to_string()),
                Some(reason_code),
            );
            append_query_decision_log(&state, &context, Decision::Block, &explain, None);
            structured_error_for_state(
                &state,
                "db_pool_exhausted",
                json!({ "acquire_timeout_ms": acquire_timeout_ms }),
                Some(context.request_id.to_string()),
                "/query",
                "POST",
            )
        }
        EnforcementOutcome::DbTimeout {
            reason_code,
            explain,
            timeout_ms,
            execution_state,
        } => {
            let _ = state.audit_logger.log(response_sent_event(
                &context,
                Decision::Allow,
                policy_decision,
                &reason_code,
                policy.version(),
                &explain,
                504,
                None,
            ));
            state.metrics.record_db_timeout();
            append_runtime_error_log(
                &state,
                "Database operation timed out",
                Some(context.request_id.to_string()),
                Some(reason_code),
            );
            append_query_decision_log(&state, &context, Decision::Allow, &explain, None);
            structured_error_for_state(
                &state,
                "db_timeout",
                json!({
                    "timeout_ms": timeout_ms,
                    "execution_state": execution_state,
                }),
                Some(context.request_id.to_string()),
                "/query",
                "POST",
            )
        }
    }
}

async fn handle_approval_retry(
    state: &AppState,
    policy: Arc<ActivePolicy>,
    context: RequestContext,
    evaluation: crate::policy::evaluator::EvaluationResult,
    approval_id: String,
) -> axum::response::Response {
    let policy_decision = evaluation.policy_decision;
    let execution_explain = approval_execution_explain(
        &context,
        &evaluation.explain(),
        Decision::Allow,
        "approval_execution_succeeded",
        "approval.execution_succeeded",
        RiskLevel::High,
        "Approved request executed after exact-context retry.",
    );

    if let Err(error) = state.audit_logger.ensure_writable() {
        let explain = operational_explain(
            &context,
            Decision::Block,
            AUDIT_STORAGE_UNAVAILABLE,
            "audit.evidence_required",
            policy.version(),
            RiskLevel::Critical,
            "Approved retry blocked because durable audit evidence is unavailable.",
        )
        .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
        let response = response_for_explain(
            &context,
            policy_decision,
            &explain,
            state.operating_mode,
            vec![],
            0,
            Some(approval_id),
            Some(AUDIT_STORAGE_UNAVAILABLE.to_string()),
        );
        append_runtime_error_log(
            state,
            "Approval retry blocked before reservation because audit is unavailable",
            Some(context.request_id.to_string()),
            Some(AUDIT_STORAGE_UNAVAILABLE.to_string()),
        );
        tracing::warn!(error = %error, "approval retry audit preflight failed");
        return (StatusCode::SERVICE_UNAVAILABLE, Json(response)).into_response();
    }

    if let Err(error) = state
        .audit_logger
        .log(crate::audit::logger::decision_made_event(
            &context,
            &evaluation,
        ))
    {
        let explain = operational_explain(
            &context,
            Decision::Block,
            AUDIT_STORAGE_UNAVAILABLE,
            "audit.evidence_required",
            policy.version(),
            RiskLevel::Critical,
            "Approved retry blocked because durable decision evidence could not be written.",
        )
        .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
        let response = response_for_explain(
            &context,
            policy_decision,
            &explain,
            state.operating_mode,
            vec![],
            0,
            Some(approval_id),
            Some(AUDIT_STORAGE_UNAVAILABLE.to_string()),
        );
        append_runtime_error_log(
            state,
            "Approval retry decision audit failed",
            Some(context.request_id.to_string()),
            Some(AUDIT_STORAGE_UNAVAILABLE.to_string()),
        );
        tracing::warn!(error = %error, "approval retry decision audit failed");
        return (StatusCode::SERVICE_UNAVAILABLE, Json(response)).into_response();
    }

    let reserved = match state.approval_store.reserve_for_execution(
        &approval_id,
        ApprovalRetryProof {
            context: &context,
            policy_id: policy.policy_id(),
            policy_version: policy.version(),
            policy_sha256: policy.policy_sha256(),
        },
    ) {
        Ok(record) => record,
        Err(error) => {
            let explain = approval_retry_block_explain(
                &context,
                &evaluation.explain(),
                &error.reason,
                policy.version(),
                policy.policy_id(),
                policy.policy_sha256(),
            );
            let audit_event_id = state
                .audit_logger
                .log(approval_retry_blocked_event(
                    &context,
                    &approval_id,
                    &error.reason,
                    &explain,
                ))
                .ok();
            let mut response = response_for_explain(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                vec![],
                0,
                Some(approval_id),
                Some(
                    query_error_code_for_block_reason(&error.reason)
                        .as_str()
                        .to_string(),
                ),
            );
            response.audit_event_id = audit_event_id;
            response.execution_status = "NOT_EXECUTED".to_string();
            append_query_decision_log(
                state,
                &context,
                Decision::Block,
                &explain,
                response.approval_id.as_deref(),
            );
            record_query_response_error(state, &response, "/query", "POST");
            return (approval_retry_status(&error.reason), Json(response)).into_response();
        }
    };

    let attempt_audit_event_id = match state.audit_logger.log(approval_execution_attempted_event(
        &context,
        &reserved.approval_id,
        &execution_explain,
    )) {
        Ok(event_id) => event_id,
        Err(error) => {
            let _ = state.approval_store.mark_execution_failed(
                &reserved.approval_id,
                AUDIT_STORAGE_UNAVAILABLE,
                None,
            );
            let explain = operational_explain(
                &context,
                Decision::Block,
                AUDIT_STORAGE_UNAVAILABLE,
                "audit.evidence_required",
                policy.version(),
                RiskLevel::Critical,
                "Approved retry blocked because execution-attempt audit evidence could not be written.",
            )
            .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
            let response = response_for_explain(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                vec![],
                0,
                Some(reserved.approval_id.clone()),
                Some(AUDIT_STORAGE_UNAVAILABLE.to_string()),
            );
            append_runtime_error_log(
                state,
                "Approval execution attempt audit failed",
                Some(context.request_id.to_string()),
                Some(AUDIT_STORAGE_UNAVAILABLE.to_string()),
            );
            tracing::warn!(error = %error, approval_id = %reserved.approval_id, "approval execution attempt audit failed");
            return (StatusCode::SERVICE_UNAVAILABLE, Json(response)).into_response();
        }
    };

    match state.db_executor.execute(&context.sql).await {
        Ok((rows, row_count)) => {
            let success_event_id = match state.audit_logger.log(approval_execution_succeeded_event(
                &context,
                &reserved.approval_id,
                &execution_explain,
                row_count,
            )) {
                Ok(event_id) => event_id,
                Err(error) => {
                    let _ = state.approval_store.mark_requires_manual_review(
                        &reserved.approval_id,
                        RESULT_EVIDENCE_COMMIT_FAILED,
                        Some(&attempt_audit_event_id),
                    );
                    state
                        .audit_logger
                        .record_result_evidence_commit_failure(&context, &error.to_string());
                    let explain = operational_explain(
                        &context,
                        Decision::Allow,
                        RESULT_EVIDENCE_COMMIT_FAILED,
                        "audit.result_evidence_commit",
                        policy.version(),
                        RiskLevel::Critical,
                        "PostgreSQL execution was confirmed, but durable result evidence failed to commit.",
                    )
                    .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
                    let response = response_for_integrity_failure(
                        &context,
                        policy_decision,
                        &explain,
                        state.operating_mode,
                        row_count,
                        Some(reserved.approval_id.clone()),
                    );
                    append_runtime_error_log(
                        state,
                        "Approval execution evidence commit failed",
                        Some(context.request_id.to_string()),
                        Some(RESULT_EVIDENCE_COMMIT_FAILED.to_string()),
                    );
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(response)).into_response();
                }
            };

            if let Err(error) = state
                .approval_store
                .mark_executed(&reserved.approval_id, &success_event_id)
            {
                append_runtime_error_log(
                    state,
                    "Approval execution finalization failed",
                    Some(context.request_id.to_string()),
                    Some("approval_execution_state_conflict".to_string()),
                );
                tracing::error!(error = %error, approval_id = %reserved.approval_id, "approval execution finalization failed");
                return structured_error_for_state(
                    state,
                    "approval_execution_state_conflict",
                    json!({ "approval_id": reserved.approval_id }),
                    Some(context.request_id.to_string()),
                    "/query",
                    "POST",
                );
            }

            let audit_event_id = state
                .audit_logger
                .log(response_sent_event(
                    &context,
                    Decision::Allow,
                    policy_decision,
                    "approval_execution_succeeded",
                    policy.version(),
                    &execution_explain,
                    200,
                    Some(&reserved.approval_id),
                ))
                .ok()
                .or(Some(success_event_id));
            let mut response = response_for_explain(
                &context,
                policy_decision,
                &execution_explain,
                state.operating_mode,
                rows,
                row_count,
                Some(reserved.approval_id.clone()),
                None,
            );
            response.audit_event_id = audit_event_id;
            response.execution_status = "EXECUTED_AFTER_APPROVAL".to_string();
            append_query_decision_log(
                state,
                &context,
                Decision::Allow,
                &execution_explain,
                Some(&reserved.approval_id),
            );
            (StatusCode::OK, Json(response)).into_response()
        }
        Err(error) => {
            let (reason_code, status, manual_review, execution_status, message) = match error.kind()
            {
                DbExecutionErrorKind::NotForwarded => (
                    "db_execution_error",
                    StatusCode::INTERNAL_SERVER_ERROR,
                    false,
                    "EXECUTION_FAILED",
                    "Database execution failed before forwarding or confirmation.",
                ),
                DbExecutionErrorKind::PoolExhausted => (
                    "db_pool_exhausted",
                    StatusCode::SERVICE_UNAVAILABLE,
                    false,
                    "EXECUTION_FAILED",
                    "Database connection pool was exhausted before query forwarding.",
                ),
                DbExecutionErrorKind::Timeout => (
                    "db_timeout",
                    StatusCode::GATEWAY_TIMEOUT,
                    true,
                    "REQUIRE_MANUAL_REVIEW",
                    "Database operation timed out; execution state is unknown.",
                ),
                DbExecutionErrorKind::Unknown => (
                    EXECUTION_RESULT_UNKNOWN,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    true,
                    "REQUIRE_MANUAL_REVIEW",
                    "Execution result is unknown after database connection failure.",
                ),
            };
            let explain = approval_execution_explain(
                &context,
                &evaluation.explain(),
                Decision::Block,
                reason_code,
                "approval.execution_failed",
                RiskLevel::Critical,
                message,
            );
            let failure_event_id = state
                .audit_logger
                .log(approval_execution_failed_event(
                    &context,
                    &reserved.approval_id,
                    &explain,
                    reason_code,
                    &error.to_string(),
                    execution_status,
                ))
                .ok();
            if manual_review {
                let _ = state.approval_store.mark_requires_manual_review(
                    &reserved.approval_id,
                    reason_code,
                    failure_event_id.as_deref(),
                );
            } else {
                let _ = state.approval_store.mark_execution_failed(
                    &reserved.approval_id,
                    reason_code,
                    failure_event_id.as_deref(),
                );
            }
            if matches!(error.kind(), DbExecutionErrorKind::PoolExhausted) {
                state.metrics.record_pool_acquire_failure();
            }
            if matches!(error.kind(), DbExecutionErrorKind::Timeout) {
                state.metrics.record_db_timeout();
            }
            append_runtime_error_log(
                state,
                "Approval execution failed",
                Some(context.request_id.to_string()),
                Some(reason_code.to_string()),
            );
            append_query_decision_log(
                state,
                &context,
                Decision::Block,
                &explain,
                Some(&reserved.approval_id),
            );
            let response = response_for_explain_with_message_and_error_details(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                vec![],
                0,
                Some(reserved.approval_id.clone()),
                Some(
                    query_error_code_for_block_reason(reason_code)
                        .as_str()
                        .to_string(),
                ),
                Some(json!({
                    "execution_state": if manual_review { "unknown" } else { "not_forwarded" },
                    "timeout_ms": error.timeout_ms().unwrap_or(0),
                    "acquire_timeout_ms": error.acquire_timeout_ms().unwrap_or(0),
                })),
                message.to_string(),
            );
            (status, Json(response)).into_response()
        }
    }
}

async fn handle_prepared_parse_error(
    state: &AppState,
    policy: Arc<ActivePolicy>,
    request_id: Uuid,
    request: QueryRequest,
    env: String,
    err: PreparedParseError,
) -> (StatusCode, Json<QueryResponse>) {
    let mut context = rejected_context(request_id, request, env, &state.default_db);
    context.prepared_statement = Some(PreparedStatementContext::new(err.command_type()));
    let risk_level = match err {
        PreparedParseError::UnsupportedPreparedStatementName(_) => RiskLevel::High,
        _ => RiskLevel::Critical,
    };
    let explain = operational_explain(
        &context,
        Decision::Block,
        err.reason_code(),
        err.matched_rule(),
        policy.version(),
        risk_level,
        err.explanation(),
    )
    .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
    log_prepared_response_events(
        state,
        &context,
        Decision::Block,
        Decision::Block,
        &explain,
        StatusCode::BAD_REQUEST,
        None,
        vec!["prepared_statement_rejected".to_string()],
        json!({ "error": err.explanation() }),
    );
    let response = response_for_explain(
        &context,
        Decision::Block,
        &explain,
        state.operating_mode,
        vec![],
        0,
        None,
        Some("unsupported_prepared_statement".to_string()),
    );
    record_query_response_error(state, &response, "/query", "POST");
    (StatusCode::BAD_REQUEST, Json(response))
}

async fn handle_prepared_command(
    state: &AppState,
    policy: Arc<ActivePolicy>,
    request_id: Uuid,
    request: QueryRequest,
    env: String,
    command: PreparedCommand,
) -> (StatusCode, Json<QueryResponse>) {
    match command {
        PreparedCommand::Prepare {
            name, inner_sql, ..
        } => handle_prepare_command(state, policy, request_id, request, env, name, inner_sql).await,
        PreparedCommand::Execute { name, .. } => {
            handle_execute_command(state, policy, request_id, request, env, name).await
        }
        PreparedCommand::Deallocate { name } => {
            handle_deallocate_command(state, policy, request_id, request, env, Some(name)).await
        }
        PreparedCommand::DeallocateAll => {
            handle_deallocate_command(state, policy, request_id, request, env, None).await
        }
        PreparedCommand::NotPreparedCommand => unreachable!("normal SQL is handled by caller"),
    }
}

async fn handle_prepare_command(
    state: &AppState,
    policy: Arc<ActivePolicy>,
    request_id: Uuid,
    request: QueryRequest,
    env: String,
    name: String,
    inner_sql: String,
) -> (StatusCode, Json<QueryResponse>) {
    let Some(session_id) = request.session_id.clone() else {
        return prepared_missing_session_response(
            state,
            policy,
            request_id,
            request,
            env,
            PreparedCommandType::Prepare,
            Some(name),
        )
        .await;
    };

    if !validate_prepared_statement_name(&name) {
        return prepared_name_rejected_response(
            state,
            policy,
            request_id,
            request,
            env,
            PreparedCommandType::Prepare,
            Some(name),
        )
        .await;
    }

    if state.session_store.contains(&session_id, &name) {
        let prepared_context = PreparedStatementContext::new(PreparedCommandType::Prepare)
            .with_name(name)
            .with_session_id(session_id);
        let context = metadata_context(
            request_id,
            request,
            env,
            &state.default_db,
            Some(prepared_context),
        );
        return session_store_error_response(
            state,
            policy,
            &context,
            Decision::Block,
            SessionStoreError::DuplicatePreparedStatement,
            "unsupported_prepared_statement",
        );
    }

    let analysis = match analyze_sql(&inner_sql, &env, &state.default_db) {
        Ok(analysis) => analysis,
        Err(err) => {
            let mut context = rejected_context(request_id, request, env, &state.default_db);
            context.prepared_statement = Some(
                PreparedStatementContext::new(PreparedCommandType::Prepare)
                    .with_name(name)
                    .with_session_id(session_id),
            );
            let explain = classification_explain(&context, &err, policy.version())
                .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
            log_prepared_response_events(
                state,
                &context,
                Decision::Block,
                Decision::Block,
                &explain,
                StatusCode::BAD_REQUEST,
                None,
                vec!["prepared_statement_rejected".to_string()],
                json!({ "error": err.to_string() }),
            );
            let response = response_for_explain(
                &context,
                Decision::Block,
                &explain,
                state.operating_mode,
                vec![],
                0,
                None,
                Some(
                    AxisErrorCode::from_public_code(&classification_reason_code(&err))
                        .as_str()
                        .to_string(),
                ),
            );
            record_query_response_error(state, &response, "/query", "POST");
            return (StatusCode::BAD_REQUEST, Json(response));
        }
    };

    let prepared_context = PreparedStatementContext::new(PreparedCommandType::Prepare)
        .with_name(name.clone())
        .with_session_id(session_id.clone());
    let context = context_from_analysis(
        request_id,
        request,
        env,
        inner_sql.clone(),
        analysis,
        Some(prepared_context),
    );
    // HTTP has no connection affinity or verified backend session path.
    let evaluation = crate::gate::pg_policy_bridge::evaluate_pg(
        &context,
        &policy,
        state.operating_mode,
        state.pg_catalog.as_deref(),
        http_session_parameters(state).0,
        http_session_parameters(state).1,
    );
    let classification = context.classification_summary();
    let record = PreparedStatementRecord {
        name: name.clone(),
        original_sql: inner_sql,
        normalized_sql: context.sql_normalized.clone(),
        sql_fingerprint: context.sql_fingerprint.clone(),
        classification: classification.clone(),
        registered_at: Utc::now().to_rfc3339(),
        registered_by_actor: Some(context.actor.clone()),
        registered_app: Some(context.app.clone()),
        env: Some(context.env.clone()),
        risk_level: evaluation.risk_level,
        reason_code: evaluation.reason_code.clone(),
        matched_rule: evaluation.matched_rule.clone(),
        policy_version: evaluation.policy_version.clone(),
    };

    if let Err(error) = state.session_store.register(&session_id, record) {
        return session_store_error_response(
            state,
            policy,
            &context,
            Decision::Block,
            error,
            "unsupported_prepared_statement",
        );
    }

    let mut prepared_context = context
        .prepared_statement
        .clone()
        .expect("prepare context")
        .with_original(
            context.sql_fingerprint.clone(),
            &classification,
            evaluation.risk_level,
        );
    prepared_context.resolved = Some(true);
    let mut context = context;
    context.prepared_statement = Some(prepared_context);

    let explain = DecisionExplain::new(
        Decision::Allow,
        "prepared_statement_registered",
        "session.prepare_registered",
        policy.version(),
        evaluation.risk_level,
        "Prepared statement registered for this session; execution will be evaluated against policy.",
        classification,
    )
    .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
    log_prepared_response_events(
        state,
        &context,
        Decision::Allow,
        Decision::Allow,
        &explain,
        StatusCode::OK,
        None,
        evaluation.risk_tags,
        json!({
            "underlying_reason_code": evaluation.reason_code,
            "underlying_matched_rule": evaluation.matched_rule,
            "execution_forwarded": false,
        }),
    );
    let response = response_for_explain_with_message(
        &context,
        Decision::Allow,
        &explain,
        state.operating_mode,
        vec![],
        0,
        None,
        None,
        "Prepared statement registered by DB Guard".to_string(),
    );
    (StatusCode::OK, Json(response))
}

async fn handle_execute_command(
    state: &AppState,
    policy: Arc<ActivePolicy>,
    request_id: Uuid,
    request: QueryRequest,
    env: String,
    name: String,
) -> (StatusCode, Json<QueryResponse>) {
    let Some(session_id) = request.session_id.clone() else {
        return prepared_missing_session_response(
            state,
            policy,
            request_id,
            request,
            env,
            PreparedCommandType::Execute,
            Some(name),
        )
        .await;
    };

    if !validate_prepared_statement_name(&name) {
        return prepared_name_rejected_response(
            state,
            policy,
            request_id,
            request,
            env,
            PreparedCommandType::Execute,
            Some(name),
        )
        .await;
    }

    let Some(record) = state.session_store.resolve(&session_id, &name) else {
        return unresolved_execute_response(
            state, policy, request_id, request, env, session_id, name,
        )
        .await;
    };

    let analysis = match analyze_sql(&record.original_sql, &env, &state.default_db) {
        Ok(analysis) => analysis,
        Err(err) => {
            let mut context = rejected_context(request_id, request, env, &state.default_db);
            context.prepared_statement = Some(record.response_context(
                PreparedCommandType::Execute,
                &session_id,
                Some(false),
            ));
            let explain = operational_explain(
                &context,
                Decision::Block,
                "unresolved_prepared_statement",
                "session.unresolved_prepared_statement",
                policy.version(),
                RiskLevel::Critical,
                "Prepared statement could not be resolved for this session.",
            )
            .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
            log_prepared_response_events(
                state,
                &context,
                Decision::Block,
                Decision::Block,
                &explain,
                StatusCode::FORBIDDEN,
                None,
                vec!["prepared_statement_rejected".to_string()],
                json!({ "error": err.to_string() }),
            );
            let response = response_for_explain(
                &context,
                Decision::Block,
                &explain,
                state.operating_mode,
                vec![],
                0,
                None,
                Some("unresolved_prepared_statement".to_string()),
            );
            record_query_response_error(state, &response, "/query", "POST");
            return (StatusCode::FORBIDDEN, Json(response));
        }
    };

    let prepared_context =
        record.response_context(PreparedCommandType::Execute, &session_id, Some(true));
    let context = context_from_analysis(
        request_id,
        request,
        env,
        record.original_sql.clone(),
        analysis,
        Some(prepared_context),
    );
    // HTTP has no connection affinity or verified backend session path.
    let evaluation = crate::gate::pg_policy_bridge::evaluate_pg(
        &context,
        &policy,
        state.operating_mode,
        state.pg_catalog.as_deref(),
        http_session_parameters(state).0,
        http_session_parameters(state).1,
    );
    let policy_decision = evaluation.policy_decision;

    if evaluation.decision == Decision::Allow {
        let explain = evaluation.explain().with_decision_reason(
            Decision::Allow,
            evaluation.reason_code.clone(),
            evaluation.matched_rule.clone(),
            evaluation.risk_level,
            "Prepared statement resolved and was allowed by policy; AXIS did not forward database-side EXECUTE because session_id is AXIS-side security state.",
        );
        log_prepared_response_events(
            state,
            &context,
            Decision::Allow,
            policy_decision,
            &explain,
            StatusCode::OK,
            None,
            evaluation.risk_tags,
            json!({
                "execution_forwarded": false,
                "db_prepared_statement_execution": "not_forwarded_without_connection_affinity",
            }),
        );
        let response = response_for_explain_with_message(
            &context,
            policy_decision,
            &explain,
            state.operating_mode,
            vec![],
            0,
            None,
            None,
            "Prepared statement resolved by DB Guard policy".to_string(),
        );
        return (StatusCode::OK, Json(response));
    }

    enforce_prepared_evaluation(state, policy, context, evaluation).await
}

async fn handle_deallocate_command(
    state: &AppState,
    policy: Arc<ActivePolicy>,
    request_id: Uuid,
    request: QueryRequest,
    env: String,
    name: Option<String>,
) -> (StatusCode, Json<QueryResponse>) {
    let Some(session_id) = request.session_id.clone() else {
        return prepared_missing_session_response(
            state,
            policy,
            request_id,
            request,
            env,
            if name.is_some() {
                PreparedCommandType::Deallocate
            } else {
                PreparedCommandType::DeallocateAll
            },
            name,
        )
        .await;
    };

    if let Some(name) = name.as_ref() {
        if !validate_prepared_statement_name(name) {
            return prepared_name_rejected_response(
                state,
                policy,
                request_id,
                request,
                env,
                PreparedCommandType::Deallocate,
                Some(name.clone()),
            )
            .await;
        }
    }

    let command_type = if name.is_some() {
        PreparedCommandType::Deallocate
    } else {
        PreparedCommandType::DeallocateAll
    };
    let prepared_context =
        PreparedStatementContext::new(command_type).with_session_id(session_id.clone());
    let prepared_context = if let Some(name) = name.clone() {
        prepared_context.with_name(name)
    } else {
        prepared_context
    };
    let context = metadata_context(
        request_id,
        request,
        env,
        &state.default_db,
        Some(prepared_context),
    );

    let removed = match name.as_deref() {
        Some(name) => state.session_store.deallocate(&session_id, name) as usize,
        None => state.session_store.deallocate_all(&session_id),
    };

    let (reason_code, matched_rule, explanation) = if name.is_some() {
        (
            "prepared_statement_deallocated",
            "session.deallocate",
            "Prepared statement removed from this session.",
        )
    } else {
        (
            "prepared_session_cleared",
            "session.deallocate_all",
            "Prepared statements cleared for this session.",
        )
    };

    let explain = DecisionExplain::new(
        Decision::Allow,
        reason_code,
        matched_rule,
        policy.version(),
        RiskLevel::Low,
        explanation,
        context.classification_summary(),
    )
    .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
    log_prepared_response_events(
        state,
        &context,
        Decision::Allow,
        Decision::Allow,
        &explain,
        StatusCode::OK,
        None,
        vec![],
        json!({
            "removed_count": removed,
            "execution_forwarded": false,
        }),
    );
    let response = response_for_explain(
        &context,
        Decision::Allow,
        &explain,
        state.operating_mode,
        vec![],
        0,
        None,
        None,
    );
    (StatusCode::OK, Json(response))
}

async fn prepared_missing_session_response(
    state: &AppState,
    policy: Arc<ActivePolicy>,
    request_id: Uuid,
    request: QueryRequest,
    env: String,
    command: PreparedCommandType,
    name: Option<String>,
) -> (StatusCode, Json<QueryResponse>) {
    let mut context = rejected_context(request_id, request, env, &state.default_db);
    let mut prepared_context = PreparedStatementContext::new(command);
    if let Some(name) = name {
        prepared_context = prepared_context.with_name(name);
    }
    context.prepared_statement = Some(prepared_context);

    let (reason_code, explanation, risk_level) = match command {
        PreparedCommandType::Prepare => (
            "prepared_statement_requires_session",
            "PREPARE requires a session_id so statement state is scoped.",
            RiskLevel::High,
        ),
        PreparedCommandType::Execute => (
            "prepared_statement_requires_session",
            "EXECUTE requires a session_id so the prepared statement can be resolved.",
            RiskLevel::Critical,
        ),
        PreparedCommandType::Deallocate | PreparedCommandType::DeallocateAll => (
            "prepared_statement_requires_session",
            "DEALLOCATE requires a session_id so statement state is scoped.",
            RiskLevel::High,
        ),
    };
    let explain = operational_explain(
        &context,
        Decision::Block,
        reason_code,
        "session.missing_session_id",
        policy.version(),
        risk_level,
        explanation,
    )
    .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
    log_prepared_response_events(
        state,
        &context,
        Decision::Block,
        Decision::Block,
        &explain,
        StatusCode::BAD_REQUEST,
        None,
        vec!["prepared_statement_rejected".to_string()],
        json!({ "error": explanation }),
    );
    let response = response_for_explain(
        &context,
        Decision::Block,
        &explain,
        state.operating_mode,
        vec![],
        0,
        None,
        Some("prepared_statement_requires_session".to_string()),
    );
    record_query_response_error(state, &response, "/query", "POST");
    (StatusCode::BAD_REQUEST, Json(response))
}

async fn prepared_name_rejected_response(
    state: &AppState,
    policy: Arc<ActivePolicy>,
    request_id: Uuid,
    request: QueryRequest,
    env: String,
    command: PreparedCommandType,
    name: Option<String>,
) -> (StatusCode, Json<QueryResponse>) {
    let mut context = rejected_context(request_id, request, env, &state.default_db);
    let mut prepared_context = PreparedStatementContext::new(command);
    if let Some(name) = name {
        prepared_context = prepared_context.with_name(name);
    }
    context.prepared_statement = Some(prepared_context);
    let explain = operational_explain(
        &context,
        Decision::Block,
        "unsupported_prepared_statement",
        "parser.unsupported_prepared_statement",
        policy.version(),
        RiskLevel::High,
        "Prepared statement name is unsupported and cannot be safely scoped.",
    )
    .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
    log_prepared_response_events(
        state,
        &context,
        Decision::Block,
        Decision::Block,
        &explain,
        StatusCode::BAD_REQUEST,
        None,
        vec!["prepared_statement_rejected".to_string()],
        json!({ "error": "unsupported prepared statement name" }),
    );
    let response = response_for_explain(
        &context,
        Decision::Block,
        &explain,
        state.operating_mode,
        vec![],
        0,
        None,
        Some("unsupported_prepared_statement".to_string()),
    );
    record_query_response_error(state, &response, "/query", "POST");
    (StatusCode::BAD_REQUEST, Json(response))
}

async fn unresolved_execute_response(
    state: &AppState,
    policy: Arc<ActivePolicy>,
    request_id: Uuid,
    request: QueryRequest,
    env: String,
    session_id: String,
    name: String,
) -> (StatusCode, Json<QueryResponse>) {
    let mut context = rejected_context(request_id, request, env, &state.default_db);
    context.prepared_statement = Some(
        PreparedStatementContext::new(PreparedCommandType::Execute)
            .with_name(name)
            .with_session_id(session_id)
            .with_resolved(false),
    );
    let explain = operational_explain(
        &context,
        Decision::Block,
        "unknown_prepared_execute_target",
        "session.unknown_prepared_execute_target",
        policy.version(),
        RiskLevel::Critical,
        "Prepared EXECUTE target is unknown for this session.",
    )
    .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
    log_prepared_response_events(
        state,
        &context,
        Decision::Block,
        Decision::Block,
        &explain,
        StatusCode::BAD_REQUEST,
        None,
        vec!["prepared_statement_rejected".to_string()],
        json!({ "resolved": false }),
    );
    let response = response_for_explain(
        &context,
        Decision::Block,
        &explain,
        state.operating_mode,
        vec![],
        0,
        None,
        Some("unknown_prepared_execute_target".to_string()),
    );
    record_query_response_error(state, &response, "/query", "POST");
    (StatusCode::BAD_REQUEST, Json(response))
}

fn session_store_error_response(
    state: &AppState,
    policy: Arc<ActivePolicy>,
    context: &RequestContext,
    policy_decision: Decision,
    error: SessionStoreError,
    _error_code: &str,
) -> (StatusCode, Json<QueryResponse>) {
    let (reason_code, matched_rule, explanation) = match error {
        SessionStoreError::DuplicatePreparedStatement => (
            "duplicate_prepared_statement",
            "session.prepare_duplicate",
            "Prepared statement name already exists in this session.",
        ),
        SessionStoreError::PreparedStatementLimitExceeded => (
            "prepared_statement_limit_exceeded",
            "session.prepare_limit",
            "Prepared statement limit exceeded for this session.",
        ),
        SessionStoreError::SessionStoreLimitExceeded => (
            "session_store_limit_exceeded",
            "session.store_limit",
            "Session store limit exceeded.",
        ),
    };
    let explain = operational_explain(
        context,
        Decision::Block,
        reason_code,
        matched_rule,
        policy.version(),
        RiskLevel::High,
        explanation,
    )
    .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
    log_prepared_response_events(
        state,
        context,
        Decision::Block,
        policy_decision,
        &explain,
        StatusCode::BAD_REQUEST,
        None,
        vec!["prepared_statement_rejected".to_string()],
        json!({ "error": explanation }),
    );
    let response = response_for_explain(
        context,
        policy_decision,
        &explain,
        state.operating_mode,
        vec![],
        0,
        None,
        Some(
            AxisErrorCode::from_public_code(reason_code)
                .as_str()
                .to_string(),
        ),
    );
    record_query_response_error(state, &response, "/query", "POST");
    (StatusCode::BAD_REQUEST, Json(response))
}

async fn enforce_prepared_evaluation(
    state: &AppState,
    policy: Arc<ActivePolicy>,
    context: RequestContext,
    evaluation: crate::policy::evaluator::EvaluationResult,
) -> (StatusCode, Json<QueryResponse>) {
    let _ = state.audit_logger.log(request_received_event(&context));
    let policy_decision = evaluation.policy_decision;
    let evaluation_explain = evaluation.explain();
    let enforcer = Enforcer::new(
        state.db_executor.clone(),
        state.audit_logger.clone(),
        state.approval_store.clone(),
        policy.clone(),
    );

    let outcome = match enforcer.enforce(&context, evaluation).await {
        Ok(outcome) => outcome,
        Err(_error) => {
            let explain = operational_explain(
                &context,
                Decision::Block,
                "policy_evaluation_error",
                "default.fail_closed",
                policy.version(),
                RiskLevel::Critical,
                "Internal policy enforcement error caused the request to fail closed.",
            )
            .with_policy_integrity(policy.policy_id(), policy.policy_sha256());
            let response = response_for_explain(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                vec![],
                0,
                None,
                Some("internal_error".to_string()),
            );
            append_runtime_error_log(
                state,
                "Policy enforcement failed closed",
                Some(context.request_id.to_string()),
                Some("policy_evaluation_error".to_string()),
            );
            append_query_decision_log(state, &context, Decision::Block, &explain, None);
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(response));
        }
    };

    match outcome {
        EnforcementOutcome::Blocked {
            decision,
            reason_code,
            explain,
        } => {
            let _ = state.audit_logger.log(response_sent_event(
                &context,
                decision,
                policy_decision,
                &reason_code,
                policy.version(),
                &explain,
                403,
                None,
            ));
            let error_code = query_error_code_for_block_reason(&reason_code)
                .as_str()
                .to_string();
            let response = response_for_explain(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                vec![],
                0,
                None,
                Some(error_code),
            );
            append_query_decision_log(state, &context, decision, &explain, None);
            record_query_response_error(state, &response, "/query", "POST");
            (StatusCode::FORBIDDEN, Json(response))
        }
        EnforcementOutcome::ApprovalRequired {
            approval_id,
            reason_code,
            explain,
        } => {
            let _ = state.audit_logger.log(response_sent_event(
                &context,
                Decision::RequireApproval,
                policy_decision,
                &reason_code,
                policy.version(),
                &explain,
                202,
                Some(&approval_id),
            ));
            let response = response_for_explain(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                vec![],
                0,
                Some(approval_id),
                None,
            );
            let mut response = response;
            response.execution_status = "NOT_EXECUTED".to_string();
            response.retry_mode = Some("submit_same_request_with_approval_id".to_string());
            let approval_id = response.approval_id.clone().unwrap_or_default();
            append_query_decision_log(
                state,
                &context,
                Decision::RequireApproval,
                &explain,
                Some(&approval_id),
            );
            append_approval_created_log(state, &context, &explain, &approval_id);
            (StatusCode::ACCEPTED, Json(response))
        }
        EnforcementOutcome::Executed { .. } => {
            let explain = evaluation_explain.with_decision_reason(
                Decision::Block,
                "policy_evaluation_error",
                "default.fail_closed",
                RiskLevel::Critical,
                "Prepared EXECUTE reached an unsupported execution path and was blocked.",
            );
            let response = response_for_explain(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                vec![],
                0,
                None,
                Some("internal_error".to_string()),
            );
            append_runtime_error_log(
                state,
                "Prepared EXECUTE reached unsupported execution path",
                Some(context.request_id.to_string()),
                Some("policy_evaluation_error".to_string()),
            );
            append_query_decision_log(state, &context, Decision::Block, &explain, None);
            (StatusCode::INTERNAL_SERVER_ERROR, Json(response))
        }
        EnforcementOutcome::ExecutionUnknown {
            reason_code,
            explain,
        } => {
            let _ = state.audit_logger.log(response_sent_event(
                &context,
                Decision::Allow,
                policy_decision,
                &reason_code,
                policy.version(),
                &explain,
                500,
                None,
            ));
            let response = response_for_explain_with_message_and_error_details(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                vec![],
                0,
                None,
                Some("execution_state_unknown".to_string()),
                None,
                "Execution result is unknown; durable evidence was recorded".to_string(),
            );
            append_runtime_error_log(
                state,
                "Execution result unknown",
                Some(context.request_id.to_string()),
                Some(reason_code.clone()),
            );
            append_query_decision_log(state, &context, Decision::Allow, &explain, None);
            (StatusCode::INTERNAL_SERVER_ERROR, Json(response))
        }
        EnforcementOutcome::ExecutionConfirmedEvidenceFailed { row_count, explain } => {
            let response = response_for_integrity_failure(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                row_count,
                None,
            );
            append_runtime_error_log(
                state,
                "Execution evidence commit failed",
                Some(context.request_id.to_string()),
                Some(RESULT_EVIDENCE_COMMIT_FAILED.to_string()),
            );
            append_query_decision_log(state, &context, Decision::Allow, &explain, None);
            (StatusCode::INTERNAL_SERVER_ERROR, Json(response))
        }
        EnforcementOutcome::DbPoolExhausted {
            reason_code,
            explain,
            acquire_timeout_ms,
        } => {
            let _ = state.audit_logger.log(response_sent_event(
                &context,
                Decision::Block,
                policy_decision,
                &reason_code,
                policy.version(),
                &explain,
                503,
                None,
            ));
            state.metrics.record_pool_acquire_failure();
            append_runtime_error_log(
                state,
                "Database pool exhausted",
                Some(context.request_id.to_string()),
                Some(reason_code),
            );
            append_query_decision_log(state, &context, Decision::Block, &explain, None);
            let response = response_for_explain_with_message_and_error_details(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                vec![],
                0,
                None,
                Some("db_pool_exhausted".to_string()),
                Some(json!({ "acquire_timeout_ms": acquire_timeout_ms })),
                "Database connection pool is exhausted.".to_string(),
            );
            (StatusCode::SERVICE_UNAVAILABLE, Json(response))
        }
        EnforcementOutcome::DbTimeout {
            reason_code,
            explain,
            timeout_ms,
            execution_state,
        } => {
            let _ = state.audit_logger.log(response_sent_event(
                &context,
                Decision::Allow,
                policy_decision,
                &reason_code,
                policy.version(),
                &explain,
                504,
                None,
            ));
            state.metrics.record_db_timeout();
            append_runtime_error_log(
                state,
                "Database operation timed out",
                Some(context.request_id.to_string()),
                Some(reason_code),
            );
            append_query_decision_log(state, &context, Decision::Allow, &explain, None);
            let response = response_for_explain_with_message_and_error_details(
                &context,
                policy_decision,
                &explain,
                state.operating_mode,
                vec![],
                0,
                None,
                Some("db_timeout".to_string()),
                Some(json!({
                    "timeout_ms": timeout_ms,
                    "execution_state": execution_state,
                })),
                "Database operation exceeded configured timeout.".to_string(),
            );
            (StatusCode::GATEWAY_TIMEOUT, Json(response))
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
)]
fn log_prepared_response_events(
    state: &AppState,
    context: &RequestContext,
    decision: Decision,
    policy_decision: Decision,
    explain: &DecisionExplain,
    status: StatusCode,
    approval_id: Option<&str>,
    risk_tags: Vec<String>,
    payload: serde_json::Value,
) {
    let _ = state.audit_logger.log(request_received_event(context));
    let _ = state.audit_logger.log(create_audit_event(
        context,
        AuditEventType::DecisionMade,
        Some(decision),
        Some(policy_decision),
        Some(explain.reason_code.clone()),
        Some(explain.policy_version.clone()),
        Some(explain),
        risk_tags,
        payload,
    ));
    if decision == Decision::Block {
        let _ = state.audit_logger.log(query_blocked_event(
            context,
            decision,
            policy_decision,
            &explain.reason_code,
            &explain.policy_version,
            explain,
            status.as_u16(),
        ));
    }
    let _ = state.audit_logger.log(response_sent_event(
        context,
        decision,
        policy_decision,
        &explain.reason_code,
        &explain.policy_version,
        explain,
        status.as_u16(),
        approval_id,
    ));
    append_query_decision_log(state, context, decision, explain, approval_id);
}

pub async fn list_approvals(State(state): State<AppState>) -> impl IntoResponse {
    Json(
        state
            .approval_store
            .list()
            .iter()
            .map(ApprovalListItem::from)
            .collect::<Vec<_>>(),
    )
}

#[derive(Debug, Serialize)]
struct ApprovalListItem {
    approval_id: String,
    status: ApprovalStatus,
    request_id: String,
    actor: String,
    actor_type: String,
    app: Option<String>,
    tenant: String,
    role: String,
    host: String,
    env: String,
    session_id: Option<String>,
    raw_sql_redacted: Option<String>,
    sql_normalized: String,
    normalization_failed: bool,
    sql_fingerprint: String,
    classification: DecisionClassification,
    target: SqlTarget,
    risk_level: RiskLevel,
    reason: String,
    reason_code: String,
    matched_rule: String,
    policy_id: Option<String>,
    policy_version: String,
    policy_sha256: Option<String>,
    approval: crate::policy::loader::ApprovalPolicy,
    requested_at: String,
    created_at: String,
    expires_at: String,
    resolved_at: Option<String>,
    resolved_by: Option<String>,
    resolution_reason: Option<String>,
    execution_status: Option<String>,
    execution_started_at: Option<String>,
    executed_at: Option<String>,
    execution_audit_event_id: Option<String>,
    full_sql_available: bool,
    actionable: bool,
    action_block_reason: Option<String>,
    revealed_at: Option<String>,
    revealed_by: Option<String>,
    reveal_audit_event_id: Option<String>,
}

impl From<&ApprovalRecord> for ApprovalListItem {
    fn from(record: &ApprovalRecord) -> Self {
        // Approval DTOs are PostgreSQL-only; mask through the PG adapter (Phase 7B).
        let safe_sql = crate::gate::masking::mask_pg_sql(
            record
                .raw_sql
                .as_deref()
                .unwrap_or(record.context.sql.as_str()),
        );
        Self {
            approval_id: record.approval_id.clone(),
            status: record.status,
            request_id: record.request_id.clone(),
            actor: record.actor.clone(),
            actor_type: record.actor_type.clone(),
            app: record.app.clone(),
            tenant: record.tenant.clone(),
            role: record.context.role.clone(),
            host: record.context.host.clone(),
            env: record.env.clone(),
            session_id: record.session_id.clone(),
            raw_sql_redacted: Some(safe_sql.as_str().to_string()),
            normalization_failed: safe_sql.failed(),
            sql_normalized: safe_sql.into_string(),
            sql_fingerprint: record.sql_fingerprint.clone(),
            classification: record.classification.clone(),
            target: record.classification.target.clone(),
            risk_level: record.risk_level,
            reason: record.reason.clone(),
            reason_code: record.reason_code.clone(),
            matched_rule: record.matched_rule.clone(),
            policy_id: record.policy_id.clone(),
            policy_version: record.policy_version.clone(),
            policy_sha256: record.policy_sha256.clone(),
            approval: record.approval.clone(),
            requested_at: record.requested_at.clone(),
            created_at: record.created_at.clone(),
            expires_at: record.expires_at.clone(),
            resolved_at: record.resolved_at.clone(),
            resolved_by: record.resolved_by.clone(),
            resolution_reason: record.resolution_reason.clone(),
            execution_status: record.execution_status.clone(),
            execution_started_at: record.execution_started_at.clone(),
            executed_at: record.executed_at.clone(),
            execution_audit_event_id: record.execution_audit_event_id.clone(),
            full_sql_available: record.raw_sql.is_some(),
            actionable: record.status == ApprovalStatus::Pending && record.raw_sql.is_some(),
            action_block_reason: record
                .raw_sql
                .is_none()
                .then(|| "full_sql_unavailable".to_string()),
            revealed_at: record.revealed_at.clone(),
            revealed_by: record.revealed_by.clone(),
            reveal_audit_event_id: record.reveal_audit_event_id.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
struct ApprovalSqlRevealResponse {
    approval_id: String,
    sql: String,
    revealed_at: String,
    revealed_by: String,
    audit_event_id: String,
}

pub async fn reveal_approval_sql(
    Path(approval_id): Path<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> axum::response::Response {
    if let Some(response) = require_operator_token(&state, &headers) {
        return response;
    }
    let record = match state.approval_store.get(&approval_id) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return structured_error_for_state(
                &state,
                "approval_not_found",
                json!({ "approval_id": approval_id }),
                None,
                "/approvals/:approval_id/sql",
                "GET",
            );
        }
        Err(_) => {
            return structured_error_for_state(
                &state,
                "approval_store_corrupt",
                json!({ "approval_id": approval_id }),
                None,
                "/approvals/:approval_id/sql",
                "GET",
            );
        }
    };
    let proof = headers
        .get("x-axis-operator-identity-proof")
        .and_then(|value| value.to_str().ok());
    let revealed_by = match verify_operator_identity_proof(
        proof,
        state
            .operator_identity_secret
            .as_ref()
            .map(SecretString::expose_secret),
        &approval_id,
        Utc::now().timestamp(),
    ) {
        Ok(identity) => identity.identity().to_owned(),
        Err(error) => {
            let mut audit_context = record.context.clone();
            audit_context.request_id = Uuid::new_v4();
            audit_context.actor = "unverified-operator".to_string();
            audit_context.actor_type = Some(ActorType::Human);
            audit_context.app = "approval-api".to_string();
            audit_context.role = "operator".to_string();
            let _ = state.audit_logger.log(approval_sql_reveal_denied_event(
                &audit_context,
                &record.approval_id,
                error.audit_reason(),
            ));
            return operator_auth_error(&state, "operator_auth_required");
        }
    };
    let Some(sql) = record.raw_sql.clone() else {
        return structured_error_for_state(
            &state,
            "approval_execution_blocked",
            json!({
                "approval_id": approval_id,
                "reason": "full_sql_unavailable",
            }),
            None,
            "/approvals/:approval_id/sql",
            "GET",
        );
    };

    let mut audit_context = record.context.clone();
    audit_context.request_id = Uuid::new_v4();
    audit_context.actor = revealed_by.clone();
    audit_context.actor_type = Some(ActorType::Human);
    audit_context.app = "approval-api".to_string();
    audit_context.role = "operator".to_string();
    let audit_event_id = match state.audit_logger.log(approval_sql_revealed_event(
        &audit_context,
        &record.approval_id,
        &revealed_by,
    )) {
        Ok(event_id) => event_id,
        Err(_) => {
            return structured_error_for_state(
                &state,
                "approval_audit_failed",
                json!({ "approval_id": approval_id, "reason": "reveal_audit_commit_failed" }),
                Some(audit_context.request_id.to_string()),
                "/approvals/:approval_id/sql",
                "GET",
            );
        }
    };
    if state
        .approval_store
        .mark_sql_revealed(&record.approval_id, &revealed_by, &audit_event_id)
        .is_err()
    {
        return structured_error_for_state(
            &state,
            "approval_store_corrupt",
            json!({ "approval_id": approval_id, "reason": "reveal_state_commit_failed" }),
            Some(audit_context.request_id.to_string()),
            "/approvals/:approval_id/sql",
            "GET",
        );
    }

    Json(ApprovalSqlRevealResponse {
        approval_id: record.approval_id,
        sql,
        revealed_at: Utc::now().to_rfc3339(),
        revealed_by,
        audit_event_id,
    })
    .into_response()
}

pub async fn resolve_approval(
    Path(approval_id): Path<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ResolveApprovalRequest>,
) -> axum::response::Response {
    if let Some(response) = require_operator_token(&state, &headers) {
        return response;
    }

    if request.decision == ApprovalDecision::Approve {
        match state.approval_store.get(&approval_id) {
            Ok(Some(record)) if record.reveal_audit_event_id.is_some() => {}
            Ok(Some(_)) => {
                return structured_error_for_state(
                    &state,
                    "approval_execution_blocked",
                    json!({ "approval_id": approval_id, "reason": "approval_reveal_required" }),
                    None,
                    "/approvals/:approval_id/resolve",
                    "POST",
                );
            }
            Ok(None) => {}
            Err(_) => {}
        }
    }

    let record = match state.approval_store.resolve_with_audit(
        &approval_id,
        &request.actor,
        request.decision,
        request.comment,
        |record, approved, resolution_explain, original_explain| {
            state
                .audit_logger
                .log(approval_resolved_state_event(
                    &record.context,
                    &record.approval_id,
                    approved,
                    &request.actor,
                    resolution_explain,
                    original_explain,
                ))
                .map(Some)
        },
    ) {
        Ok(record) => record,
        Err(error) => {
            let code = approval_store_error_code(&error);
            append_runtime_error_log(
                &state,
                "Approval resolution rejected",
                None,
                Some(code.as_str().to_string()),
            );
            return structured_error_for_state(
                &state,
                code.as_str(),
                json!({ "approval_id": approval_id, "reason": code.as_str() }),
                None,
                "/approvals/:approval_id/resolve",
                "POST",
            );
        }
    };

    let approved = record.status == ApprovalStatus::Approved;
    let resolution_reason = if approved {
        "approval_granted"
    } else {
        "approval_rejected"
    };
    let original_explain = record.original_explain();
    let resolution_explain =
        approval_resolution_explain(&record, approved, resolution_reason, &original_explain);

    append_approval_resolution_log(&state, &record, approved, &request.actor, resolution_reason);
    let audit_event_id = state
        .audit_logger
        .log(response_sent_event(
            &record.context,
            resolution_explain.decision,
            Decision::RequireApproval,
            resolution_reason,
            &record.policy_version,
            &resolution_explain,
            200,
            Some(&record.approval_id),
        ))
        .ok()
        .or_else(|| record.resolved_audit_event_id.clone());
    let mut response = response_for_explain_with_message(
        &record.context,
        Decision::RequireApproval,
        &resolution_explain,
        state.operating_mode,
        vec![],
        0,
        Some(record.approval_id.clone()),
        if approved {
            None
        } else {
            Some("approval_rejected".to_string())
        },
        if approved {
            "Approval recorded; retry the same request with approval_id to execute.".to_string()
        } else {
            "Approval rejected; request remains blocked.".to_string()
        },
    );
    response.audit_event_id = audit_event_id;
    response.execution_status = "NOT_EXECUTED".to_string();
    response.retry_mode = approved.then(|| "submit_same_request_with_approval_id".to_string());
    if !approved {
        record_query_response_error(&state, &response, "/approvals/:approval_id/resolve", "POST");
    }
    (StatusCode::OK, Json(response)).into_response()
}

fn validate_dry_run_request(
    request: &crate::policy::dry_run::PolicyDryRunSqlRequest,
    max_sql_bytes: usize,
) -> Result<(), RequestValidationError> {
    validate_query_request(
        &QueryRequest {
            actor: request.actor.clone(),
            actor_type: request.actor_type,
            app: request.app.clone(),
            tenant: request.tenant.clone(),
            role: request.role.clone(),
            host: request.host.clone(),
            env: Some(request.env.clone()),
            session_id: request.session_id.clone(),
            approval_id: None,
            sql: request.sql.clone(),
            params: None,
            trusted_context: None,
            identity_conflicts: Vec::new(),
        },
        max_sql_bytes,
    )
}

fn require_operator_token(
    state: &AppState,
    headers: &HeaderMap,
) -> Option<axum::response::Response> {
    let Some(expected) = state.operator_token.as_ref() else {
        return Some(operator_auth_error(state, "operator_auth_required"));
    };
    let provided = provided_operator_token(headers);

    if provided.as_ref().is_some_and(|provided| {
        constant_time_eq(
            provided.expose_secret().as_bytes(),
            expected.expose_secret().as_bytes(),
        )
    }) {
        None
    } else if provided.is_none() {
        Some(operator_auth_error(state, "operator_auth_required"))
    } else {
        Some(operator_auth_error(state, "operator_auth_invalid"))
    }
}

fn provided_operator_token(headers: &HeaderMap) -> Option<SecretString> {
    if let Some(token) = headers
        .get("x-axis-operator-token")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return Some(SecretString::new(token));
    }

    headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .and_then(|value| {
            value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(SecretString::new)
}

fn operator_auth_error(state: &AppState, code: &str) -> axum::response::Response {
    let request_id = Uuid::new_v4().to_string();
    structured_error_for_state(
        state,
        code,
        json!({}),
        Some(request_id),
        "operator",
        "REQUEST",
    )
}

fn approval_store_error_code(error: &anyhow::Error) -> AxisErrorCode {
    let message = error.to_string().to_ascii_lowercase();
    if message.contains("not found") {
        AxisErrorCode::ApprovalNotFound
    } else if message.contains("approval_expired") {
        AxisErrorCode::ApprovalExecutionBlocked
    } else if message.contains("already resolved") {
        AxisErrorCode::ApprovalAlreadyResolved
    } else if message.contains("invalid approval log entry") || message.contains("request_hash") {
        AxisErrorCode::ApprovalStoreCorrupt
    } else {
        AxisErrorCode::ApprovalResolutionFailed
    }
}

fn policy_store_error_response(error: PolicyStoreError) -> axum::response::Response {
    match error {
        PolicyStoreError::InvalidCandidate(validation) => structured_error(
            "policy_validation_failed",
            json!({ "reason": "candidate_policy_invalid", "validation": validation }),
        ),
        PolicyStoreError::InvalidStoredPolicy(validation) => structured_error(
            "policy_validation_failed",
            json!({ "reason": "stored_policy_invalid", "validation": validation }),
        ),
        PolicyStoreError::NotFound(identifier) => structured_error(
            "not_found",
            json!({ "reason": "policy_version_not_found", "policy_version": identifier }),
        ),
        PolicyStoreError::HashMismatch => structured_error(
            "policy_checksum_mismatch",
            json!({ "reason": "expected_hash_mismatch" }),
        ),
        PolicyStoreError::InvalidStatus { expected, actual } => structured_error(
            "policy_version_conflict",
            json!({
                "expected": expected,
                "actual": format!("{actual:?}"),
            }),
        ),
        PolicyStoreError::Io(_) => structured_error(
            "policy_activation_failed",
            json!({ "reason": "policy_store_io_failed" }),
        ),
        PolicyStoreError::Json(_) => structured_error(
            "policy_manifest_invalid",
            json!({ "reason": "policy_store_json_failed" }),
        ),
        PolicyStoreError::LockPoisoned => structured_error(
            "internal_error",
            json!({ "reason": "policy_store_lock_poisoned" }),
        ),
    }
}

#[expect(
    clippy::result_large_err,
    reason = "existing API returns structured failure context; boxing/refactor deferred to avoid changing error semantics during Round 6"
)]
fn validate_store_policy_activation_candidate(
    state: &AppState,
    identifier: &str,
) -> Result<(), axum::response::Response> {
    let stored = state
        .policy_store
        .read_version(identifier)
        .map_err(policy_store_error_response)?;
    let active = active_policy_from_store_policy(
        stored.policy,
        stored.record.id,
        stored.record.hash,
        state.policy_store.root_path().join(stored.record.file),
    )
    .map_err(policy_integrity_error_response)?;

    let report = dry_run_activation_corpus(&active, &state.default_db);
    if report.passed {
        Ok(())
    } else {
        Err(structured_error(
            "policy_dry_run_failed",
            json!({ "reason": "candidate_policy_failed_activation_dry_run" }),
        ))
    }
}

fn policy_integrity_error_response(error: PolicyIntegrityError) -> axum::response::Response {
    structured_error(
        error.reason_code(),
        json!({
            "reason": "policy_integrity_validation_failed",
            "category_hint": error.matched_rule(),
        }),
    )
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }

    left.iter()
        .zip(right)
        .fold(0u8, |acc, (left, right)| acc | (left ^ right))
        == 0
}

fn rejected_context(
    request_id: Uuid,
    request: QueryRequest,
    env: String,
    default_db: &str,
) -> RequestContext {
    let sql = request.sql.clone();
    rejected_context_with_sql(request_id, request, env, default_db, sql, None)
}

fn rejected_context_with_sql(
    request_id: Uuid,
    request: QueryRequest,
    env: String,
    default_db: &str,
    sql: String,
    params: Option<serde_json::Value>,
) -> RequestContext {
    let sql_normalized = normalize_sql(&sql);
    RequestContext {
        request_id,
        actor: request.actor,
        actor_type: request.actor_type,
        app: request.app,
        tenant: request.tenant,
        role: request.role,
        host: request.host,
        env,
        session_id: request.session_id,
        prepared_statement: None,
        sql,
        sql_fingerprint: fingerprint_sql(&sql_normalized),
        sql_normalized,
        query_type: QueryType::Write,
        operation: Operation::Unknown,
        target: SqlTarget {
            db: Some(default_db.to_string()),
            ..SqlTarget::default()
        },
        scope: ScopeEstimate::Unknown,
        risk_signals: vec!["sql_rejected".to_string()],
        params: params.or(request.params),
        trusted_context: request.trusted_context,
        identity_conflicts: request.identity_conflicts,
    }
}

fn context_from_analysis(
    request_id: Uuid,
    request: QueryRequest,
    env: String,
    effective_sql: String,
    analysis: SqlAnalysis,
    prepared_statement: Option<PreparedStatementContext>,
) -> RequestContext {
    RequestContext {
        request_id,
        actor: request.actor,
        actor_type: request.actor_type,
        app: request.app,
        tenant: request.tenant,
        role: request.role,
        host: request.host,
        env,
        session_id: request.session_id,
        prepared_statement,
        sql: effective_sql,
        sql_normalized: analysis.sql_normalized,
        sql_fingerprint: analysis.sql_fingerprint,
        query_type: analysis.query_type,
        operation: analysis.operation,
        target: analysis.target,
        scope: analysis.scope,
        risk_signals: analysis.risk_signals,
        params: request.params,
        trusted_context: request.trusted_context,
        identity_conflicts: request.identity_conflicts,
    }
}

fn metadata_context(
    request_id: Uuid,
    request: QueryRequest,
    env: String,
    default_db: &str,
    prepared_statement: Option<PreparedStatementContext>,
) -> RequestContext {
    let sql_normalized = normalize_sql(&request.sql);
    RequestContext {
        request_id,
        actor: request.actor,
        actor_type: request.actor_type,
        app: request.app,
        tenant: request.tenant,
        role: request.role,
        host: request.host,
        env,
        session_id: request.session_id,
        prepared_statement,
        sql: request.sql,
        sql_fingerprint: fingerprint_sql(&sql_normalized),
        sql_normalized,
        query_type: QueryType::Read,
        operation: Operation::Unknown,
        target: SqlTarget {
            db: Some(default_db.to_string()),
            ..SqlTarget::default()
        },
        scope: ScopeEstimate::Unknown,
        risk_signals: vec![],
        params: request.params,
        trusted_context: request.trusted_context,
        identity_conflicts: request.identity_conflicts,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
)]
fn response_for_explain(
    context: &RequestContext,
    policy_decision: Decision,
    explain: &DecisionExplain,
    operating_mode: OperatingMode,
    rows: Vec<serde_json::Value>,
    row_count: u64,
    approval_id: Option<String>,
    error_code: Option<String>,
) -> QueryResponse {
    response_for_explain_with_message(
        context,
        policy_decision,
        explain,
        operating_mode,
        rows,
        row_count,
        approval_id,
        error_code,
        response_message(explain.decision),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
)]
fn response_for_explain_with_message(
    context: &RequestContext,
    policy_decision: Decision,
    explain: &DecisionExplain,
    operating_mode: OperatingMode,
    rows: Vec<serde_json::Value>,
    row_count: u64,
    approval_id: Option<String>,
    error_code: Option<String>,
    message: String,
) -> QueryResponse {
    response_for_explain_with_message_and_error_details(
        context,
        policy_decision,
        explain,
        operating_mode,
        rows,
        row_count,
        approval_id,
        error_code,
        None,
        message,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
)]
fn response_for_explain_with_message_and_error_details(
    context: &RequestContext,
    policy_decision: Decision,
    explain: &DecisionExplain,
    operating_mode: OperatingMode,
    rows: Vec<serde_json::Value>,
    row_count: u64,
    approval_id: Option<String>,
    error_code: Option<String>,
    error_details: Option<serde_json::Value>,
    message: String,
) -> QueryResponse {
    let error = error_code.as_deref().map(|code| {
        query_error_body(
            code,
            context,
            policy_decision,
            explain,
            approval_id.as_deref(),
            error_details,
        )
    });
    let execution_status = execution_status_for_response(
        explain.decision,
        &explain.reason_code,
        error_code.as_deref(),
    );
    QueryResponse {
        decision: explain.decision,
        policy_decision,
        reason: explain.reason_code.clone(),
        reason_code: explain.reason_code.clone(),
        matched_rule: explain.matched_rule.clone(),
        message,
        risk_level: explain.risk_level,
        explanation: explain.explanation.clone(),
        classification: explain.classification.clone(),
        rows,
        row_count,
        request_id: context.request_id.to_string(),
        approval_id,
        policy_version: explain.policy_version.clone(),
        policy_id: explain.policy_id.clone(),
        policy_sha256: explain.policy_sha256.clone(),
        sql_fingerprint: context.sql_fingerprint.clone(),
        actor_type: context.actor_type,
        audit_event_id: None,
        execution_status: execution_status.to_string(),
        retry_mode: None,
        operating_mode,
        session_id: context.session_id.clone(),
        prepared_statement: context.prepared_statement.clone(),
        error_code,
        error,
        integrity_state: None,
    }
}

fn execution_status_for_decision(decision: Decision) -> &'static str {
    match decision {
        Decision::Allow => "executed",
        Decision::Block => "blocked",
        Decision::RequireApproval => "approval_required",
    }
}

fn execution_status_for_response(
    decision: Decision,
    reason_code: &str,
    error_code: Option<&str>,
) -> &'static str {
    if matches!(
        reason_code,
        "execution_result_unknown" | "execution_state_unknown" | "db_timeout"
    ) || matches!(error_code, Some("execution_state_unknown" | "db_timeout"))
    {
        return "unknown";
    }

    execution_status_for_decision(decision)
}

fn query_error_body(
    raw_code: &str,
    context: &RequestContext,
    policy_decision: Decision,
    explain: &DecisionExplain,
    approval_id: Option<&str>,
    extra_details: Option<serde_json::Value>,
) -> AxisErrorBody {
    let code = AxisErrorCode::from_public_code(raw_code);
    code.to_body(
        Some(context.request_id.to_string()),
        Some(query_error_details(
            context,
            policy_decision,
            explain,
            approval_id,
            extra_details,
        )),
    )
}

fn query_error_details(
    context: &RequestContext,
    policy_decision: Decision,
    explain: &DecisionExplain,
    approval_id: Option<&str>,
    extra_details: Option<serde_json::Value>,
) -> serde_json::Value {
    let mut details = json!({
        "reason": &explain.reason_code,
        "matched_rule": &explain.matched_rule,
        "decision": decision_label(explain.decision),
        "policy_decision": decision_label(policy_decision),
        "risk": risk_label(explain.risk_level),
        "request_id": context.request_id.to_string(),
        "policy_version": &explain.policy_version,
        "operation": json_enum_label(&context.operation),
        "query_type": json_enum_label(&context.query_type),
        "scope": json_enum_label(&context.scope),
        "sql_fingerprint": &context.sql_fingerprint,
    });

    if let Some(object) = details.as_object_mut() {
        insert_optional_detail(object, "policy_id", explain.policy_id.as_deref());
        insert_optional_detail(object, "policy_sha256", explain.policy_sha256.as_deref());
        insert_optional_detail(object, "approval_id", approval_id);
        insert_optional_detail(object, "session_id", context.session_id.as_deref());
        if let Some(prepared) = context.prepared_statement.as_ref() {
            object.insert(
                "prepared_statement_command".to_string(),
                json!(&prepared.command),
            );
            insert_optional_detail(object, "prepared_statement_name", prepared.name.as_deref());
        }
    }

    merge_query_error_details(details, extra_details)
}

fn insert_optional_detail(
    object: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
    value: Option<&str>,
) {
    if let Some(value) = value.filter(|value| !value.trim().is_empty()) {
        object.insert(key.to_string(), json!(value));
    }
}

fn merge_query_error_details(
    mut base: serde_json::Value,
    extra: Option<serde_json::Value>,
) -> serde_json::Value {
    let Some(extra) = extra else {
        return base;
    };
    let (Some(base_object), Some(extra_object)) = (base.as_object_mut(), extra.as_object()) else {
        return base;
    };
    for (key, value) in extra_object {
        base_object.insert(key.clone(), value.clone());
    }
    base
}

fn response_for_integrity_failure(
    context: &RequestContext,
    policy_decision: Decision,
    explain: &DecisionExplain,
    operating_mode: OperatingMode,
    row_count: u64,
    approval_id: Option<String>,
) -> QueryResponse {
    let mut response = response_for_explain_with_message_and_error_details(
        context,
        policy_decision,
        explain,
        operating_mode,
        vec![],
        row_count,
        approval_id,
        Some("audit_commit_failed".to_string()),
        Some(json!({
            "integrity_state": EXECUTION_CONFIRMED_EVIDENCE_FAILED,
            "execution_state": "confirmed",
        })),
        "PostgreSQL execution was confirmed, but durable result evidence failed to commit"
            .to_string(),
    );
    response.integrity_state = Some(EXECUTION_CONFIRMED_EVIDENCE_FAILED.to_string());
    response
}

fn response_message(decision: Decision) -> String {
    match decision {
        Decision::Allow => "Query allowed by DB Guard".to_string(),
        Decision::Block => "Write request blocked by policy".to_string(),
        Decision::RequireApproval => "Write request requires approval".to_string(),
    }
}

fn classification_reason_code(err: &ClassificationError) -> String {
    match err {
        ClassificationError::Empty => "empty_sql".to_string(),
        ClassificationError::MultipleStatements => "multi_statement_rejected".to_string(),
        ClassificationError::Parse(_) => "PARSE_REJECTED_UNTRUSTED_INPUT".to_string(),
        ClassificationError::Ambiguous(_) => "ambiguous_classification".to_string(),
        ClassificationError::Unsupported(kind)
            if kind.contains("write-like") || kind.contains("locking") =>
        {
            "unsafe_read_shape".to_string()
        }
        ClassificationError::Unsupported(_) => "unsupported_sql_shape".to_string(),
    }
}

fn query_error_code_for_block_reason(reason_code: &str) -> AxisErrorCode {
    let code = AxisErrorCode::from_public_code(reason_code);
    if code == AxisErrorCode::InternalError {
        AxisErrorCode::PolicyBlock
    } else {
        code
    }
}

fn request_rejected_explain(
    context: &RequestContext,
    err: &RequestValidationError,
    policy_version: &str,
) -> DecisionExplain {
    DecisionExplain::new(
        Decision::Block,
        err.reason_code,
        err.matched_rule,
        policy_version,
        err.risk_level,
        &err.message,
        context.classification_summary(),
    )
}

fn classification_explain(
    context: &RequestContext,
    err: &ClassificationError,
    policy_version: &str,
) -> DecisionExplain {
    let reason_code = classification_reason_code(err);
    let matched_rule = match err {
        ClassificationError::MultipleStatements => "parser.multi_statement_rejected",
        ClassificationError::Empty => "parser.empty_sql",
        ClassificationError::Parse(_) => "parser.parse_rejected_untrusted_input",
        ClassificationError::Ambiguous(_) => "parser.ambiguous_classification",
        ClassificationError::Unsupported(kind)
            if kind.contains("write-like") || kind.contains("locking") =>
        {
            "parser.unsafe_read_shape"
        }
        ClassificationError::Unsupported(_) => "parser.unsupported_sql_shape",
    };
    let explanation = match err {
        ClassificationError::MultipleStatements => "Multiple SQL statements are not allowed.",
        ClassificationError::Empty => "SQL is empty and cannot be safely classified.",
        ClassificationError::Parse(_) => {
            "SQL normalization or parsing failed and was blocked as untrusted input."
        }
        ClassificationError::Ambiguous(_) => "SQL classification was ambiguous.",
        ClassificationError::Unsupported(kind)
            if kind.contains("write-like") || kind.contains("locking") =>
        {
            "Read-like SQL has write-capable or locking behavior."
        }
        ClassificationError::Unsupported(_) => {
            "SQL shape is unsupported and cannot be safely classified."
        }
    };

    DecisionExplain::new(
        Decision::Block,
        reason_code,
        matched_rule,
        policy_version,
        RiskLevel::Critical,
        explanation,
        context.classification_summary(),
    )
}

fn operational_explain(
    context: &RequestContext,
    decision: Decision,
    reason_code: &str,
    matched_rule: &str,
    policy_version: &str,
    risk_level: RiskLevel,
    explanation: &str,
) -> DecisionExplain {
    DecisionExplain::new(
        decision,
        reason_code,
        matched_rule,
        policy_version,
        risk_level,
        explanation,
        context.classification_summary(),
    )
}

fn approval_execution_explain(
    context: &RequestContext,
    original: &DecisionExplain,
    decision: Decision,
    reason_code: &str,
    matched_rule: &str,
    risk_level: RiskLevel,
    explanation: &str,
) -> DecisionExplain {
    let mut explain = DecisionExplain::new(
        decision,
        reason_code,
        matched_rule,
        original.policy_version.clone(),
        risk_level,
        explanation,
        context.classification_summary(),
    );
    explain.policy_id = original.policy_id.clone();
    explain.policy_sha256 = original.policy_sha256.clone();
    explain
}

fn approval_retry_block_explain(
    context: &RequestContext,
    original: &DecisionExplain,
    reason_code: &str,
    policy_version: &str,
    policy_id: &str,
    policy_sha256: &str,
) -> DecisionExplain {
    let explanation = match reason_code {
        "approval_not_found" => "Approval id was not found.",
        "approval_not_approved" => "Approval is not in an approved executable state.",
        "approval_expired" => "Approval expired before retry.",
        "approval_already_consumed" => "Approval was already consumed and cannot execute again.",
        "approval_rejected" => "Approval was rejected and cannot execute.",
        "approval_execution_in_progress" => "Approval execution is already in progress.",
        "approval_policy_changed" => "Active policy metadata changed after approval creation.",
        "approval_sql_mismatch" => "Retry SQL fingerprint does not match approved SQL fingerprint.",
        "approval_actor_mismatch" => "Retry actor does not match approval actor.",
        "approval_actor_type_mismatch" => "Retry actor_type does not match approval actor_type.",
        "approval_tenant_mismatch" => "Retry tenant does not match approval tenant.",
        "approval_env_mismatch" => "Retry env does not match approval env.",
        "approval_app_mismatch" => "Retry app does not match approval app.",
        "approval_classification_changed" => {
            "Retry SQL classification does not match approval classification."
        }
        _ => "Approval retry failed closed.",
    };
    let mut explain = DecisionExplain::new(
        Decision::Block,
        reason_code,
        "approval.retry_validation",
        policy_version,
        RiskLevel::Critical,
        explanation,
        original.classification.clone(),
    );
    explain.policy_id = Some(policy_id.to_string());
    explain.policy_sha256 = Some(policy_sha256.to_string());
    if matches!(reason_code, "approval_expired") {
        explain.matched_rule = "approval.expired".to_string();
    }
    let _ = context;
    explain
}

fn approval_retry_status(reason_code: &str) -> StatusCode {
    match reason_code {
        "approval_not_found" => StatusCode::NOT_FOUND,
        "approval_execution_in_progress" => StatusCode::CONFLICT,
        _ => StatusCode::FORBIDDEN,
    }
}

fn approval_resolution_explain(
    record: &crate::approval::store::ApprovalRecord,
    approved: bool,
    reason_code: &str,
    original: &DecisionExplain,
) -> DecisionExplain {
    let decision = if approved {
        Decision::Allow
    } else {
        Decision::Block
    };
    let explanation = if approved {
        "Approval was granted for a request that originally required explicit approval."
    } else {
        "Approval was rejected; the original request remains blocked."
    };

    let mut explain = DecisionExplain::new(
        decision,
        reason_code,
        original.matched_rule.clone(),
        record.policy_version.clone(),
        original.risk_level,
        explanation,
        original.classification.clone(),
    );
    explain.policy_id = record
        .policy_id
        .clone()
        .or_else(|| original.policy_id.clone());
    explain.policy_sha256 = record
        .policy_sha256
        .clone()
        .or_else(|| original.policy_sha256.clone());
    explain
}

struct RequestValidationError {
    status: StatusCode,
    reason_code: &'static str,
    matched_rule: &'static str,
    risk_level: RiskLevel,
    message: String,
}

fn validate_query_request(
    request: &QueryRequest,
    max_sql_bytes: usize,
) -> Result<(), RequestValidationError> {
    validate_string_field("actor", &request.actor, MAX_IDENTITY_FIELD_BYTES)?;
    validate_string_field("app", &request.app, MAX_IDENTITY_FIELD_BYTES)?;
    validate_string_field("tenant", &request.tenant, MAX_IDENTITY_FIELD_BYTES)?;
    validate_string_field("role", &request.role, MAX_IDENTITY_FIELD_BYTES)?;
    validate_string_field("host", &request.host, MAX_HOST_FIELD_BYTES)?;
    if let Some(session_id) = request.session_id.as_deref() {
        if !validate_session_id(session_id) {
            return Err(validation_error_with_rule(
                StatusCode::BAD_REQUEST,
                "invalid_request_schema",
                "session.invalid_session_id",
                RiskLevel::High,
                "Session id is invalid.",
            ));
        }
    }

    let Some(env) = request.env.as_deref() else {
        return Err(validation_error(
            StatusCode::BAD_REQUEST,
            "missing_env",
            "env is required",
        ));
    };
    validate_string_field("env", env, MAX_ENV_FIELD_BYTES)?;

    if is_production_env(env) && request.actor_type.is_none() {
        return Err(validation_error_with_rule(
            StatusCode::BAD_REQUEST,
            "missing_actor_type",
            "request.missing_actor_type",
            RiskLevel::Critical,
            "actor_type is required for production requests.",
        ));
    }

    if request.sql.len() > max_sql_bytes {
        return Err(validation_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "sql_too_large",
            "sql exceeds maximum request size",
        ));
    }

    Ok(())
}

fn is_production_env(env: &str) -> bool {
    matches!(env.to_ascii_lowercase().as_str(), "prod" | "production")
}

fn validate_string_field(
    field: &'static str,
    value: &str,
    max_bytes: usize,
) -> Result<(), RequestValidationError> {
    if value.trim().is_empty() {
        return Err(validation_error(
            StatusCode::BAD_REQUEST,
            "missing_required_field",
            format!("{field} cannot be empty"),
        ));
    }

    if value.len() > max_bytes {
        return Err(validation_error(
            StatusCode::BAD_REQUEST,
            "invalid_request_schema",
            format!("{field} exceeds maximum length"),
        ));
    }

    Ok(())
}

fn validation_error(
    status: StatusCode,
    reason_code: &'static str,
    message: impl Into<String>,
) -> RequestValidationError {
    validation_error_with_rule(
        status,
        reason_code,
        "request.validation",
        RiskLevel::Critical,
        message,
    )
}

fn validation_error_with_rule(
    status: StatusCode,
    reason_code: &'static str,
    matched_rule: &'static str,
    risk_level: RiskLevel,
    message: impl Into<String>,
) -> RequestValidationError {
    RequestValidationError {
        status,
        reason_code,
        matched_rule,
        risk_level,
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::Duration;

    use axum::body::{to_bytes, Body};
    use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
    use axum::http::{HeaderMap, Request, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::Json;
    use axum::Router;
    use base64::{engine::general_purpose, Engine as _};
    use chrono::Utc;
    use ed25519_dalek::SigningKey;
    use jsonwebtoken::{encode, EncodingKey, Header as JwtHeader};
    use serde::Serialize;
    use serde_json::json;
    use tower::ServiceExt;
    use uuid::Uuid;

    use super::AuditCache;

    use super::{
        create_policy_candidate, export_audit_evidence, get_audit_decision_trace, get_audit_event,
        get_audit_evidence_event, get_policy, handle_query, health, list_approvals,
        list_audit_events, list_audit_evidence_events, list_runtime_logs, policy_status,
        prometheus_metrics, resolve_approval, reveal_approval_sql, runtime_metrics, runtime_stats,
        verify_audit_evidence, verify_evidence, AppState, ResolveApprovalRequest,
    };
    use crate::approval::store::{ApprovalDecision, ApprovalStore};
    use crate::audit::evidence_bundle::{
        payload_sha256_for_bundle_value, verify_signature_for_bundle_value, EvidenceSigningConfig,
    };
    use crate::audit::index::AuditIndexManager;
    use crate::audit::logger::{
        AuditLogger, EXECUTION_CONFIRMED_EVIDENCE_FAILED, RESULT_EVIDENCE_COMMIT_FAILED,
    };
    use crate::audit::verifier::test_support::{
        read_events, temp_audit_log, valid_audit_log, write_events,
    };
    use crate::config::{AuthConfig, AuthMode, OperatingMode, RuntimeConfig, RuntimeProfile};
    use crate::db::postgres::{DbExecutionError, QueryExecutionFuture, QueryExecutor};
    use crate::gate::classifier::analyze_sql;
    use crate::gate::types::{QueryRequest, RequestContext};
    use crate::policy::evaluator::{Decision, EvaluationResult};
    use crate::policy::lifecycle::CreatePolicyCandidateRequest;
    use crate::policy::loader::{ApprovalPolicy, Policy, PolicyDefaults};
    use crate::policy::manifest::{ActivePolicy, ActivePolicyMetadata};
    use crate::policy::store::{PolicyStore, PolicyVersionSource};
    use crate::policy::types::{DecisionExplain, RiskLevel};
    use crate::runtime::logs::RuntimeLogStore;
    use crate::runtime::{RateLimiter, RuntimeMetrics};
    use crate::security::operator_identity::mint_operator_identity_proof_for_test;
    use crate::security::redaction::SecretString;
    use crate::session::store::SessionStore;

    #[derive(Clone, Copy)]
    enum RecordingResult {
        Succeed,
        PoolExhausted,
        Timeout,
    }

    struct RecordingExecutor {
        wal_path: PathBuf,
        observed_wal_events: Mutex<Vec<usize>>,
        result: RecordingResult,
    }

    impl RecordingExecutor {
        fn new(wal_path: PathBuf) -> Self {
            Self {
                wal_path,
                observed_wal_events: Mutex::new(Vec::new()),
                result: RecordingResult::Succeed,
            }
        }

        fn with_result(wal_path: PathBuf, result: RecordingResult) -> Self {
            Self {
                wal_path,
                observed_wal_events: Mutex::new(Vec::new()),
                result,
            }
        }

        fn observed_wal_events(&self) -> Vec<usize> {
            self.observed_wal_events.lock().unwrap().clone()
        }
    }

    impl QueryExecutor for RecordingExecutor {
        fn execute<'a>(&'a self, _sql: &'a str) -> QueryExecutionFuture<'a> {
            Box::pin(async move {
                self.observed_wal_events
                    .lock()
                    .unwrap()
                    .push(wal_event_count(&self.wal_path));
                match self.result {
                    RecordingResult::Succeed => Ok((vec![json!({"ok": "1"})], 1)),
                    RecordingResult::PoolExhausted => Err(DbExecutionError::pool_exhausted(
                        3_000,
                        anyhow::anyhow!("pool exhausted"),
                    )),
                    RecordingResult::Timeout => Err(DbExecutionError::timeout(
                        8_000,
                        anyhow::anyhow!("query timeout"),
                    )),
                }
            })
        }
    }

    #[tokio::test]
    async fn query_api_and_audit_include_decision_explanation() {
        let wal_log = temp_audit_log();
        let approval_log = temp_audit_log();
        let audit_logger = Arc::new(AuditLogger::new(&wal_log.path).expect("audit logger"));
        let approval_store =
            Arc::new(ApprovalStore::new(&approval_log.path).expect("approval store"));
        let policy = Arc::new(test_policy_allow_writes());
        let executor = Arc::new(RecordingExecutor::new(wal_log.path.clone()));
        let session_store = Arc::new(SessionStore::new());
        let state = AppState {
            policy: Arc::new(RwLock::new(test_active_policy_arc(&policy))),
            policy_store: test_policy_store(&policy),
            policy_dir: PathBuf::from("policies"),
            policy_manifest_path: PathBuf::from("policies/policy_manifest.json"),
            enable_policy_reload: false,
            audit_logger,
            audit_log_path: wal_log.path.clone(),
            audit_index: Arc::new(AuditIndexManager::new(
                wal_log.path.with_extension("index.json"),
            )),
            runtime_logs: Arc::new(RuntimeLogStore::default()),
            approval_store,
            session_store,
            db_executor: executor.clone(),
            operating_mode: OperatingMode::Enforce,
            pg_catalog: Some(crate::gate::test_catalog::resolver()),
            pg_test_session: Some((
                crate::gate::test_catalog::PARAMETER_STATUS,
                crate::gate::test_catalog::ROLE,
            )),
            default_db: "prod_main".to_string(),
            operator_token: Some(SecretString::new("unit-test-operator-token")),
            operator_identity_secret: Some(SecretString::new("unit-test-identity-secret")),
            evidence_signing: EvidenceSigningConfig::disabled(),
            started_at: Utc::now(),
            runtime_config: test_runtime_config(),
            auth_config: AuthConfig::disabled(),
            metrics: Arc::new(RuntimeMetrics::default()),
            rate_limiter: Arc::new(RateLimiter::default()),
            audit_cache: Arc::new(Mutex::new(AuditCache::default())),
        };

        let response = handle_query(
            State(state),
            HeaderMap::new(),
            Ok(Json(QueryRequest {
                actor: "alice".to_string(),
                actor_type: Some(crate::gate::types::ActorType::Human),
                app: "unit-test".to_string(),
                tenant: "tenant-a".to_string(),
                role: "dba".to_string(),
                host: "localhost".to_string(),
                env: Some("prod".to_string()),
                session_id: None,
                approval_id: None,
                sql: "SELECT 1".to_string(),
                params: None,
                trusted_context: None,
                identity_conflicts: Vec::new(),
            })),
        )
        .await
        .into_response();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["decision"], "ALLOW");
        assert_eq!(body["reason_code"], "read_allowed");
        assert_eq!(body["matched_rule"], "default.allow_read");
        assert_eq!(body["risk_level"], "LOW");
        assert_eq!(body["explanation"], "Read-only query is allowed.");
        assert_eq!(body["classification"]["operation"], "READ");
        assert_eq!(body["policy_version"], "test-policy-v1");
        assert_eq!(body["policy_id"], "test-policy");
        assert_eq!(body["policy_sha256"], "test-sha256");

        let events = read_events(&wal_log.path);
        let decision_event = events
            .iter()
            .find(|event| event["event_type"] == "decision_made")
            .expect("decision event");
        assert_eq!(decision_event["reason_code"], "read_allowed");
        assert_eq!(decision_event["matched_rule"], "default.allow_read");
        assert_eq!(decision_event["risk_level"], "LOW");
        assert_eq!(decision_event["explanation"], "Read-only query is allowed.");
        assert_eq!(decision_event["policy_id"], "test-policy");
        assert_eq!(decision_event["policy_sha256"], "test-sha256");
    }

    #[tokio::test]
    async fn policy_block_query_response_embeds_axis_error_metadata() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        let policy = Arc::new(test_policy_block_writes());
        state.policy = Arc::new(RwLock::new(test_active_policy_arc(&policy)));
        state.policy_store = test_policy_store(&policy);
        let app = query_app(state);

        let response = app
            .clone()
            .oneshot(query_request("DELETE FROM users WHERE id = 1"))
            .await
            .expect("policy block response");

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = json_from_response(response).await;
        assert_eq!(body["decision"], "BLOCK");
        assert_eq!(body["error_code"], "policy_block");
        assert_eq!(body["error"]["code"], "policy_block");
        assert_eq!(body["error"]["category"], "policy");
        assert_eq!(body["error"]["severity"], "warning");
        assert_eq!(body["error"]["request_id"], body["request_id"]);
        assert_eq!(body["error"]["details"]["reason"], "policy_default_deny");
        assert_eq!(
            body["error"]["details"]["matched_rule"],
            "default.fail_closed"
        );
        assert_eq!(body["error"]["details"]["policy_id"], "test-policy");
        assert_eq!(body["error"]["details"]["policy_sha256"], "test-sha256");

        let serialized_details =
            serde_json::to_string(&body["error"]["details"]).expect("serialize error details");
        assert!(!serialized_details.contains("DELETE FROM users"));
        assert!(!serialized_details.contains("raw_sql"));
        assert!(!serialized_details.contains("database_url"));

        let metrics = app
            .oneshot(
                Request::builder()
                    .uri("/runtime/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("metrics");
        let metrics = json_from_response(metrics).await;
        assert_eq!(metrics["errors"]["by_code"]["policy_block"], 1);
        assert_eq!(metrics["errors"]["by_category"]["policy"], 1);
        assert_eq!(metrics["errors"]["by_severity"]["warning"], 1);
    }

    #[tokio::test]
    async fn query_api_returns_integrity_failure_after_confirmed_execution_if_result_evidence_fails(
    ) {
        let wal_log = temp_audit_log();
        let approval_log = temp_audit_log();
        let audit_logger = Arc::new(AuditLogger::new(&wal_log.path).expect("audit logger"));
        audit_logger.set_fail_after_successful_commits(2);
        let approval_store =
            Arc::new(ApprovalStore::new(&approval_log.path).expect("approval store"));
        let policy = Arc::new(test_policy_allow_writes());
        let executor = Arc::new(RecordingExecutor::new(wal_log.path.clone()));
        let session_store = Arc::new(SessionStore::new());
        let state = AppState {
            policy: Arc::new(RwLock::new(test_active_policy_arc(&policy))),
            policy_store: test_policy_store(&policy),
            policy_dir: PathBuf::from("policies"),
            policy_manifest_path: PathBuf::from("policies/policy_manifest.json"),
            enable_policy_reload: false,
            audit_logger: audit_logger.clone(),
            audit_log_path: wal_log.path.clone(),
            audit_index: Arc::new(AuditIndexManager::new(
                wal_log.path.with_extension("index.json"),
            )),
            runtime_logs: Arc::new(RuntimeLogStore::default()),
            approval_store,
            session_store,
            db_executor: executor.clone(),
            operating_mode: OperatingMode::Enforce,
            pg_catalog: Some(crate::gate::test_catalog::resolver()),
            pg_test_session: Some((
                crate::gate::test_catalog::PARAMETER_STATUS,
                crate::gate::test_catalog::ROLE,
            )),
            default_db: "prod_main".to_string(),
            operator_token: Some(SecretString::new("unit-test-operator-token")),
            operator_identity_secret: Some(SecretString::new("unit-test-identity-secret")),
            evidence_signing: EvidenceSigningConfig::disabled(),
            started_at: Utc::now(),
            runtime_config: test_runtime_config(),
            auth_config: AuthConfig::disabled(),
            metrics: Arc::new(RuntimeMetrics::default()),
            rate_limiter: Arc::new(RateLimiter::default()),
            audit_cache: Arc::new(Mutex::new(AuditCache::default())),
        };

        let response = handle_query(
            State(state.clone()),
            HeaderMap::new(),
            Ok(Json(QueryRequest {
                actor: "alice".to_string(),
                actor_type: Some(crate::gate::types::ActorType::Human),
                app: "unit-test".to_string(),
                tenant: "tenant-a".to_string(),
                role: "dba".to_string(),
                host: "localhost".to_string(),
                env: Some("prod".to_string()),
                session_id: None,
                approval_id: None,
                sql: "UPDATE accounts SET name = 'alice' WHERE id = 1".to_string(),
                params: None,
                trusted_context: None,
                identity_conflicts: Vec::new(),
            })),
        )
        .await
        .into_response();

        assert_eq!(
            response.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        let body = json_from_response(response).await;
        assert_eq!(body["reason_code"], RESULT_EVIDENCE_COMMIT_FAILED);
        assert_eq!(body["integrity_state"], EXECUTION_CONFIRMED_EVIDENCE_FAILED);
        assert_eq!(body["error_code"], "audit_commit_failed");
        assert_eq!(body["error"]["code"], "audit_commit_failed");
        assert_eq!(body["error"]["category"], "audit");
        assert_eq!(body["error"]["severity"], "security_critical");
        assert_eq!(
            body["error"]["details"]["integrity_state"],
            EXECUTION_CONFIRMED_EVIDENCE_FAILED
        );
        assert_eq!(executor.observed_wal_events(), vec![2]);

        let events = read_events(&wal_log.path);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["event_type"], "request_received");
        assert_eq!(events[1]["event_type"], "decision_made");

        let health_response = health(State(state)).await.into_response();
        let health_body = json_from_response(health_response).await;
        assert_eq!(health_body["audit_integrity"]["health"], "critical");
        assert_eq!(
            health_body["audit_integrity"]["last_failure"]["reason_code"],
            RESULT_EVIDENCE_COMMIT_FAILED
        );
    }

    #[tokio::test]
    async fn approved_write_commits_wal_evidence_before_execution() {
        let wal_log = temp_audit_log();
        let approval_log = temp_audit_log();
        let audit_logger = Arc::new(AuditLogger::new(&wal_log.path).expect("audit logger"));
        let approval_store =
            Arc::new(ApprovalStore::new(&approval_log.path).expect("approval store"));
        let policy = Arc::new(test_policy());
        let executor = Arc::new(RecordingExecutor::new(wal_log.path.clone()));
        let context = write_context("UPDATE accounts SET name = 'alice' WHERE id = 1");
        let explain = approval_explain(&context, policy.version());
        let approval = approval_store
            .create(&context, &explain, ApprovalPolicy::default())
            .expect("create approval");
        approval_store
            .mark_sql_revealed(&approval.approval_id, "approver", "test-reveal-audit-event")
            .expect("record required reveal");
        let state = AppState {
            policy: Arc::new(RwLock::new(test_active_policy_arc(&policy))),
            policy_store: test_policy_store(&policy),
            policy_dir: PathBuf::from("policies"),
            policy_manifest_path: PathBuf::from("policies/policy_manifest.json"),
            enable_policy_reload: false,
            audit_logger,
            audit_log_path: wal_log.path.clone(),
            audit_index: Arc::new(AuditIndexManager::new(
                wal_log.path.with_extension("index.json"),
            )),
            runtime_logs: Arc::new(RuntimeLogStore::default()),
            approval_store,
            session_store: Arc::new(SessionStore::new()),
            db_executor: executor.clone(),
            operating_mode: OperatingMode::Enforce,
            pg_catalog: Some(crate::gate::test_catalog::resolver()),
            pg_test_session: Some((
                crate::gate::test_catalog::PARAMETER_STATUS,
                crate::gate::test_catalog::ROLE,
            )),
            default_db: "prod_main".to_string(),
            operator_token: Some(SecretString::new("unit-test-operator-token")),
            operator_identity_secret: Some(SecretString::new("unit-test-identity-secret")),
            evidence_signing: EvidenceSigningConfig::disabled(),
            started_at: Utc::now(),
            runtime_config: test_runtime_config(),
            auth_config: AuthConfig::disabled(),
            metrics: Arc::new(RuntimeMetrics::default()),
            rate_limiter: Arc::new(RateLimiter::default()),
            audit_cache: Arc::new(Mutex::new(AuditCache::default())),
        };

        let approval_id = approval.approval_id.clone();
        let response = resolve_approval(
            AxumPath(approval_id.clone()),
            State(state.clone()),
            operator_headers("unit-test-operator-token"),
            Json(ResolveApprovalRequest {
                actor: "approver".to_string(),
                decision: ApprovalDecision::Approve,
                comment: None,
            }),
        )
        .await;

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert!(executor.observed_wal_events().is_empty());

        let retry_response = query_app(state)
            .oneshot(query_request_with_approval(
                "UPDATE accounts SET name = 'alice' WHERE id = 1",
                &approval_id,
            ))
            .await
            .expect("retry response");
        assert_eq!(retry_response.status(), axum::http::StatusCode::OK);
        assert_eq!(executor.observed_wal_events(), vec![5]);

        let events = read_events(&wal_log.path);
        assert_eq!(events[0]["event_type"], "approval_resolved_approved");
        assert_eq!(events[4]["event_type"], "approval_execution_attempted");
        assert_eq!(events[5]["event_type"], "approval_execution_succeeded");
    }

    #[tokio::test]
    async fn approved_write_result_evidence_failure_is_explicit() {
        let wal_log = temp_audit_log();
        let approval_log = temp_audit_log();
        let audit_logger = Arc::new(AuditLogger::new(&wal_log.path).expect("audit logger"));
        audit_logger.set_fail_after_successful_commits(5);
        let approval_store =
            Arc::new(ApprovalStore::new(&approval_log.path).expect("approval store"));
        let policy = Arc::new(test_policy());
        let executor = Arc::new(RecordingExecutor::new(wal_log.path.clone()));
        let context = write_context("UPDATE accounts SET name = 'alice' WHERE id = 1");
        let explain = approval_explain(&context, policy.version());
        let approval = approval_store
            .create(&context, &explain, ApprovalPolicy::default())
            .expect("create approval");
        approval_store
            .mark_sql_revealed(&approval.approval_id, "approver", "test-reveal-audit-event")
            .expect("record required reveal");
        let state = AppState {
            policy: Arc::new(RwLock::new(test_active_policy_arc(&policy))),
            policy_store: test_policy_store(&policy),
            policy_dir: PathBuf::from("policies"),
            policy_manifest_path: PathBuf::from("policies/policy_manifest.json"),
            enable_policy_reload: false,
            audit_logger,
            audit_log_path: wal_log.path.clone(),
            audit_index: Arc::new(AuditIndexManager::new(
                wal_log.path.with_extension("index.json"),
            )),
            runtime_logs: Arc::new(RuntimeLogStore::default()),
            approval_store,
            session_store: Arc::new(SessionStore::new()),
            db_executor: executor.clone(),
            operating_mode: OperatingMode::Enforce,
            pg_catalog: Some(crate::gate::test_catalog::resolver()),
            pg_test_session: Some((
                crate::gate::test_catalog::PARAMETER_STATUS,
                crate::gate::test_catalog::ROLE,
            )),
            default_db: "prod_main".to_string(),
            operator_token: Some(SecretString::new("unit-test-operator-token")),
            operator_identity_secret: Some(SecretString::new("unit-test-identity-secret")),
            evidence_signing: EvidenceSigningConfig::disabled(),
            started_at: Utc::now(),
            runtime_config: test_runtime_config(),
            auth_config: AuthConfig::disabled(),
            metrics: Arc::new(RuntimeMetrics::default()),
            rate_limiter: Arc::new(RateLimiter::default()),
            audit_cache: Arc::new(Mutex::new(AuditCache::default())),
        };

        let approval_id = approval.approval_id.clone();
        let response = resolve_approval(
            AxumPath(approval_id.clone()),
            State(state.clone()),
            operator_headers("unit-test-operator-token"),
            Json(ResolveApprovalRequest {
                actor: "approver".to_string(),
                decision: ApprovalDecision::Approve,
                comment: None,
            }),
        )
        .await;

        assert_eq!(response.status(), axum::http::StatusCode::OK);

        let response = query_app(state)
            .oneshot(query_request_with_approval(
                "UPDATE accounts SET name = 'alice' WHERE id = 1",
                &approval_id,
            ))
            .await
            .expect("retry response");

        assert_eq!(
            response.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        let body = json_from_response(response).await;
        assert_eq!(body["reason_code"], RESULT_EVIDENCE_COMMIT_FAILED);
        assert_eq!(body["integrity_state"], EXECUTION_CONFIRMED_EVIDENCE_FAILED);
        assert_eq!(body["error"]["code"], "audit_commit_failed");
        assert_eq!(executor.observed_wal_events(), vec![5]);

        let events = read_events(&wal_log.path);
        assert_eq!(events.len(), 5);
        assert_eq!(events[0]["event_type"], "approval_resolved_approved");
        assert_eq!(events[4]["event_type"], "approval_execution_attempted");
    }

    #[tokio::test]
    async fn approval_reject_succeeds_without_reveal_and_audit_has_no_reveal_event() {
        let wal_log = temp_audit_log();
        let approval_log = temp_audit_log();
        let audit_logger = Arc::new(AuditLogger::new(&wal_log.path).expect("audit logger"));
        let approval_store =
            Arc::new(ApprovalStore::new(&approval_log.path).expect("approval store"));
        let policy = Arc::new(test_policy());
        let context = write_context("UPDATE accounts SET name = 'alice' WHERE id = 1");
        let explain = approval_explain(&context, policy.version());
        let approval = approval_store
            .create(&context, &explain, ApprovalPolicy::default())
            .expect("create approval");
        let state = AppState {
            policy: Arc::new(RwLock::new(test_active_policy_arc(&policy))),
            policy_store: test_policy_store(&policy),
            policy_dir: PathBuf::from("policies"),
            policy_manifest_path: PathBuf::from("policies/policy_manifest.json"),
            enable_policy_reload: false,
            audit_logger,
            audit_log_path: wal_log.path.clone(),
            audit_index: Arc::new(AuditIndexManager::new(
                wal_log.path.with_extension("index.json"),
            )),
            runtime_logs: Arc::new(RuntimeLogStore::default()),
            approval_store,
            session_store: Arc::new(SessionStore::new()),
            db_executor: Arc::new(RecordingExecutor::new(wal_log.path.clone())),
            operating_mode: OperatingMode::Enforce,
            pg_catalog: Some(crate::gate::test_catalog::resolver()),
            pg_test_session: Some((
                crate::gate::test_catalog::PARAMETER_STATUS,
                crate::gate::test_catalog::ROLE,
            )),
            default_db: "prod_main".to_string(),
            operator_token: Some(SecretString::new("unit-test-operator-token")),
            operator_identity_secret: Some(SecretString::new("unit-test-identity-secret")),
            evidence_signing: EvidenceSigningConfig::disabled(),
            started_at: Utc::now(),
            runtime_config: test_runtime_config(),
            auth_config: AuthConfig::disabled(),
            metrics: Arc::new(RuntimeMetrics::default()),
            rate_limiter: Arc::new(RateLimiter::default()),
            audit_cache: Arc::new(Mutex::new(AuditCache::default())),
        };

        let response = resolve_approval(
            AxumPath(approval.approval_id.clone()),
            State(state.clone()),
            operator_headers("unit-test-operator-token"),
            Json(ResolveApprovalRequest {
                actor: "approver".to_string(),
                decision: ApprovalDecision::Reject,
                comment: Some("unit test rejection".to_string()),
            }),
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);

        let response = query_app(state)
            .oneshot(query_request_with_approval(
                "UPDATE accounts SET name = 'alice' WHERE id = 1",
                &approval.approval_id,
            ))
            .await
            .expect("retry response");

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = json_from_response(response).await;
        assert_eq!(body["decision"], "BLOCK");
        assert_eq!(body["approval_id"], approval.approval_id);
        assert_eq!(body["error_code"], "approval_rejected");
        assert_eq!(body["error"]["code"], "approval_rejected");
        assert_eq!(body["error"]["category"], "approval");
        assert_eq!(body["error"]["details"]["approval_id"], body["approval_id"]);
        assert_eq!(body["error"]["details"]["reason"], "approval_rejected");
        let events = read_events(&wal_log.path);
        assert!(events
            .iter()
            .all(|event| event["event_type"] != "approval_sql_revealed"));
    }

    #[tokio::test]
    async fn audit_endpoint_returns_empty_array_when_log_is_missing() {
        let wal_log = temp_audit_log();
        let missing_audit_log = wal_log.path.with_file_name("missing-audit.log");
        let state = test_visibility_state(wal_log.path.clone(), missing_audit_log);

        let response = visibility_app(state)
            .oneshot(
                Request::builder()
                    .uri("/audit")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["count"], 0);
        assert_eq!(body["malformed_count"], 0);
        assert!(body["events"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn audit_endpoint_returns_parsed_events_and_malformed_count() {
        let wal_log = valid_audit_log(2);
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        let mut contents = std::fs::read_to_string(&wal_log.path).expect("read audit log");
        contents.push_str("{not json\n");
        std::fs::write(&wal_log.path, contents).expect("append malformed line");

        let response = visibility_app(state)
            .oneshot(
                Request::builder()
                    .uri("/audit?limit=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["count"], 1);
        assert_eq!(body["limit"], 1);
        assert_eq!(body["malformed_count"], 1);
        assert_eq!(body["events"][0]["actor"], "actor-1");
    }

    #[tokio::test]
    async fn audit_event_endpoint_returns_event_by_hash_and_404_when_missing() {
        let wal_log = valid_audit_log(2);
        let events = read_events(&wal_log.path);
        let event_hash = events[1]["event_hash"].as_str().unwrap();
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        let app = visibility_app(state);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/audit/{event_hash}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["event"]["event_hash"], event_hash);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/audit/not-present")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn audit_events_endpoint_returns_limited_filtered_events() {
        let audit_log = temp_audit_log();
        let logger = AuditLogger::new(&audit_log.path).expect("audit logger");
        let mut context = write_context("DELETE FROM accounts");
        context.actor = "actor-2".to_string();
        let explain = DecisionExplain::new(
            Decision::Block,
            "unit_blocked",
            "unit.blocked_delete",
            "test-policy-v1",
            RiskLevel::Critical,
            "Unit test delete is blocked.",
            context.classification_summary(),
        );
        logger
            .log(crate::audit::logger::query_blocked_event(
                &context,
                Decision::Block,
                Decision::Block,
                "unit_blocked",
                "test-policy-v1",
                &explain,
                403,
            ))
            .expect("write blocked event");
        drop(logger);
        let state = test_visibility_state(audit_log.path.clone(), audit_log.path.clone());

        let response = visibility_app(state)
            .oneshot(
                Request::builder()
                    .uri(
                        "/audit/events?limit=1&decision=BLOCK&risk=CRITICAL&env=prod&actor=actor-2",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["events"].as_array().unwrap().len(), 1);
        assert_eq!(body["events"][0]["actor"], "actor-2");
        assert_eq!(body["events"][0]["decision"], "BLOCK");
        assert_eq!(body["events"][0]["risk"], "CRITICAL");
        assert_eq!(body["pagination"]["limit"], 1);
        assert_eq!(body["index"]["status"], "ready");
        assert_eq!(body["index"]["version"], "1");
    }

    #[tokio::test]
    async fn audit_events_endpoint_rejects_malformed_query_params() {
        let wal_log = valid_audit_log(1);
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());

        let response = visibility_app(state)
            .oneshot(
                Request::builder()
                    .uri("/audit/events?limit=not-a-number")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "invalid_query_parameter");

        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        let response = visibility_app(state)
            .oneshot(
                Request::builder()
                    .uri("/audit/events?cursor=not-a-valid-cursor")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "invalid_pagination_cursor");
    }

    #[tokio::test]
    async fn audit_events_endpoint_rejects_malformed_audit_input() {
        let audit_log = valid_audit_log(1);
        let mut contents = std::fs::read_to_string(&audit_log.path).expect("read audit log");
        contents.push_str("{not json\n");
        std::fs::write(&audit_log.path, contents).expect("append malformed line");
        let wal_log = temp_audit_log();
        let state = test_visibility_state(wal_log.path.clone(), audit_log.path.clone());

        let response = visibility_app(state)
            .oneshot(
                Request::builder()
                    .uri("/audit/events")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "audit_wal_corrupt");
    }

    #[tokio::test]
    async fn audit_event_detail_endpoint_returns_event_by_id_and_404_when_missing() {
        let wal_log = valid_audit_log(2);
        let events = read_events(&wal_log.path);
        let event_id = events[1]["event_id"].as_str().unwrap();
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        let app = visibility_app(state);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/audit/events/{event_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["event"]["event_id"], event_id);
        assert!(body["event"]["policy"].is_object());

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/audit/events/not-present")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "audit_event_not_found");
    }

    #[tokio::test]
    async fn audit_trace_endpoint_returns_event_hash_and_request_id_traces() {
        let audit_log = temp_audit_log();
        let logger = AuditLogger::new(&audit_log.path).expect("audit logger");
        let context = write_context("DELETE FROM accounts");
        let mut explain = DecisionExplain::new(
            Decision::Block,
            "policy_default_deny",
            "default.fail_closed",
            "test-policy-v1",
            RiskLevel::Critical,
            "Unit test block.",
            context.classification_summary(),
        );
        explain.policy_id = Some("test-policy".to_string());
        explain.policy_sha256 = Some("test-sha256".to_string());
        logger
            .log(crate::audit::logger::query_blocked_event(
                &context,
                Decision::Block,
                Decision::Block,
                "policy_default_deny",
                "test-policy-v1",
                &explain,
                403,
            ))
            .expect("blocked event");
        logger
            .log(crate::audit::logger::response_sent_event(
                &context,
                Decision::Block,
                Decision::Block,
                "policy_default_deny",
                "test-policy-v1",
                &explain,
                403,
                None,
            ))
            .expect("response event");
        drop(logger);
        let events = read_events(&audit_log.path);
        let event_hash = events[0]["event_hash"].as_str().unwrap();
        let request_id = context.request_id.to_string();
        let app = visibility_app(test_visibility_state(
            audit_log.path.clone(),
            audit_log.path.clone(),
        ));

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/audit/trace?event_hash={event_hash}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["trace"]["source"]["lookup_type"], "event_hash");
        assert_eq!(body["trace"]["decision"]["final_decision"], "BLOCK");
        assert_eq!(body["trace"]["policy"]["policy_sha256"], "test-sha256");
        assert_eq!(body["trace"]["evidence"]["verification_status"], "verified");
        let serialized = serde_json::to_string(&body).expect("serialize trace body");
        assert!(!serialized.contains("DELETE FROM accounts"));
        assert!(!serialized.contains("\"params\""));
        assert!(!serialized.contains("\"raw\""));

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/audit/trace?request_id={request_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["trace"]["source"]["request_id"], request_id);
        assert!(body["trace"]["related_events"].as_array().unwrap().len() >= 2);
    }

    #[tokio::test]
    async fn audit_trace_endpoint_returns_approval_trace() {
        let audit_log = temp_audit_log();
        let logger = AuditLogger::new(&audit_log.path).expect("audit logger");
        let context = write_context("UPDATE accounts SET name = 'alice'");
        let evaluation = approval_evaluation_for_context(&context);
        let original = evaluation.explain();
        let resolution = original.with_decision_reason(
            Decision::Block,
            "approval_rejected",
            "approval.resolution",
            RiskLevel::High,
            "Approval was rejected.",
        );
        logger
            .log(crate::audit::logger::approval_requested_event(
                &context,
                "apr-trace-unit",
                &evaluation,
            ))
            .expect("approval requested");
        logger
            .log(crate::audit::logger::approval_resolved_event(
                &context,
                "apr-trace-unit",
                false,
                "operator",
                &resolution,
                &original,
            ))
            .expect("approval resolved");
        drop(logger);
        let app = visibility_app(test_visibility_state(
            audit_log.path.clone(),
            audit_log.path.clone(),
        ));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/audit/trace?approval_id=apr-trace-unit")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["trace"]["approval"]["approval_id"], "apr-trace-unit");
        assert_eq!(body["trace"]["approval"]["state"], "rejected");
        assert_eq!(body["trace"]["approval"]["decision"], "reject");
        assert_eq!(body["trace"]["decision"]["final_decision"], "REJECTED");
    }

    #[tokio::test]
    async fn audit_trace_endpoint_rejects_bad_lookup_parameters() {
        let wal_log = valid_audit_log(1);
        let app = visibility_app(test_visibility_state(
            wal_log.path.clone(),
            wal_log.path.clone(),
        ));

        for uri in [
            "/audit/trace",
            "/audit/trace?event_hash=abc",
            "/audit/trace?request_id=req-1&event_id=evt-1",
            "/audit/trace?request_id=req-1&limit=0",
            "/audit/trace?request_id=req-1&limit=101",
        ] {
            let response = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            let body = json_from_response(response).await;
            assert_eq!(body["error"]["code"], "invalid_query_parameter");
        }
    }

    #[tokio::test]
    async fn audit_trace_endpoint_returns_structured_not_found_errors() {
        let wal_log = valid_audit_log(1);
        let app = visibility_app(test_visibility_state(
            wal_log.path.clone(),
            wal_log.path.clone(),
        ));

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/audit/trace?event_hash={}", "0".repeat(64)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "audit_event_not_found");

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/audit/trace?approval_id=missing-approval")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "approval_not_found");
    }

    #[tokio::test]
    async fn audit_trace_endpoint_reports_wal_integrity_errors() {
        let wal_log = valid_audit_log(2);
        let events = read_events(&wal_log.path);
        let event_hash = events[0]["event_hash"].as_str().unwrap().to_string();
        std::fs::write(&wal_log.path, "{not-json\n").expect("corrupt WAL parse");
        let state_wal = temp_audit_log();
        let app = visibility_app(test_visibility_state(
            state_wal.path.clone(),
            wal_log.path.clone(),
        ));

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/audit/trace?event_hash={event_hash}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "audit_wal_corrupt");

        let wal_log = valid_audit_log(2);
        let mut events = read_events(&wal_log.path);
        let event_hash = events[0]["event_hash"].as_str().unwrap().to_string();
        events[1]["previous_hash"] = serde_json::Value::String("0".repeat(64));
        write_events(&wal_log.path, &events);
        let state_wal = temp_audit_log();
        let app = visibility_app(test_visibility_state(
            state_wal.path.clone(),
            wal_log.path.clone(),
        ));
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/audit/trace?event_hash={event_hash}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "audit_verify_failed");
    }

    #[tokio::test]
    async fn audit_trace_endpoint_is_read_only() {
        let audit_log = temp_audit_log();
        let logger = AuditLogger::new(&audit_log.path).expect("audit logger");
        let context = write_context("DELETE FROM accounts");
        let explain = DecisionExplain::new(
            Decision::Block,
            "policy_default_deny",
            "default.fail_closed",
            "test-policy-v1",
            RiskLevel::Critical,
            "Unit test block.",
            context.classification_summary(),
        );
        logger
            .log(crate::audit::logger::query_blocked_event(
                &context,
                Decision::Block,
                Decision::Block,
                "policy_default_deny",
                "test-policy-v1",
                &explain,
                403,
            ))
            .expect("blocked event");
        drop(logger);
        let events = read_events(&audit_log.path);
        let event_hash = events[0]["event_hash"].as_str().unwrap();
        let before_wal_events = wal_event_count(&audit_log.path);
        let mut state = test_visibility_state(audit_log.path.clone(), audit_log.path.clone());
        let executor = Arc::new(RecordingExecutor::new(audit_log.path.clone()));
        state.db_executor = executor.clone();
        let approval_store = state.approval_store.clone();
        let before_approvals = approval_store.list().len();

        let response = visibility_app(state)
            .oneshot(
                Request::builder()
                    .uri(format!("/audit/trace?event_hash={event_hash}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert!(executor.observed_wal_events().is_empty());
        assert_eq!(approval_store.list().len(), before_approvals);
        assert_eq!(wal_event_count(&audit_log.path), before_wal_events);
    }

    #[tokio::test]
    async fn audit_verify_endpoint_returns_verified_tampered_and_unverifiable() {
        let wal_log = valid_audit_log(3);
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());

        let response = visibility_app(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/audit/verify")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["status"], "verified");
        assert_eq!(
            body["verification_scope"],
            "chain_continuity_and_event_hash"
        );
        assert_eq!(body["events_checked"], 3);

        let mut events = read_events(&wal_log.path);
        let broken_event_id = events[2]["event_id"].as_str().unwrap().to_string();
        events[2]["previous_hash"] = serde_json::Value::String("0".repeat(64));
        write_events(&wal_log.path, &events);

        let response = visibility_app(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/audit/verify")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["status"], "tampered");
        assert_eq!(body["events_checked"], 2);
        assert_eq!(body["broken_at"], json!(broken_event_id));
        assert_eq!(body["reason"], "previous_hash_mismatch");

        std::fs::write(&wal_log.path, "{not json\n").expect("write malformed audit log");
        let response = visibility_app(state)
            .oneshot(
                Request::builder()
                    .uri("/audit/verify")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["status"], "unverifiable");
        assert_eq!(body["reason"], "audit_parse_failed");
    }

    #[tokio::test]
    async fn audit_verify_full_reports_corrupt_signature_sequence() {
        let wal_log = valid_audit_log(3);
        let mut events = read_events(&wal_log.path);
        events[1]["signature"] = json!(general_purpose::STANDARD.encode([0u8; 64]));
        write_events(&wal_log.path, &events);
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        let app = visibility_app(state);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/audit/verify?depth=full")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        println!("NEGATIVE_SIGNATURE_HTTP_RESPONSE={body}");
        assert_eq!(body["chain_verified"], true);
        assert_eq!(body["signature_verification_performed"], true);
        assert_eq!(body["signature_verified"], false);
        assert_eq!(body["signatures_checked"], 2);
        assert_eq!(body["first_invalid_signature_sequence_number"], 1);
        assert_eq!(
            body["signature_error_code"],
            "signature_verification_failed"
        );

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/evidence/verify?depth=full")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        println!("NEGATIVE_EVIDENCE_SIGNATURE_HTTP_RESPONSE={body}");
        assert_eq!(body["chain_verified"], true);
        assert_eq!(body["signature_verification_performed"], true);
        assert_eq!(body["signature_verified"], false);
        assert_eq!(body["signatures_checked"], 2);
        assert_eq!(body["first_invalid_signature_sequence_number"], 1);
        assert_eq!(
            body["signature_error_code"],
            "signature_verification_failed"
        );
    }

    #[tokio::test]
    async fn audit_export_endpoint_returns_evidence_bundle() {
        let wal_log = valid_audit_log(2);
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.operator_token = Some(SecretString::new("operator-token-that-must-not-leak"));

        let response = visibility_app(state)
            .oneshot(
                Request::builder()
                    .uri("/audit/export?actor=actor-1&format=json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["bundle_type"], "axis.evidence_bundle.v1");
        assert_eq!(body["schema"]["name"], "axis.evidence_bundle");
        assert_eq!(body["schema"]["version"], "1.0");
        assert!(body["bundle"]["bundle_id"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
        assert!(body["bundle"]["generated_at"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
        assert_eq!(body["bundle"]["filters"]["actor"], "actor-1");
        assert_eq!(body["bundle"]["summary"]["event_count"], 1);
        assert_eq!(body["verification"]["status"], "verified");
        assert!(body["policy"].is_object());
        assert_eq!(body["policy"]["manifest_loaded"], true);
        assert_eq!(body["policy"]["integrity"], "valid");
        assert_eq!(
            body["integrity"]["canonicalization"],
            "axis.canonical_json.v1"
        );
        assert!(body["integrity"]["payload_sha256"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
        assert!(body["integrity"]["event_hashes_sha256"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
        assert_eq!(body["integrity"]["signature_algorithm"], "none");
        assert_eq!(body["integrity"]["signature_status"], "disabled");
        assert_eq!(body["integrity"]["kid"], serde_json::Value::Null);
        assert_eq!(
            body["integrity"]["signature_key_id"],
            serde_json::Value::Null
        );
        assert_eq!(body["integrity"]["signature"], serde_json::Value::Null);
        assert_eq!(body["redaction"]["secrets_redacted"], true);
        assert_eq!(body["redaction"]["filesystem_paths_redacted"], true);
        assert_eq!(body["redaction"]["raw_fields_included"], false);
        assert_eq!(body["events"].as_array().unwrap().len(), 1);
        assert_eq!(body["events"][0]["actor"], "actor-1");
        assert!(body["events"][0].get("raw").is_none());
        assert!(body["events"][0].get("sql").is_none());

        let serialized = serde_json::to_string(&body).expect("serialize bundle");
        assert!(!serialized.contains("operator-token-that-must-not-leak"));
        assert!(!serialized.contains("AXIS_OPERATOR_TOKEN"));
        assert!(!serialized.contains("C:\\"));
        assert!(!serialized.contains("/tmp/"));
        assert_eq!(
            body["integrity"]["payload_sha256"],
            json!(payload_sha256_for_bundle_value(&body).expect("payload hash"))
        );
    }

    #[tokio::test]
    async fn audit_export_endpoint_signs_when_configured() {
        let wal_log = valid_audit_log(2);
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        let signing = test_evidence_signing_config();
        let public_key_b64 = signing.public_key_b64.clone().expect("public key");
        state.evidence_signing = signing;

        let response = visibility_app(state)
            .oneshot(
                Request::builder()
                    .uri("/audit/export?limit=2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["bundle_type"], "axis.evidence_bundle.v1");
        assert_eq!(body["integrity"]["signature_algorithm"], "ed25519");
        assert_eq!(body["integrity"]["signature_status"], "signed");
        assert_eq!(body["integrity"]["kid"], "unit-test-key");
        assert_eq!(body["integrity"]["signature_key_id"], "unit-test-key");
        assert!(body["integrity"]["signature"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
        assert!(body["integrity"]["signed_at"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
        verify_signature_for_bundle_value(&body, &public_key_b64).expect("signature verifies");

        let mut tampered = body.clone();
        tampered["events"][0]["decision"] = json!("BLOCK");
        assert!(verify_signature_for_bundle_value(&tampered, &public_key_b64).is_err());
    }

    #[tokio::test]
    async fn audit_export_endpoint_fails_safely_for_invalid_signing_config() {
        let wal_log = valid_audit_log(1);
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.evidence_signing = EvidenceSigningConfig {
            enabled: true,
            key_id: Some("bad-key".to_string()),
            private_key_b64: Some(SecretString::new("private-key-material-that-must-not-leak")),
            public_key_b64: Some("public-key-material-that-must-not-leak".to_string()),
        };

        let response = visibility_app(state)
            .oneshot(
                Request::builder()
                    .uri("/audit/export?limit=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "evidence_signature_invalid");
        let serialized = serde_json::to_string(&body).expect("serialize error");
        assert!(!serialized.contains("private-key-material-that-must-not-leak"));
        assert!(!serialized.contains("public-key-material-that-must-not-leak"));
    }

    #[tokio::test]
    async fn audit_export_can_require_operator_auth_when_configured() {
        let wal_log = valid_audit_log(1);
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.operator_token = Some(SecretString::new("audit-export-token"));
        state.runtime_config.audit_export_requires_operator = true;
        let app = visibility_app(state);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/audit/export?limit=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "operator_auth_required");

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/audit/export?limit=1")
                    .header("x-axis-operator-token", "audit-export-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["bundle_type"], "axis.evidence_bundle.v1");
    }

    #[tokio::test]
    async fn runtime_stats_endpoint_returns_stable_json() {
        let wal_log = valid_audit_log(2);
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());

        let response = visibility_app(state)
            .oneshot(
                Request::builder()
                    .uri("/runtime/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["service"], "axis");
        assert_eq!(body["audit"]["event_count"], 2);
        assert_eq!(body["policy"]["loaded"], true);
        assert!(body["uptime_seconds"].as_i64().unwrap() >= 0);
    }

    #[tokio::test]
    async fn runtime_logs_endpoint_returns_empty_array_and_honors_limit() {
        let wal_log = temp_audit_log();
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());

        let response = visibility_app(state)
            .oneshot(
                Request::builder()
                    .uri("/logs?limit=10")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["source"], "runtime");
        assert!(body["logs"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn prepared_execute_catalog_proof_http() {
        let wal = temp_audit_log();
        let mut state = test_visibility_state(wal.path.clone(), wal.path.clone());
        let policy = Arc::new(crate::gate::test_catalog::cascade_policy());
        state.policy = Arc::new(RwLock::new(test_active_policy_arc(&policy)));
        state.pg_catalog = Some(crate::gate::test_catalog::cascade_resolver());
        let legacy = axis_policy::evaluator::PolicyEvaluator::new(&policy).evaluate(
            &crate::gate::test_catalog::proof_context("DELETE FROM orders WHERE id=1"),
            OperatingMode::Enforce,
        );
        assert_eq!(legacy.decision, Decision::Allow);
        let app = query_app(state);
        let prepared = json_from_response(
            app.clone()
                .oneshot(query_request_with_session(
                    "PREPARE risky_delete AS DELETE FROM orders WHERE id=1",
                    Some("catalog-proof"),
                ))
                .await
                .unwrap(),
        )
        .await;
        println!("PREPARED_HTTP_REGISTRATION {prepared}");
        assert_eq!(prepared["decision"], "ALLOW");
        let response = app
            .oneshot(query_request_with_session(
                "EXECUTE risky_delete",
                Some("catalog-proof"),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = json_from_response(response).await;
        println!(
            "PREPARED_EXECUTE_CATALOG_HTTP legacy={:?} response={body}",
            legacy.decision
        );
        assert_eq!(body["decision"], "BLOCK");
        assert_eq!(body["reason_code"], "cascade_child_blocked");
        assert!(!read_events(&wal.path)
            .iter()
            .any(|e| e["event_type"] == "AXIS_BACKEND_DISPATCHED"));
    }

    #[tokio::test]
    async fn preview_matches_http_final_with_identical_catalog_and_session() {
        let wal = temp_audit_log();
        let mut state = test_visibility_state(wal.path.clone(), wal.path.clone());
        let policy = Arc::new(crate::gate::test_catalog::cascade_policy());
        state.policy = Arc::new(RwLock::new(test_active_policy_arc(&policy)));
        state.pg_catalog = Some(crate::gate::test_catalog::cascade_resolver());
        let app = Router::new()
            .route("/query", post(handle_query))
            .route("/policy/dry-run", post(super::dry_run_policy))
            .with_state(state);
        for (i, (sql, expected)) in [
            ("DELETE FROM orders WHERE id=1", "BLOCK"),
            ("SELECT * FROM orders LIMIT 1", "ALLOW"),
            (
                "PREPARE preview_delete AS DELETE FROM orders WHERE id=1",
                "ALLOW",
            ),
        ]
        .iter()
        .enumerate()
        {
            for mode in ["current", "candidate"] {
                let request = json!({"actor":"alice","actor_type":"human","app":"unit-test",
                    "tenant":"tenant-a","role":"dba","host":"localhost","env":"prod",
                    "session_id":format!("preview-{i}-{mode}"),"sql":sql});
                let preview = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/policy/dry-run")
                            .header("content-type", "application/json")
                            .body(Body::from(
                                json!({"mode":mode,"policy": &*policy,"request":request})
                                    .to_string(),
                            ))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(preview.status(), StatusCode::OK);
                let preview = json_from_response(preview).await;
                let actual = json_from_response(
                    app.clone()
                        .oneshot(raw_query_request(request, None))
                        .await
                        .unwrap(),
                )
                .await;
                println!(
                    "PREVIEW_HTTP_EQUALITY mode={mode} sql={sql} preview={preview} actual={actual}"
                );
                assert_eq!(preview["decision"], *expected);
                assert_eq!(preview["decision"], actual["decision"]);
                assert_eq!(preview["reason_code"], actual["reason_code"]);
                assert_eq!(preview["matched_rule"], actual["matched_rule"]);
                assert_eq!(preview["would_execute"], false);
                assert_eq!(preview["audit_written"], false);
            }
        }
    }

    #[tokio::test]
    async fn query_missing_catalog_or_session_path_requires_approval() {
        for missing_catalog in [true, false] {
            let wal = temp_audit_log();
            let mut state = test_visibility_state(wal.path.clone(), wal.path.clone());
            // Keep this approval database's temporary directory alive through
            // the request; the visibility-only helper drops its local guard.
            let approvals = temp_audit_log();
            state.approval_store =
                Arc::new(ApprovalStore::new(&approvals.path).expect("approval store"));
            if missing_catalog {
                state.pg_catalog = None;
            } else {
                state.pg_test_session = None;
            }
            let response = handle_query(
                State(state.clone()),
                HeaderMap::new(),
                Ok(Json(QueryRequest {
                    actor: "alice".into(),
                    actor_type: Some(crate::gate::types::ActorType::Human),
                    app: "unit-test".into(),
                    tenant: "tenant-a".into(),
                    role: "dba".into(),
                    host: "localhost".into(),
                    env: Some("prod".into()),
                    session_id: None,
                    approval_id: None,
                    sql: "SELECT * FROM orders LIMIT 5".into(),
                    params: None,
                    trusted_context: None,
                    identity_conflicts: Vec::new(),
                })),
            )
            .await
            .into_response();
            let body = json_from_response(response).await;
            println!("HTTP_MISSING_PROOF missing_catalog={missing_catalog} response={body}");
            assert_eq!(body["decision"], "REQUIRE_APPROVAL");
            assert_eq!(body["reason_code"], "pg_effects_unknown");
            assert!(!read_events(&wal.path)
                .iter()
                .any(|e| e["event_type"] == "AXIS_BACKEND_DISPATCHED"));
        }
    }

    #[tokio::test]
    async fn query_decision_appends_safe_runtime_log() {
        let wal_log = temp_audit_log();
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());

        let response = handle_query(
            State(state.clone()),
            HeaderMap::new(),
            Ok(Json(QueryRequest {
                actor: "alice".to_string(),
                actor_type: Some(crate::gate::types::ActorType::Human),
                app: "unit-test".to_string(),
                tenant: "tenant-a".to_string(),
                role: "dba".to_string(),
                host: "localhost".to_string(),
                env: Some("prod".to_string()),
                session_id: None,
                approval_id: None,
                sql: "SELECT * FROM orders LIMIT 5".to_string(),
                params: None,
                trusted_context: None,
                identity_conflicts: Vec::new(),
            })),
        )
        .await
        .into_response();

        assert_eq!(response.status(), StatusCode::OK);

        let response = visibility_app(state)
            .oneshot(
                Request::builder()
                    .uri("/logs?limit=10")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        let logs = body["logs"].as_array().unwrap();
        let log = logs
            .iter()
            .find(|entry| entry["message"] == "Query decision emitted")
            .expect("query decision runtime log");
        assert_eq!(log["category"], "query");
        assert_eq!(log["decision"], "ALLOW");
        assert!(log["sql_fingerprint"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
        let serialized = serde_json::to_string(log).expect("serialize log");
        assert!(!serialized.contains("SELECT * FROM orders"));
        assert!(!serialized.contains("AXIS_OPERATOR_TOKEN"));
        assert!(!serialized.contains("Bearer "));
    }

    #[tokio::test]
    async fn query_endpoint_rejects_oversized_body_with_structured_error() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.runtime_config.max_body_bytes = 128;
        state.runtime_config.max_sql_bytes = 64;
        let app = query_app(state);
        let body = json!({
            "actor": "alice",
            "actor_type": "human",
            "app": "unit-test",
            "tenant": "tenant-a",
            "role": "dba",
            "host": "localhost",
            "env": "prod",
            "sql": "SELECT 1",
            "padding": "x".repeat(256)
        })
        .to_string();

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/query")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "request_body_too_large");
        assert_eq!(body["error"]["details"]["limit_bytes"], 128);
    }

    #[tokio::test]
    async fn query_endpoint_rejects_invalid_json_with_structured_error() {
        let wal_log = temp_audit_log();
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        let app = query_app(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/query")
                    .header("content-type", "application/json")
                    .body(Body::from("{not-json"))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "invalid_json");
        assert_eq!(body["error"]["category"], "request");
        assert_eq!(body["error"]["safe_to_retry"], true);
        assert!(body["error"]["operator_action"].as_str().is_some());
    }

    #[tokio::test]
    async fn query_endpoint_rejects_invalid_schema_with_structured_error() {
        let wal_log = temp_audit_log();
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        let app = query_app(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/query")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "actor": "alice",
                            "app": "unit-test",
                            "tenant": "tenant-a",
                            "role": "dba",
                            "host": "localhost",
                            "sql": "SELECT 1",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "missing_env");
        assert!(body["error"]["request_id"].as_str().is_some());
    }

    #[tokio::test]
    async fn query_auth_mode_rejects_missing_invalid_and_expired_tokens() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.auth_config = jwt_auth_config("unit-test-jwt-secret");
        let app = query_app(state);

        let missing = app
            .clone()
            .oneshot(raw_query_request(json!({ "sql": "SELECT 1" }), None))
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        let body = json_from_response(missing).await;
        assert_eq!(body["error"]["code"], "request_auth_required");

        let invalid = app
            .clone()
            .oneshot(raw_query_request(
                json!({ "sql": "SELECT 1" }),
                Some("not-a-valid-jwt"),
            ))
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);
        let body = json_from_response(invalid).await;
        assert_eq!(body["error"]["code"], "request_auth_invalid");
        let serialized = serde_json::to_string(&body).expect("serialize invalid auth");
        assert!(!serialized.contains("not-a-valid-jwt"));
        assert!(!serialized.contains("unit-test-jwt-secret"));

        let expired = app
            .oneshot(raw_query_request(
                json!({ "sql": "SELECT 1" }),
                Some(&test_jwt(
                    "unit-test-jwt-secret",
                    "readonly_app",
                    "reader",
                    -3_600,
                )),
            ))
            .await
            .unwrap();
        assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);
        let body = json_from_response(expired).await;
        assert_eq!(body["error"]["code"], "request_auth_invalid");
    }

    #[tokio::test]
    async fn query_auth_mode_accepts_valid_token_without_body_identity() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.auth_config = jwt_auth_config("unit-test-jwt-secret");
        let app = query_app(state);
        let token = test_jwt("unit-test-jwt-secret", "readonly_app", "reader", 60);

        let response = app
            .oneshot(raw_query_request(
                json!({ "sql": "SELECT 1" }),
                Some(&token),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["decision"], "ALLOW");
        assert_eq!(body["reason_code"], "read_allowed");
    }

    #[tokio::test]
    async fn query_auth_mode_uses_verified_actor_when_body_spoofs_context() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.auth_config = jwt_auth_config("unit-test-jwt-secret");
        let app = query_app(state);
        let token = test_jwt("unit-test-jwt-secret", "readonly_app", "reader", 60);

        let response = app
            .oneshot(raw_query_request(
                json!({
                    "actor": "senior_admin",
                    "actor_type": "human",
                    "app": "webapp",
                    "tenant": "other-tenant",
                    "role": "admin",
                    "host": "body-host",
                    "env": "dev",
                    "sql": "SELECT 1"
                }),
                Some(&token),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        let request_id = body["request_id"].as_str().expect("request id");
        let events = read_events(&wal_log.path);
        let request_events: Vec<_> = events
            .iter()
            .filter(|event| event["request_id"] == request_id)
            .collect();
        assert!(!request_events.is_empty());
        assert!(request_events
            .iter()
            .all(|event| event["actor"] == "readonly_app"));
        assert!(request_events.iter().all(|event| event["tenant"] == "acme"));
        assert!(request_events.iter().all(|event| event["role"] == "reader"));
        assert!(request_events.iter().all(|event| event["env"] == "prod"));

        let received = request_events
            .iter()
            .find(|event| event["event_type"] == "request_received")
            .expect("request_received event");
        assert_eq!(received["payload"]["context_source"], "authenticated");
        assert_eq!(
            received["payload"]["authenticated_context"]["actor"],
            "readonly_app"
        );
        assert!(received["payload"]["identity_conflicts"]
            .as_array()
            .is_some_and(|conflicts| conflicts
                .iter()
                .any(|conflict| conflict["field"] == "actor")));
    }

    #[tokio::test]
    async fn query_auth_mode_valid_token_risky_write_still_follows_policy() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        let policy = Arc::new(test_policy_block_writes());
        state.policy = Arc::new(RwLock::new(test_active_policy_arc(&policy)));
        state.policy_store = test_policy_store(&policy);
        state.auth_config = jwt_auth_config("unit-test-jwt-secret");
        let app = query_app(state);
        let token = test_jwt("unit-test-jwt-secret", "service_admin", "admin", 60);

        let response = app
            .oneshot(raw_query_request(
                json!({ "sql": "DELETE FROM users WHERE id = 1 AND tenant_id = 'acme'" }),
                Some(&token),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = json_from_response(response).await;
        assert_eq!(body["decision"], "BLOCK");
        assert_eq!(body["reason_code"], "policy_default_deny");
        assert_eq!(body["error"]["code"], "policy_block");
    }

    #[tokio::test]
    async fn query_endpoint_rejects_empty_and_multi_statement_sql_structurally() {
        let wal_log = temp_audit_log();
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        let app = query_app(state);

        let empty = app
            .clone()
            .oneshot(query_request(""))
            .await
            .expect("empty query");
        assert_eq!(empty.status(), StatusCode::BAD_REQUEST);
        let body = json_from_response(empty).await;
        assert_eq!(body["error"]["code"], "empty_sql");
        assert_eq!(body["error"]["category"], "sql");
        assert_eq!(body["error"]["safe_to_retry"], true);

        let multi = app
            .clone()
            .oneshot(query_request("SELECT 1; SELECT 2"))
            .await
            .expect("multi query");
        assert_eq!(multi.status(), StatusCode::BAD_REQUEST);
        let body = json_from_response(multi).await;
        assert_eq!(body["error"]["code"], "multi_statement_rejected");
        assert_eq!(body["error"]["category"], "sql");
        assert_eq!(body["error"]["severity"], "warning");

        let unsupported = app
            .oneshot(query_request("CALL dangerous_cleanup()"))
            .await
            .expect("unsupported query");
        assert_eq!(unsupported.status(), StatusCode::BAD_REQUEST);
        let body = json_from_response(unsupported).await;
        assert_eq!(body["error"]["code"], "unsupported_sql_shape");
        assert_eq!(body["error"]["category"], "sql");
    }

    #[tokio::test]
    async fn prepared_statement_without_session_returns_stable_code() {
        let wal_log = temp_audit_log();
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        let app = query_app(state);

        let response = app
            .oneshot(query_request("PREPARE read_user AS SELECT 1"))
            .await
            .expect("prepare response");

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = json_from_response(response).await;
        assert_eq!(body["reason_code"], "prepared_statement_requires_session");
        assert_eq!(body["error_code"], "prepared_statement_requires_session");
        assert_eq!(body["error"]["code"], "prepared_statement_requires_session");
        assert_eq!(body["error"]["category"], "sql");
        assert_eq!(
            body["error"]["details"]["prepared_statement_command"],
            "PREPARE"
        );
        assert_eq!(
            body["error"]["details"]["prepared_statement_name"],
            "read_user"
        );
    }

    #[tokio::test]
    async fn prepared_statement_blocks_embed_structured_error_metadata() {
        let wal_log = temp_audit_log();
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        let app = query_app(state);

        let unresolved = app
            .clone()
            .oneshot(query_request_with_session(
                "EXECUTE missing_statement",
                Some("structured-session"),
            ))
            .await
            .expect("unresolved execute");
        assert_eq!(unresolved.status(), StatusCode::BAD_REQUEST);
        let body = json_from_response(unresolved).await;
        assert_eq!(body["error_code"], "unknown_prepared_execute_target");
        assert_eq!(body["error"]["code"], "unresolved_prepared_statement");
        assert_eq!(body["error"]["details"]["session_id"], "structured-session");
        assert_eq!(
            body["error"]["details"]["prepared_statement_name"],
            "missing_statement"
        );

        let prepare = app
            .clone()
            .oneshot(query_request_with_session(
                "PREPARE dup_name AS SELECT 1",
                Some("structured-dup"),
            ))
            .await
            .expect("prepare");
        assert_eq!(prepare.status(), StatusCode::OK);

        let duplicate = app
            .oneshot(query_request_with_session(
                "PREPARE dup_name AS SELECT 2",
                Some("structured-dup"),
            ))
            .await
            .expect("duplicate prepare");
        assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);
        let body = json_from_response(duplicate).await;
        assert_eq!(body["reason_code"], "duplicate_prepared_statement");
        assert_eq!(body["error_code"], "duplicate_prepared_statement");
        assert_eq!(body["error"]["code"], "duplicate_prepared_statement");
        assert_eq!(
            body["error"]["details"]["prepared_statement_name"],
            "dup_name"
        );

        let serialized = serde_json::to_string(&body["error"]["details"])
            .expect("serialize prepared error details");
        assert!(!serialized.contains("SELECT 2"));
    }

    #[tokio::test]
    async fn query_endpoint_rejects_oversized_sql_without_raw_sql_leak() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.runtime_config.max_sql_bytes = 16;
        let raw_sql = format!("SELECT '{}'", "sensitive-fragment".repeat(8));
        let app = query_app(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/query")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "actor": "alice",
                            "app": "unit-test",
                            "tenant": "tenant-a",
                            "role": "dba",
                            "host": "localhost",
                            "env": "prod",
                            "sql": raw_sql,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "sql_too_large");
        assert_eq!(body["error"]["details"]["limit_bytes"], 16);
        let serialized = serde_json::to_string(&body).expect("serialize body");
        assert!(!serialized.contains("sensitive-fragment"));
    }

    #[tokio::test]
    async fn query_endpoint_returns_structured_pool_exhausted_error() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.db_executor = Arc::new(RecordingExecutor::with_result(
            wal_log.path.clone(),
            RecordingResult::PoolExhausted,
        ));
        let app = query_app(state);

        let response = app
            .oneshot(query_request("SELECT 1"))
            .await
            .expect("query response");

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "db_pool_exhausted");
        assert_eq!(body["error"]["details"]["acquire_timeout_ms"], 3000);
    }

    #[tokio::test]
    async fn query_endpoint_returns_structured_db_timeout_error() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.db_executor = Arc::new(RecordingExecutor::with_result(
            wal_log.path.clone(),
            RecordingResult::Timeout,
        ));
        let app = query_app(state);

        let response = app
            .oneshot(query_request("SELECT 1"))
            .await
            .expect("query response");

        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "db_timeout");
        assert_eq!(body["error"]["severity"], "security_critical");
        assert_eq!(body["error"]["details"]["timeout_ms"], 8000);
        assert_eq!(body["error"]["details"]["execution_state"], "unknown");
    }

    #[tokio::test]
    async fn rate_limit_allows_normal_query_and_blocks_abuse() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.runtime_config.rate_limit_enabled = true;
        state.runtime_config.rate_limit_requests_per_minute = 1;
        state.runtime_config.rate_limit_burst = 1;
        let app = query_app(state);

        let first = app
            .clone()
            .oneshot(query_request("SELECT 1"))
            .await
            .expect("first query");
        assert_eq!(first.status(), StatusCode::OK);

        let second = app
            .clone()
            .oneshot(query_request("SELECT 1"))
            .await
            .expect("second query");
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        let body = json_from_response(second).await;
        assert_eq!(body["error"]["code"], "rate_limited");
        assert!(body["error"]["details"]["retry_after_seconds"]
            .as_u64()
            .is_some_and(|value| value > 0));

        let health_response = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("health");
        assert_eq!(health_response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn runtime_metrics_endpoint_returns_safe_stable_shape() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.operator_token = Some(SecretString::new("operator-token-that-must-not-leak"));
        let app = query_app(state);

        let query_response = app
            .clone()
            .oneshot(query_request("SELECT 1"))
            .await
            .expect("query");
        assert_eq!(query_response.status(), StatusCode::OK);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/runtime/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("metrics");
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["status"], "ok");
        assert_eq!(body["requests"]["query"], 1);
        assert_eq!(body["decisions"]["allow"], 1);
        assert_eq!(body["limits"]["request_timeout_ms"], 10000);
        assert_eq!(body["limits"]["db_query_timeout_ms"], 8000);
        assert_eq!(body["limits"]["db_pool_max_connections"], 10);
        assert_eq!(body["limits"]["max_body_bytes"], 1048576);
        assert_eq!(body["limits"]["max_sql_bytes"], 262144);
        assert_eq!(body["audit"]["last_verification_status"], "verified");
        assert_eq!(body["audit_index"]["status"], "ready");
        assert_eq!(body["audit_index"]["version"], "1");
        assert!(body["audit_index"]["events_indexed"]
            .as_u64()
            .is_some_and(|value| value > 0));
        let serialized = serde_json::to_string(&body).expect("serialize metrics");
        assert!(!serialized.contains("operator-token-that-must-not-leak"));
        assert!(!serialized.contains("AXIS_OPERATOR_TOKEN"));
        assert!(!serialized.contains("C:\\"));
        assert!(!serialized.contains("/tmp/"));
    }

    #[tokio::test]
    async fn prometheus_metrics_requires_operator_token_and_exposes_counters() {
        let wal_log = valid_audit_log(1);
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.operator_token = Some(SecretString::new("metrics-operator-token"));
        state
            .metrics
            .record_decision_with_rule(Decision::Block, "unit.block");
        state
            .metrics
            .record_request_latency(Duration::from_millis(12));

        let denied = prometheus_metrics(State(state.clone()), HeaderMap::new()).await;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

        let response =
            prometheus_metrics(State(state), operator_headers("metrics-operator-token")).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(body.to_vec()).expect("utf8 metrics");
        assert!(body.contains("axis_decisions_total{decision=\"block\",rule=\"unit.block\"} 1"));
        assert!(body.contains("axis_request_duration_seconds_count 1"));
        assert!(body.contains("axis_audit_events 1"));
        assert!(body.contains("axis_approval_queue_depth 0"));
        assert!(!body.contains("metrics-operator-token"));
    }

    #[tokio::test]
    async fn health_response_reports_auth_and_signing_without_secrets() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.operator_token = Some(SecretString::new("operator-token-that-must-not-leak"));
        state.auth_config = jwt_auth_config("jwt-secret-that-must-not-leak");
        state.evidence_signing = EvidenceSigningConfig {
            enabled: true,
            key_id: Some("unit-test-kid".to_string()),
            private_key_b64: Some(SecretString::new("private-key-that-must-not-leak")),
            public_key_b64: Some("public-key-id-only".to_string()),
        };
        let app = query_app(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("health");

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["auth"]["mode"], "jwt_hs256");
        assert_eq!(body["auth"]["jwt_required"], true);
        assert_eq!(body["evidence_signing"]["signature_status"], "configured");
        assert_eq!(body["evidence_signing"]["signature_algorithm"], "ed25519");
        assert_eq!(body["evidence_signing"]["kid"], "unit-test-kid");
        let serialized = serde_json::to_string(&body).expect("serialize health");
        assert!(!serialized.contains("operator-token-that-must-not-leak"));
        assert!(!serialized.contains("jwt-secret-that-must-not-leak"));
        assert!(!serialized.contains("private-key-that-must-not-leak"));
        assert!(!serialized.contains("public-key-id-only"));
    }

    #[tokio::test]
    async fn policy_endpoints_return_loaded_policy() {
        let wal_log = temp_audit_log();
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        let app = visibility_app(state);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/policy")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["version"], "test-policy-v1");
        assert_eq!(body["rules_count"], 0);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/policy/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["loaded"], true);
        assert_eq!(body["version"], "test-policy-v1");
        assert_eq!(body["policy_id"], "test-policy");
        assert_eq!(body["policy_sha256"], "test-sha256");
        assert_eq!(body["integrity"], "valid");
    }

    #[tokio::test]
    async fn mutating_policy_lifecycle_requires_configured_operator_token() {
        let wal_log = temp_audit_log();
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());

        let response = create_policy_candidate(
            State(state),
            HeaderMap::new(),
            Json(CreatePolicyCandidateRequest {
                policy: serde_json::to_value(test_policy()).expect("policy"),
                note: None,
            }),
        )
        .await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "operator_auth_required");
    }

    #[tokio::test]
    async fn operator_auth_rejects_invalid_token_and_does_not_echo_secret() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.operator_token = Some(SecretString::new(
            "correct-operator-token-that-must-not-leak",
        ));

        let response = create_policy_candidate(
            State(state),
            operator_headers("wrong-token"),
            Json(CreatePolicyCandidateRequest {
                policy: serde_json::to_value(test_policy()).expect("policy"),
                note: None,
            }),
        )
        .await;

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = json_from_response(response).await;
        assert_eq!(body["error"]["code"], "operator_auth_invalid");
        assert!(body["error"]["request_id"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
        let serialized = serde_json::to_string(&body).expect("serialize auth error");
        assert!(!serialized.contains("correct-operator-token-that-must-not-leak"));
        assert!(!serialized.contains("wrong-token"));
    }

    #[tokio::test]
    async fn operator_auth_accepts_valid_token() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.operator_token = Some(SecretString::new("correct-operator-token"));

        let response = create_policy_candidate(
            State(state),
            operator_headers("correct-operator-token"),
            Json(CreatePolicyCandidateRequest {
                policy: serde_json::to_value(test_policy()).expect("policy"),
                note: None,
            }),
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["ok"], true);
    }

    #[tokio::test]
    async fn approval_list_is_redacted_and_authorized_reveal_is_audited() {
        let wal_log = temp_audit_log();
        let approval_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.approval_store =
            Arc::new(ApprovalStore::new(&approval_log.path).expect("create approval test store"));
        state.operator_token = Some(SecretString::new("reveal-token"));
        state.operator_identity_secret = Some(SecretString::new("identity-proof-secret"));
        let context = write_context("UPDATE accounts SET name = 'top-secret' WHERE id = 42");
        let explain = approval_explain(&context, "test-policy-v1");
        let approval = state
            .approval_store
            .create(&context, &explain, ApprovalPolicy::default())
            .expect("create approval");
        let second_context =
            write_context("UPDATE accounts SET name = 'other-secret' WHERE id = 43");
        let second_explain = approval_explain(&second_context, "test-policy-v1");
        let second_approval = state
            .approval_store
            .create(&second_context, &second_explain, ApprovalPolicy::default())
            .expect("create second approval");

        let response = list_approvals(State(state.clone())).await.into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        println!(
            "LIST_RESPONSE_JSON={}",
            serde_json::to_string(&body).expect("serialize list evidence")
        );
        let serialized = serde_json::to_string(&body).expect("serialize list");
        assert!(!serialized.contains("top-secret"));
        assert!(!serialized.contains("\"raw_sql\""));
        assert!(body[0]["sql_fingerprint"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
        assert!(!body[0]["normalization_failed"].as_bool().unwrap_or(true));
        assert_eq!(body[0]["full_sql_available"], true);

        let mut spoofed_headers = operator_headers("reveal-token");
        spoofed_headers.insert("x-axis-operator-id", "mallory.operator".parse().unwrap());
        let denied = reveal_approval_sql(
            AxumPath(approval.approval_id.clone()),
            State(state.clone()),
            spoofed_headers,
        )
        .await;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        let denied_status = denied.status();
        let denied_body = json_from_response(denied).await;
        println!("UNAUTHORIZED_REVEAL_HTTP_STATUS={denied_status}");
        println!(
            "UNAUTHORIZED_REVEAL_JSON={}",
            serde_json::to_string(&denied_body).expect("serialize denied evidence")
        );

        let invalid_proof = mint_operator_identity_proof_for_test(
            "mallory.operator",
            &approval.approval_id,
            Utc::now().timestamp() + 30,
            "wrong-identity-proof-secret",
        );
        let mut invalid_headers = operator_headers("reveal-token");
        invalid_headers.insert(
            "x-axis-operator-identity-proof",
            invalid_proof.parse().unwrap(),
        );
        let invalid = reveal_approval_sql(
            AxumPath(approval.approval_id.clone()),
            State(state.clone()),
            invalid_headers,
        )
        .await;
        assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);

        let expired_proof = mint_operator_identity_proof_for_test(
            "alice.operator",
            &approval.approval_id,
            Utc::now().timestamp() - 60,
            "identity-proof-secret",
        );
        let expired = reveal_approval_sql(
            AxumPath(approval.approval_id.clone()),
            State(state.clone()),
            operator_reveal_headers("reveal-token", &expired_proof),
        )
        .await;
        assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);

        let valid_proof = mint_operator_identity_proof_for_test(
            "alice.operator",
            &approval.approval_id,
            Utc::now().timestamp() + 30,
            "identity-proof-secret",
        );
        let audience_mismatch = reveal_approval_sql(
            AxumPath(second_approval.approval_id.clone()),
            State(state.clone()),
            operator_reveal_headers("reveal-token", &valid_proof),
        )
        .await;
        assert_eq!(audience_mismatch.status(), StatusCode::UNAUTHORIZED);

        let response = reveal_approval_sql(
            AxumPath(approval.approval_id.clone()),
            State(state.clone()),
            operator_reveal_headers("reveal-token", &valid_proof),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        println!(
            "AUTHORIZED_REVEAL_JSON={}",
            serde_json::to_string(&body).expect("serialize reveal evidence")
        );
        assert_eq!(body["approval_id"], approval.approval_id);
        assert_eq!(
            body["sql"],
            "UPDATE accounts SET name = 'top-secret' WHERE id = 42"
        );
        assert_eq!(body["revealed_by"], "alice.operator");
        assert!(body["audit_event_id"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));

        let replayed = reveal_approval_sql(
            AxumPath(approval.approval_id.clone()),
            State(state.clone()),
            operator_reveal_headers("reveal-token", &valid_proof),
        )
        .await;
        assert_eq!(replayed.status(), StatusCode::UNAUTHORIZED);

        let events = read_events(&wal_log.path);
        assert_eq!(events.len(), 6);
        assert_eq!(events[0]["event_type"], "approval_sql_reveal_denied");
        assert_eq!(events[1]["event_type"], "approval_sql_reveal_denied");
        assert_eq!(events[2]["event_type"], "approval_sql_reveal_denied");
        assert_eq!(
            events[0]["payload"]["denial_reason"],
            "identity_proof_missing"
        );
        assert_eq!(
            events[1]["payload"]["denial_reason"],
            "identity_proof_signature_invalid"
        );
        assert_eq!(
            events[2]["payload"]["denial_reason"],
            "identity_proof_expired"
        );
        assert_eq!(
            events[3]["payload"]["denial_reason"],
            "identity_proof_audience_mismatch"
        );
        assert_eq!(events[4]["event_type"], "approval_sql_revealed");
        assert_eq!(events[4]["actor"], "alice.operator");
        assert_eq!(events[4]["payload"]["revealed_by"], "alice.operator");
        assert_eq!(events[4]["payload"]["approval_id"], approval.approval_id);
        assert_eq!(
            events[5]["payload"]["denial_reason"],
            "identity_proof_replayed"
        );
        let audit = serde_json::to_string(&events[4]).expect("serialize audit event");
        println!(
            "DENIED_REVEAL_REASONS={}",
            serde_json::to_string(&[&events[0], &events[1], &events[2], &events[3], &events[5]])
                .expect("serialize denied reveal evidence")
        );
        println!("REVEAL_AUDIT_EVENT_JSON={audit}");
        assert!(!audit.contains("top-secret"));
    }

    #[tokio::test]
    async fn evidence_verify_endpoint_reports_valid_and_broken_chains() {
        let wal_log = valid_audit_log(3);
        let state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());

        let response = visibility_app(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/evidence/verify")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["valid"], true);
        assert_eq!(body["checked_events"], 3);
        assert!(body["first_event_hash"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));

        let mut events = read_events(&wal_log.path);
        events[2]["previous_hash"] = serde_json::Value::String("0".repeat(64));
        crate::audit::verifier::test_support::write_events(&wal_log.path, &events);

        let response = visibility_app(state)
            .oneshot(
                Request::builder()
                    .uri("/evidence/verify")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_from_response(response).await;
        assert_eq!(body["valid"], false);
        assert_eq!(body["checked_events"], 2);
        assert_eq!(body["first_invalid_index"], 2);
    }

    fn visibility_app(state: AppState) -> Router {
        Router::new()
            .route("/audit/events", get(list_audit_evidence_events))
            .route("/audit/events/:event_id", get(get_audit_evidence_event))
            .route("/audit/trace", get(get_audit_decision_trace))
            .route("/audit/verify", get(verify_audit_evidence))
            .route("/audit/export", get(export_audit_evidence))
            .route("/audit", get(list_audit_events))
            .route("/audit/:event_hash", get(get_audit_event))
            .route("/runtime/stats", get(runtime_stats))
            .route("/runtime/metrics", get(runtime_metrics))
            .route("/logs", get(list_runtime_logs))
            .route("/policy", get(get_policy))
            .route("/policy/status", get(policy_status))
            .route("/evidence/verify", get(verify_evidence))
            .with_state(state)
    }

    fn query_app(state: AppState) -> Router {
        let max_body_bytes = state.runtime_config.max_body_bytes;
        Router::new()
            .route("/query", post(handle_query))
            .route("/health", get(health))
            .route("/runtime/metrics", get(runtime_metrics))
            .layer(DefaultBodyLimit::max(max_body_bytes))
            .with_state(state)
    }

    fn test_visibility_state(wal_path: PathBuf, audit_log_path: PathBuf) -> AppState {
        let approval_log = temp_audit_log();
        let audit_logger = Arc::new(AuditLogger::new(&wal_path).expect("audit logger"));
        let approval_store =
            Arc::new(ApprovalStore::new(&approval_log.path).expect("approval store"));
        let policy = Arc::new(test_policy_allow_writes());
        AppState {
            policy: Arc::new(RwLock::new(test_active_policy_arc(&policy))),
            policy_store: test_policy_store(&policy),
            policy_dir: PathBuf::from("policies"),
            policy_manifest_path: PathBuf::from("policies/policy_manifest.json"),
            enable_policy_reload: false,
            audit_logger,
            audit_log_path: audit_log_path.clone(),
            audit_index: Arc::new(AuditIndexManager::new(
                audit_log_path.with_extension("index.json"),
            )),
            runtime_logs: Arc::new(RuntimeLogStore::default()),
            approval_store,
            session_store: Arc::new(SessionStore::new()),
            db_executor: Arc::new(RecordingExecutor::new(wal_path)),
            operating_mode: OperatingMode::Enforce,
            pg_catalog: Some(crate::gate::test_catalog::resolver()),
            pg_test_session: Some((
                crate::gate::test_catalog::PARAMETER_STATUS,
                crate::gate::test_catalog::ROLE,
            )),
            default_db: "prod_main".to_string(),
            operator_token: None,
            operator_identity_secret: None,
            evidence_signing: EvidenceSigningConfig::disabled(),
            started_at: Utc::now(),
            runtime_config: test_runtime_config(),
            auth_config: AuthConfig::disabled(),
            metrics: Arc::new(RuntimeMetrics::default()),
            rate_limiter: Arc::new(RateLimiter::default()),
            audit_cache: Arc::new(Mutex::new(AuditCache::default())),
        }
    }

    fn test_runtime_config() -> RuntimeConfig {
        RuntimeConfig {
            profile: RuntimeProfile::Local,
            request_timeout_ms: 10_000,
            db_query_timeout_ms: 8_000,
            db_connect_timeout_ms: 5_000,
            db_pool_max_connections: 10,
            db_pool_acquire_timeout_ms: 3_000,
            max_body_bytes: 1_048_576,
            max_sql_bytes: 262_144,
            rate_limit_enabled: false,
            rate_limit_requests_per_minute: 120,
            rate_limit_burst: 30,
            audit_export_requires_operator: false,
        }
    }

    fn test_evidence_signing_config() -> EvidenceSigningConfig {
        let secret = [11u8; 32];
        let signing_key = SigningKey::from_bytes(&secret);
        EvidenceSigningConfig {
            enabled: true,
            key_id: Some("unit-test-key".to_string()),
            private_key_b64: Some(SecretString::new(general_purpose::STANDARD.encode(secret))),
            public_key_b64: Some(
                general_purpose::STANDARD.encode(signing_key.verifying_key().to_bytes()),
            ),
        }
    }

    fn test_policy_store(policy: &Policy) -> Arc<PolicyStore> {
        let path = std::env::temp_dir().join(format!("axis-policy-store-{}", Uuid::new_v4()));
        let store = PolicyStore::new(path).expect("policy store");
        store
            .initialize_active(policy, PolicyVersionSource::Test)
            .expect("initialize policy store");
        Arc::new(store)
    }

    fn test_active_policy_arc(policy: &Arc<Policy>) -> Arc<ActivePolicy> {
        Arc::new(test_active_policy((**policy).clone()))
    }

    fn test_active_policy(policy: Policy) -> ActivePolicy {
        let version = policy.version().to_string();
        ActivePolicy {
            policy,
            metadata: ActivePolicyMetadata {
                manifest_version: 1,
                policy_id: "test-policy".to_string(),
                policy_version: version,
                policy_path: PathBuf::from("test-policy.json"),
                policy_sha256: "test-sha256".to_string(),
                loaded_at: Utc::now(),
                loaded_from_manifest: PathBuf::from("test-manifest.json"),
                environment: Some("test".to_string()),
                previous_policy_version: None,
                rollback_policy: None,
                rollback_sha256: None,
            },
        }
    }

    fn wal_event_count(path: &Path) -> usize {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count()
    }

    fn write_context(sql: &str) -> RequestContext {
        let analysis = analyze_sql(sql, "prod", "prod_main").expect("analyze SQL");
        RequestContext {
            request_id: Uuid::new_v4(),
            actor: "alice".to_string(),
            actor_type: Some(crate::gate::types::ActorType::Human),
            app: "unit-test".to_string(),
            tenant: "tenant-a".to_string(),
            role: "dba".to_string(),
            host: "localhost".to_string(),
            env: "prod".to_string(),
            session_id: None,
            prepared_statement: None,
            sql: sql.to_string(),
            sql_normalized: analysis.sql_normalized,
            sql_fingerprint: analysis.sql_fingerprint,
            query_type: analysis.query_type,
            operation: analysis.operation,
            target: analysis.target,
            scope: analysis.scope,
            risk_signals: analysis.risk_signals,
            params: None,
            trusted_context: None,
            identity_conflicts: Vec::new(),
        }
    }

    fn test_policy() -> Policy {
        Policy {
            schema_version: "1".to_string(),
            policy_version: "test-policy-v1".to_string(),
            defaults: PolicyDefaults {
                read: Some(Decision::Allow),
                write: Decision::RequireApproval,
                ddl: Decision::RequireApproval,
            },
            write_rules: vec![],
            risk_tags: vec![],
        }
    }

    fn test_policy_allow_writes() -> Policy {
        Policy {
            schema_version: "1".to_string(),
            policy_version: "test-policy-v1".to_string(),
            defaults: PolicyDefaults {
                read: Some(Decision::Allow),
                write: Decision::Allow,
                ddl: Decision::RequireApproval,
            },
            write_rules: vec![],
            risk_tags: vec![],
        }
    }

    fn test_policy_block_writes() -> Policy {
        Policy {
            schema_version: "1".to_string(),
            policy_version: "test-policy-v1".to_string(),
            defaults: PolicyDefaults {
                read: Some(Decision::Allow),
                write: Decision::Block,
                ddl: Decision::Block,
            },
            write_rules: vec![],
            risk_tags: vec![],
        }
    }

    fn approval_explain(context: &RequestContext, policy_version: &str) -> DecisionExplain {
        DecisionExplain::new(
            Decision::RequireApproval,
            "write_requires_approval",
            "unit.approval_required_write",
            policy_version,
            RiskLevel::High,
            "Unit test write requires approval.",
            context.classification_summary(),
        )
        .with_policy_integrity("test-policy", "test-sha256")
    }

    fn approval_evaluation_for_context(context: &RequestContext) -> EvaluationResult {
        EvaluationResult {
            decision: Decision::RequireApproval,
            policy_decision: Decision::RequireApproval,
            reason_code: "write_requires_approval".to_string(),
            policy_version: "test-policy-v1".to_string(),
            policy_id: Some("test-policy".to_string()),
            policy_sha256: Some("test-sha256".to_string()),
            effective_policy_id: None,
            matched_rule: "unit.approval_required_write".to_string(),
            risk_level: RiskLevel::High,
            explanation: "Unit test write requires approval.".to_string(),
            classification: context.classification_summary(),
            risk_tags: vec!["requires_approval".to_string()],
            matched_rule_id: Some("unit.approval_required_write".to_string()),
            approval: Some(ApprovalPolicy::default()),
            operating_mode: OperatingMode::Enforce,
        }
    }

    async fn json_from_response(response: axum::response::Response) -> serde_json::Value {
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&body).expect("parse JSON body")
    }

    fn query_request(sql: &str) -> Request<Body> {
        query_request_with_session(sql, None)
    }

    fn raw_query_request(body: serde_json::Value, bearer_token: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/query")
            .header("content-type", "application/json");
        if let Some(token) = bearer_token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        builder.body(Body::from(body.to_string())).unwrap()
    }

    fn query_request_with_session(sql: &str, session_id: Option<&str>) -> Request<Body> {
        query_request_with_session_and_approval(sql, session_id, None)
    }

    fn query_request_with_approval(sql: &str, approval_id: &str) -> Request<Body> {
        query_request_with_session_and_approval(sql, None, Some(approval_id))
    }

    fn query_request_with_session_and_approval(
        sql: &str,
        session_id: Option<&str>,
        approval_id: Option<&str>,
    ) -> Request<Body> {
        let mut body = json!({
            "actor": "alice",
            "actor_type": "human",
            "app": "unit-test",
            "tenant": "tenant-a",
            "role": "dba",
            "host": "localhost",
            "env": "prod",
            "sql": sql,
        });
        if let Some(session_id) = session_id {
            body["session_id"] = json!(session_id);
        }
        if let Some(approval_id) = approval_id {
            body["approval_id"] = json!(approval_id);
        }
        Request::builder()
            .method("POST")
            .uri("/query")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    #[derive(Serialize)]
    struct TestJwtClaims<'a> {
        exp: u64,
        iss: &'a str,
        sub: &'a str,
        actor: &'a str,
        actor_type: crate::gate::types::ActorType,
        app: &'a str,
        tenant: &'a str,
        role: &'a str,
        environment: &'a str,
        host: &'a str,
    }

    fn jwt_auth_config(secret: &str) -> AuthConfig {
        AuthConfig {
            mode: AuthMode::JwtHs256,
            jwt_hs256_secret: Some(SecretString::new(secret)),
            jwt_required: true,
        }
    }

    fn test_jwt(secret: &str, actor: &str, role: &str, expires_in_seconds: i64) -> String {
        let now = Utc::now().timestamp();
        let exp = if expires_in_seconds.is_negative() {
            now.saturating_sub(expires_in_seconds.unsigned_abs() as i64)
        } else {
            now.saturating_add(expires_in_seconds)
        } as u64;
        let claims = TestJwtClaims {
            exp,
            iss: "axis-enterprise-demo",
            sub: actor,
            actor,
            actor_type: crate::gate::types::ActorType::Service,
            app: "enterprise-demo",
            tenant: "acme",
            role,
            environment: "prod",
            host: "enterprise-client",
        };
        encode(
            &JwtHeader::new(jsonwebtoken::Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .expect("encode test jwt")
    }

    fn operator_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-axis-operator-token", token.parse().unwrap());
        headers
    }

    fn operator_reveal_headers(token: &str, proof: &str) -> HeaderMap {
        let mut headers = operator_headers(token);
        headers.insert("x-axis-operator-identity-proof", proof.parse().unwrap());
        headers
    }

    fn auth_protected_app(state: AppState) -> Router {
        use axum::middleware;
        Router::new()
            .route("/health", get(health))
            .route("/audit", get(list_audit_events))
            .route("/audit/events", get(list_audit_evidence_events))
            .route("/audit/:event_hash", get(get_audit_event))
            .route("/audit/trace", get(get_audit_decision_trace))
            .route("/audit/export", get(export_audit_evidence))
            .route("/audit/verify", get(verify_audit_evidence))
            .route("/approvals", get(super::list_approvals))
            .route(
                "/approvals/:approval_id/sql",
                get(super::reveal_approval_sql),
            )
            .route("/policy", get(get_policy))
            .route("/policy/status", get(policy_status))
            .route("/policy/validate", post(super::validate_policy))
            .route("/policy/diff", post(super::diff_policy))
            .route("/policy/dry-run", post(super::dry_run_policy))
            .route("/policy/candidates", post(create_policy_candidate))
            .route("/policy/versions", get(super::list_policy_versions))
            .route("/policy/versions/:version", get(super::get_policy_version))
            .route("/policy/activate", post(super::activate_policy))
            .route("/policy/rollback", post(super::rollback_policy))
            .route("/evidence/verify", get(verify_evidence))
            .route("/runtime/stats", get(runtime_stats))
            .route("/runtime/metrics", get(runtime_metrics))
            .route("/logs", get(list_runtime_logs))
            .route("/query", post(handle_query))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                super::require_request_auth,
            ))
            .with_state(state)
    }

    #[tokio::test]
    async fn auth_middleware_protects_all_endpoints_and_allows_health() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        state.auth_config = jwt_auth_config("unit-test-jwt-secret");
        let valid_token = test_jwt("unit-test-jwt-secret", "readonly_app", "reader", 60);
        let invalid_token = test_jwt("wrong-secret", "readonly_app", "reader", 60);

        let app = auth_protected_app(state);

        // health should be 200 even without token
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // health with invalid token should still be 200 (exempt)
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .header("authorization", format!("Bearer {invalid_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // list of protected endpoints - each must return 401 without token, 401 with invalid, 200/non-401 with valid
        let protected = vec![
            ("/audit?limit=2", "GET"),
            ("/audit/events?limit=2", "GET"),
            ("/runtime/stats", "GET"),
            ("/runtime/metrics", "GET"),
            ("/logs?limit=2", "GET"),
            ("/policy", "GET"),
            ("/policy/status", "GET"),
            ("/evidence/verify", "GET"),
            ("/approvals", "GET"),
            ("/policy/versions", "GET"),
            ("/audit/verify", "GET"),
        ];

        for (uri, method) in protected {
            // missing token -> 401
            let req = Request::builder()
                .uri(uri)
                .method(method)
                .body(Body::empty())
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                res.status(),
                StatusCode::UNAUTHORIZED,
                "missing token should be 401 for {uri}"
            );
            let body = json_from_response(res).await;
            assert_eq!(body["error"]["code"], "request_auth_required");

            // invalid token -> 401
            let req = Request::builder()
                .uri(uri)
                .method(method)
                .header("authorization", format!("Bearer {invalid_token}"))
                .body(Body::empty())
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                res.status(),
                StatusCode::UNAUTHORIZED,
                "invalid token should be 401 for {uri}"
            );
            let body = json_from_response(res).await;
            assert_eq!(body["error"]["code"], "request_auth_invalid");

            // valid token -> not 401 (should be 200 for these GETs)
            let req = Request::builder()
                .uri(uri)
                .method(method)
                .header("authorization", format!("Bearer {valid_token}"))
                .body(Body::empty())
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_ne!(
                res.status(),
                StatusCode::UNAUTHORIZED,
                "valid token should not be 401 for {uri}"
            );
            // for GETs we expect 200
            assert_eq!(
                res.status(),
                StatusCode::OK,
                "valid token should be 200 for {uri}"
            );
        }

        // POST /query with valid should be 200, missing/invalid 401
        let valid_req = raw_query_request(json!({ "sql": "SELECT 1" }), Some(&valid_token));
        let res = app.clone().oneshot(valid_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let missing_req = raw_query_request(json!({ "sql": "SELECT 1" }), None);
        let res = app.clone().oneshot(missing_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let invalid_req = raw_query_request(json!({ "sql": "SELECT 1" }), Some(&invalid_token));
        let res = app.clone().oneshot(invalid_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn auth_middleware_production_disabled_is_fail_closed() {
        let wal_log = temp_audit_log();
        let mut state = test_visibility_state(wal_log.path.clone(), wal_log.path.clone());
        // Production profile with Disabled auth must still reject non-health endpoints
        state.runtime_config.profile = crate::config::RuntimeProfile::Production;
        state.auth_config = crate::config::AuthConfig::disabled();
        let app = auth_protected_app(state);

        // health still 200 without token
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // other endpoints must be 401 even though auth is disabled, because production fail-closed
        for uri in [
            "/audit?limit=2",
            "/runtime/stats",
            "/policy",
            "/logs?limit=2",
        ] {
            let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                res.status(),
                StatusCode::UNAUTHORIZED,
                "production disabled should still be 401 for {uri}"
            );
            let body = json_from_response(res).await;
            assert_eq!(body["error"]["code"], "request_auth_required");
        }
    }
}
