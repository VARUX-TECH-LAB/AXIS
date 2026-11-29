use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use anyhow::{anyhow, bail, Context};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::gate::classifier::{
    fingerprint_sql, normalize_sql, normalize_sql_with_status, Operation, QueryType, ScopeEstimate,
    SqlTarget,
};
use crate::gate::types::{ActorType, RequestContext};
use crate::policy::effective_policy::active_pg_effective_policy_id;
use crate::policy::evaluator::EvaluationResult;
use crate::policy::manifest::ActivePolicyMetadata;
use crate::policy::types::{Decision, DecisionClassification, DecisionExplain, RiskLevel};
use crate::session::types::PreparedStatementContext;

use super::checkpoint::{CheckpointConfig, CheckpointRuntime, SignedCheckpoint};
use super::signing::{timestamp_unix_nanos, AuditSigner};

pub const AUDIT_STORAGE_UNAVAILABLE: &str = "audit_storage_unavailable";
pub const AUDIT_STORAGE_CORRUPT: &str = "audit_storage_corrupt";
pub const EXECUTION_RESULT_UNKNOWN: &str = "execution_result_unknown";
pub const EXECUTION_CONFIRMED_EVIDENCE_FAILED: &str = "execution_confirmed_evidence_failed";
pub const RESULT_EVIDENCE_COMMIT_FAILED: &str = "result_evidence_commit_failed";

#[derive(Debug, Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    RequestReceived,
    MysqlProtocolEvent,
    MysqlObservedEvent,
    MysqlAuditGap,
    DecisionMade,
    ApprovalRequested,
    ApprovalResolved,
    ApprovalCreated,
    ApprovalResolvedApproved,
    ApprovalResolvedRejected,
    ApprovalSqlRevealed,
    ApprovalSqlRevealDenied,
    ApprovalExpired,
    ApprovalExecutionAttempted,
    ApprovalExecutionSucceeded,
    ApprovalExecutionFailed,
    ApprovalRetryBlocked,
    ApprovalStaleExecutionDetected,
    ApprovalStaleExecutionMarkedFailed,
    ApprovalStaleExecutionRequiresManualReview,
    ApprovalExpiredFullSqlUnavailable,
    QueryExecuted,
    QueryBlocked,
    ExecutionSucceeded,
    ExecutionFailed,
    ExecutionUnknown,
    ResponseSent,
    PolicyLoaded,
    PolicyActivationFailed,
    PolicyReloadAttempted,
    PolicyReloadFailed,
    PolicyReloaded,
    PolicyDryRunPassed,
    PolicyDryRunFailed,
    #[serde(rename = "AXIS_CONNECTION_ACCEPTED")]
    PgwireConnectionAccepted,
    #[serde(rename = "AXIS_BACKEND_CONNECTED")]
    PgwireBackendConnected,
    #[serde(rename = "AXIS_STARTUP_PASSTHROUGH")]
    PgwireStartupPassthrough,
    #[serde(rename = "AXIS_AUTH_PASSTHROUGH_OBSERVED")]
    PgwireAuthPassthroughObserved,
    #[serde(rename = "AXIS_READY_FOR_QUERY_OBSERVED")]
    PgwireReadyForQueryObserved,
    #[serde(rename = "AXIS_QUERY_RECEIVED")]
    PgwireQueryReceived,
    #[serde(rename = "AXIS_POLICY_EVALUATED")]
    PgwirePolicyEvaluated,
    #[serde(rename = "AXIS_DECISION_APPLIED")]
    PgwireDecisionApplied,
    #[serde(rename = "AXIS_BACKEND_DISPATCH_INTENT")]
    PgwireBackendDispatchIntent,
    #[serde(rename = "AXIS_BACKEND_DISPATCHED")]
    PgwireBackendDispatched,
    #[serde(rename = "AXIS_BACKEND_COMPLETED")]
    PgwireBackendCompleted,
    #[serde(rename = "AXIS_BACKEND_FAILED")]
    PgwireBackendFailed,
    #[serde(rename = "AXIS_BLOCK_APPLIED")]
    PgwireBlockApplied,
    #[serde(rename = "AXIS_APPROVAL_ISSUED")]
    PgwireApprovalIssued,
    #[serde(rename = "AXIS_UNSUPPORTED_PROTOCOL")]
    PgwireUnsupportedProtocol,
    #[serde(rename = "AXIS_SAFETY_ROLLBACK_ISSUED")]
    PgwireSafetyRollbackIssued,
    #[serde(rename = "AXIS_SAFETY_ROLLBACK_RESULT")]
    PgwireSafetyRollbackResult,
    #[serde(rename = "AXIS_EXECUTION_UNKNOWN")]
    PgwireExecutionUnknown,
    #[serde(rename = "AXIS_CLIENT_RESPONSE_EMITTED")]
    PgwireClientResponseEmitted,
    #[serde(rename = "AXIS_CONNECTION_CLOSED")]
    PgwireConnectionClosed,
    #[serde(rename = "AXIS_BACKEND_KEYDATA_INTERCEPTED")]
    PgwireBackendKeyDataIntercepted,
    #[serde(rename = "AXIS_BACKEND_KEYDATA_SUBSTITUTED")]
    PgwireBackendKeyDataSubstituted,
    #[serde(rename = "AXIS_CANCEL_REQUEST_RECEIVED")]
    PgwireCancelRequestReceived,
    #[serde(rename = "AXIS_CANCEL_REQUEST_VALIDATED")]
    PgwireCancelRequestValidated,
    #[serde(rename = "AXIS_CANCEL_FORWARDED_TO_BACKEND")]
    PgwireCancelForwardedToBackend,
    #[serde(rename = "AXIS_CANCEL_BACKEND_RESULT")]
    PgwireCancelBackendResult,
    #[serde(rename = "AXIS_CANCEL_REJECTED")]
    PgwireCancelRejected,
    #[serde(rename = "AXIS_PG_HBA_DRIFT_DETECTED")]
    PgHbaDriftDetected,
    #[serde(rename = "AXIS_CHECKPOINT_ANCHOR_FAILED")]
    AuditCheckpointAnchorFailed,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AuditEvent<P = Value> {
    pub event_id: String,
    pub request_id: String,
    pub event_type: AuditEventType,
    pub occurred_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub timestamp: String,
    pub recorded_at: String,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_type: Option<ActorType>,
    pub app: String,
    pub tenant: String,
    pub role: String,
    pub host: String,
    pub env: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_statement: Option<PreparedStatementContext>,
    pub sql: SqlEvidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_status: Option<String>,
    pub target: Value,
    pub scope: String,
    pub risk_signals: Vec<String>,
    pub decision: Option<Decision>,
    pub policy_decision: Option<Decision>,
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
    pub policy_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_policy_id: Option<String>,
    /// Build provenance is intentionally separate from effective policy identity.
    /// `None` is omitted so frozen pre-Phase-3 records retain their exact hash input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_level: Option<RiskLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<DecisionClassification>,
    pub payload: P,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    pub previous_hash: Option<String>,
    pub event_hash: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SqlEvidence {
    pub operation: String,
    pub classifier: String,
    pub fingerprint: String,
    pub normalized: String,
    pub raw: String,
    pub params: Option<Value>,
}

struct AuditState {
    file: File,
    previous_hash: Option<String>,
    next_sequence_number: u64,
    wal_byte_len: u64,
    wal_modified: Option<SystemTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRuntimeSnapshot {
    pub event_count: usize,
    pub last_event_hash: Option<String>,
    pub wal_unchanged: bool,
}

#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProjectionHealth {
    Healthy,
    Degraded,
    Disabled,
}

#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditIntegrityHealth {
    Healthy,
    Critical,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct AuditIntegrityFailure {
    pub occurred_at: String,
    pub request_id: String,
    pub reason_code: String,
    pub integrity_state: String,
    pub error: String,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct AuditIntegritySnapshot {
    pub health: AuditIntegrityHealth,
    pub last_failure: Option<AuditIntegrityFailure>,
}

struct AuditIntegrityState {
    health: AuditIntegrityHealth,
    last_failure: Option<AuditIntegrityFailure>,
}

pub struct AuditLogger {
    wal_path: PathBuf,
    projection_path: Option<PathBuf>,
    state: Mutex<AuditState>,
    signer: Mutex<AuditSigner>,
    checkpoint_runtime: Mutex<Option<CheckpointRuntime>>,
    projection_health: Mutex<ProjectionHealth>,
    integrity_state: Mutex<AuditIntegrityState>,
    #[cfg(test)]
    fail_commits: AtomicBool,
    #[cfg(test)]
    successful_commits: AtomicUsize,
    #[cfg(test)]
    fail_after_successful_commits: Mutex<Option<usize>>,
}

impl AuditLogger {
    #[allow(
        dead_code,
        reason = "the no-projection constructor is used by standalone tests and preserves the same mandatory WAL commit path"
    )]
    pub fn new(wal_path: &Path) -> anyhow::Result<Self> {
        Self::with_projection(wal_path, None)
    }

    pub fn with_projection(
        wal_path: &Path,
        projection_path: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let signer = AuditSigner::ephemeral_for_tests(wal_path)?;
        Self::with_projection_and_signer(wal_path, projection_path, signer)
    }

    pub fn with_projection_and_signing_key_path(
        wal_path: &Path,
        projection_path: Option<&Path>,
        signing_key_path: &Path,
    ) -> anyhow::Result<Self> {
        let signer = AuditSigner::from_key_path(wal_path, signing_key_path)?;
        Self::with_projection_and_signer(wal_path, projection_path, signer)
    }

    fn with_projection_and_signer(
        wal_path: &Path,
        projection_path: Option<&Path>,
        signer: AuditSigner,
    ) -> anyhow::Result<Self> {
        if let Some(parent) = wal_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "{}: failed to create audit WAL directory {}",
                    AUDIT_STORAGE_UNAVAILABLE,
                    parent.display()
                )
            })?;
        }

        let (previous_hash, next_sequence_number) = load_last_audit_state(wal_path)?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(wal_path)
            .with_context(|| {
                format!(
                    "{}: failed to open audit WAL {}",
                    AUDIT_STORAGE_UNAVAILABLE,
                    wal_path.display()
                )
            })?;
        let wal_metadata = file.metadata().ok();
        file.sync_all().with_context(|| {
            format!(
                "{}: failed to fsync audit WAL during startup {}",
                AUDIT_STORAGE_UNAVAILABLE,
                wal_path.display()
            )
        })?;

        let projection_path = projection_path
            .filter(|path| *path != wal_path)
            .map(Path::to_path_buf);
        let projection_health = initialize_projection_path(projection_path.as_deref());

        Ok(Self {
            wal_path: wal_path.to_path_buf(),
            projection_path,
            state: Mutex::new(AuditState {
                file,
                previous_hash,
                next_sequence_number,
                wal_byte_len: wal_metadata
                    .as_ref()
                    .map(std::fs::Metadata::len)
                    .unwrap_or(0),
                wal_modified: wal_metadata.and_then(|metadata| metadata.modified().ok()),
            }),
            signer: Mutex::new(signer),
            checkpoint_runtime: Mutex::new(None),
            projection_health: Mutex::new(projection_health),
            integrity_state: Mutex::new(AuditIntegrityState {
                health: AuditIntegrityHealth::Healthy,
                last_failure: None,
            }),
            #[cfg(test)]
            fail_commits: AtomicBool::new(false),
            #[cfg(test)]
            successful_commits: AtomicUsize::new(0),
            #[cfg(test)]
            fail_after_successful_commits: Mutex::new(None),
        })
    }

    pub fn ensure_writable(&self) -> anyhow::Result<()> {
        ensure_audit_path_writable(&self.wal_path)
    }

    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn path(&self) -> &Path {
        &self.wal_path
    }

    #[allow(
        dead_code,
        reason = "the projection path accessor supports offline diagnostics and cannot change audit persistence"
    )]
    pub fn projection_path(&self) -> Option<&Path> {
        self.projection_path.as_deref()
    }

    pub fn projection_health(&self) -> ProjectionHealth {
        *self.projection_health.lock().unwrap()
    }

    pub fn integrity_snapshot(&self) -> AuditIntegritySnapshot {
        let state = self.integrity_state.lock().unwrap();
        AuditIntegritySnapshot {
            health: state.health,
            last_failure: state.last_failure.clone(),
        }
    }

    #[allow(
        dead_code,
        reason = "the last-hash accessor supports integrity tests and cannot mutate the audit chain"
    )]
    pub fn last_hash(&self) -> Option<String> {
        self.state.lock().unwrap().previous_hash.clone()
    }

    pub fn runtime_snapshot(&self) -> AuditRuntimeSnapshot {
        let state = self.state.lock().unwrap();
        let wal_unchanged = std::fs::metadata(&self.wal_path)
            .ok()
            .map(|metadata| {
                metadata.len() == state.wal_byte_len
                    && metadata.modified().ok() == state.wal_modified
            })
            .unwrap_or(false);
        AuditRuntimeSnapshot {
            event_count: state.next_sequence_number as usize,
            last_event_hash: state.previous_hash.clone(),
            wal_unchanged,
        }
    }

    pub fn enable_checkpoints(self: &Arc<Self>, config: CheckpointConfig) -> anyhow::Result<()> {
        if !config.enabled() {
            tracing::warn!(
                "audit checkpoint anchoring is disabled because no webhook or file replica sink is configured"
            );
            return Ok(());
        }
        let runtime = CheckpointRuntime::start(config, Arc::clone(self))?;
        *self.checkpoint_runtime.lock().unwrap() = Some(runtime);
        Ok(())
    }

    #[cfg(test)]
    pub fn set_fail_commits(&self, fail: bool) {
        self.fail_commits.store(fail, Ordering::SeqCst);
    }

    #[cfg(test)]
    pub fn set_fail_after_successful_commits(&self, successful_commits: usize) {
        *self.fail_after_successful_commits.lock().unwrap() = Some(successful_commits);
    }

    pub fn record_result_evidence_commit_failure(&self, context: &RequestContext, error: &str) {
        let failure = AuditIntegrityFailure {
            occurred_at: Utc::now().to_rfc3339(),
            request_id: context.request_id.to_string(),
            reason_code: RESULT_EVIDENCE_COMMIT_FAILED.to_string(),
            integrity_state: EXECUTION_CONFIRMED_EVIDENCE_FAILED.to_string(),
            error: error.to_string(),
        };

        {
            let mut state = self.integrity_state.lock().unwrap();
            state.health = AuditIntegrityHealth::Critical;
            state.last_failure = Some(failure.clone());
        }

        tracing::error!(
            request_id = %failure.request_id,
            reason_code = %failure.reason_code,
            integrity_state = %failure.integrity_state,
            error = %failure.error,
            "critical audit integrity failure: PostgreSQL execution was confirmed but durable result evidence commit failed"
        );
    }

    pub fn log(&self, event: AuditEvent) -> anyhow::Result<String> {
        let request_id = event.request_id.clone();
        match self.log_inner(event) {
            Ok(event_id) => Ok(event_id),
            Err(error) => {
                self.record_audit_storage_failure(&request_id, &error);
                Err(error)
            }
        }
    }

    fn log_inner(&self, mut event: AuditEvent) -> anyhow::Result<String> {
        #[cfg(test)]
        if self.fail_commits.load(Ordering::SeqCst) {
            bail!(
                "{}: injected audit WAL commit failure",
                AUDIT_STORAGE_UNAVAILABLE
            );
        }
        #[cfg(test)]
        if let Some(fail_after) = *self.fail_after_successful_commits.lock().unwrap() {
            if self.successful_commits.load(Ordering::SeqCst) >= fail_after {
                bail!(
                    "{}: injected audit WAL commit failure after {} successful commits",
                    AUDIT_STORAGE_UNAVAILABLE,
                    fail_after
                );
            }
        }

        self.ensure_writable().with_context(|| {
            format!(
                "{}: audit WAL is not writable before commit",
                AUDIT_STORAGE_UNAVAILABLE
            )
        })?;
        let mut state = self.state.lock().unwrap();
        let disk_previous_hash = match load_last_wal_record_hash(&self.wal_path) {
            Ok(hash) => hash,
            Err(error) => {
                self.log_audit_storage_diagnostic(
                    "audit WAL tail validation failed before append",
                    state.previous_hash.as_deref(),
                    None,
                    &error.to_string(),
                );
                return Err(error);
            }
        };
        if disk_previous_hash != state.previous_hash {
            self.log_audit_storage_diagnostic(
                "audit WAL hash continuation mismatch before append",
                state.previous_hash.as_deref(),
                disk_previous_hash.as_deref(),
                "the WAL tail no longer matches the logger continuation hash",
            );
            bail!(
                "{}: audit WAL hash continuation mismatch before append: expected_tail_event_hash={}, actual_tail_event_hash={}",
                AUDIT_STORAGE_CORRUPT,
                display_hash(state.previous_hash.as_deref()),
                display_hash(disk_previous_hash.as_deref())
            );
        }

        let checkpoint_eligible = !matches!(
            event.event_type,
            AuditEventType::AuditCheckpointAnchorFailed
        );
        event.recorded_at = Utc::now().to_rfc3339();
        event.previous_hash = state.previous_hash.clone();
        let sequence_number = state.next_sequence_number;
        event.sequence_number = Some(sequence_number);
        event.event_hash = None;
        event.key_id = None;
        event.signature = None;

        let event_hash = compute_audit_event_hash(&event)?;
        event.event_hash = Some(event_hash.clone());
        let timestamp_unix_nanos = timestamp_unix_nanos(&event.recorded_at).with_context(|| {
            format!(
                "{}: failed to encode audit event signing timestamp",
                AUDIT_STORAGE_UNAVAILABLE
            )
        })?;
        let signer = self.signer.lock().unwrap();
        let signature = signer
            .sign(
                &event_hash,
                event.previous_hash.as_deref(),
                state.next_sequence_number,
                timestamp_unix_nanos,
            )
            .with_context(|| format!("{AUDIT_STORAGE_UNAVAILABLE}: audit signing failed"))?;
        event.key_id = Some(signer.key_id());
        event.signature = Some(signature);
        drop(signer);

        let event_id = event.event_id.clone();
        let json = serde_json::to_string(&event)?;
        #[cfg(feature = "crash-test-hooks")]
        super::crash_test_hooks::pause_if_armed(super::crash_test_hooks::CrashBoundary::C03)
            .context("crash_test_hook_c03_failed")?;
        writeln!(state.file, "{}", json).with_context(|| {
            format!(
                "{}: failed to append audit WAL event",
                AUDIT_STORAGE_UNAVAILABLE
            )
        })?;
        state.file.flush().with_context(|| {
            format!(
                "{}: failed to flush audit WAL event",
                AUDIT_STORAGE_UNAVAILABLE
            )
        })?;
        #[cfg(feature = "crash-test-hooks")]
        super::crash_test_hooks::pause_if_armed(super::crash_test_hooks::CrashBoundary::C04)
            .context("crash_test_hook_c04_failed")?;
        state.file.sync_all().with_context(|| {
            format!(
                "{}: failed to fsync audit WAL event",
                AUDIT_STORAGE_UNAVAILABLE
            )
        })?;
        #[cfg(feature = "crash-test-hooks")]
        super::crash_test_hooks::pause_if_armed(super::crash_test_hooks::CrashBoundary::C05)
            .context("crash_test_hook_c05_failed")?;
        let wal_metadata = state.file.metadata().ok();
        state.previous_hash = Some(event_hash);
        state.next_sequence_number = state.next_sequence_number.saturating_add(1);
        state.wal_byte_len = wal_metadata
            .as_ref()
            .map(std::fs::Metadata::len)
            .unwrap_or_else(|| state.wal_byte_len.saturating_add(json.len() as u64 + 1));
        state.wal_modified = wal_metadata.and_then(|metadata| metadata.modified().ok());
        drop(state);

        #[cfg(test)]
        self.successful_commits.fetch_add(1, Ordering::SeqCst);

        self.write_projection(&json);
        let checkpoint_dispatched = match self.observe_checkpoint(
            sequence_number,
            &event.event_hash.clone().unwrap_or_default(),
            checkpoint_eligible,
        ) {
            Ok(dispatched) => dispatched,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    sequence_number,
                    "audit checkpoint enqueue failed after local WAL commit"
                );
                false
            }
        };
        #[cfg(not(feature = "crash-test-hooks"))]
        let _ = checkpoint_dispatched;
        #[cfg(feature = "crash-test-hooks")]
        if checkpoint_dispatched {
            super::crash_test_hooks::pause_if_armed(super::crash_test_hooks::CrashBoundary::C07)
                .context("crash_test_hook_c07_failed")?;
        }
        Ok(event_id)
    }

    fn observe_checkpoint(
        &self,
        sequence_number: u64,
        event_hash: &str,
        eligible: bool,
    ) -> anyhow::Result<bool> {
        let checkpoint_runtime = self.checkpoint_runtime.lock().unwrap();
        let Some(runtime) = checkpoint_runtime.as_ref() else {
            return Ok(false);
        };
        let signer = self.signer.lock().unwrap();
        runtime.observe_event(sequence_number, event_hash, &signer, eligible, Utc::now())
    }

    fn record_audit_storage_failure(&self, request_id: &str, error: &anyhow::Error) {
        let error_text = error.to_string();
        let reason_code = if error_text.contains(AUDIT_STORAGE_CORRUPT) {
            AUDIT_STORAGE_CORRUPT
        } else {
            AUDIT_STORAGE_UNAVAILABLE
        };
        let failure = AuditIntegrityFailure {
            occurred_at: Utc::now().to_rfc3339(),
            request_id: request_id.to_string(),
            reason_code: reason_code.to_string(),
            integrity_state: reason_code.to_string(),
            error: error_text.clone(),
        };

        {
            let mut state = self.integrity_state.lock().unwrap();
            state.health = AuditIntegrityHealth::Critical;
            state.last_failure = Some(failure.clone());
        }

        tracing::error!(
            request_id = %failure.request_id,
            reason_code = %failure.reason_code,
            integrity_state = %failure.integrity_state,
            audit_wal_path = %self.wal_path.display(),
            audit_projection_path = %display_optional_path(self.projection_path.as_deref()),
            last_known_event_hash = %display_hash(self.last_hash().as_deref()),
            error = %failure.error,
            remediation_hint = "Local lab only: stop AXIS, back up audit.wal/audit.log if needed, reset only intentional lab audit files, restart, and rerun smoke. Do not reset production evidence.",
            "critical audit storage failure; AXIS will fail closed"
        );
    }

    fn log_audit_storage_diagnostic(
        &self,
        message: &'static str,
        expected_tail_hash: Option<&str>,
        actual_tail_hash: Option<&str>,
        error: &str,
    ) {
        tracing::error!(
            audit_wal_path = %self.wal_path.display(),
            audit_projection_path = %display_optional_path(self.projection_path.as_deref()),
            last_known_event_hash = %display_hash(expected_tail_hash),
            expected_previous_hash = %display_hash(expected_tail_hash),
            actual_previous_hash = %display_hash(actual_tail_hash),
            error = %error,
            remediation_hint = "Local lab only: stop AXIS, back up audit.wal/audit.log if needed, reset only intentional lab audit files, restart, and rerun smoke. Do not reset production evidence.",
            "{message}"
        );
    }

    fn write_projection(&self, json: &str) {
        let Some(path) = self.projection_path.as_deref() else {
            return;
        };

        if let Err(error) = append_projection_line(path, json) {
            *self.projection_health.lock().unwrap() = ProjectionHealth::Degraded;
            tracing::warn!(
                error = %error,
                path = %path.display(),
                "audit JSONL projection write failed after WAL commit"
            );
        }
    }
}

pub fn compute_audit_event_hash<P: Serialize + Clone>(
    event: &AuditEvent<P>,
) -> serde_json::Result<String> {
    let mut event_for_hash = event.clone();
    event_for_hash.event_hash = None;
    event_for_hash.key_id = None;
    event_for_hash.signature = None;
    let canonical = serde_json::to_string(&event_for_hash)?;
    let hash = Sha256::digest(canonical.as_bytes());
    Ok(format!("{:x}", hash))
}

pub fn redact_sql_for_evidence(sql: &str) -> String {
    normalize_sql(sql)
}

fn ensure_audit_path_writable(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create audit WAL directory before write: {}",
                parent.display()
            )
        })?;
        let metadata = std::fs::metadata(parent).with_context(|| {
            format!(
                "failed to inspect audit WAL directory permissions: {}",
                parent.display()
            )
        })?;
        if !metadata.is_dir() {
            bail!("audit WAL parent is not a directory: {}", parent.display());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            if metadata.permissions().mode() & 0o222 == 0 {
                bail!(
                    "audit WAL directory is not writable by permission bits: {}",
                    parent.display()
                );
            }
        }
    }

    if path.exists() {
        let metadata = std::fs::metadata(path).with_context(|| {
            format!(
                "failed to inspect audit WAL file permissions: {}",
                path.display()
            )
        })?;
        if metadata.is_dir() {
            bail!("audit WAL path points to a directory: {}", path.display());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            if metadata.permissions().mode() & 0o222 == 0 {
                bail!(
                    "audit WAL file is not writable by permission bits: {}",
                    path.display()
                );
            }
        }
    }

    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open audit WAL for append: {}", path.display()))?;

    Ok(())
}

fn load_last_audit_state(path: &Path) -> anyhow::Result<(Option<String>, u64)> {
    if !path.exists() {
        return Ok((None, 0));
    }

    let file = File::open(path).with_context(|| {
        format!(
            "{}: failed to open audit WAL for chain recovery: {}",
            AUDIT_STORAGE_UNAVAILABLE,
            path.display()
        )
    })?;
    let reader = BufReader::new(file);
    let mut previous_hash: Option<String> = None;
    let mut next_sequence_number = 0u64;

    for (line_index, line) in reader.lines().enumerate() {
        let line_number = line_index + 1;
        let line = line.with_context(|| {
            format!(
                "{}: failed to read audit WAL while recovering hash chain: {}",
                AUDIT_STORAGE_UNAVAILABLE,
                path.display()
            )
        })?;
        if !line.trim().is_empty() {
            let (event_hash, declared_sequence_number) =
                validate_wal_record(&line, line_number, previous_hash.as_deref())?;
            // Records written before the sequence_number integrity field existed carry
            // no sequence_number. Preserve that legacy audit history by assigning the
            // expected next sequence number, rather than treating every legacy record
            // as 0 and failing. A record that declares a sequence_number different from
            // the expected monotonic value is still rejected as corruption.
            let sequence_number = declared_sequence_number.unwrap_or(next_sequence_number);
            if sequence_number != next_sequence_number {
                bail!(
                    "{}: audit WAL sequence_number mismatch at line {}",
                    AUDIT_STORAGE_CORRUPT,
                    line_number
                );
            }
            previous_hash = Some(event_hash);
            next_sequence_number = next_sequence_number.saturating_add(1);
        }
    }

    Ok((previous_hash, next_sequence_number))
}

fn load_last_wal_record_hash(path: &Path) -> anyhow::Result<Option<String>> {
    if !path.exists() {
        return Ok(None);
    }

    let line = read_last_non_empty_line(path).with_context(|| {
        format!(
            "{}: failed to read audit WAL tail for validation: {}",
            AUDIT_STORAGE_UNAVAILABLE,
            path.display()
        )
    })?;

    let Some(line) = line else {
        return Ok(None);
    };

    validate_wal_record_hash(&line, 0)
}

fn read_last_non_empty_line(path: &Path) -> anyhow::Result<Option<String>> {
    const CHUNK_SIZE: u64 = 64 * 1024;

    let mut file = File::open(path)?;
    let mut position = file.seek(SeekFrom::End(0))?;
    if position == 0 {
        return Ok(None);
    }

    let mut buffer = Vec::new();
    loop {
        let read_size = CHUNK_SIZE.min(position);
        position -= read_size;
        file.seek(SeekFrom::Start(position))?;
        let mut chunk = vec![0u8; read_size as usize];
        file.read_exact(&mut chunk)?;
        chunk.extend_from_slice(&buffer);
        buffer = chunk;

        let mut end = buffer.len();
        while end > 0 && matches!(buffer[end - 1], b'\n' | b'\r' | b' ' | b'\t') {
            end -= 1;
        }
        if end == 0 {
            if position == 0 {
                return Ok(None);
            }
            continue;
        }

        let start = buffer[..end]
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map(|index| index + 1)
            .unwrap_or(0);
        if start > 0 || position == 0 {
            let line = String::from_utf8(buffer[start..end].to_vec()).map_err(|error| {
                anyhow!(
                    "{}: audit WAL tail line is not valid UTF-8: {}",
                    AUDIT_STORAGE_CORRUPT,
                    error
                )
            })?;
            return Ok(Some(line));
        }
    }
}

fn validate_wal_record(
    line: &str,
    line_number: usize,
    expected_previous_hash: Option<&str>,
) -> anyhow::Result<(String, Option<u64>)> {
    let (event_hash, previous_hash, sequence_number) =
        validate_wal_record_parts(line, line_number)?;

    if previous_hash.as_deref() != expected_previous_hash {
        bail!(
            "{}: audit WAL previous_hash mismatch at line {}",
            AUDIT_STORAGE_CORRUPT,
            line_number
        );
    }

    Ok((event_hash, sequence_number))
}

fn validate_wal_record_hash(line: &str, line_number: usize) -> anyhow::Result<Option<String>> {
    validate_wal_record_parts(line, line_number).map(|(event_hash, _, _)| Some(event_hash))
}

fn validate_wal_record_parts(
    line: &str,
    line_number: usize,
) -> anyhow::Result<(String, Option<String>, Option<u64>)> {
    let value: Value = serde_json::from_str(line).map_err(|error| {
        anyhow!(
            "{}: invalid JSON in audit WAL at line {}: {}",
            AUDIT_STORAGE_CORRUPT,
            line_number,
            error
        )
    })?;

    let object = value.as_object().ok_or_else(|| {
        anyhow!(
            "{}: audit WAL event at line {} is not a JSON object",
            AUDIT_STORAGE_CORRUPT,
            line_number
        )
    })?;

    let event_hash = object
        .get("event_hash")
        .and_then(Value::as_str)
        .filter(|hash| !hash.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "{}: audit WAL event at line {} is missing string event_hash",
                AUDIT_STORAGE_CORRUPT,
                line_number
            )
        })?
        .to_string();

    let previous_hash = match object.get("previous_hash") {
        Some(Value::Null) => None,
        Some(Value::String(hash)) => Some(hash.to_string()),
        Some(_) => {
            bail!(
                "{}: audit WAL event at line {} has invalid previous_hash type",
                AUDIT_STORAGE_CORRUPT,
                line_number
            )
        }
        None => {
            bail!(
                "{}: audit WAL event at line {} is missing previous_hash",
                AUDIT_STORAGE_CORRUPT,
                line_number
            )
        }
    };
    let sequence_number = match object.get("sequence_number") {
        Some(Value::Number(value)) => value.as_u64(),
        Some(_) => {
            bail!(
                "{}: audit WAL event at line {} has invalid sequence_number type",
                AUDIT_STORAGE_CORRUPT,
                line_number
            )
        }
        None => None,
    };

    let mut event: AuditEvent = serde_json::from_value(value).map_err(|error| {
        anyhow!(
            "{}: audit WAL event at line {} failed schema validation: {}",
            AUDIT_STORAGE_CORRUPT,
            line_number,
            error
        )
    })?;
    event.event_hash = None;
    let computed_hash = compute_audit_event_hash(&event).map_err(|error| {
        anyhow!(
            "{}: audit WAL event at line {} failed canonicalization: {}",
            AUDIT_STORAGE_CORRUPT,
            line_number,
            error
        )
    })?;

    if computed_hash != event_hash {
        bail!(
            "{}: audit WAL event_hash mismatch at line {}",
            AUDIT_STORAGE_CORRUPT,
            line_number
        );
    }

    Ok((event_hash, previous_hash, sequence_number))
}

fn initialize_projection_path(path: Option<&Path>) -> ProjectionHealth {
    let Some(path) = path else {
        return ProjectionHealth::Disabled;
    };

    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        if let Err(error) = std::fs::create_dir_all(parent) {
            tracing::warn!(
                error = %error,
                path = %parent.display(),
                "audit JSONL projection directory could not be created"
            );
            return ProjectionHealth::Degraded;
        }
    }

    ProjectionHealth::Healthy
}

fn append_projection_line(path: &Path, json: &str) -> anyhow::Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open audit JSONL projection {}", path.display()))?;
    writeln!(file, "{}", json)
        .with_context(|| format!("failed to write audit JSONL projection {}", path.display()))?;
    file.flush()
        .with_context(|| format!("failed to flush audit JSONL projection {}", path.display()))?;
    Ok(())
}

fn display_hash(hash: Option<&str>) -> &str {
    hash.unwrap_or("GENESIS")
}

fn display_optional_path(path: Option<&Path>) -> String {
    path.map(|path| path.display().to_string())
        .unwrap_or_else(|| "disabled".to_string())
}

pub fn request_received_event(context: &RequestContext) -> AuditEvent {
    let mut payload = json!({
        "message": "request context collected",
        "context_source": if context.trusted_context.is_some() {
            "authenticated"
        } else {
            "request_body"
        },
    });
    if let Some(auth_context) = context.trusted_context.as_ref() {
        payload["authenticated_context"] = json!({
            "source": &auth_context.source,
            "issuer": &auth_context.issuer,
            "subject": &auth_context.subject,
            "expiry": auth_context.expiry,
            "actor": &auth_context.actor,
            "tenant": &auth_context.tenant,
            "role": &auth_context.role,
            "environment": &auth_context.environment,
            "app": &auth_context.app,
            "host": &auth_context.host,
            "actor_type": auth_context.actor_type,
        });
    }
    if !context.identity_conflicts.is_empty() {
        payload["identity_conflicts"] = json!(&context.identity_conflicts);
        payload["identity_conflict_detected"] = json!(true);
    }

    create_audit_event(
        context,
        AuditEventType::RequestReceived,
        None,
        None,
        None,
        None,
        None,
        vec![],
        payload,
    )
}

pub fn policy_loaded_event(metadata: &ActivePolicyMetadata) -> AuditEvent {
    let context = policy_audit_context(
        metadata.environment.as_deref().unwrap_or("production"),
        format!("POLICY LOAD {}", metadata.policy_id),
    );
    let mut event = create_audit_event(
        &context,
        AuditEventType::PolicyLoaded,
        None,
        None,
        Some("policy_loaded".to_string()),
        Some(metadata.policy_version.clone()),
        None,
        vec![],
        json!({
            "result": "success",
            "manifest_path": metadata.loaded_from_manifest.display().to_string(),
            "policy_path": metadata.policy_path.display().to_string(),
            "loaded_at": metadata.loaded_at.to_rfc3339(),
            "policy_id": metadata.policy_id,
            "policy_version": metadata.policy_version,
            "policy_sha256": metadata.policy_sha256,
        }),
    );
    event.matched_rule = Some("policy.loaded".to_string());
    event.policy_id = Some(metadata.policy_id.clone());
    event.policy_sha256 = Some(metadata.policy_sha256.clone());
    event.effective_policy_id = Some(active_pg_effective_policy_id(&metadata.policy_sha256));
    event.risk_level = Some(RiskLevel::Low);
    event.explanation =
        Some("Validated policy manifest and activated policy at startup.".to_string());
    event
}

pub fn policy_activation_failed_event(
    manifest_path: &Path,
    reason_code: &str,
    matched_rule: &str,
    explanation: &str,
) -> AuditEvent {
    let context = policy_audit_context("unknown", "POLICY ACTIVATION FAILED");
    let mut event = create_audit_event(
        &context,
        AuditEventType::PolicyActivationFailed,
        None,
        None,
        Some(reason_code.to_string()),
        Some("policy_unavailable".to_string()),
        None,
        vec!["policy_activation_failed".to_string()],
        json!({
            "result": "failed",
            "reason_code": reason_code,
            "manifest_path": manifest_path.display().to_string(),
            "explanation": explanation,
        }),
    );
    event.matched_rule = Some(matched_rule.to_string());
    event.risk_level = Some(RiskLevel::Critical);
    event.explanation = Some(explanation.to_string());
    event
}

pub fn policy_dry_run_passed_event(
    metadata: &ActivePolicyMetadata,
    total_cases: usize,
) -> AuditEvent {
    let context = policy_audit_context(
        metadata.environment.as_deref().unwrap_or("production"),
        format!("POLICY DRY RUN {}", metadata.policy_id),
    );
    let mut event = create_audit_event(
        &context,
        AuditEventType::PolicyDryRunPassed,
        None,
        None,
        Some("policy_dry_run_passed".to_string()),
        Some(metadata.policy_version.clone()),
        None,
        vec![],
        json!({
            "result": "passed",
            "total_cases": total_cases,
            "failed_cases": 0,
            "policy_id": metadata.policy_id,
            "policy_version": metadata.policy_version,
            "policy_sha256": metadata.policy_sha256,
        }),
    );
    event.matched_rule = Some("policy.dry_run_passed".to_string());
    event.policy_id = Some(metadata.policy_id.clone());
    event.policy_sha256 = Some(metadata.policy_sha256.clone());
    event.risk_level = Some(RiskLevel::Low);
    event.explanation = Some("Candidate policy passed activation dry-run corpus.".to_string());
    event
}

pub fn decision_made_event(context: &RequestContext, evaluation: &EvaluationResult) -> AuditEvent {
    create_audit_event(
        context,
        AuditEventType::DecisionMade,
        Some(evaluation.decision),
        Some(evaluation.policy_decision),
        Some(evaluation.reason_code.clone()),
        Some(evaluation.policy_version.clone()),
        Some(&evaluation.explain()),
        evaluation.risk_tags.clone(),
        json!({
            "matched_rule": evaluation.matched_rule.clone(),
            "matched_rule_id": evaluation.matched_rule_id.clone(),
            "operating_mode": evaluation.operating_mode,
        }),
    )
}

fn policy_audit_context(env: &str, sql: impl Into<String>) -> RequestContext {
    system_audit_context(env, sql, "policy_lifecycle")
}

fn system_audit_context(env: &str, sql: impl Into<String>, risk_signal: &str) -> RequestContext {
    let sql = sql.into();
    let normalized = normalize_sql(&sql);
    RequestContext {
        request_id: Uuid::new_v4(),
        actor: "axis-system".to_string(),
        actor_type: Some(ActorType::Service),
        app: "axis".to_string(),
        tenant: "system".to_string(),
        role: "system".to_string(),
        host: "localhost".to_string(),
        env: env.to_string(),
        session_id: None,
        prepared_statement: None,
        sql,
        sql_normalized: normalized.clone(),
        sql_fingerprint: fingerprint_sql(&normalized),
        query_type: QueryType::Write,
        operation: Operation::Unknown,
        target: SqlTarget::default(),
        scope: ScopeEstimate::Unknown,
        risk_signals: vec![risk_signal.to_string()],
        params: None,
        trusted_context: None,
        identity_conflicts: Vec::new(),
    }
}

pub fn pg_hba_drift_detected_event(env: &str, payload: Value) -> AuditEvent {
    let context =
        system_audit_context(env, "PG_HBA DRIFT DETECTED", "pg_hba_external_bypass_drift");
    let mut event = create_audit_event(
        &context,
        AuditEventType::PgHbaDriftDetected,
        None,
        None,
        Some("pg_hba_drift_detected".to_string()),
        None,
        None,
        vec!["pg_hba_external_bypass_drift".to_string()],
        payload,
    );
    event.matched_rule = Some("external.pg_hba.drift".to_string());
    event.risk_level = Some(RiskLevel::Critical);
    event.explanation = Some(
        "AXIS cannot force pg_hba.conf, firewall, security-group, or routing changes; this event records detected bypass-permitting external configuration drift."
            .to_string(),
    );
    event
}

pub fn approval_expired_full_sql_unavailable_event(
    expired: &[crate::approval::store::FullSqlUnavailableMigrationEntry],
) -> AuditEvent {
    let context = system_audit_context(
        "runtime",
        "APPROVAL FULL SQL UNAVAILABLE MIGRATION",
        "approval_expired_full_sql_unavailable",
    );
    let mut event = create_audit_event(
        &context,
        AuditEventType::ApprovalExpiredFullSqlUnavailable,
        None,
        Some(Decision::Block),
        Some("approval_expired_full_sql_unavailable".to_string()),
        None,
        None,
        vec!["approval_full_sql_unavailable".to_string()],
        json!({
            "affected_count": expired.len(),
            "approvals": expired.iter().map(|entry| json!({
                "approval_id": entry.approval_id,
                "previous_status": entry.previous_status,
            })).collect::<Vec<_>>(),
        }),
    );
    event.matched_rule = Some("approval.migration.full_sql_required".to_string());
    event.risk_level = Some(RiskLevel::High);
    event.explanation = Some(
        "Startup migration expired approval records that cannot be safely revealed or executed because their exact SQL is unavailable."
            .to_string(),
    );
    event
}

pub fn checkpoint_anchor_failed_event(
    checkpoint: &SignedCheckpoint,
    sink: &str,
    error_category: &str,
    attempt_count: u64,
    hard_alert: bool,
) -> AuditEvent {
    let context = system_audit_context(
        "runtime",
        "AUDIT CHECKPOINT ANCHOR FAILED",
        "audit_checkpoint_anchor_failure",
    );
    let mut event = create_audit_event(
        &context,
        AuditEventType::AuditCheckpointAnchorFailed,
        None,
        None,
        Some("audit_checkpoint_anchor_failed".to_string()),
        None,
        None,
        vec!["audit_checkpoint_anchor_failure".to_string()],
        json!({
            "checkpoint_sequence_number": checkpoint.sequence_number,
            "checkpoint_event_hash": checkpoint.event_hash,
            "checkpoint_key_id": checkpoint.key_id,
            "sink": sink,
            "error_category": error_category,
            "attempt_count": attempt_count,
            "hard_alert": hard_alert,
            "checkpoint_internal_event": true,
        }),
    );
    event.matched_rule = Some("audit.checkpoint.anchor_failed".to_string());
    event.risk_level = if hard_alert {
        Some(RiskLevel::Critical)
    } else {
        Some(RiskLevel::Medium)
    };
    event.explanation = Some(
        "External checkpoint anchoring failed after the local signed audit WAL remained durable."
            .to_string(),
    );
    event
}

#[allow(
    dead_code,
    reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
)]
pub fn approval_requested_event(
    context: &RequestContext,
    approval_id: &str,
    evaluation: &EvaluationResult,
) -> AuditEvent {
    create_audit_event(
        context,
        AuditEventType::ApprovalRequested,
        Some(Decision::RequireApproval),
        Some(evaluation.policy_decision),
        Some(evaluation.reason_code.clone()),
        Some(evaluation.policy_version.clone()),
        Some(&evaluation.explain()),
        evaluation.risk_tags.clone(),
        json!({
            "approval_id": approval_id,
            "approval": evaluation.approval.clone(),
        }),
    )
}

pub fn approval_created_event(
    context: &RequestContext,
    approval_id: &str,
    evaluation: &EvaluationResult,
    expires_at: &str,
) -> AuditEvent {
    create_audit_event(
        context,
        AuditEventType::ApprovalCreated,
        Some(Decision::RequireApproval),
        Some(evaluation.policy_decision),
        Some(evaluation.reason_code.clone()),
        Some(evaluation.policy_version.clone()),
        Some(&evaluation.explain()),
        evaluation.risk_tags.clone(),
        json!({
            "approval_id": approval_id,
            "execution_status": "NOT_EXECUTED",
            "expires_at": expires_at,
            "approval": evaluation.approval.clone(),
        }),
    )
}

#[allow(
    dead_code,
    reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
)]
pub fn approval_resolved_event(
    context: &RequestContext,
    approval_id: &str,
    approved: bool,
    resolved_by: &str,
    explain: &DecisionExplain,
    original_explain: &DecisionExplain,
) -> AuditEvent {
    create_audit_event(
        context,
        AuditEventType::ApprovalResolved,
        Some(if approved {
            Decision::Allow
        } else {
            Decision::Block
        }),
        Some(Decision::RequireApproval),
        Some(explain.reason_code.clone()),
        Some(explain.policy_version.clone()),
        Some(explain),
        context.risk_signals.clone(),
        json!({
            "approval_id": approval_id,
            "approved": approved,
            "resolved_by": resolved_by,
            "original_reason_code": original_explain.reason_code.clone(),
            "original_matched_rule": original_explain.matched_rule.clone(),
            "original_risk_level": original_explain.risk_level,
            "original_explanation": original_explain.explanation.clone(),
        }),
    )
}

pub fn approval_resolved_state_event(
    context: &RequestContext,
    approval_id: &str,
    approved: bool,
    resolved_by: &str,
    explain: &DecisionExplain,
    original_explain: &DecisionExplain,
) -> AuditEvent {
    create_audit_event(
        context,
        if approved {
            AuditEventType::ApprovalResolvedApproved
        } else {
            AuditEventType::ApprovalResolvedRejected
        },
        Some(if approved {
            Decision::Allow
        } else {
            Decision::Block
        }),
        Some(Decision::RequireApproval),
        Some(explain.reason_code.clone()),
        Some(explain.policy_version.clone()),
        Some(explain),
        context.risk_signals.clone(),
        json!({
            "approval_id": approval_id,
            "approved": approved,
            "resolved_by": resolved_by,
            "execution_status": "NOT_EXECUTED",
            "original_reason_code": original_explain.reason_code.clone(),
            "original_matched_rule": original_explain.matched_rule.clone(),
            "original_risk_level": original_explain.risk_level,
            "original_explanation": original_explain.explanation.clone(),
        }),
    )
}

pub fn approval_sql_revealed_event(
    context: &RequestContext,
    approval_id: &str,
    revealed_by: &str,
) -> AuditEvent {
    let mut event = create_audit_event(
        context,
        AuditEventType::ApprovalSqlRevealed,
        None,
        Some(Decision::RequireApproval),
        Some("approval_sql_revealed".to_string()),
        None,
        None,
        context.risk_signals.clone(),
        json!({
            "approval_id": approval_id,
            "revealed_by": revealed_by,
            "access_type": "full_sql",
        }),
    );
    event.matched_rule = Some("approval.full_sql.authorized_reveal".to_string());
    event.explanation = Some(
        "An authenticated operator viewed the exact SQL for an approval decision.".to_string(),
    );
    event
}

pub fn approval_sql_reveal_denied_event(
    context: &RequestContext,
    approval_id: &str,
    reason: &str,
) -> AuditEvent {
    let mut event = create_audit_event(
        context,
        AuditEventType::ApprovalSqlRevealDenied,
        Some(Decision::Block),
        Some(Decision::RequireApproval),
        Some("approval_sql_reveal_denied".to_string()),
        None,
        None,
        context.risk_signals.clone(),
        json!({
            "approval_id": approval_id,
            "access_type": "full_sql",
            "denial_reason": reason,
        }),
    );
    event.matched_rule = Some("approval.full_sql.identity_proof_required".to_string());
    event.explanation = Some(
        "Exact SQL reveal was denied because operator identity proof validation failed."
            .to_string(),
    );
    event
}

pub fn approval_retry_blocked_event(
    context: &RequestContext,
    approval_id: &str,
    reason_code: &str,
    explain: &DecisionExplain,
) -> AuditEvent {
    create_audit_event(
        context,
        AuditEventType::ApprovalRetryBlocked,
        Some(Decision::Block),
        Some(Decision::RequireApproval),
        Some(reason_code.to_string()),
        Some(explain.policy_version.clone()),
        Some(explain),
        context.risk_signals.clone(),
        json!({
            "approval_id": approval_id,
            "execution_status": "NOT_EXECUTED",
            "blocked_reason": reason_code,
        }),
    )
}

pub fn approval_execution_attempted_event(
    context: &RequestContext,
    approval_id: &str,
    explain: &DecisionExplain,
) -> AuditEvent {
    create_audit_event(
        context,
        AuditEventType::ApprovalExecutionAttempted,
        Some(Decision::Allow),
        Some(Decision::RequireApproval),
        Some("approval_execution_attempted".to_string()),
        Some(explain.policy_version.clone()),
        Some(explain),
        context.risk_signals.clone(),
        json!({
            "approval_id": approval_id,
            "execution_status": "EXECUTING",
        }),
    )
}

pub fn approval_execution_succeeded_event(
    context: &RequestContext,
    approval_id: &str,
    explain: &DecisionExplain,
    row_count: u64,
) -> AuditEvent {
    create_audit_event(
        context,
        AuditEventType::ApprovalExecutionSucceeded,
        Some(Decision::Allow),
        Some(Decision::RequireApproval),
        Some("approval_execution_succeeded".to_string()),
        Some(explain.policy_version.clone()),
        Some(explain),
        context.risk_signals.clone(),
        json!({
            "approval_id": approval_id,
            "execution_status": "EXECUTED",
            "row_count": row_count,
        }),
    )
}

pub fn approval_execution_failed_event(
    context: &RequestContext,
    approval_id: &str,
    explain: &DecisionExplain,
    reason_code: &str,
    error: &str,
    execution_status: &str,
) -> AuditEvent {
    create_audit_event(
        context,
        AuditEventType::ApprovalExecutionFailed,
        Some(Decision::Block),
        Some(Decision::RequireApproval),
        Some(reason_code.to_string()),
        Some(explain.policy_version.clone()),
        Some(explain),
        context.risk_signals.clone(),
        json!({
            "approval_id": approval_id,
            "execution_status": execution_status,
            "error": error,
        }),
    )
}

pub fn approval_stale_execution_event(
    context: &RequestContext,
    approval_id: &str,
    explain: &DecisionExplain,
    marked_failed: bool,
) -> AuditEvent {
    create_audit_event(
        context,
        if marked_failed {
            AuditEventType::ApprovalStaleExecutionMarkedFailed
        } else {
            AuditEventType::ApprovalStaleExecutionDetected
        },
        Some(Decision::Block),
        Some(Decision::RequireApproval),
        Some("stale_execution_detected_on_startup".to_string()),
        Some(explain.policy_version.clone()),
        Some(explain),
        context.risk_signals.clone(),
        json!({
            "approval_id": approval_id,
            "execution_status": if marked_failed { "EXECUTION_FAILED" } else { "EXECUTING" },
        }),
    )
}

pub fn query_executed_event(
    context: &RequestContext,
    decision: Decision,
    policy_decision: Decision,
    reason_code: &str,
    policy_version: &str,
    explain: &DecisionExplain,
    row_count: u64,
) -> AuditEvent {
    create_audit_event(
        context,
        AuditEventType::ExecutionSucceeded,
        Some(decision),
        Some(policy_decision),
        Some(reason_code.to_string()),
        Some(policy_version.to_string()),
        Some(explain),
        context.risk_signals.clone(),
        json!({
            "row_count": row_count,
        }),
    )
}

pub fn execution_failed_event(
    context: &RequestContext,
    decision: Decision,
    policy_decision: Decision,
    reason_code: &str,
    policy_version: &str,
    explain: &DecisionExplain,
    error: &str,
) -> AuditEvent {
    create_audit_event(
        context,
        AuditEventType::ExecutionFailed,
        Some(decision),
        Some(policy_decision),
        Some(reason_code.to_string()),
        Some(policy_version.to_string()),
        Some(explain),
        context.risk_signals.clone(),
        json!({
            "error": error,
        }),
    )
}

pub fn execution_unknown_event(
    context: &RequestContext,
    decision: Decision,
    policy_decision: Decision,
    policy_version: &str,
    explain: &DecisionExplain,
    error: &str,
) -> AuditEvent {
    create_audit_event(
        context,
        AuditEventType::ExecutionUnknown,
        Some(decision),
        Some(policy_decision),
        Some(EXECUTION_RESULT_UNKNOWN.to_string()),
        Some(policy_version.to_string()),
        Some(explain),
        context.risk_signals.clone(),
        json!({
            "error": error,
        }),
    )
}

pub fn query_blocked_event(
    context: &RequestContext,
    decision: Decision,
    policy_decision: Decision,
    reason_code: &str,
    policy_version: &str,
    explain: &DecisionExplain,
    response_status: u16,
) -> AuditEvent {
    create_audit_event(
        context,
        AuditEventType::QueryBlocked,
        Some(decision),
        Some(policy_decision),
        Some(reason_code.to_string()),
        Some(policy_version.to_string()),
        Some(explain),
        context.risk_signals.clone(),
        json!({
            "response_status": response_status,
        }),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
)]
pub fn response_sent_event(
    context: &RequestContext,
    decision: Decision,
    policy_decision: Decision,
    reason_code: &str,
    policy_version: &str,
    explain: &DecisionExplain,
    response_status: u16,
    approval_id: Option<&str>,
) -> AuditEvent {
    create_audit_event(
        context,
        AuditEventType::ResponseSent,
        Some(decision),
        Some(policy_decision),
        Some(reason_code.to_string()),
        Some(policy_version.to_string()),
        Some(explain),
        context.risk_signals.clone(),
        json!({
            "response_status": response_status,
            "approval_id": approval_id,
        }),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
)]
pub fn create_audit_event(
    context: &RequestContext,
    event_type: AuditEventType,
    decision: Option<Decision>,
    policy_decision: Option<Decision>,
    reason_code: Option<String>,
    policy_version: Option<String>,
    explain: Option<&DecisionExplain>,
    risk_tags: Vec<String>,
    payload: Value,
) -> AuditEvent {
    // Never trust a caller-provided normalized projection for audit evidence.
    // Recompute it at the evidence boundary so utility/DDL statements that
    // libpg_query does not parameterize cannot carry literals into the WAL.
    let safe_sql = normalize_sql_with_status(&context.sql);
    let safe_fingerprint = fingerprint_sql(&safe_sql.sql_normalized);
    let explain_decision = explain.map(|explain| explain.decision);
    let explain_reason_code = explain.map(|explain| explain.reason_code.clone());
    let explain_policy_version = explain.map(|explain| explain.policy_version.clone());
    let explain_policy_id = explain.and_then(|explain| explain.policy_id.clone());
    let explain_policy_sha256 = explain.and_then(|explain| explain.policy_sha256.clone());
    let explain_effective_policy_id = explain
        .and_then(|explain| explain.effective_policy_id.clone())
        .or_else(|| {
            explain_policy_sha256
                .as_deref()
                .map(active_pg_effective_policy_id)
        });
    let occurred_at = Utc::now().to_rfc3339();
    let final_reason_code = explain_reason_code.or(reason_code);
    let approval_id = payload
        .get("approval_id")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let execution_status = payload
        .get("execution_status")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    AuditEvent {
        event_id: Uuid::new_v4().to_string(),
        request_id: context.request_id.to_string(),
        event_type,
        occurred_at: occurred_at.clone(),
        timestamp: occurred_at,
        recorded_at: Utc::now().to_rfc3339(),
        actor: context.actor.clone(),
        actor_type: context.actor_type,
        app: context.app.clone(),
        tenant: context.tenant.clone(),
        role: context.role.clone(),
        host: context.host.clone(),
        env: context.env.clone(),
        session_id: context.session_id.clone(),
        prepared_statement: context.prepared_statement.clone(),
        sql: SqlEvidence {
            operation: format!("{:?}", context.operation),
            classifier: format!("{:?}", context.query_type),
            fingerprint: safe_fingerprint.clone(),
            normalized: safe_sql.sql_normalized.clone(),
            raw: safe_sql.sql_normalized,
            params: None,
        },
        sql_fingerprint: Some(safe_fingerprint),
        approval_id,
        execution_status,
        target: json!(context.target),
        scope: format!("{:?}", context.scope),
        risk_signals: risk_tags,
        decision: explain_decision.or(decision),
        policy_decision,
        reason_code: final_reason_code.clone(),
        reason: final_reason_code,
        matched_rule: explain.map(|explain| explain.matched_rule.clone()),
        policy_version: explain_policy_version.or(policy_version),
        policy_id: explain_policy_id,
        policy_sha256: explain_policy_sha256,
        effective_policy_id: explain_effective_policy_id,
        build_commit: Some(env!("AXIS_GIT_COMMIT").to_string()),
        risk_level: explain.map(|explain| explain.risk_level),
        explanation: explain.map(|explain| explain.explanation.clone()),
        classification: explain.map(|explain| explain.classification.clone()),
        payload,
        sequence_number: None,
        key_id: None,
        signature: None,
        previous_hash: None,
        event_hash: None,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    use base64::engine::general_purpose;
    use base64::Engine;
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    use super::{
        request_received_event, AuditIntegrityHealth, AuditLogger, ProjectionHealth,
        AUDIT_STORAGE_CORRUPT,
    };
    use crate::audit::signing::{
        epoch_log_path_for_wal, fail_next_epoch_sync_for_wal_path_for_tests, load_epoch_log,
    };
    use crate::audit::verifier::test_support::{
        read_events, request_context, temp_audit_log, valid_audit_log,
    };
    use crate::audit::verifier::verify_audit_log;

    #[test]
    fn restart_continues_hash_chain_from_last_event() {
        let audit_log = valid_audit_log(1);
        let events_before = read_events(&audit_log.path);
        let previous_last_hash = events_before[0]["event_hash"].as_str().unwrap().to_string();

        let logger = AuditLogger::new(&audit_log.path).expect("restart audit logger");
        assert_eq!(
            logger.last_hash().as_deref(),
            Some(previous_last_hash.as_str())
        );
        logger
            .log(request_received_event(&request_context(2)))
            .expect("append after restart");

        let events_after = read_events(&audit_log.path);
        assert_eq!(events_after.len(), 2);
        assert_eq!(
            events_after[1]["previous_hash"].as_str(),
            Some(previous_last_hash.as_str())
        );
    }

    #[test]
    fn corrupt_wal_fails_fast_on_startup() {
        let audit_log = temp_audit_log();
        fs::write(
            &audit_log.path,
            serde_json::to_string(&json!({
                "event_id": "bad",
                "previous_hash": null,
            }))
            .unwrap(),
        )
        .expect("write corrupt WAL");

        let error = match AuditLogger::new(&audit_log.path) {
            Ok(_) => panic!("corrupt WAL must fail"),
            Err(error) => error,
        };

        assert!(error.to_string().contains(AUDIT_STORAGE_CORRUPT));
    }

    #[test]
    fn projection_failure_does_not_replace_wal_success() {
        let audit_log = temp_audit_log();
        let projection_dir = audit_log.path.parent().unwrap().join("projection-is-dir");
        fs::create_dir_all(&projection_dir).expect("create projection directory");
        let logger = AuditLogger::with_projection(&audit_log.path, Some(&projection_dir))
            .expect("create audit logger");

        logger
            .log(request_received_event(&request_context(1)))
            .expect("WAL commit should succeed even when projection fails");

        let events = read_events(&audit_log.path);
        assert_eq!(events.len(), 1);
        assert_eq!(logger.projection_health(), ProjectionHealth::Degraded);
        assert_eq!(
            logger.integrity_snapshot().health,
            AuditIntegrityHealth::Healthy
        );
    }

    #[test]
    fn missing_audit_signing_key_path_fails_startup() {
        let audit_log = temp_audit_log();
        let missing = audit_log.path.parent().unwrap().join("missing-key.json");

        let error = match AuditLogger::with_projection_and_signing_key_path(
            &audit_log.path,
            None,
            &missing,
        ) {
            Ok(_) => panic!("missing signing key must fail"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("audit_signing_key_unavailable"));
    }

    #[test]
    fn key_rotation_appends_epochs_and_restart_verifies_historical_events() {
        let audit_log = temp_audit_log();
        let dir = audit_log.path.parent().unwrap();
        let first_key = dir.join("audit-key-a.json");
        let second_key = dir.join("audit-key-b.json");
        write_private_key_file(&first_key, [1u8; 32]);
        write_private_key_file(&second_key, [2u8; 32]);

        {
            let logger = AuditLogger::with_projection_and_signing_key_path(
                &audit_log.path,
                None,
                &first_key,
            )
            .expect("first signer");
            logger
                .log(request_received_event(&request_context(1)))
                .expect("first event");
        }
        {
            let logger = AuditLogger::with_projection_and_signing_key_path(
                &audit_log.path,
                None,
                &second_key,
            )
            .expect("rotated signer");
            logger
                .log(request_received_event(&request_context(2)))
                .expect("second event");
        }

        let epochs = load_epoch_log(&epoch_log_path_for_wal(&audit_log.path)).expect("epochs");
        assert_eq!(epochs.len(), 2);
        let events = read_events(&audit_log.path);
        assert_ne!(events[0]["key_id"], events[1]["key_id"]);

        let report = verify_audit_log(&audit_log.path).expect("verify signed rotated WAL");
        assert!(report.ok);
        assert_eq!(report.verified_events, 2);
    }

    #[test]
    fn duplicate_epoch_records_fail_startup_safely() {
        let audit_log = temp_audit_log();
        let dir = audit_log.path.parent().unwrap();
        let key_path = dir.join("audit-key.json");
        write_private_key_file(&key_path, [3u8; 32]);
        {
            let logger =
                AuditLogger::with_projection_and_signing_key_path(&audit_log.path, None, &key_path)
                    .expect("initial signer");
            logger
                .log(request_received_event(&request_context(1)))
                .expect("event");
        }
        let epochs_path = epoch_log_path_for_wal(&audit_log.path);
        let contents = fs::read_to_string(&epochs_path).expect("read epochs");
        fs::write(&epochs_path, format!("{contents}{contents}")).expect("duplicate epochs");

        let error = match AuditLogger::with_projection_and_signing_key_path(
            &audit_log.path,
            None,
            &key_path,
        ) {
            Ok(_) => panic!("duplicate epochs must fail"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("duplicate key_id"));
    }

    #[test]
    fn new_signing_epoch_must_sync_before_signer_is_usable() {
        let audit_log = temp_audit_log();
        let key_path = audit_log.path.parent().unwrap().join("audit-key.json");
        write_private_key_file(&key_path, [4u8; 32]);

        fail_next_epoch_sync_for_wal_path_for_tests(&audit_log.path);
        let error = match AuditLogger::with_projection_and_signing_key_path(
            &audit_log.path,
            None,
            &key_path,
        ) {
            Ok(logger) => {
                logger
                    .log(request_received_event(&request_context(1)))
                    .expect("mutation allowed signing with an unsynced epoch");
                panic!("new signer must not be usable when epoch fsync fails");
            }
            Err(error) => error,
        };

        assert!(
            error
                .to_string()
                .contains("audit_epoch_log_unavailable: forced epoch fsync failure"),
            "{error}"
        );
        assert!(
            !audit_log.path.exists()
                || fs::read_to_string(&audit_log.path)
                    .expect("read WAL after failed signer startup")
                    .is_empty(),
            "failed epoch fsync must not leave a signed event in the WAL"
        );
    }

    fn write_private_key_file(path: &std::path::Path, seed: [u8; 32]) {
        let signing_key = SigningKey::from_bytes(&seed);
        let public_key = signing_key.verifying_key().to_bytes();
        let value = json!({
            "schema": "axis.evidence.ed25519.private_key.v1",
            "algorithm": "ed25519",
            "key_id": "",
            "private_key_seed_b64": general_purpose::STANDARD.encode(seed),
            "public_key_b64": general_purpose::STANDARD.encode(public_key),
            "created_at": "2026-07-12T00:00:00Z",
        });
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options.open(path).expect("create private key fixture");
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .expect("set private key fixture permissions");
        serde_json::to_writer_pretty(file, &value).expect("write private key fixture");
    }
}
