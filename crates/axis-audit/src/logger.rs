use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::SystemTime;

use anyhow::{anyhow, bail, Context};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::signing::{timestamp_unix_nanos, AuditSigner};
use axis_contract::{
    ActorType, Decision, DecisionClassification, LegacyRequestContext as RequestContext,
    PreparedStatementContext, RiskLevel,
};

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
    RunStarted,
    PriorRunUnclean,
    RunClosedClean,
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
    #[serde(rename = "AXIS_SEARCH_PATH_PROBED")]
    PgwireSearchPathProbed,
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
    writer_id: Uuid,
    wal_path: PathBuf,
    projection_path: Option<PathBuf>,
    state: Mutex<AuditState>,
    signer: Mutex<AuditSigner>,
    projection_health: Mutex<ProjectionHealth>,
    integrity_state: Mutex<AuditIntegrityState>,
    #[cfg(any(test, feature = "test-support"))]
    fail_commits: AtomicBool,
    #[cfg(any(test, feature = "test-support"))]
    successful_commits: AtomicUsize,
    #[cfg(any(test, feature = "test-support"))]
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
            writer_id: Uuid::new_v4(),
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
            projection_health: Mutex::new(projection_health),
            integrity_state: Mutex::new(AuditIntegrityState {
                health: AuditIntegrityHealth::Healthy,
                last_failure: None,
            }),
            #[cfg(any(test, feature = "test-support"))]
            fail_commits: AtomicBool::new(false),
            #[cfg(any(test, feature = "test-support"))]
            successful_commits: AtomicUsize::new(0),
            #[cfg(any(test, feature = "test-support"))]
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

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_fail_commits(&self, fail: bool) {
        self.fail_commits.store(fail, Ordering::SeqCst);
    }

    #[cfg(any(test, feature = "test-support"))]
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
        self.commit_event(event).map(|event| event.event_id)
    }

    /// Returns the actual signed event after the mandatory WAL sync. This value
    /// is evidence data, never authority to construct an ApprovalReceipt.
    pub fn commit_event(&self, event: AuditEvent) -> anyhow::Result<AuditEvent> {
        if matches!(
            event.event_type,
            AuditEventType::RunStarted
                | AuditEventType::PriorRunUnclean
                | AuditEventType::RunClosedClean
        ) {
            bail!("run boundary requires the concrete run API");
        }
        self.commit_internal(event)
    }

    fn commit_internal(&self, event: AuditEvent) -> anyhow::Result<AuditEvent> {
        let request_id = event.request_id.clone();
        match self.log_inner(event) {
            Ok(event_id) => Ok(event_id),
            Err(error) => {
                self.record_audit_storage_failure(&request_id, &error);
                Err(error)
            }
        }
    }

    fn log_inner(&self, mut event: AuditEvent) -> anyhow::Result<AuditEvent> {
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

        event.recorded_at = Utc::now().to_rfc3339();
        #[cfg(test)]
        if let Some(fixed) = FIXED_COMMIT_TIME.with(|clock| clock.borrow().clone()) {
            event.recorded_at = fixed;
        }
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

        let json = serde_json::to_string(&event)?;
        #[cfg(feature = "crash-test-hooks")]
        super::crash_test_hooks::pause_if_armed(super::crash_test_hooks::CrashBoundary::C03)
            .context("crash_test_hook_c03_failed")?;
        let append_offset = state.file.metadata()?.len();
        let append_result: anyhow::Result<()> = (|| {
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
            #[cfg(any(test, feature = "test-support"))]
            if self.fail_commits.load(Ordering::SeqCst) {
                bail!(
                    "{}: injected audit WAL commit failure",
                    AUDIT_STORAGE_UNAVAILABLE
                );
            }
            #[cfg(any(test, feature = "test-support"))]
            if let Some(fail_after) = *self.fail_after_successful_commits.lock().unwrap() {
                if self.successful_commits.load(Ordering::SeqCst) >= fail_after {
                    bail!(
                        "{}: injected audit WAL commit failure after {} successful commits",
                        AUDIT_STORAGE_UNAVAILABLE,
                        fail_after
                    );
                }
            }

            state.file.sync_all().with_context(|| {
                format!(
                    "{}: failed to fsync audit WAL event",
                    AUDIT_STORAGE_UNAVAILABLE
                )
            })?;
            Ok(())
        })();
        if let Err(error) = append_result {
            // A failed append/flush/sync cannot leave a partial JSONL record.
            // Rollback failure is reported as well; never issue a receipt.
            state
                .file
                .set_len(append_offset)
                .and_then(|()| state.file.sync_all())
                .context("audit WAL append failed and rollback could not be synced")?;
            return Err(error);
        }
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

        #[cfg(any(test, feature = "test-support"))]
        self.successful_commits.fetch_add(1, Ordering::SeqCst);

        self.write_projection(&json);
        Ok(event)
    }

    pub fn signed_checkpoint(
        &self,
        sequence_number: u64,
        event_hash: &str,
        now: chrono::DateTime<Utc>,
    ) -> anyhow::Result<super::checkpoint::SignedCheckpoint> {
        super::checkpoint::sign_checkpoint(
            &self.signer.lock().unwrap(),
            sequence_number,
            event_hash,
            now,
        )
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

/// Move-only proof of a signed approval committed to the configured WAL.
/// The deployment chooses that file and key; configuration correctness is not
/// certified by this capability.
#[derive(Debug)]
#[must_use]
pub struct ApprovalReceipt {
    event_hash: String,
    wire_hash: String,
    session_id: String,
}
impl ApprovalReceipt {
    pub fn event_hash(&self) -> &str {
        &self.event_hash
    }
    pub fn wire_hash(&self) -> &str {
        &self.wire_hash
    }
    pub fn session_id(&self) -> &str {
        &self.session_id
    }
}
impl AuditLogger {
    /// Only this concrete writer issues receipts, after commit_event's sync_all.
    /// Protocol payload remains exactly the existing mysql_protocol_event format.
    pub fn commit_approval(
        &self,
        event: AuditEvent,
        session_id: &str,
    ) -> anyhow::Result<ApprovalReceipt> {
        let payload = &event.payload;
        let evidence = payload;
        if !matches!(event.event_type, AuditEventType::MysqlProtocolEvent)
            || payload["event_type"] != "ApprovalGranted"
            || evidence["approval_outcome"] != "approved"
            || evidence["operator_identity"].as_str().is_none()
            || evidence["jti"].as_str().is_none()
            || session_id.is_empty()
        {
            bail!("not an authenticated approval-granted event");
        }
        let wire_hash = evidence["wire_hash"]
            .as_str()
            .filter(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| anyhow!("approval wire hash missing or malformed"))?
            .to_owned();
        // Session binding is part of the serialized, signed envelope.
        if event.session_id.as_deref() != Some(session_id) {
            bail!("approval session mismatch");
        }
        let committed = self.commit_event(event)?;
        Ok(ApprovalReceipt {
            event_hash: committed.event_hash.expect("committed event hash"),
            wire_hash,
            session_id: session_id.to_owned(),
        })
    }
}

/// Issued only after the concrete WAL flush/sync; consumed by clean close.
/// No public constructor, Clone, Copy or Deserialize implementation.
#[derive(Debug)]
pub struct RunFlushReceipt {
    writer_id: Uuid,
    run_id: String,
}

impl AuditLogger {
    pub fn start_run(
        &self,
        template: &AuditEvent,
        run_id: &str,
    ) -> anyhow::Result<Vec<AuditEvent>> {
        if run_id.is_empty() {
            bail!("empty run identity");
        }
        let mut pending = std::collections::BTreeSet::new();
        for line in BufReader::new(File::open(&self.wal_path)?).lines() {
            let event: AuditEvent = serde_json::from_str(&line?)?;
            match event.event_type {
                AuditEventType::RunStarted => {
                    if let Some(id) = event.payload["run_id"].as_str() {
                        pending.insert(id.to_owned());
                    }
                }
                AuditEventType::RunClosedClean => {
                    if let Some(id) = event.payload["run_id"].as_str() {
                        pending.remove(id);
                    }
                }
                AuditEventType::PriorRunUnclean => {
                    if let Some(id) = event.payload["prior_run_id"].as_str() {
                        pending.remove(id);
                    }
                }
                _ => {}
            }
        }
        let mut committed = Vec::new();
        for prior in pending {
            let mut event = run_event(template, AuditEventType::PriorRunUnclean, run_id);
            event.payload["prior_run_id"] = Value::String(prior);
            event.payload["permit_sequence_coverage"] = Value::String("unknown".into());
            event.payload["lost_events"] = Value::String("unknown".into());
            committed.push(self.commit_internal(event)?);
        }
        let mut started = run_event(template, AuditEventType::RunStarted, run_id);
        // Additive MySQL run metadata; historical envelope serialization is unchanged.
        for key in ["mysql_digest_salt", "mysql_digest_algorithm"] {
            if let Some(value) = template.payload.get(key) {
                started.payload[key] = value.clone();
            }
        }
        committed.push(self.commit_internal(started)?);
        Ok(committed)
    }

    pub fn flush_for_run(&self, run_id: &str) -> anyhow::Result<RunFlushReceipt> {
        self.ensure_writable()?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("audit state poisoned"))?;
        state.file.flush()?;
        #[cfg(any(test, feature = "test-support"))]
        if self.fail_commits.load(Ordering::SeqCst) {
            bail!("injected WAL flush failure");
        }
        state.file.sync_all()?;
        Ok(RunFlushReceipt {
            writer_id: self.writer_id,
            run_id: run_id.to_owned(),
        })
    }

    pub fn close_run(
        &self,
        template: &AuditEvent,
        flushed: RunFlushReceipt,
    ) -> anyhow::Result<AuditEvent> {
        if flushed.writer_id != self.writer_id {
            bail!("run flush receipt belongs to another writer");
        }
        let mut event = run_event(template, AuditEventType::RunClosedClean, &flushed.run_id);
        event.payload["flush_acknowledged"] = Value::Bool(true);
        self.commit_internal(event)
    }
}
fn run_event(template: &AuditEvent, kind: AuditEventType, run_id: &str) -> AuditEvent {
    let mut event = template.clone();
    event.event_type = kind;
    event.event_id = Uuid::new_v4().to_string();
    event.occurred_at = Utc::now().to_rfc3339();
    event.timestamp = event.occurred_at.clone();
    event.payload = serde_json::json!({"run_id": run_id});
    event
}

#[cfg(test)]
thread_local! { static FIXED_COMMIT_TIME: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) }; }
#[cfg(test)]
#[test]
fn fixed_wal_bytes() {
    use base64::Engine;
    let out = std::path::PathBuf::from(std::env::var("AXIS_C0_WAL_OUT").unwrap_or_else(|_| {
        std::env::temp_dir()
            .join(format!("axis-fixed-wal-{}", Uuid::new_v4()))
            .to_string_lossy()
            .into_owned()
    }));
    std::fs::create_dir_all(&out).unwrap();
    let wal = out.join("fixed.wal");
    let _ = std::fs::remove_file(&wal);
    let public = ed25519_dalek::SigningKey::from_bytes(&[42; 32])
        .verifying_key()
        .to_bytes();
    let epoch = serde_json::json!({"schema":"axis.audit.signing_epoch.v1", "algorithm":"ed25519", "key_id":"11111111-2222-4333-8444-555555555555", "public_key_b64":base64::engine::general_purpose::STANDARD.encode(public), "activated_at":"2026-01-01T00:00:00Z"});
    std::fs::write(
        super::signing::epoch_log_path_for_wal(&wal),
        format!("{}\n", epoch),
    )
    .unwrap();
    let logger = AuditLogger::new(&wal).unwrap();
    let source = include_str!("../../../tests/fixtures/audit-historical-v0/audit.log");
    for (i, line) in source.lines().take(4).enumerate() {
        let event: AuditEvent = serde_json::from_str(line).unwrap();
        FIXED_COMMIT_TIME
            .with(|clock| *clock.borrow_mut() = Some(format!("2026-01-01T00:00:0{i}+00:00")));
        logger.log(event).unwrap();
    }
    FIXED_COMMIT_TIME.with(|clock| *clock.borrow_mut() = None);
    assert_eq!(
        std::fs::read(&wal).unwrap(),
        include_bytes!("../tests/fixtures/fixed-before.wal")
    );
    println!(
        "fixed_wal_bytes={} last_hash={:?}",
        std::fs::metadata(&wal).unwrap().len(),
        logger.last_hash()
    );
}
