use crate::gate::classifier::{fingerprint_sql, Operation, QueryType, ScopeEstimate, SqlTarget};
use crate::gate::masking::{mask_pg_sql, PG_SQL_MASKER};
use crate::gate::types::{ActorType, RequestContext};
use crate::policy::effective_policy::active_pg_effective_policy_id;
use crate::policy::evaluator::EvaluationResult;
use crate::policy::manifest::ActivePolicyMetadata;
use crate::policy::types::{Decision, DecisionExplain, RiskLevel};
#[cfg(feature = "crash-test-hooks")]
use anyhow::Context;
pub use axis_audit::logger::*;
use axis_contract::masking::{MaskContext, SqlMasker};
use chrono::Utc;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

use super::checkpoint::{CheckpointConfig, CheckpointRuntime, SignedCheckpoint};

pub struct AuditLogger {
    core: Arc<axis_audit::AuditLogger>,
    checkpoint_runtime: Mutex<Option<CheckpointRuntime>>,
}
impl std::ops::Deref for AuditLogger {
    type Target = axis_audit::AuditLogger;
    fn deref(&self) -> &Self::Target {
        &self.core
    }
}
impl AuditLogger {
    fn wrap(core: axis_audit::AuditLogger) -> Self {
        Self {
            core: Arc::new(core),
            checkpoint_runtime: Mutex::new(None),
        }
    }
    pub fn wal_writer(&self) -> Arc<axis_audit::AuditLogger> {
        self.core.clone()
    }
    pub fn new(path: &Path) -> anyhow::Result<Self> {
        axis_audit::AuditLogger::new(path).map(Self::wrap)
    }
    pub fn with_projection(path: &Path, projection: Option<&Path>) -> anyhow::Result<Self> {
        axis_audit::AuditLogger::with_projection(path, projection).map(Self::wrap)
    }
    pub fn with_projection_and_signing_key_path(
        path: &Path,
        projection: Option<&Path>,
        key: &Path,
    ) -> anyhow::Result<Self> {
        axis_audit::AuditLogger::with_projection_and_signing_key_path(path, projection, key)
            .map(Self::wrap)
    }
    pub fn enable_checkpoints(self: &Arc<Self>, config: CheckpointConfig) -> anyhow::Result<()> {
        if !config.enabled() {
            tracing::warn!("audit checkpoint anchoring is disabled because no webhook or file replica sink is configured");
            return Ok(());
        }
        *self.checkpoint_runtime.lock().unwrap() =
            Some(CheckpointRuntime::start(config, self.clone())?);
        Ok(())
    }
    pub fn log(&self, event: AuditEvent) -> anyhow::Result<String> {
        let event = self.core.commit_event(event)?;
        self.observe_checkpoint_event(&event)?;
        Ok(event.event_id)
    }

    /// Optional post-WAL checkpoint observation. Event data received here is
    /// never accepted as authority for an ApprovalReceipt.
    pub(crate) fn observe_checkpoint_event(&self, event: &AuditEvent) -> anyhow::Result<()> {
        let eligible = !matches!(
            event.event_type,
            AuditEventType::AuditCheckpointAnchorFailed
        );
        let dispatched = if let Some(runtime) = self.checkpoint_runtime.lock().unwrap().as_ref() {
            match runtime.observe_event(
                event.sequence_number.unwrap(),
                event.event_hash.as_deref().unwrap(),
                &self.core,
                eligible,
                Utc::now(),
            ) {
                Ok(value) => value,
                Err(error) => {
                    tracing::warn!(%error, "audit checkpoint enqueue failed after local WAL commit");
                    false
                }
            }
        } else {
            false
        };
        #[cfg(not(feature = "crash-test-hooks"))]
        let _ = dispatched;
        #[cfg(feature = "crash-test-hooks")]
        if dispatched {
            super::crash_test_hooks::pause_if_armed(super::crash_test_hooks::CrashBoundary::C07)
                .context("crash_test_hook_c07_failed")?;
        }
        Ok(())
    }
}
/// PostgreSQL evidence redaction, through the PG adapter's masker (Phase 7B).
pub fn redact_sql_for_evidence(sql: &str) -> String {
    mask_pg_sql(sql).into_string()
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
    let normalized = mask_pg_sql(&sql).into_string();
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
    create_audit_event_with_masker(
        &PG_SQL_MASKER,
        context,
        event_type,
        decision,
        policy_decision,
        reason_code,
        policy_version,
        explain,
        risk_tags,
        payload,
    )
}

/// Phase 7B: the evidence boundary masks SQL only through the protocol
/// adapter's [`SqlMasker`]; this layer never calls a dialect parser itself.
#[expect(
    clippy::too_many_arguments,
    reason = "same explicit security context as create_audit_event plus the adapter masker"
)]
pub fn create_audit_event_with_masker(
    masker: &dyn SqlMasker,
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
    // Recompute it at the evidence boundary with the adapter's masker so
    // statements the dialect parser cannot safely parameterize fail closed.
    let safe_sql = masker.mask(&context.sql, &MaskContext::default());
    let safe_fingerprint = fingerprint_sql(safe_sql.as_str());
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
            normalized: safe_sql.as_str().to_string(),
            raw: safe_sql.into_string(),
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
