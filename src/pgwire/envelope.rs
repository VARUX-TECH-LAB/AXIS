use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::gate::classifier::{
    analyze_sql, fingerprint_sql, normalize_sql, ClassificationError, Operation, QueryType,
    ScopeEstimate, SqlAnalysis, SqlCommandKind, SqlTarget,
};
use crate::gate::types::RequestContext;
use crate::pgwire::state::PgSessionState;
use crate::policy::types::{Decision, DecisionExplain, RiskLevel};

#[derive(Debug, Clone)]
pub struct PgwireSessionMetadata {
    pub session_id: String,
    pub client_addr: String,
    pub target_database: Option<String>,
    pub unauthenticated_claimed_db_user: Option<String>,
    pub application_name_client_claimed: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AxisRequestEnvelope {
    pub request_id: String,
    pub source: &'static str,
    pub query_mode: &'static str,
    pub client_addr: String,
    pub target_database: Option<String>,
    pub unauthenticated_claimed_db_user: Option<String>,
    pub application_name_client_claimed: Option<String>,
    pub transaction_state: String,
    pub sql_hash: String,
    pub sql_text: String,
    pub normalized_sql: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone)]
pub struct EnvelopeBuild {
    pub envelope: AxisRequestEnvelope,
    pub context: RequestContext,
}

#[derive(Debug, Clone)]
pub struct ClassificationFailure {
    pub envelope: AxisRequestEnvelope,
    pub context: RequestContext,
    pub reason_code: String,
    pub matched_rule: String,
    pub explanation: String,
}

#[expect(
    clippy::result_large_err,
    reason = "existing API returns structured failure context; boxing/refactor deferred to avoid changing error semantics during Round 6"
)]
pub fn build_envelope(
    sql: &str,
    metadata: &PgwireSessionMetadata,
    transaction_state: PgSessionState,
    default_db: &str,
) -> Result<EnvelopeBuild, ClassificationFailure> {
    build_envelope_for_mode(sql, metadata, transaction_state, default_db, "simple")
}

#[expect(
    clippy::result_large_err,
    reason = "existing API returns structured failure context; boxing/refactor deferred to avoid changing error semantics during Round 6"
)]
pub fn build_envelope_for_mode(
    sql: &str,
    metadata: &PgwireSessionMetadata,
    transaction_state: PgSessionState,
    default_db: &str,
    query_mode: &'static str,
) -> Result<EnvelopeBuild, ClassificationFailure> {
    let request_id = Uuid::new_v4();
    let normalized_sql = normalize_sql(sql);
    let fingerprint = fingerprint_sql(&normalized_sql);
    let sql_hash = format!("sha256:{:x}", Sha256::digest(sql.as_bytes()));

    match analyze_sql(
        sql,
        "prod",
        metadata.target_database.as_deref().unwrap_or(default_db),
    ) {
        Ok(analysis) => {
            let envelope = request_envelope(
                request_id,
                sql,
                metadata,
                transaction_state,
                sql_hash,
                analysis.sql_normalized.clone(),
                analysis.sql_fingerprint.clone(),
                query_mode,
            );
            let context = request_context(
                request_id,
                sql,
                metadata,
                analysis,
                metadata.target_database.as_deref().unwrap_or(default_db),
            );
            Ok(EnvelopeBuild { envelope, context })
        }
        Err(error) => {
            let analysis = fallback_analysis(
                normalized_sql.clone(),
                fingerprint.clone(),
                metadata.target_database.as_deref().unwrap_or(default_db),
            );
            let envelope = request_envelope(
                request_id,
                sql,
                metadata,
                transaction_state,
                sql_hash,
                normalized_sql,
                fingerprint,
                query_mode,
            );
            let context = request_context(
                request_id,
                sql,
                metadata,
                analysis,
                metadata.target_database.as_deref().unwrap_or(default_db),
            );
            let (reason_code, matched_rule, explanation) = classification_failure_parts(&error);
            Err(ClassificationFailure {
                envelope,
                context,
                reason_code,
                matched_rule,
                explanation,
            })
        }
    }
}

pub fn build_envelope_from_analysis(
    sql: &str,
    metadata: &PgwireSessionMetadata,
    transaction_state: PgSessionState,
    default_db: &str,
    query_mode: &'static str,
    analysis: SqlAnalysis,
) -> EnvelopeBuild {
    let request_id = Uuid::new_v4();
    let sql_hash = format!("sha256:{:x}", Sha256::digest(sql.as_bytes()));
    let envelope = request_envelope(
        request_id,
        sql,
        metadata,
        transaction_state,
        sql_hash,
        analysis.sql_normalized.clone(),
        analysis.sql_fingerprint.clone(),
        query_mode,
    );
    let context = request_context(
        request_id,
        sql,
        metadata,
        analysis,
        metadata.target_database.as_deref().unwrap_or(default_db),
    );
    EnvelopeBuild { envelope, context }
}

pub fn classification_explain(
    failure: &ClassificationFailure,
    policy_version: &str,
    policy_id: &str,
    policy_sha256: &str,
) -> DecisionExplain {
    DecisionExplain::new(
        Decision::Block,
        failure.reason_code.clone(),
        failure.matched_rule.clone(),
        policy_version,
        RiskLevel::Critical,
        failure.explanation.clone(),
        failure.context.classification_summary(),
    )
    .with_policy_integrity(policy_id, policy_sha256)
}

#[expect(
    clippy::too_many_arguments,
    reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
)]
fn request_envelope(
    request_id: Uuid,
    sql: &str,
    metadata: &PgwireSessionMetadata,
    transaction_state: PgSessionState,
    sql_hash: String,
    normalized_sql: String,
    fingerprint: String,
    query_mode: &'static str,
) -> AxisRequestEnvelope {
    AxisRequestEnvelope {
        request_id: request_id.to_string(),
        source: "pgwire",
        query_mode,
        client_addr: metadata.client_addr.clone(),
        target_database: metadata.target_database.clone(),
        unauthenticated_claimed_db_user: metadata.unauthenticated_claimed_db_user.clone(),
        application_name_client_claimed: metadata.application_name_client_claimed.clone(),
        transaction_state: transaction_state.label().to_string(),
        sql_hash,
        sql_text: sql.to_string(),
        normalized_sql,
        fingerprint,
    }
}

fn request_context(
    request_id: Uuid,
    sql: &str,
    metadata: &PgwireSessionMetadata,
    analysis: SqlAnalysis,
    default_db: &str,
) -> RequestContext {
    let claimed_user = metadata
        .unauthenticated_claimed_db_user
        .clone()
        .unwrap_or_else(|| "unknown".to_string());
    RequestContext {
        request_id,
        actor: format!("pgwire-unauthenticated:{claimed_user}"),
        actor_type: None,
        app: metadata
            .application_name_client_claimed
            .clone()
            .unwrap_or_else(|| "pgwire-lab-client".to_string()),
        tenant: "unknown".to_string(),
        role: claimed_user,
        host: metadata.client_addr.clone(),
        env: "prod".to_string(),
        session_id: Some(metadata.session_id.clone()),
        prepared_statement: None,
        sql: sql.to_string(),
        sql_normalized: analysis.sql_normalized,
        sql_fingerprint: analysis.sql_fingerprint,
        query_type: analysis.query_type,
        operation: analysis.operation,
        target: if analysis.target.db.is_some() {
            analysis.target
        } else {
            SqlTarget {
                db: Some(default_db.to_string()),
                ..analysis.target
            }
        },
        scope: analysis.scope,
        risk_signals: analysis.risk_signals,
        params: None,
        trusted_context: None,
        identity_conflicts: Vec::new(),
    }
}

fn fallback_analysis(
    normalized_sql: String,
    sql_fingerprint: String,
    default_db: &str,
) -> SqlAnalysis {
    SqlAnalysis {
        query_type: QueryType::Write,
        operation: Operation::Unknown,
        command_kind: SqlCommandKind::Unknown,
        target: SqlTarget {
            db: Some(default_db.to_string()),
            ..SqlTarget::default()
        },
        scope: ScopeEstimate::Unknown,
        risk_signals: vec!["unsupported_sql_shape".to_string()],
        sql_normalized: normalized_sql,
        sql_fingerprint,
    }
}

fn classification_failure_parts(error: &ClassificationError) -> (String, String, String) {
    match error {
        ClassificationError::Empty => (
            "empty_sql".to_string(),
            "parser.empty_sql".to_string(),
            "SQL is empty and cannot be safely classified.".to_string(),
        ),
        ClassificationError::MultipleStatements => (
            "multi_statement_rejected".to_string(),
            "parser.multi_statement_rejected".to_string(),
            "Multiple SQL statements are not allowed in the Native PG Simple Query PoC."
                .to_string(),
        ),
        ClassificationError::Parse(_) => (
            "PARSE_REJECTED_UNTRUSTED_INPUT".to_string(),
            "parser.parse_rejected_untrusted_input".to_string(),
            "SQL normalization or parsing failed and the request was blocked as untrusted input."
                .to_string(),
        ),
        ClassificationError::Ambiguous(_) => (
            "ambiguous_classification".to_string(),
            "parser.ambiguous_classification".to_string(),
            "SQL classification was ambiguous.".to_string(),
        ),
        ClassificationError::Unsupported(kind)
            if kind.contains("write-like") || kind.contains("locking") =>
        {
            (
                "unsafe_read_shape".to_string(),
                "parser.unsafe_read_shape".to_string(),
                "Read-like SQL has write-capable or locking behavior.".to_string(),
            )
        }
        ClassificationError::Unsupported(kind)
            if kind.starts_with("disallowed_session_parameter:") =>
        {
            (
                kind.clone(),
                "parser.disallowed_session_parameter".to_string(),
                "Session parameter is not on the AXIS pgwire GUC whitelist.".to_string(),
            )
        }
        ClassificationError::Unsupported(_) => (
            "unsupported_sql_shape".to_string(),
            "parser.unsupported_sql_shape".to_string(),
            "SQL shape is unsupported and cannot be safely classified.".to_string(),
        ),
    }
}
