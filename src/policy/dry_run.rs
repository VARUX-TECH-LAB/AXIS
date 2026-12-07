use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::config::OperatingMode;
use crate::gate::classifier::{
    analyze_sql, fingerprint_sql, normalize_sql, ClassificationError, Operation, QueryType,
    ScopeEstimate, SqlTarget,
};
use crate::gate::pg_catalog::CatalogResolver;
use crate::gate::types::ActorType;
use crate::gate::types::RequestContext;
use crate::policy::evaluator::Decision;
use crate::policy::loader::Policy;
use crate::policy::types::RiskLevel;
use crate::session::parser::{parse_prepared_command, PreparedCommand, PreparedParseError};
use crate::session::types::{PreparedCommandType, PreparedStatementContext};
use axis_policy::evaluator::PolicyEvaluator;

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDryRunMode {
    Current,
    Candidate,
}

impl PolicyDryRunMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Candidate => "candidate",
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct PolicyDryRunPayload {
    pub mode: PolicyDryRunMode,
    #[serde(default)]
    pub policy: Option<Value>,
    pub request: PolicyDryRunSqlRequest,
}

#[derive(Debug, Deserialize, Clone)]
pub struct PolicyDryRunSqlRequest {
    pub actor: String,
    #[serde(default)]
    pub actor_type: Option<ActorType>,
    pub app: String,
    pub tenant: String,
    pub role: String,
    pub host: String,
    pub env: String,
    #[serde(default)]
    pub session_id: Option<String>,
    pub sql: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct PolicyDryRunResult {
    pub ok: bool,
    pub mode: String,
    pub policy_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
    pub decision: Decision,
    pub reason: String,
    pub reason_code: String,
    pub matched_rule: String,
    pub risk_level: RiskLevel,
    pub explanation: String,
    pub sql_fingerprint: String,
    pub classification: DryRunClassification,
    pub matched_rules: Vec<DryRunMatchedRule>,
    pub would_execute: bool,
    pub audit_written: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prepared_statement: Option<PreparedStatementContext>,
}

#[derive(Debug, Serialize, Clone)]
pub struct DryRunClassification {
    pub operation: Operation,
    pub query_type: QueryType,
    pub scope: ScopeEstimate,
    pub risk: String,
    pub target: SqlTarget,
    pub risk_signals: Vec<String>,
}

#[derive(Debug, Serialize, Clone)]
pub struct DryRunMatchedRule {
    pub rule_id: String,
    pub action: Decision,
    pub reason: String,
}

pub fn dry_run_policy(
    policy: &Policy,
    mode: &PolicyDryRunMode,
    request: PolicyDryRunSqlRequest,
    operating_mode: OperatingMode,
    default_db: &str,
) -> PolicyDryRunResult {
    dry_run_policy_with_catalog(
        policy,
        mode,
        request,
        operating_mode,
        default_db,
        PreviewCatalog::default(),
    )
}

/// Evidence must belong to the same backend/session as the request being previewed.
#[derive(Default, Clone, Copy)]
pub struct PreviewCatalog<'a> {
    pub resolver: Option<&'a CatalogResolver>,
    pub parameter_status: Option<&'a str>,
    pub role: Option<&'a str>,
}

pub fn dry_run_policy_with_catalog(
    policy: &Policy,
    mode: &PolicyDryRunMode,
    request: PolicyDryRunSqlRequest,
    operating_mode: OperatingMode,
    default_db: &str,
    catalog: PreviewCatalog<'_>,
) -> PolicyDryRunResult {
    dry_run_with_evaluation(
        policy,
        mode,
        request,
        operating_mode,
        default_db,
        Evaluation::Preview(catalog),
    )
}

/// Activation measures the least restrictive policy behavior. Runtime IR and
/// Unknown floors depend on backend evidence and only tighten; applying them
/// here would hide unsafe ALLOW-all policies. Preserve the legacy evaluator.
pub fn dry_run_policy_only(
    policy: &Policy,
    mode: &PolicyDryRunMode,
    request: PolicyDryRunSqlRequest,
    operating_mode: OperatingMode,
    default_db: &str,
) -> PolicyDryRunResult {
    dry_run_with_evaluation(
        policy,
        mode,
        request,
        operating_mode,
        default_db,
        Evaluation::PolicyOnly,
    )
}

#[derive(Clone, Copy)]
enum Evaluation<'a> {
    PolicyOnly,
    Preview(PreviewCatalog<'a>),
}

fn evaluate_policy_only(
    evaluator: &PolicyEvaluator<'_>,
    context: &RequestContext,
    mode: OperatingMode,
) -> axis_policy::evaluator::EvaluationResult {
    evaluator.evaluate(context, mode)
}

fn dry_run_with_evaluation(
    policy: &Policy,
    mode: &PolicyDryRunMode,
    request: PolicyDryRunSqlRequest,
    operating_mode: OperatingMode,
    default_db: &str,
    evaluation: Evaluation<'_>,
) -> PolicyDryRunResult {
    match parse_prepared_command(&request.sql) {
        Ok(PreparedCommand::NotPreparedCommand) => {}
        Ok(PreparedCommand::Prepare {
            name, inner_sql, ..
        }) => {
            return dry_run_prepare(
                policy,
                mode,
                request,
                operating_mode,
                default_db,
                name,
                inner_sql,
                evaluation,
            );
        }
        Ok(PreparedCommand::Execute { name, .. }) => {
            let has_session_id = request.session_id.is_some();
            return dry_run_prepared_block(
                policy,
                mode,
                request,
                default_db,
                PreparedCommandType::Execute,
                Some(name),
                if has_session_id {
                    "unresolved_prepared_statement"
                } else {
                    "missing_session_id_for_execute"
                },
                if has_session_id {
                    "session.unresolved_prepared_statement"
                } else {
                    "session.missing_session_id"
                },
                RiskLevel::Critical,
                if has_session_id {
                    "Prepared statement could not be resolved for this dry-run request."
                } else {
                    "EXECUTE requires a session_id so the prepared statement can be resolved."
                },
                Some(false),
            );
        }
        Ok(PreparedCommand::Deallocate { name }) => {
            return dry_run_deallocate(policy, mode, request, default_db, Some(name));
        }
        Ok(PreparedCommand::DeallocateAll) => {
            return dry_run_deallocate(policy, mode, request, default_db, None);
        }
        Err(error) => {
            return dry_run_prepared_parse_error(policy, mode, request, default_db, error);
        }
    }

    let analysis = match analyze_sql(&request.sql, &request.env, default_db) {
        Ok(analysis) => analysis,
        Err(error) => {
            let normalized = normalize_sql(&request.sql);
            return PolicyDryRunResult {
                ok: true,
                mode: mode.as_str().to_string(),
                policy_version: policy.version().to_string(),
                policy_id: None,
                policy_sha256: None,
                decision: Decision::Block,
                reason: classification_reason_code(&error),
                reason_code: classification_reason_code(&error),
                matched_rule: classification_matched_rule(&error).to_string(),
                risk_level: RiskLevel::Critical,
                explanation: classification_explanation(&error).to_string(),
                sql_fingerprint: fingerprint_sql(&normalized),
                classification: DryRunClassification {
                    operation: Operation::Unknown,
                    query_type: QueryType::Write,
                    scope: ScopeEstimate::Unknown,
                    risk: "critical".to_string(),
                    target: SqlTarget {
                        db: Some(default_db.to_string()),
                        ..SqlTarget::default()
                    },
                    risk_signals: vec!["sql_rejected".to_string()],
                },
                matched_rules: Vec::new(),
                would_execute: false,
                audit_written: false,
                session_id: request.session_id,
                prepared_statement: None,
            };
        }
    };

    let context = RequestContext {
        request_id: Uuid::new_v4(),
        actor: request.actor,
        actor_type: request.actor_type,
        app: request.app,
        tenant: request.tenant,
        role: request.role,
        host: request.host,
        env: request.env,
        session_id: request.session_id,
        prepared_statement: None,
        sql: request.sql,
        sql_normalized: analysis.sql_normalized.clone(),
        sql_fingerprint: analysis.sql_fingerprint.clone(),
        query_type: analysis.query_type,
        operation: analysis.operation,
        target: analysis.target.clone(),
        scope: analysis.scope,
        risk_signals: analysis.risk_signals.clone(),
        params: None,
        trusted_context: None,
        identity_conflicts: Vec::new(),
    };

    let evaluator = PolicyEvaluator::new(policy);
    let evaluation = match evaluation {
        Evaluation::PolicyOnly => evaluate_policy_only(&evaluator, &context, operating_mode),
        Evaluation::Preview(catalog) => crate::gate::pg_policy_bridge::evaluate_pg_with_evaluator(
            &context,
            &evaluator,
            operating_mode,
            catalog.resolver,
            catalog.parameter_status,
            catalog.role,
        ),
    };
    let matched_rules = evaluation
        .matched_rule_id
        .as_ref()
        .and_then(|rule_id| {
            policy
                .write_rules
                .iter()
                .find(|rule| rule.id == *rule_id)
                .map(|rule| DryRunMatchedRule {
                    rule_id: rule.id.clone(),
                    action: rule.decision,
                    reason: rule.reason_code.clone(),
                })
        })
        .into_iter()
        .collect();

    PolicyDryRunResult {
        ok: true,
        mode: mode.as_str().to_string(),
        policy_version: policy.version().to_string(),
        policy_id: None,
        policy_sha256: None,
        decision: evaluation.decision,
        reason: evaluation.reason_code.clone(),
        reason_code: evaluation.reason_code,
        matched_rule: evaluation.matched_rule,
        risk_level: evaluation.risk_level,
        explanation: evaluation.explanation,
        sql_fingerprint: context.sql_fingerprint,
        classification: DryRunClassification {
            operation: context.operation,
            query_type: context.query_type,
            scope: context.scope,
            risk: risk_label(&context.risk_signals, context.operation, context.scope),
            target: context.target,
            risk_signals: context.risk_signals,
        },
        matched_rules,
        would_execute: false,
        audit_written: false,
        session_id: context.session_id,
        prepared_statement: context.prepared_statement,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared preview and policy-only registration preserve legacy context construction"
)]
fn dry_run_prepare(
    policy: &Policy,
    mode: &PolicyDryRunMode,
    request: PolicyDryRunSqlRequest,
    operating_mode: OperatingMode,
    default_db: &str,
    name: String,
    inner_sql: String,
    evaluation: Evaluation<'_>,
) -> PolicyDryRunResult {
    if request.session_id.is_none() {
        return dry_run_prepared_block(
            policy,
            mode,
            request,
            default_db,
            PreparedCommandType::Prepare,
            Some(name),
            "missing_session_id_for_prepare",
            "session.missing_session_id",
            RiskLevel::High,
            "PREPARE requires a session_id so statement state is scoped.",
            None,
        );
    }

    let analysis = match analyze_sql(&inner_sql, &request.env, default_db) {
        Ok(analysis) => analysis,
        Err(error) => {
            return dry_run_classification_block(
                policy,
                mode,
                request,
                default_db,
                Some(PreparedStatementContext::new(PreparedCommandType::Prepare).with_name(name)),
                &error,
            );
        }
    };

    let prepared_statement = Some(
        PreparedStatementContext::new(PreparedCommandType::Prepare)
            .with_name(name)
            .with_session_id(request.session_id.clone().expect("session_id checked")),
    );
    let context = RequestContext {
        request_id: Uuid::new_v4(),
        actor: request.actor,
        actor_type: request.actor_type,
        app: request.app,
        tenant: request.tenant,
        role: request.role,
        host: request.host,
        env: request.env,
        session_id: request.session_id,
        prepared_statement,
        sql: inner_sql,
        sql_normalized: analysis.sql_normalized.clone(),
        sql_fingerprint: analysis.sql_fingerprint.clone(),
        query_type: analysis.query_type,
        operation: analysis.operation,
        target: analysis.target.clone(),
        scope: analysis.scope,
        risk_signals: analysis.risk_signals.clone(),
        params: None,
        trusted_context: None,
        identity_conflicts: Vec::new(),
    };
    let evaluator = PolicyEvaluator::new(policy);
    let evaluation = match evaluation {
        Evaluation::PolicyOnly => evaluate_policy_only(&evaluator, &context, operating_mode),
        Evaluation::Preview(catalog) => crate::gate::pg_policy_bridge::evaluate_pg_with_evaluator(
            &context,
            &evaluator,
            operating_mode,
            catalog.resolver,
            catalog.parameter_status,
            catalog.role,
        ),
    };
    let mut prepared_statement = context.prepared_statement.clone();
    if let Some(prepared) = prepared_statement.as_mut() {
        prepared.resolved = Some(true);
        prepared.original_sql_fingerprint = Some(context.sql_fingerprint.clone());
        prepared.original_operation = Some(context.operation);
        prepared.original_query_type = Some(context.query_type);
        prepared.original_risk_level = Some(evaluation.risk_level);
    }

    PolicyDryRunResult {
        ok: true,
        mode: mode.as_str().to_string(),
        policy_version: policy.version().to_string(),
        policy_id: None,
        policy_sha256: None,
        decision: Decision::Allow,
        reason: "prepared_statement_registered".to_string(),
        reason_code: "prepared_statement_registered".to_string(),
        matched_rule: "session.prepare_registered".to_string(),
        risk_level: evaluation.risk_level,
        explanation: "Prepared statement registered for this dry-run session; execution would be evaluated against policy.".to_string(),
        sql_fingerprint: context.sql_fingerprint,
        classification: DryRunClassification {
            operation: context.operation,
            query_type: context.query_type,
            scope: context.scope,
            risk: risk_label(&context.risk_signals, context.operation, context.scope),
            target: context.target,
            risk_signals: context.risk_signals,
        },
        matched_rules: Vec::new(),
        would_execute: false,
        audit_written: false,
        session_id: context.session_id,
        prepared_statement,
    }
}

fn dry_run_deallocate(
    policy: &Policy,
    mode: &PolicyDryRunMode,
    request: PolicyDryRunSqlRequest,
    default_db: &str,
    name: Option<String>,
) -> PolicyDryRunResult {
    if request.session_id.is_none() {
        return dry_run_prepared_block(
            policy,
            mode,
            request,
            default_db,
            if name.is_some() {
                PreparedCommandType::Deallocate
            } else {
                PreparedCommandType::DeallocateAll
            },
            name,
            "missing_session_id_for_deallocate",
            "session.missing_session_id",
            RiskLevel::High,
            "DEALLOCATE requires a session_id so statement state is scoped.",
            None,
        );
    }

    let command = if name.is_some() {
        PreparedCommandType::Deallocate
    } else {
        PreparedCommandType::DeallocateAll
    };
    let mut prepared = PreparedStatementContext::new(command)
        .with_session_id(request.session_id.clone().expect("session_id checked"));
    if let Some(name) = name {
        prepared = prepared.with_name(name);
    }
    let normalized = normalize_sql(&request.sql);
    PolicyDryRunResult {
        ok: true,
        mode: mode.as_str().to_string(),
        policy_version: policy.version().to_string(),
        policy_id: None,
        policy_sha256: None,
        decision: Decision::Allow,
        reason: if command == PreparedCommandType::Deallocate {
            "prepared_statement_deallocated"
        } else {
            "prepared_session_cleared"
        }
        .to_string(),
        reason_code: if command == PreparedCommandType::Deallocate {
            "prepared_statement_deallocated"
        } else {
            "prepared_session_cleared"
        }
        .to_string(),
        matched_rule: if command == PreparedCommandType::Deallocate {
            "session.deallocate"
        } else {
            "session.deallocate_all"
        }
        .to_string(),
        risk_level: RiskLevel::Low,
        explanation: "Prepared statement metadata would be removed for this dry-run request."
            .to_string(),
        sql_fingerprint: fingerprint_sql(&normalized),
        classification: DryRunClassification {
            operation: Operation::Unknown,
            query_type: QueryType::Read,
            scope: ScopeEstimate::Unknown,
            risk: "low".to_string(),
            target: SqlTarget {
                db: Some(default_db.to_string()),
                ..SqlTarget::default()
            },
            risk_signals: vec![],
        },
        matched_rules: Vec::new(),
        would_execute: false,
        audit_written: false,
        session_id: request.session_id,
        prepared_statement: Some(prepared),
    }
}

fn dry_run_prepared_parse_error(
    policy: &Policy,
    mode: &PolicyDryRunMode,
    request: PolicyDryRunSqlRequest,
    default_db: &str,
    error: PreparedParseError,
) -> PolicyDryRunResult {
    dry_run_prepared_block(
        policy,
        mode,
        request,
        default_db,
        error.command_type(),
        None,
        error.reason_code(),
        error.matched_rule(),
        RiskLevel::Critical,
        error.explanation(),
        None,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
)]
fn dry_run_prepared_block(
    policy: &Policy,
    mode: &PolicyDryRunMode,
    request: PolicyDryRunSqlRequest,
    default_db: &str,
    command: PreparedCommandType,
    name: Option<String>,
    reason_code: &str,
    matched_rule: &str,
    risk_level: RiskLevel,
    explanation: &str,
    resolved: Option<bool>,
) -> PolicyDryRunResult {
    let normalized = normalize_sql(&request.sql);
    let mut prepared = PreparedStatementContext::new(command);
    if let Some(name) = name {
        prepared = prepared.with_name(name);
    }
    if let Some(session_id) = request.session_id.clone() {
        prepared = prepared.with_session_id(session_id);
    }
    prepared.resolved = resolved;

    PolicyDryRunResult {
        ok: true,
        mode: mode.as_str().to_string(),
        policy_version: policy.version().to_string(),
        policy_id: None,
        policy_sha256: None,
        decision: Decision::Block,
        reason: reason_code.to_string(),
        reason_code: reason_code.to_string(),
        matched_rule: matched_rule.to_string(),
        risk_level,
        explanation: explanation.to_string(),
        sql_fingerprint: fingerprint_sql(&normalized),
        classification: DryRunClassification {
            operation: Operation::Unknown,
            query_type: QueryType::Write,
            scope: ScopeEstimate::Unknown,
            risk: "critical".to_string(),
            target: SqlTarget {
                db: Some(default_db.to_string()),
                ..SqlTarget::default()
            },
            risk_signals: vec!["prepared_statement_rejected".to_string()],
        },
        matched_rules: Vec::new(),
        would_execute: false,
        audit_written: false,
        session_id: request.session_id,
        prepared_statement: Some(prepared),
    }
}

fn dry_run_classification_block(
    policy: &Policy,
    mode: &PolicyDryRunMode,
    request: PolicyDryRunSqlRequest,
    default_db: &str,
    prepared_statement: Option<PreparedStatementContext>,
    error: &ClassificationError,
) -> PolicyDryRunResult {
    let normalized = normalize_sql(&request.sql);
    PolicyDryRunResult {
        ok: true,
        mode: mode.as_str().to_string(),
        policy_version: policy.version().to_string(),
        policy_id: None,
        policy_sha256: None,
        decision: Decision::Block,
        reason: classification_reason_code(error),
        reason_code: classification_reason_code(error),
        matched_rule: classification_matched_rule(error).to_string(),
        risk_level: RiskLevel::Critical,
        explanation: classification_explanation(error).to_string(),
        sql_fingerprint: fingerprint_sql(&normalized),
        classification: DryRunClassification {
            operation: Operation::Unknown,
            query_type: QueryType::Write,
            scope: ScopeEstimate::Unknown,
            risk: "critical".to_string(),
            target: SqlTarget {
                db: Some(default_db.to_string()),
                ..SqlTarget::default()
            },
            risk_signals: vec!["sql_rejected".to_string()],
        },
        matched_rules: Vec::new(),
        would_execute: false,
        audit_written: false,
        session_id: request.session_id,
        prepared_statement,
    }
}

fn risk_label(risk_signals: &[String], operation: Operation, scope: ScopeEstimate) -> String {
    if operation == Operation::Ddl
        || risk_signals.iter().any(|signal| {
            matches!(
                signal.as_str(),
                "delete_without_where" | "unknown_target" | "unknown_scope"
            )
        })
    {
        "high".to_string()
    } else if matches!(scope, ScopeEstimate::Batch)
        || risk_signals.iter().any(|signal| {
            matches!(
                signal.as_str(),
                "prod_write" | "bulk_operation" | "cross_schema"
            )
        })
    {
        "medium".to_string()
    } else {
        "low".to_string()
    }
}

fn classification_reason_code(err: &ClassificationError) -> String {
    match err {
        ClassificationError::Empty => "sql_empty".to_string(),
        ClassificationError::MultipleStatements => "multi_statement_rejected".to_string(),
        ClassificationError::Parse(_) => "PARSE_REJECTED_UNTRUSTED_INPUT".to_string(),
        ClassificationError::Ambiguous(_) => "ambiguous_classification".to_string(),
        ClassificationError::Unsupported(_) => "unsupported_sql_shape".to_string(),
    }
}

fn classification_matched_rule(err: &ClassificationError) -> &'static str {
    match err {
        ClassificationError::MultipleStatements => "parser.multi_statement_rejected",
        ClassificationError::Empty => "parser.sql_empty",
        ClassificationError::Parse(_) => "parser.parse_rejected_untrusted_input",
        ClassificationError::Ambiguous(_) => "parser.ambiguous_classification",
        ClassificationError::Unsupported(_) => "parser.unsupported_sql_shape",
    }
}

fn classification_explanation(err: &ClassificationError) -> &'static str {
    match err {
        ClassificationError::MultipleStatements => "Multiple SQL statements are not allowed.",
        ClassificationError::Empty => "SQL is empty and cannot be safely classified.",
        ClassificationError::Parse(_) => {
            "SQL normalization or parsing failed and was blocked as untrusted input."
        }
        ClassificationError::Ambiguous(_) => "SQL classification was ambiguous.",
        ClassificationError::Unsupported(_) => {
            "SQL shape is unsupported and cannot be safely classified."
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{dry_run_policy, PolicyDryRunMode, PolicyDryRunSqlRequest};
    use crate::config::OperatingMode;
    use crate::policy::loader::Policy;
    use crate::policy::types::Decision;

    fn policy() -> Policy {
        serde_json::from_value(json!({
            "schema_version": "1.0",
            "policy_version": "dry-run-v1",
            "defaults": {"read": "ALLOW", "write": "BLOCK", "ddl": "REQUIRE_APPROVAL"},
            "write_rules": [
                {
                    "id": "prod_delete_guard",
                    "enabled": true,
                    "match": {"env": ["prod"], "operation": ["DELETE"]},
                    "decision": "BLOCK",
                    "reason_code": "prod_delete_block"
                }
            ]
        }))
        .expect("policy")
    }

    fn request(sql: &str) -> PolicyDryRunSqlRequest {
        PolicyDryRunSqlRequest {
            actor: "alice".to_string(),
            actor_type: Some(crate::gate::types::ActorType::Human),
            app: "unit-test".to_string(),
            tenant: "tenant-a".to_string(),
            role: "developer".to_string(),
            host: "localhost".to_string(),
            env: "prod".to_string(),
            session_id: None,
            sql: sql.to_string(),
        }
    }

    #[test]
    fn current_policy_dry_run_does_not_execute_or_audit() {
        let result = dry_run_policy(
            &policy(),
            &PolicyDryRunMode::Current,
            request("DELETE FROM users WHERE id = 1"),
            OperatingMode::Enforce,
            "prod_main",
        );

        assert_eq!(result.decision, Decision::Block);
        assert!(!result.would_execute);
        assert!(!result.audit_written);
    }

    #[test]
    fn candidate_policy_dry_run_is_deterministic() {
        let first = dry_run_policy(
            &policy(),
            &PolicyDryRunMode::Candidate,
            request("UPDATE users SET name = 'a' WHERE id = 1"),
            OperatingMode::Enforce,
            "prod_main",
        );
        let second = dry_run_policy(
            &policy(),
            &PolicyDryRunMode::Candidate,
            request("UPDATE users SET name = 'b' WHERE id = 2"),
            OperatingMode::Enforce,
            "prod_main",
        );

        assert_eq!(first.decision, second.decision);
        assert_eq!(first.sql_fingerprint, second.sql_fingerprint);
        assert!(!first.would_execute);
    }

    #[test]
    fn unsupported_sql_fails_safe() {
        let result = dry_run_policy(
            &policy(),
            &PolicyDryRunMode::Current,
            request("VACUUM"),
            OperatingMode::Enforce,
            "prod_main",
        );

        assert_eq!(result.decision, Decision::Block);
        assert!(matches!(
            result.reason.as_str(),
            "unsupported_sql_shape" | "PARSE_REJECTED_UNTRUSTED_INPUT" | "ambiguous_classification"
        ));
        assert!(!result.would_execute);
    }
}
