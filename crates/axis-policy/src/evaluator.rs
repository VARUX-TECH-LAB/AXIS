use crate::effective_policy::active_pg_effective_policy_id;
use crate::loader::{ApprovalPolicy, Policy, TargetMatch, WriteRule};
pub use crate::types::Decision;
use crate::types::{DecisionClassification, DecisionExplain, RiskLevel};
use crate::ActivePolicy;
use axis_contract::{
    ActorType, LegacyRequestContext as RequestContext, OperatingMode, Operation, QueryType,
    ScopeEstimate, SqlTarget,
};

#[derive(Debug, Clone, serde::Serialize)]
pub struct EvaluationResult {
    pub decision: Decision,
    pub policy_decision: Decision,
    pub reason_code: String,
    pub policy_version: String,
    pub policy_id: Option<String>,
    pub policy_sha256: Option<String>,
    pub effective_policy_id: Option<String>,
    pub matched_rule: String,
    pub risk_level: RiskLevel,
    pub explanation: String,
    pub classification: DecisionClassification,
    pub risk_tags: Vec<String>,
    pub matched_rule_id: Option<String>,
    pub approval: Option<ApprovalPolicy>,
    pub operating_mode: OperatingMode,
}

impl EvaluationResult {
    pub fn explain(&self) -> DecisionExplain {
        let mut explain = DecisionExplain::new(
            self.decision,
            self.reason_code.clone(),
            self.matched_rule.clone(),
            self.policy_version.clone(),
            self.risk_level,
            self.explanation.clone(),
            self.classification.clone(),
        );
        explain.policy_id = self.policy_id.clone();
        explain.policy_sha256 = self.policy_sha256.clone();
        explain.effective_policy_id = self.effective_policy_id.clone();
        explain
    }
}

pub struct PolicyEvaluator<'a> {
    policy: &'a Policy,
    policy_id: Option<&'a str>,
    policy_sha256: Option<&'a str>,
    effective_policy_id: Option<String>,
}

impl<'a> PolicyEvaluator<'a> {
    pub fn new(policy: &'a Policy) -> Self {
        Self {
            policy,
            policy_id: None,
            policy_sha256: None,
            effective_policy_id: None,
        }
    }

    pub fn new_active(active_policy: &'a ActivePolicy) -> Self {
        Self {
            policy: &active_policy.policy,
            policy_id: Some(active_policy.policy_id()),
            policy_sha256: Some(active_policy.policy_sha256()),
            effective_policy_id: Some(active_pg_effective_policy_id(active_policy.policy_sha256())),
        }
    }

    pub fn evaluate(&self, context: &RequestContext, mode: OperatingMode) -> EvaluationResult {
        let mut base = self.evaluate_policy(context);
        base.operating_mode = mode;

        if context.query_type == QueryType::Read
            && context
                .risk_signals
                .iter()
                .any(|signal| signal == "select_into" || signal == "cte_write")
        {
            base = EvaluationResult {
                decision: Decision::Block,
                policy_decision: Decision::Block,
                reason_code: "classifier_override_blocked".to_string(),
                policy_version: base.policy_version,
                policy_id: base.policy_id,
                policy_sha256: base.policy_sha256,
                effective_policy_id: base.effective_policy_id,
                matched_rule: "fallback.classifier_override".to_string(),
                risk_level: RiskLevel::Critical,
                explanation:
                    "Read query carried a write risk signal; blocked by classifier override."
                        .to_string(),
                classification: base.classification,
                risk_tags: base.risk_tags,
                matched_rule_id: Some("fallback.classifier_override".to_string()),
                approval: None,
                operating_mode: mode,
            };
        }

        match mode {
            OperatingMode::Enforce => base,
            OperatingMode::Shadow => {
                if base.decision.is_blocking() {
                    base.reason_code = match base.decision {
                        Decision::Block => "shadow_would_block".to_string(),
                        Decision::RequireApproval => "shadow_would_require_approval".to_string(),
                        Decision::Allow => base.reason_code,
                    };
                    base.matched_rule = "mode.shadow".to_string();
                    base.explanation =
                        "Shadow mode allowed the request while recording the policy decision."
                            .to_string();
                    base.policy_decision = base.decision;
                    base.decision = Decision::Allow;
                    base.approval = None;
                    base.risk_tags.push(self.risk_tag("shadow_mode"));
                }
                base
            }
            OperatingMode::ApprovalFirst => {
                if base.decision == Decision::Allow && high_risk_write(context) {
                    base.policy_decision = base.decision;
                    base.decision = Decision::RequireApproval;
                    base.reason_code = "approval_first_requires_approval".to_string();
                    base.matched_rule = "mode.approval_first".to_string();
                    base.risk_level = RiskLevel::High;
                    base.explanation =
                        "Approval-first mode requires explicit approval for this write."
                            .to_string();
                    base.approval = Some(ApprovalPolicy::default());
                    base.risk_tags.push(self.risk_tag("requires_approval"));
                }
                base
            }
            OperatingMode::EmergencyBypass => {
                if context.operation.is_write_path() && base.decision.is_blocking() {
                    base.policy_decision = base.decision;
                    base.decision = Decision::Allow;
                    base.reason_code = "emergency_bypass_allow".to_string();
                    base.matched_rule = "mode.emergency_bypass".to_string();
                    base.explanation =
                        "Emergency bypass allowed a policy-blocked write path request.".to_string();
                    base.approval = None;
                    base.risk_tags.push(self.risk_tag("emergency_bypass"));
                }
                base
            }
        }
    }

    fn evaluate_policy(&self, context: &RequestContext) -> EvaluationResult {
        for rule in self.policy.write_rules.iter().filter(|rule| rule.enabled) {
            if !self.rule_matches(rule, context) {
                continue;
            }

            let reason_code = rule.reason_code.clone();
            return EvaluationResult {
                decision: rule.decision,
                policy_decision: rule.decision,
                reason_code: reason_code.clone(),
                policy_version: self.policy.version().to_string(),
                policy_id: self.policy_id.map(ToString::to_string),
                policy_sha256: self.policy_sha256.map(ToString::to_string),
                effective_policy_id: self.effective_policy_id.clone(),
                matched_rule: rule.id.clone(),
                risk_level: risk_level_for_context(context, rule.decision, &reason_code),
                explanation: explanation_for_context(context, rule.decision, &reason_code),
                classification: context.classification_summary(),
                risk_tags: self.context_risk_tags(context),
                matched_rule_id: Some(rule.id.clone()),
                approval: rule.approval.clone(),
                operating_mode: OperatingMode::Enforce,
            };
        }

        let (decision, reason_code, matched_rule, approval) = match context.query_type {
            QueryType::Read => (
                self.policy.defaults.read.unwrap_or(Decision::Allow),
                "read_allowed".to_string(),
                "default.allow_read".to_string(),
                None,
            ),
            QueryType::Write => (
                self.policy.defaults.write,
                default_reason(self.policy.defaults.write, "write"),
                default_matched_rule(self.policy.defaults.write, "write"),
                default_approval(self.policy.defaults.write),
            ),
            QueryType::Ddl => (
                self.policy.defaults.ddl,
                default_reason(self.policy.defaults.ddl, "ddl"),
                default_matched_rule(self.policy.defaults.ddl, "ddl"),
                default_approval(self.policy.defaults.ddl),
            ),
        };

        EvaluationResult {
            decision,
            policy_decision: decision,
            reason_code: reason_code.clone(),
            policy_version: self.policy.version().to_string(),
            policy_id: self.policy_id.map(ToString::to_string),
            policy_sha256: self.policy_sha256.map(ToString::to_string),
            effective_policy_id: self.effective_policy_id.clone(),
            matched_rule,
            risk_level: risk_level_for_context(context, decision, &reason_code),
            explanation: explanation_for_context(context, decision, &reason_code),
            classification: context.classification_summary(),
            risk_tags: self.context_risk_tags(context),
            matched_rule_id: None,
            approval,
            operating_mode: OperatingMode::Enforce,
        }
    }

    fn rule_matches(&self, rule: &WriteRule, context: &RequestContext) -> bool {
        let match_rule = &rule.match_rule;
        matches_string(&match_rule.actor, &context.actor)
            && matches_actor_type(&match_rule.actor_type, context.actor_type)
            && matches_string(&match_rule.app, &context.app)
            && matches_string(&match_rule.tenant, &context.tenant)
            && matches_string(&match_rule.role, &context.role)
            && matches_string(&match_rule.env, &context.env)
            && matches_operation(&match_rule.operation, context.operation)
            && matches_scope(&match_rule.scope, context.scope)
            && matches_target(&match_rule.target, &context.target)
            && matches_risk_signals(&match_rule.risk_signals, &context.risk_signals)
    }

    fn context_risk_tags(&self, context: &RequestContext) -> Vec<String> {
        context
            .risk_signals
            .iter()
            .map(|signal| self.risk_tag(signal))
            .collect()
    }

    fn risk_tag(&self, tag: &str) -> String {
        self.policy
            .risk_tags
            .iter()
            .find(|rt| rt.tag == tag)
            .map(|rt| format!("{}: {}", rt.tag, rt.description))
            .unwrap_or_else(|| tag.to_string())
    }
}

fn matches_string(allowed: &Option<Vec<String>>, actual: &str) -> bool {
    allowed.as_ref().is_none_or(|values| {
        values
            .iter()
            .any(|value| value == "*" || value.eq_ignore_ascii_case(actual))
    })
}

fn matches_actor_type(allowed: &Option<Vec<ActorType>>, actual: Option<ActorType>) -> bool {
    allowed
        .as_ref()
        .is_none_or(|values| actual.is_some_and(|actual| values.contains(&actual)))
}

fn matches_operation(allowed: &Option<Vec<Operation>>, actual: Operation) -> bool {
    allowed
        .as_ref()
        .is_none_or(|values| values.contains(&actual))
}

fn matches_scope(allowed: &Option<Vec<ScopeEstimate>>, actual: ScopeEstimate) -> bool {
    allowed
        .as_ref()
        .is_none_or(|values| values.contains(&actual))
}

fn matches_target(match_rule: &Option<TargetMatch>, target: &SqlTarget) -> bool {
    match_rule.as_ref().is_none_or(|rule| {
        matches_optional_string(&rule.db, target.db.as_deref())
            && matches_optional_string(&rule.schema, target.schema.as_deref())
            && matches_optional_string(&rule.table, target.table.as_deref())
    })
}

fn matches_optional_string(allowed: &Option<Vec<String>>, actual: Option<&str>) -> bool {
    allowed.as_ref().is_none_or(|values| {
        actual.is_some_and(|actual| {
            values
                .iter()
                .any(|value| value == "*" || value.eq_ignore_ascii_case(actual))
        })
    })
}

fn matches_risk_signals(allowed: &Option<Vec<String>>, actual: &[String]) -> bool {
    allowed.as_ref().is_none_or(|required| {
        required.iter().all(|required_signal| {
            actual
                .iter()
                .any(|signal| signal.eq_ignore_ascii_case(required_signal))
        })
    })
}

fn default_reason(decision: Decision, kind: &str) -> String {
    match (decision, kind) {
        (Decision::Allow, "write") => "write_allowed".to_string(),
        (Decision::Allow, "ddl") => "ddl_allowed".to_string(),
        (Decision::Allow, _) => "read_allowed".to_string(),
        (Decision::Block, _) => "policy_default_deny".to_string(),
        (Decision::RequireApproval, "ddl") => "ddl_requires_approval".to_string(),
        (Decision::RequireApproval, _) => "write_requires_approval".to_string(),
    }
}

fn default_matched_rule(decision: Decision, kind: &str) -> String {
    match (decision, kind) {
        (Decision::Allow, "write") => "default.allow_write".to_string(),
        (Decision::Allow, "ddl") => "default.allow_ddl".to_string(),
        (Decision::Allow, _) => "default.allow_read".to_string(),
        (Decision::Block, _) => "default.fail_closed".to_string(),
        (Decision::RequireApproval, "ddl") => "default.approval_required_ddl".to_string(),
        (Decision::RequireApproval, _) => "default.approval_required_write".to_string(),
    }
}

fn default_approval(decision: Decision) -> Option<ApprovalPolicy> {
    (decision == Decision::RequireApproval).then(ApprovalPolicy::default)
}

fn high_risk_write(context: &RequestContext) -> bool {
    context.operation == Operation::Ddl
        || matches!(context.scope, ScopeEstimate::Batch | ScopeEstimate::Unknown)
        || context.risk_signals.iter().any(|signal| {
            matches!(
                signal.as_str(),
                "bulk_operation" | "delete_without_where" | "unknown_target" | "unknown_scope"
            )
        })
}

pub fn risk_level_for_context(
    context: &RequestContext,
    decision: Decision,
    reason_code: &str,
) -> RiskLevel {
    if matches!(
        reason_code,
        "unsupported_sql_shape"
            | "PARSE_REJECTED_UNTRUSTED_INPUT"
            | "parser_unsupported_syntax"
            | "ambiguous_classification"
            | "multi_statement_rejected"
            | "policy_evaluation_error"
            | "missing_policy_context"
            | "missing_actor_type"
            | "missing_env"
            | "missing_scope_for_write"
            | "unknown_prepared_execute_target"
            | "unknown_policy_rule"
            | "sql_empty"
    ) {
        return RiskLevel::Critical;
    }

    if context.operation == Operation::Ddl
        || context
            .risk_signals
            .iter()
            .any(|signal| signal == "delete_without_where")
        || matches!(
            reason_code,
            "bulk_delete_without_where"
                | "truncate_blocked"
                | "ddl_blocked_in_production"
                | "critical_table_delete_blocked"
                | "critical_table_update"
                | "critical_table_insert_blocked"
                | "drop_blocked"
        )
    {
        return RiskLevel::Critical;
    }

    if decision == Decision::RequireApproval
        || (decision == Decision::Block && context.operation.is_write_path())
        || context.operation == Operation::Delete
        || context
            .risk_signals
            .iter()
            .any(|signal| matches!(signal.as_str(), "unknown_target" | "unknown_scope"))
        || matches!(
            reason_code,
            "write_requires_approval"
                | "delete_requires_approval"
                | "bulk_delete_requires_approval"
                | "bulk_update_requires_approval"
                | "unresolved_prepared_statement"
                | "function_call_requires_approval"
                | "unsafe_function_call"
                | "scoped_delete_requires_approval"
                | "insert_requires_approval"
                | "select_for_update_requires_approval"
                | "select_into_blocked"
                | "cte_write_blocked"
                | "ai_agent_write_requires_approval"
        )
    {
        return RiskLevel::High;
    }

    if context.operation.is_write_path()
        || context.risk_signals.iter().any(|signal| {
            matches!(
                signal.as_str(),
                "prod_write" | "bulk_operation" | "cross_schema"
            )
        })
    {
        return RiskLevel::Medium;
    }

    RiskLevel::Low
}

pub fn explanation_for_context(
    context: &RequestContext,
    decision: Decision,
    reason_code: &str,
) -> String {
    match reason_code {
        "read_allowed" | "policy_allow" if context.query_type == QueryType::Read => {
            "Read-only query is allowed.".to_string()
        }
        "write_allowed" | "policy_allow" if context.operation.is_write_path() => {
            "Write matched an explicit allow rule.".to_string()
        }
        "bulk_delete_without_where" | "delete_without_where_blocked" => {
            "Production DELETE without WHERE is not allowed.".to_string()
        }
        "delete_without_where" => "DELETE without WHERE is not allowed.".to_string(),
        "scoped_delete_requires_approval" => {
            "Scoped DELETE requires explicit approval before execution.".to_string()
        }
        "broad_delete_blocked" => "Broad DELETE pattern was blocked.".to_string(),
        "bulk_update_requires_approval" => {
            "Production bulk UPDATE requires explicit approval before execution.".to_string()
        }
        "update_without_where" => "UPDATE without WHERE is not allowed.".to_string(),
        "missing_scope_constraints" => {
            "UPDATE is missing required tenant_id and id scope constraints.".to_string()
        }
        "broad_update_blocked" => "Broad UPDATE pattern was blocked.".to_string(),
        "critical_table_update" => "Updates to critical tables are blocked.".to_string(),
        "critical_table_delete_blocked" => "Deletes from critical tables are blocked.".to_string(),
        "critical_table_insert_blocked" => "Inserts into critical tables are blocked.".to_string(),
        "bulk_delete_requires_approval" => {
            "Production bulk DELETE requires explicit approval before execution.".to_string()
        }
        "migration_cleanup_requires_approval" => {
            "Migration cleanup write requires explicit approval before execution.".to_string()
        }
        "write_requires_approval" | "approval_first_requires_approval" => {
            "Production write requires explicit approval before execution.".to_string()
        }
        "ddl_requires_approval" => {
            "DDL change requires explicit approval before execution.".to_string()
        }
        "drop_blocked" => "DROP statements are blocked.".to_string(),
        "truncate_blocked" => "TRUNCATE statements are blocked.".to_string(),
        "select_for_update_requires_approval" => {
            "SELECT FOR UPDATE requires explicit approval before execution.".to_string()
        }
        "select_into_blocked" => "SELECT INTO is not allowed as a safe read.".to_string(),
        "cte_write_blocked" => {
            "Read query contains a write-capable common table expression.".to_string()
        }
        "insert_requires_approval" => {
            "INSERT requires explicit approval before execution.".to_string()
        }
        "ai_agent_write_requires_approval" => {
            "AI agent scoped writes require explicit approval before execution.".to_string()
        }
        "ai_agent_delete_blocked" => "AI agents may not delete production data.".to_string(),
        "ai_agent_ddl_blocked" => "AI agents may not execute DDL in production.".to_string(),
        "policy_default_deny" => "No policy rule allowed this write request.".to_string(),
        "unsupported_sql_shape" => {
            "SQL shape is unsupported and cannot be safely classified.".to_string()
        }
        "parser_unsupported_syntax" => {
            "SQL syntax is unsupported by the AXIS parser and cannot be safely classified."
                .to_string()
        }
        "PARSE_REJECTED_UNTRUSTED_INPUT" => {
            "SQL normalization or parsing failed and the request was blocked as untrusted input."
                .to_string()
        }
        "ambiguous_classification" => {
            "SQL classification was ambiguous and the request was blocked.".to_string()
        }
        "multi_statement_rejected" => "Multiple SQL statements are not allowed.".to_string(),
        "missing_actor_type" => "Production requests must include actor_type.".to_string(),
        "missing_env" => "Requests must include an execution environment.".to_string(),
        "missing_scope_for_write" => {
            "Write request is missing required deterministic scope fields.".to_string()
        }
        "unknown_prepared_execute_target" => {
            "Prepared EXECUTE target is unknown and cannot be safely resolved.".to_string()
        }
        "unknown_policy_rule" => {
            "Policy evaluation reached an unknown rule state and failed closed.".to_string()
        }
        "unresolved_prepared_statement" => {
            "Prepared statement execution cannot be resolved safely.".to_string()
        }
        "function_call_requires_approval" | "unsafe_function_call" => {
            "Function or procedure call cannot be classified as a safe read.".to_string()
        }
        "policy_evaluation_error" => {
            "Policy evaluation failed and the request was blocked.".to_string()
        }
        "missing_policy_context" => "Required policy context was missing.".to_string(),
        "classifier_override_blocked" => {
            "Read query carried a write risk signal and was blocked by the classifier override."
                .to_string()
        }
        _ => match decision {
            Decision::Allow => "Policy allowed this request.".to_string(),
            Decision::Block => "Policy blocked this request.".to_string(),
            Decision::RequireApproval => {
                "Policy requires explicit approval before execution.".to_string()
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::PolicyEvaluator;
    use crate::loader::Policy;
    use crate::types::{Decision, RiskLevel};
    use axis_contract::{
        ActorType, LegacyRequestContext as RequestContext, OperatingMode, Operation, QueryType,
        ScopeEstimate, SqlTarget,
    };

    fn policy() -> Policy {
        serde_json::from_value(json!({
            "schema_version": "1.0",
            "policy_version": "evaluator-v1",
            "defaults": {"read": "ALLOW", "write": "BLOCK", "ddl": "REQUIRE_APPROVAL"},
            "write_rules": []
        }))
        .expect("policy")
    }

    fn context(
        query_type: QueryType,
        operation: Operation,
        risk_signals: Vec<&str>,
    ) -> RequestContext {
        RequestContext {
            request_id: uuid::Uuid::new_v4(),
            actor: "alice".to_string(),
            actor_type: Some(ActorType::Human),
            app: "unit-test".to_string(),
            tenant: "tenant-a".to_string(),
            role: "developer".to_string(),
            host: "localhost".to_string(),
            env: "prod".to_string(),
            session_id: None,
            prepared_statement: None,
            sql: "SELECT 1".to_string(),
            sql_normalized: "select 1".to_string(),
            sql_fingerprint: "test-fingerprint".to_string(),
            query_type,
            operation,
            target: SqlTarget::default(),
            scope: ScopeEstimate::Single,
            risk_signals: risk_signals.into_iter().map(str::to_string).collect(),
            params: None,
            trusted_context: None,
            identity_conflicts: Vec::new(),
        }
    }

    #[test]
    fn read_with_select_into_signal_is_overridden_to_block() {
        let result = PolicyEvaluator::new(&policy()).evaluate(
            &context(QueryType::Read, Operation::Read, vec!["select_into"]),
            OperatingMode::Enforce,
        );

        assert_eq!(result.decision, Decision::Block);
        assert_eq!(result.reason_code, "classifier_override_blocked");
        assert_eq!(result.matched_rule, "fallback.classifier_override");
        assert_eq!(result.risk_level, RiskLevel::Critical);
    }

    #[test]
    fn read_with_cte_write_signal_is_override_to_block() {
        let result = PolicyEvaluator::new(&policy()).evaluate(
            &context(QueryType::Read, Operation::Read, vec!["cte_write"]),
            OperatingMode::Enforce,
        );

        assert_eq!(result.decision, Decision::Block);
        assert_eq!(result.reason_code, "classifier_override_blocked");
    }

    #[test]
    fn plain_read_without_write_signal_is_not_overridden() {
        let result = PolicyEvaluator::new(&policy()).evaluate(
            &context(QueryType::Read, Operation::Read, vec![]),
            OperatingMode::Enforce,
        );

        assert_eq!(result.decision, Decision::Allow);
        assert_eq!(result.reason_code, "read_allowed");
    }
}
