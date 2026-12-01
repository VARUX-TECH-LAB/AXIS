use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::loader::{MatchRule, Policy, TargetMatch, WriteRule};
use crate::risk_signals::is_registered_signal;
use crate::types::Decision;
use axis_contract::{Operation, ScopeEstimate};

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ValidationSeverity {
    Error,
    Warning,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct PolicyValidationIssue {
    pub code: String,
    pub message: String,
    pub path: String,
    pub severity: ValidationSeverity,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct PolicyValidationSummary {
    pub version: String,
    pub rules_count: usize,
    pub deny_rules: usize,
    pub approval_rules: usize,
    pub allow_rules: usize,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct PolicyValidationResult {
    pub ok: bool,
    pub valid: bool,
    pub errors: Vec<PolicyValidationIssue>,
    pub warnings: Vec<PolicyValidationIssue>,
    pub summary: Option<PolicyValidationSummary>,
}

impl PolicyValidationResult {
    pub fn invalid(
        errors: Vec<PolicyValidationIssue>,
        warnings: Vec<PolicyValidationIssue>,
    ) -> Self {
        Self {
            ok: true,
            valid: false,
            errors,
            warnings,
            summary: None,
        }
    }
}

pub fn validate_policy_value(value: &Value) -> PolicyValidationResult {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    let Some(object) = value.as_object() else {
        errors.push(error(
            "invalid_policy_json",
            "Policy must be a JSON object.",
            "$",
        ));
        return PolicyValidationResult::invalid(errors, warnings);
    };

    match object
        .get("policy_version")
        .or_else(|| object.get("version"))
        .and_then(Value::as_str)
    {
        Some(version) if !version.trim().is_empty() => {}
        _ => errors.push(error(
            "missing_policy_version",
            "Policy version is required.",
            "policy_version",
        )),
    }

    if !object.contains_key("write_rules") {
        errors.push(error(
            "missing_rule_list",
            "Policy must include a write_rules list.",
            "write_rules",
        ));
    }

    validate_decision_field(value, &["defaults", "read"], &mut errors);
    validate_decision_field(value, &["defaults", "write"], &mut errors);
    validate_decision_field(value, &["defaults", "ddl"], &mut errors);

    if let Some(rules) = object.get("write_rules") {
        match rules.as_array() {
            Some(rule_values) => {
                for (idx, rule) in rule_values.iter().enumerate() {
                    validate_decision_field(rule, &["decision"], &mut errors);
                    if rule
                        .get("id")
                        .and_then(Value::as_str)
                        .is_none_or(|id| id.trim().is_empty())
                    {
                        errors.push(error(
                            "missing_rule_id",
                            "Write rule id is required and cannot be empty.",
                            format!("write_rules[{idx}].id"),
                        ));
                    }
                }
            }
            None => errors.push(error(
                "invalid_rule_list",
                "write_rules must be an array.",
                "write_rules",
            )),
        }
    }

    if !errors.is_empty() {
        return PolicyValidationResult::invalid(errors, warnings);
    }

    let policy = match serde_json::from_value::<Policy>(value.clone()) {
        Ok(policy) => policy,
        Err(err) => {
            errors.push(error(
                "policy_parse_error",
                format!("Policy could not be parsed: {err}"),
                "$",
            ));
            return PolicyValidationResult::invalid(errors, warnings);
        }
    };

    validate_policy_semantics(&policy, &mut errors, &mut warnings);
    let summary = summary_for(&policy);
    let valid = errors.is_empty();

    PolicyValidationResult {
        ok: true,
        valid,
        errors,
        warnings,
        summary: valid.then_some(summary),
    }
}

pub fn validate_policy(policy: &Policy) -> PolicyValidationResult {
    let value = match serde_json::to_value(policy) {
        Ok(value) => value,
        Err(err) => {
            return PolicyValidationResult::invalid(
                vec![error(
                    "policy_serialize_error",
                    format!("Policy could not be serialized for validation: {err}"),
                    "$",
                )],
                vec![],
            );
        }
    };
    validate_policy_value(&value)
}

fn validate_policy_semantics(
    policy: &Policy,
    errors: &mut Vec<PolicyValidationIssue>,
    warnings: &mut Vec<PolicyValidationIssue>,
) {
    if policy.policy_version.trim().is_empty() {
        errors.push(error(
            "missing_policy_version",
            "Policy version is required.",
            "policy_version",
        ));
    }

    let mut seen_ids = HashSet::new();
    for (idx, rule) in policy.write_rules.iter().enumerate() {
        if !seen_ids.insert(rule.id.to_ascii_lowercase()) {
            errors.push(error(
                "duplicate_rule_id",
                format!("Rule id '{}' appears more than once.", rule.id),
                format!("write_rules[{idx}].id"),
            ));
        }

        if rule.reason_code.trim().is_empty() {
            errors.push(error(
                "missing_reason_code",
                "Write rule reason_code is required and cannot be empty.",
                format!("write_rules[{idx}].reason_code"),
            ));
        }

        if let Some(signals) = &rule.match_rule.risk_signals {
            for (signal_idx, signal) in signals.iter().enumerate() {
                if !is_registered_signal(signal) {
                    errors.push(error(
                        "unknown_risk_signal",
                        format!(
                            "Rule '{}' references unknown risk signal '{}'.",
                            rule.id, signal
                        ),
                        format!("write_rules[{idx}].match.risk_signals[{signal_idx}]"),
                    ));
                }
            }
        }

        warn_on_unknown_env(rule, idx, warnings);
        warn_on_dangerous_allow(rule, idx, warnings);
        warn_on_unknown_sql_shape_allow(rule, idx, warnings);
        warn_on_broad_migration_rule(rule, idx, warnings);
    }

    warn_on_duplicate_match(policy, warnings);
    warn_on_shadowed_rules(policy, warnings);
    warn_on_dangerous_defaults(policy, warnings);
    warn_on_missing_guards(policy, warnings);
}

fn validate_decision_field(value: &Value, path: &[&str], errors: &mut Vec<PolicyValidationIssue>) {
    let mut current = value;
    for part in path {
        let Some(next) = current.get(*part) else {
            return;
        };
        current = next;
    }

    let Some(raw) = current.as_str() else {
        errors.push(error(
            "invalid_action",
            "Policy action must be a string.",
            path.join("."),
        ));
        return;
    };

    if !valid_decision(raw) {
        errors.push(error(
            "invalid_action",
            format!(
                "Unknown action '{raw}'. Valid actions are ALLOW, BLOCK, REQUIRE_APPROVAL, and APPROVAL_REQUIRED."
            ),
            path.join("."),
        ));
    }
}

fn valid_decision(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_uppercase().as_str(),
        "ALLOW" | "BLOCK" | "REQUIRE_APPROVAL" | "APPROVAL_REQUIRED"
    )
}

fn warn_on_unknown_env(rule: &WriteRule, idx: usize, warnings: &mut Vec<PolicyValidationIssue>) {
    let Some(envs) = &rule.match_rule.env else {
        return;
    };

    for env in envs {
        if env == "*" {
            continue;
        }
        if !matches!(
            env.to_ascii_lowercase().as_str(),
            "prod" | "production" | "staging" | "stage" | "dev" | "development" | "test" | "local"
        ) {
            warnings.push(warning(
                "unknown_environment",
                format!("Rule '{}' references environment '{}'.", rule.id, env),
                format!("write_rules[{idx}].match.env"),
            ));
        }
    }
}

fn warn_on_dangerous_allow(
    rule: &WriteRule,
    idx: usize,
    warnings: &mut Vec<PolicyValidationIssue>,
) {
    if !rule.enabled || rule.decision != Decision::Allow {
        return;
    }
    if !matches_prod(&rule.match_rule) || !matches_write_delete_or_ddl(&rule.match_rule) {
        return;
    }

    if target_is_broad(&rule.match_rule.target)
        || string_match_is_broad(&rule.match_rule.actor)
        || string_match_is_broad(&rule.match_rule.app)
    {
        warnings.push(warning(
            "dangerous_wildcard_allow",
            format!(
                "Rule '{}' allows production write/delete/DDL behavior with broad identity or target scope.",
                rule.id
            ),
            format!("write_rules[{idx}]"),
        ));
    }
}

fn warn_on_unknown_sql_shape_allow(
    rule: &WriteRule,
    idx: usize,
    warnings: &mut Vec<PolicyValidationIssue>,
) {
    if !rule.enabled || rule.decision != Decision::Allow {
        return;
    }

    if rule
        .match_rule
        .operation
        .as_ref()
        .is_some_and(|ops| ops.contains(&Operation::Unknown))
    {
        warnings.push(warning(
            "unknown_sql_shape_allow",
            format!(
                "Rule '{}' allows UNKNOWN operation classification.",
                rule.id
            ),
            format!("write_rules[{idx}].match.operation"),
        ));
    }
}

fn warn_on_broad_migration_rule(
    rule: &WriteRule,
    idx: usize,
    warnings: &mut Vec<PolicyValidationIssue>,
) {
    if !rule.enabled || rule.decision != Decision::Allow {
        return;
    }

    let mentions_migration = contains_migration(&rule.match_rule.actor)
        || contains_migration(&rule.match_rule.role)
        || contains_migration(&rule.match_rule.app);

    if mentions_migration
        && matches_prod(&rule.match_rule)
        && (target_is_broad(&rule.match_rule.target)
            || operation_match_is_broad(&rule.match_rule.operation))
    {
        warnings.push(warning(
            "broad_migration_allow",
            format!(
                "Migration-oriented rule '{}' is broad enough to allow production writes.",
                rule.id
            ),
            format!("write_rules[{idx}]"),
        ));
    }
}

fn warn_on_duplicate_match(policy: &Policy, warnings: &mut Vec<PolicyValidationIssue>) {
    let mut fingerprints: HashMap<String, usize> = HashMap::new();

    for (idx, rule) in policy.write_rules.iter().enumerate() {
        let Ok(value) = serde_json::to_value(&rule.match_rule) else {
            continue;
        };
        let fingerprint = value.to_string();
        if let Some(previous) = fingerprints.insert(fingerprint, idx) {
            warnings.push(warning(
                "duplicate_rule_match",
                format!(
                    "Rule '{}' has the same match conditions as earlier rule at index {}.",
                    rule.id, previous
                ),
                format!("write_rules[{idx}].match"),
            ));
        }
    }
}

fn warn_on_shadowed_rules(policy: &Policy, warnings: &mut Vec<PolicyValidationIssue>) {
    for (idx, rule) in policy.write_rules.iter().enumerate() {
        if !rule.enabled {
            continue;
        }
        if let Some((previous_idx, previous)) =
            policy.write_rules[..idx]
                .iter()
                .enumerate()
                .find(|(_, previous)| {
                    previous.enabled && match_covers(&previous.match_rule, &rule.match_rule)
                })
        {
            warnings.push(warning(
                "shadowed_rule",
                format!(
                    "Rule '{}' may be shadowed by earlier rule '{}' at index {}.",
                    rule.id, previous.id, previous_idx
                ),
                format!("write_rules[{idx}]"),
            ));
        }
    }
}

fn warn_on_dangerous_defaults(policy: &Policy, warnings: &mut Vec<PolicyValidationIssue>) {
    if policy.defaults.write == Decision::Allow {
        warnings.push(warning(
            "default_write_allow",
            "Default write behavior is ALLOW; unknown write shapes should fail safe in production.",
            "defaults.write",
        ));
        warnings.push(warning(
            "unknown_sql_shape_behavior",
            "Unknown write classifications can fall through to default write behavior.",
            "defaults.write",
        ));
    }

    if policy.defaults.ddl == Decision::Allow {
        warnings.push(warning(
            "dangerous_ddl_allow",
            "Default DDL behavior is ALLOW.",
            "defaults.ddl",
        ));
    }
}

fn warn_on_missing_guards(policy: &Policy, warnings: &mut Vec<PolicyValidationIssue>) {
    if !has_non_allow_guard(
        policy,
        Operation::Delete,
        Some("delete_without_where"),
        None,
    ) {
        warnings.push(warning(
            "missing_delete_without_where_guard",
            "No enabled non-ALLOW guard was found for DELETE without WHERE.",
            "write_rules",
        ));
    }

    if !has_non_allow_guard(policy, Operation::Update, None, Some(ScopeEstimate::Batch)) {
        warnings.push(warning(
            "missing_bulk_update_guard",
            "No enabled non-ALLOW guard was found for batch UPDATE.",
            "write_rules",
        ));
    }

    if !has_non_allow_guard(policy, Operation::Delete, None, Some(ScopeEstimate::Batch)) {
        warnings.push(warning(
            "missing_bulk_delete_guard",
            "No enabled non-ALLOW guard was found for batch DELETE.",
            "write_rules",
        ));
    }

    if policy.defaults.ddl == Decision::Allow
        && !has_non_allow_guard(policy, Operation::Ddl, None, None)
    {
        warnings.push(warning(
            "missing_ddl_guard",
            "DDL defaults to ALLOW and no enabled non-ALLOW DDL rule was found.",
            "write_rules",
        ));
    }
}

fn has_non_allow_guard(
    policy: &Policy,
    operation: Operation,
    risk_signal: Option<&str>,
    scope: Option<ScopeEstimate>,
) -> bool {
    policy.write_rules.iter().any(|rule| {
        rule.enabled
            && rule.decision != Decision::Allow
            && matches_prod(&rule.match_rule)
            && operation_matches(&rule.match_rule.operation, operation)
            && risk_signal
                .is_none_or(|signal| risk_signal_matches(&rule.match_rule.risk_signals, signal))
            && scope.is_none_or(|scope| scope_matches(&rule.match_rule.scope, scope))
    })
}

fn summary_for(policy: &Policy) -> PolicyValidationSummary {
    PolicyValidationSummary {
        version: policy.version().to_string(),
        rules_count: policy.write_rules.len(),
        deny_rules: policy
            .write_rules
            .iter()
            .filter(|rule| rule.decision == Decision::Block)
            .count(),
        approval_rules: policy
            .write_rules
            .iter()
            .filter(|rule| rule.decision == Decision::RequireApproval)
            .count(),
        allow_rules: policy
            .write_rules
            .iter()
            .filter(|rule| rule.decision == Decision::Allow)
            .count(),
    }
}

fn matches_prod(match_rule: &MatchRule) -> bool {
    match &match_rule.env {
        None => true,
        Some(values) => values.iter().any(|value| {
            value == "*" || matches!(value.to_ascii_lowercase().as_str(), "prod" | "production")
        }),
    }
}

fn matches_write_delete_or_ddl(match_rule: &MatchRule) -> bool {
    match &match_rule.operation {
        None => true,
        Some(ops) => ops.iter().any(|op| {
            matches!(
                op,
                Operation::Insert
                    | Operation::Update
                    | Operation::Delete
                    | Operation::Ddl
                    | Operation::Dml
                    | Operation::Unknown
            )
        }),
    }
}

fn target_is_broad(target: &Option<TargetMatch>) -> bool {
    match target {
        None => true,
        Some(target) => {
            string_match_is_broad(&target.db)
                || string_match_is_broad(&target.schema)
                || string_match_is_broad(&target.table)
        }
    }
}

fn contains_migration(values: &Option<Vec<String>>) -> bool {
    values.as_ref().is_some_and(|values| {
        values
            .iter()
            .any(|value| value.to_ascii_lowercase().contains("migration"))
    })
}

fn operation_match_is_broad(values: &Option<Vec<Operation>>) -> bool {
    values.as_ref().is_none_or(|values| {
        values.iter().any(|op| {
            matches!(
                op,
                Operation::Insert
                    | Operation::Update
                    | Operation::Delete
                    | Operation::Ddl
                    | Operation::Dml
                    | Operation::Unknown
            )
        }) && values.len() > 1
    })
}

fn string_match_is_broad(values: &Option<Vec<String>>) -> bool {
    values
        .as_ref()
        .is_none_or(|values| values.iter().any(|value| value == "*"))
}

fn operation_matches(values: &Option<Vec<Operation>>, operation: Operation) -> bool {
    values
        .as_ref()
        .is_none_or(|values| values.contains(&operation))
}

fn scope_matches(values: &Option<Vec<ScopeEstimate>>, scope: ScopeEstimate) -> bool {
    values.as_ref().is_none_or(|values| values.contains(&scope))
}

fn risk_signal_matches(values: &Option<Vec<String>>, signal: &str) -> bool {
    values.as_ref().is_none_or(|values| {
        values
            .iter()
            .any(|value| value == "*" || value.eq_ignore_ascii_case(signal))
    })
}

fn match_covers(previous: &MatchRule, later: &MatchRule) -> bool {
    string_vec_covers(&previous.actor, &later.actor)
        && enum_vec_covers(&previous.actor_type, &later.actor_type)
        && string_vec_covers(&previous.app, &later.app)
        && string_vec_covers(&previous.tenant, &later.tenant)
        && string_vec_covers(&previous.role, &later.role)
        && string_vec_covers(&previous.env, &later.env)
        && enum_vec_covers(&previous.operation, &later.operation)
        && enum_vec_covers(&previous.scope, &later.scope)
        && target_covers(&previous.target, &later.target)
        && risk_signals_cover(&previous.risk_signals, &later.risk_signals)
}

fn string_vec_covers(previous: &Option<Vec<String>>, later: &Option<Vec<String>>) -> bool {
    match (previous, later) {
        (None, _) => true,
        (Some(previous), _) if previous.iter().any(|value| value == "*") => true,
        (Some(_), None) => false,
        (Some(previous), Some(later)) => later.iter().all(|later| {
            previous
                .iter()
                .any(|value| value == "*" || value.eq_ignore_ascii_case(later))
        }),
    }
}

fn enum_vec_covers<T>(previous: &Option<Vec<T>>, later: &Option<Vec<T>>) -> bool
where
    T: PartialEq,
{
    match (previous, later) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(previous), Some(later)) => later.iter().all(|value| previous.contains(value)),
    }
}

fn target_covers(previous: &Option<TargetMatch>, later: &Option<TargetMatch>) -> bool {
    match (previous, later) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(previous), Some(later)) => {
            string_vec_covers(&previous.db, &later.db)
                && string_vec_covers(&previous.schema, &later.schema)
                && string_vec_covers(&previous.table, &later.table)
        }
    }
}

fn risk_signals_cover(previous: &Option<Vec<String>>, later: &Option<Vec<String>>) -> bool {
    match (previous, later) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(previous), Some(later)) => previous.iter().all(|required| {
            later
                .iter()
                .any(|value| value == "*" || value.eq_ignore_ascii_case(required))
        }),
    }
}

fn error(
    code: impl Into<String>,
    message: impl Into<String>,
    path: impl Into<String>,
) -> PolicyValidationIssue {
    PolicyValidationIssue {
        code: code.into(),
        message: message.into(),
        path: path.into(),
        severity: ValidationSeverity::Error,
    }
}

fn warning(
    code: impl Into<String>,
    message: impl Into<String>,
    path: impl Into<String>,
) -> PolicyValidationIssue {
    PolicyValidationIssue {
        code: code.into(),
        message: message.into(),
        path: path.into(),
        severity: ValidationSeverity::Warning,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::validate_policy_value;

    fn valid_policy() -> serde_json::Value {
        json!({
            "schema_version": "1.0",
            "policy_version": "unit-policy-v1",
            "defaults": {
                "read": "ALLOW",
                "write": "BLOCK",
                "ddl": "REQUIRE_APPROVAL"
            },
            "write_rules": [
                {
                    "id": "prod_delete_without_where_block",
                    "enabled": true,
                    "match": {
                        "env": ["prod"],
                        "operation": ["DELETE"],
                        "risk_signals": ["delete_without_where"]
                    },
                    "decision": "BLOCK",
                    "reason_code": "delete_without_where_blocked"
                },
                {
                    "id": "prod_bulk_update_requires_approval",
                    "enabled": true,
                    "match": {
                        "env": ["prod"],
                        "operation": ["UPDATE"],
                        "scope": ["batch"]
                    },
                    "decision": "REQUIRE_APPROVAL",
                    "reason_code": "bulk_update_requires_approval"
                },
                {
                    "id": "prod_bulk_delete_requires_approval",
                    "enabled": true,
                    "match": {
                        "env": ["prod"],
                        "operation": ["DELETE"],
                        "scope": ["batch"]
                    },
                    "decision": "REQUIRE_APPROVAL",
                    "reason_code": "bulk_delete_requires_approval"
                }
            ],
            "risk_tags": []
        })
    }

    #[test]
    fn unknown_risk_signal_is_a_loading_error() {
        let mut policy = valid_policy();
        policy["write_rules"][0]["match"]["risk_signals"] = json!(["critical_tabel"]);

        let result = validate_policy_value(&policy);

        assert!(!result.valid);
        assert!(result.errors.iter().any(|issue| {
            issue.code == "unknown_risk_signal"
                && issue.path == "write_rules[0].match.risk_signals[0]"
        }));
    }

    #[test]
    fn valid_policy_returns_valid_true() {
        let result = validate_policy_value(&valid_policy());

        assert!(result.valid, "{result:#?}");
        assert_eq!(result.summary.expect("summary").rules_count, 3);
    }

    #[test]
    fn missing_version_returns_invalid() {
        let mut policy = valid_policy();
        policy.as_object_mut().unwrap().remove("policy_version");

        let result = validate_policy_value(&policy);

        assert!(!result.valid);
        assert!(result
            .errors
            .iter()
            .any(|issue| issue.code == "missing_policy_version"));
    }

    #[test]
    fn duplicate_rule_ids_return_invalid() {
        let mut policy = valid_policy();
        policy["write_rules"][1]["id"] = json!("prod_delete_without_where_block");

        let result = validate_policy_value(&policy);

        assert!(!result.valid);
        assert!(result
            .errors
            .iter()
            .any(|issue| issue.code == "duplicate_rule_id"));
    }

    #[test]
    fn unknown_action_returns_invalid() {
        let mut policy = valid_policy();
        policy["write_rules"][0]["decision"] = json!("MAYBE");

        let result = validate_policy_value(&policy);

        assert!(!result.valid);
        assert!(result
            .errors
            .iter()
            .any(|issue| issue.code == "invalid_action"));
    }

    #[test]
    fn dangerous_prod_wildcard_allow_returns_warning() {
        let mut policy = valid_policy();
        policy["write_rules"].as_array_mut().unwrap().push(json!({
            "id": "prod_allows_everything",
            "enabled": true,
            "match": {
                "env": ["prod"],
                "operation": ["DELETE"],
                "target": {
                    "db": ["*"],
                    "schema": ["*"],
                    "table": ["*"]
                }
            },
            "decision": "ALLOW",
            "reason_code": "policy_allow"
        }));

        let result = validate_policy_value(&policy);

        assert!(result.valid);
        assert!(result
            .warnings
            .iter()
            .any(|issue| issue.code == "dangerous_wildcard_allow"));
    }

    #[test]
    fn unknown_sql_shape_behavior_is_detected() {
        let mut policy = valid_policy();
        policy["defaults"]["write"] = json!("ALLOW");

        let result = validate_policy_value(&policy);

        assert!(result.valid);
        assert!(result
            .warnings
            .iter()
            .any(|issue| issue.code == "unknown_sql_shape_behavior"));
    }
}
