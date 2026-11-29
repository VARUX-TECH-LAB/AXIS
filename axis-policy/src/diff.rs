use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::loader::{MatchRule, Policy, WriteRule};
use crate::types::Decision;
use crate::validator::{PolicyValidationIssue, ValidationSeverity};
use axis_contract::Operation;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct PolicyDiffResult {
    pub ok: bool,
    pub current_version: String,
    pub candidate_version: String,
    pub summary: PolicyDiffSummary,
    pub changes: Vec<PolicyDiffChange>,
    pub risky_changes: Vec<PolicyValidationIssue>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct PolicyDiffSummary {
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    pub risk_level: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct PolicyDiffChange {
    #[serde(rename = "type")]
    pub change_type: String,
    pub rule_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<Value>,
    pub risk: String,
    pub message: String,
}

pub fn diff_policies(current: &Policy, candidate: &Policy) -> PolicyDiffResult {
    let current_rules = index_rules(current);
    let candidate_rules = index_rules(candidate);
    let mut changes = Vec::new();
    let mut risky_changes = Vec::new();
    let mut modified_rule_ids = HashSet::new();

    for (key, candidate_rule) in &candidate_rules {
        if !current_rules.contains_key(key) {
            let risk = risk_for_added_rule(candidate_rule);
            if risk == "high" || risk == "medium" {
                risky_changes.push(risky_issue(
                    "added_risky_rule",
                    format!(
                        "Added rule '{}' may broaden production write access.",
                        candidate_rule.id
                    ),
                    "warning",
                ));
            }
            changes.push(PolicyDiffChange {
                change_type: "added".to_string(),
                rule_id: rule_display_id(candidate_rule, key),
                field: None,
                from: None,
                to: Some(rule_value(candidate_rule)),
                risk,
                message: format!("Rule '{}' was added.", candidate_rule.id),
            });
        }
    }

    for (key, current_rule) in &current_rules {
        if !candidate_rules.contains_key(key) {
            let risk = risk_for_removed_rule(current_rule);
            if risk == "high" || risk == "medium" {
                risky_changes.push(risky_issue(
                    "removed_protective_rule",
                    format!(
                        "Removed rule '{}' may reduce production write protection.",
                        current_rule.id
                    ),
                    "warning",
                ));
            }
            changes.push(PolicyDiffChange {
                change_type: "removed".to_string(),
                rule_id: rule_display_id(current_rule, key),
                field: None,
                from: Some(rule_value(current_rule)),
                to: None,
                risk,
                message: format!("Rule '{}' was removed.", current_rule.id),
            });
        }
    }

    for (key, current_rule) in &current_rules {
        let Some(candidate_rule) = candidate_rules.get(key) else {
            continue;
        };

        compare_field(
            current_rule,
            candidate_rule,
            key,
            "action",
            decision_value(current_rule.decision),
            decision_value(candidate_rule.decision),
            &mut changes,
            &mut risky_changes,
        );
        compare_field(
            current_rule,
            candidate_rule,
            key,
            "enabled",
            json!(current_rule.enabled),
            json!(candidate_rule.enabled),
            &mut changes,
            &mut risky_changes,
        );
        compare_field(
            current_rule,
            candidate_rule,
            key,
            "match",
            serde_json::to_value(&current_rule.match_rule).unwrap_or(Value::Null),
            serde_json::to_value(&candidate_rule.match_rule).unwrap_or(Value::Null),
            &mut changes,
            &mut risky_changes,
        );
        compare_field(
            current_rule,
            candidate_rule,
            key,
            "reason_code",
            json!(current_rule.reason_code),
            json!(candidate_rule.reason_code),
            &mut changes,
            &mut risky_changes,
        );
        compare_field(
            current_rule,
            candidate_rule,
            key,
            "approval",
            serde_json::to_value(&current_rule.approval).unwrap_or(Value::Null),
            serde_json::to_value(&candidate_rule.approval).unwrap_or(Value::Null),
            &mut changes,
            &mut risky_changes,
        );

        if rule_semantic_value(current_rule) != rule_semantic_value(candidate_rule) {
            modified_rule_ids.insert(key.clone());
        }
    }

    if current.defaults != candidate.defaults {
        let risk = if candidate.defaults.write == Decision::Allow
            || candidate.defaults.ddl == Decision::Allow
        {
            "high"
        } else if restrictiveness(candidate.defaults.write)
            > restrictiveness(current.defaults.write)
            || restrictiveness(candidate.defaults.ddl) > restrictiveness(current.defaults.ddl)
        {
            "medium"
        } else {
            "low"
        };

        if risk != "low" {
            risky_changes.push(risky_issue(
                "default_less_restricted",
                "Candidate default policy behavior is less restrictive.",
                "warning",
            ));
        }

        changes.push(PolicyDiffChange {
            change_type: "modified".to_string(),
            rule_id: "__defaults__".to_string(),
            field: Some("defaults".to_string()),
            from: serde_json::to_value(&current.defaults).ok(),
            to: serde_json::to_value(&candidate.defaults).ok(),
            risk: risk.to_string(),
            message: "Default policy behavior changed.".to_string(),
        });
    }

    let risk_level = aggregate_risk(changes.iter().map(|change| change.risk.as_str()));

    PolicyDiffResult {
        ok: true,
        current_version: current.version().to_string(),
        candidate_version: candidate.version().to_string(),
        summary: PolicyDiffSummary {
            added: candidate_rules
                .keys()
                .filter(|key| !current_rules.contains_key(*key))
                .count(),
            removed: current_rules
                .keys()
                .filter(|key| !candidate_rules.contains_key(*key))
                .count(),
            modified: modified_rule_ids.len() + usize::from(current.defaults != candidate.defaults),
            risk_level,
        },
        changes,
        risky_changes,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
)]
fn compare_field(
    current_rule: &WriteRule,
    candidate_rule: &WriteRule,
    key: &str,
    field: &str,
    from: Value,
    to: Value,
    changes: &mut Vec<PolicyDiffChange>,
    risky_changes: &mut Vec<PolicyValidationIssue>,
) {
    if from == to {
        return;
    }

    let risk = risk_for_modified_field(current_rule, candidate_rule, field, &from, &to);
    let rule_id = rule_display_id(current_rule, key);
    let message = match field {
        "action" => format!(
            "Rule '{}' action changes from {} to {}.",
            rule_id,
            from.as_str().unwrap_or("unknown"),
            to.as_str().unwrap_or("unknown")
        ),
        "match" => format!("Rule '{}' match scope changed.", rule_id),
        _ => format!("Rule '{}' field '{}' changed.", rule_id, field),
    };

    if risk == "high" || risk == "medium" {
        let code = if field == "action" {
            "prod_write_less_restricted"
        } else {
            "risky_rule_change"
        };
        risky_changes.push(risky_issue(code, message.clone(), "warning"));
    }

    changes.push(PolicyDiffChange {
        change_type: "modified".to_string(),
        rule_id,
        field: Some(field.to_string()),
        from: Some(from),
        to: Some(to),
        risk,
        message,
    });
}

fn index_rules(policy: &Policy) -> BTreeMap<String, &WriteRule> {
    let mut used_ids = HashMap::<String, usize>::new();
    policy
        .write_rules
        .iter()
        .map(|rule| {
            let id = rule.id.trim();
            if id.is_empty() {
                (format!("fingerprint:{}", rule_fingerprint(rule)), rule)
            } else {
                let normalized = id.to_ascii_lowercase();
                let count = used_ids.entry(normalized.clone()).or_insert(0);
                *count += 1;
                if *count == 1 {
                    (format!("id:{normalized}"), rule)
                } else {
                    (format!("id:{normalized}:duplicate-{count}"), rule)
                }
            }
        })
        .collect()
}

fn rule_fingerprint(rule: &WriteRule) -> String {
    let value = rule_semantic_value(rule);
    let digest = Sha256::digest(value.to_string().as_bytes());
    format!("{:x}", digest)
}

fn rule_semantic_value(rule: &WriteRule) -> Value {
    json!({
        "enabled": rule.enabled,
        "match": rule.match_rule,
        "decision": decision_label(rule.decision),
        "reason_code": rule.reason_code,
        "approval": rule.approval,
    })
}

fn rule_value(rule: &WriteRule) -> Value {
    serde_json::to_value(rule).unwrap_or(Value::Null)
}

fn decision_value(decision: Decision) -> Value {
    json!(decision_label(decision))
}

fn decision_label(decision: Decision) -> &'static str {
    match decision {
        Decision::Allow => "ALLOW",
        Decision::Block => "BLOCK",
        Decision::RequireApproval => "REQUIRE_APPROVAL",
    }
}

fn rule_display_id(rule: &WriteRule, key: &str) -> String {
    if rule.id.trim().is_empty() {
        key.to_string()
    } else {
        rule.id.clone()
    }
}

fn risk_for_added_rule(rule: &WriteRule) -> String {
    if rule.decision == Decision::Allow && prod_write_scope(&rule.match_rule) {
        "high".to_string()
    } else if rule.decision == Decision::RequireApproval && prod_write_scope(&rule.match_rule) {
        "medium".to_string()
    } else {
        "low".to_string()
    }
}

fn risk_for_removed_rule(rule: &WriteRule) -> String {
    if rule.decision == Decision::Block && prod_write_scope(&rule.match_rule) {
        "high".to_string()
    } else if rule.decision == Decision::RequireApproval && prod_write_scope(&rule.match_rule) {
        "medium".to_string()
    } else {
        "low".to_string()
    }
}

fn risk_for_modified_field(
    current_rule: &WriteRule,
    candidate_rule: &WriteRule,
    field: &str,
    from: &Value,
    to: &Value,
) -> String {
    if field == "action" {
        if restrictiveness(candidate_rule.decision) > restrictiveness(current_rule.decision)
            && prod_write_scope(&candidate_rule.match_rule)
        {
            return if candidate_rule.decision == Decision::Allow {
                "high".to_string()
            } else {
                "medium".to_string()
            };
        }
        return "low".to_string();
    }

    if field == "enabled"
        && from == &json!(true)
        && to == &json!(false)
        && current_rule.decision != Decision::Allow
        && prod_write_scope(&current_rule.match_rule)
    {
        return "high".to_string();
    }

    if field == "match" {
        if candidate_rule.decision == Decision::Allow
            && prod_write_scope(&candidate_rule.match_rule)
            && !prod_write_scope(&current_rule.match_rule)
        {
            return "high".to_string();
        }
        if match_is_broader(&current_rule.match_rule, &candidate_rule.match_rule)
            && candidate_rule.decision == Decision::Allow
        {
            return "medium".to_string();
        }
    }

    "low".to_string()
}

fn restrictiveness(decision: Decision) -> u8 {
    match decision {
        Decision::Block => 0,
        Decision::RequireApproval => 1,
        Decision::Allow => 2,
    }
}

fn prod_write_scope(match_rule: &MatchRule) -> bool {
    let env_prod = match &match_rule.env {
        None => true,
        Some(values) => values.iter().any(|value| {
            value == "*" || matches!(value.to_ascii_lowercase().as_str(), "prod" | "production")
        }),
    };

    let write_operation = match &match_rule.operation {
        None => true,
        Some(values) => values.iter().any(|operation| {
            matches!(
                operation,
                Operation::Insert
                    | Operation::Update
                    | Operation::Delete
                    | Operation::Ddl
                    | Operation::Dml
                    | Operation::Unknown
            )
        }),
    };

    env_prod && write_operation
}

fn match_is_broader(current: &MatchRule, candidate: &MatchRule) -> bool {
    is_string_broader(&current.actor, &candidate.actor)
        || is_string_broader(&current.app, &candidate.app)
        || is_string_broader(&current.tenant, &candidate.tenant)
        || is_string_broader(&current.role, &candidate.role)
        || is_string_broader(&current.env, &candidate.env)
        || current.target.is_some() && candidate.target.is_none()
}

fn is_string_broader(current: &Option<Vec<String>>, candidate: &Option<Vec<String>>) -> bool {
    match (current, candidate) {
        (Some(_), None) => true,
        (Some(current), Some(candidate)) => {
            !current.iter().any(|value| value == "*") && candidate.iter().any(|value| value == "*")
        }
        _ => false,
    }
}

fn aggregate_risk<'a>(risks: impl Iterator<Item = &'a str>) -> String {
    let mut level = "low";
    for risk in risks {
        if risk == "high" {
            return "high".to_string();
        }
        if risk == "medium" {
            level = "medium";
        }
    }
    level.to_string()
}

fn risky_issue(
    code: impl Into<String>,
    message: impl Into<String>,
    severity: impl Into<String>,
) -> PolicyValidationIssue {
    let severity = if severity.into() == "error" {
        ValidationSeverity::Error
    } else {
        ValidationSeverity::Warning
    };

    PolicyValidationIssue {
        code: code.into(),
        message: message.into(),
        path: "policy_diff".to_string(),
        severity,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::diff_policies;
    use crate::loader::Policy;

    fn policy(value: serde_json::Value) -> Policy {
        serde_json::from_value(value).expect("policy")
    }

    fn base_policy() -> Policy {
        policy(json!({
            "schema_version": "1.0",
            "policy_version": "v1",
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
    }

    #[test]
    fn added_rule_is_detected() {
        let current = base_policy();
        let mut value = serde_json::to_value(&current).unwrap();
        value["policy_version"] = json!("v2");
        value["write_rules"].as_array_mut().unwrap().push(json!({
            "id": "prod_update_guard",
            "enabled": true,
            "match": {"env": ["prod"], "operation": ["UPDATE"]},
            "decision": "REQUIRE_APPROVAL",
            "reason_code": "prod_update_approval"
        }));
        let candidate = policy(value);

        let diff = diff_policies(&current, &candidate);

        assert_eq!(diff.summary.added, 1);
        assert!(diff
            .changes
            .iter()
            .any(|change| change.change_type == "added"));
    }

    #[test]
    fn removed_rule_is_detected() {
        let current = base_policy();
        let candidate = policy(json!({
            "schema_version": "1.0",
            "policy_version": "v2",
            "defaults": {"read": "ALLOW", "write": "BLOCK", "ddl": "REQUIRE_APPROVAL"},
            "write_rules": []
        }));

        let diff = diff_policies(&current, &candidate);

        assert_eq!(diff.summary.removed, 1);
        assert!(diff
            .risky_changes
            .iter()
            .any(|issue| issue.code == "removed_protective_rule"));
    }

    #[test]
    fn modified_action_is_detected() {
        let current = base_policy();
        let mut value = serde_json::to_value(&current).unwrap();
        value["policy_version"] = json!("v2");
        value["write_rules"][0]["decision"] = json!("REQUIRE_APPROVAL");
        let candidate = policy(value);

        let diff = diff_policies(&current, &candidate);

        assert!(diff.changes.iter().any(|change| {
            change.change_type == "modified" && change.field.as_deref() == Some("action")
        }));
    }

    #[test]
    fn risky_less_restrictive_change_is_detected() {
        let current = base_policy();
        let mut value = serde_json::to_value(&current).unwrap();
        value["policy_version"] = json!("v2");
        value["write_rules"][0]["decision"] = json!("ALLOW");
        let candidate = policy(value);

        let diff = diff_policies(&current, &candidate);

        assert_eq!(diff.summary.risk_level, "high");
        assert!(diff
            .risky_changes
            .iter()
            .any(|issue| issue.code == "prod_write_less_restricted"));
    }
}
