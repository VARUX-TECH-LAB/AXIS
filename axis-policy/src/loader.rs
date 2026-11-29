use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::types::Decision;
use crate::validator::{validate_policy_value, PolicyValidationIssue};
use axis_contract::{ActorType, Operation, ScopeEstimate};

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Policy {
    pub schema_version: String,
    #[serde(alias = "version")]
    pub policy_version: String,
    pub defaults: PolicyDefaults,
    #[serde(default)]
    pub write_rules: Vec<WriteRule>,
    #[serde(default)]
    pub risk_tags: Vec<RiskTag>,
}

impl Policy {
    pub fn version(&self) -> &str {
        &self.policy_version
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct PolicyDefaults {
    #[serde(default)]
    pub read: Option<Decision>,
    pub write: Decision,
    pub ddl: Decision,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct WriteRule {
    pub id: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(rename = "match")]
    pub match_rule: MatchRule,
    pub decision: Decision,
    pub reason_code: String,
    #[serde(default)]
    pub approval: Option<ApprovalPolicy>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ApprovalPolicy {
    pub approver_group: String,
    pub timeout_sec: u64,
    pub quorum: u8,
}

impl Default for ApprovalPolicy {
    fn default() -> Self {
        Self {
            approver_group: "dba_oncall".to_string(),
            timeout_sec: 900,
            quorum: 1,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct MatchRule {
    #[serde(default)]
    pub actor: Option<Vec<String>>,
    #[serde(default)]
    pub actor_type: Option<Vec<ActorType>>,
    #[serde(default)]
    pub app: Option<Vec<String>>,
    #[serde(default)]
    pub tenant: Option<Vec<String>>,
    #[serde(default)]
    pub role: Option<Vec<String>>,
    #[serde(default)]
    pub env: Option<Vec<String>>,
    #[serde(default)]
    pub operation: Option<Vec<Operation>>,
    #[serde(default)]
    pub scope: Option<Vec<ScopeEstimate>>,
    #[serde(default)]
    pub target: Option<TargetMatch>,
    #[serde(default)]
    pub risk_signals: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct TargetMatch {
    #[serde(default)]
    pub db: Option<Vec<String>>,
    #[serde(default)]
    pub schema: Option<Vec<String>>,
    #[serde(default)]
    pub table: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct RiskTag {
    pub tag: String,
    pub description: String,
}

#[allow(
    dead_code,
    reason = "the legacy loader error type remains for public compatibility and cannot bypass manifest validation in the active path"
)]
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("policy validation failed: {0:?}")]
    Validation(Vec<PolicyValidationIssue>),
}

#[allow(
    dead_code,
    reason = "the legacy loader remains a public compatibility API; production activation uses the validated manifest path"
)]
pub struct PolicyLoader {
    path: Box<Path>,
}

impl PolicyLoader {
    #[allow(
        dead_code,
        reason = "the legacy loader constructor is retained for API compatibility and does not activate a policy"
    )]
    pub fn new(path: &Path) -> Result<Self, PolicyError> {
        Ok(Self { path: path.into() })
    }

    #[allow(
        dead_code,
        reason = "the legacy load helper only parses policy data; production activation separately validates the signed manifest contract"
    )]
    pub fn load(&self) -> Result<Policy, PolicyError> {
        let contents = fs::read_to_string(&self.path)?;
        let value: serde_json::Value = serde_json::from_str(&contents)?;
        let validation = validate_policy_value(&value);
        if !validation.valid {
            return Err(PolicyError::Validation(validation.errors));
        }
        let policy: Policy = serde_json::from_value(value)?;
        Ok(policy)
    }
}

fn default_enabled() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{PolicyError, PolicyLoader};

    #[test]
    fn loader_fails_closed_on_unknown_risk_signal() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("axis-unknown-risk-signal-{nonce}.json"));
        let policy = json!({
            "schema_version": "1.0",
            "policy_version": "loader-test-v1",
            "defaults": {"read": "ALLOW", "write": "BLOCK", "ddl": "BLOCK"},
            "write_rules": [{
                "id": "typo",
                "match": {"risk_signals": ["critical_tabel"]},
                "decision": "BLOCK",
                "reason_code": "typo"
            }]
        });
        fs::write(
            &path,
            serde_json::to_vec(&policy).expect("serialize policy"),
        )
        .expect("write policy");

        let error = PolicyLoader::new(&path)
            .expect("create loader")
            .load()
            .expect_err("unknown risk signal must fail loading");
        let _ = fs::remove_file(&path);

        match error {
            PolicyError::Validation(issues) => assert!(issues
                .iter()
                .any(|issue| issue.code == "unknown_risk_signal")),
            other => panic!("unexpected loader error: {other:?}"),
        }
    }
}
