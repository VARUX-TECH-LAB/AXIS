use serde::{Deserialize, Serialize};

pub use axis_contract::{Decision, DecisionClassification, RiskLevel};

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct DecisionExplain {
    pub decision: Decision,
    pub reason_code: String,
    pub matched_rule: String,
    pub policy_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_policy_id: Option<String>,
    pub risk_level: RiskLevel,
    pub explanation: String,
    pub classification: DecisionClassification,
}

impl DecisionExplain {
    pub fn new(
        decision: Decision,
        reason_code: impl Into<String>,
        matched_rule: impl Into<String>,
        policy_version: impl Into<String>,
        risk_level: RiskLevel,
        explanation: impl Into<String>,
        classification: DecisionClassification,
    ) -> Self {
        Self {
            decision,
            reason_code: reason_code.into(),
            matched_rule: matched_rule.into(),
            policy_version: policy_version.into(),
            policy_id: None,
            policy_sha256: None,
            effective_policy_id: None,
            risk_level,
            explanation: explanation.into(),
            classification,
        }
    }

    pub fn with_policy_integrity(
        mut self,
        policy_id: impl Into<String>,
        policy_sha256: impl Into<String>,
    ) -> Self {
        self.policy_id = Some(policy_id.into());
        self.policy_sha256 = Some(policy_sha256.into());
        self
    }

    pub fn with_decision_reason(
        &self,
        decision: Decision,
        reason_code: impl Into<String>,
        matched_rule: impl Into<String>,
        risk_level: RiskLevel,
        explanation: impl Into<String>,
    ) -> Self {
        Self {
            decision,
            reason_code: reason_code.into(),
            matched_rule: matched_rule.into(),
            policy_version: self.policy_version.clone(),
            policy_id: self.policy_id.clone(),
            policy_sha256: self.policy_sha256.clone(),
            effective_policy_id: self.effective_policy_id.clone(),
            risk_level,
            explanation: explanation.into(),
            classification: self.classification.clone(),
        }
    }
}
