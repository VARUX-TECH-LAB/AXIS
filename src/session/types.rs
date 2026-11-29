use serde::{Deserialize, Serialize};

use crate::policy::types::{DecisionClassification, RiskLevel};

pub use axis_contract::{PreparedCommandType, PreparedStatementContext};

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct PreparedStatementRecord {
    pub name: String,
    pub original_sql: String,
    pub normalized_sql: String,
    pub sql_fingerprint: String,
    pub classification: DecisionClassification,
    pub registered_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_by_actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    pub risk_level: RiskLevel,
    pub reason_code: String,
    pub matched_rule: String,
    pub policy_version: String,
}

impl PreparedStatementRecord {
    pub fn response_context(
        &self,
        command: PreparedCommandType,
        session_id: &str,
        resolved: Option<bool>,
    ) -> PreparedStatementContext {
        let mut context = PreparedStatementContext::new(command)
            .with_name(self.name.clone())
            .with_session_id(session_id.to_string())
            .with_original(
                self.sql_fingerprint.clone(),
                &self.classification,
                self.risk_level,
            );
        context.resolved = resolved;
        context
    }
}
