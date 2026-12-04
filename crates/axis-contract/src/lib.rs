#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

mod effects;
pub use effects::*;
pub mod masking;

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QueryType {
    Read,
    Write,
    Ddl,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Operation {
    Read,
    Insert,
    Update,
    Delete,
    Ddl,
    Dml,
    Unknown,
}

impl Operation {
    pub fn is_write_path(self) -> bool {
        matches!(
            self,
            Self::Insert | Self::Update | Self::Delete | Self::Ddl | Self::Dml
        )
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScopeEstimate {
    Single,
    Batch,
    Unknown,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
pub struct SqlTarget {
    pub db: Option<String>,
    pub schema: Option<String>,
    pub table: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Decision {
    Allow,
    Block,
    #[serde(alias = "APPROVAL_REQUIRED")]
    RequireApproval,
}

impl Decision {
    pub fn severity(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::RequireApproval => 1,
            Self::Block => 2,
        }
    }

    pub fn is_blocking(self) -> bool {
        matches!(self, Self::Block | Self::RequireApproval)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Block => "BLOCK",
            Self::RequireApproval => "REQUIRE_APPROVAL",
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    Human,
    Service,
    CiCd,
    AiAgent,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatingMode {
    Shadow,
    ApprovalFirst,
    Enforce,
    EmergencyBypass,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatingModeParseError {
    value: String,
}

impl std::fmt::Display for OperatingModeParseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "invalid operating mode: {}", self.value)
    }
}

impl std::error::Error for OperatingModeParseError {}

impl FromStr for OperatingMode {
    type Err = OperatingModeParseError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "shadow" => Ok(Self::Shadow),
            "approval_first" | "approval-first" => Ok(Self::ApprovalFirst),
            "enforce" => Ok(Self::Enforce),
            "emergency_bypass" | "emergency-bypass" => Ok(Self::EmergencyBypass),
            _ => Err(OperatingModeParseError {
                value: raw.to_string(),
            }),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    #[default]
    Critical,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct DecisionClassification {
    pub operation: Operation,
    pub query_type: QueryType,
    pub scope: ScopeEstimate,
    pub env: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_type: Option<ActorType>,
    pub target: SqlTarget,
    pub risk_signals: Vec<String>,
}

impl Default for DecisionClassification {
    fn default() -> Self {
        Self {
            operation: Operation::Unknown,
            query_type: QueryType::Write,
            scope: ScopeEstimate::Unknown,
            env: "unknown".to_string(),
            actor_type: None,
            target: SqlTarget::default(),
            risk_signals: Vec::new(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PreparedCommandType {
    Prepare,
    Execute,
    Deallocate,
    DeallocateAll,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct PreparedStatementContext {
    pub command: PreparedCommandType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_sql_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_operation: Option<Operation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_query_type: Option<QueryType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_risk_level: Option<RiskLevel>,
}

impl PreparedStatementContext {
    pub fn new(command: PreparedCommandType) -> Self {
        Self {
            command,
            name: None,
            resolved: None,
            session_id: None,
            original_sql_fingerprint: None,
            original_operation: None,
            original_query_type: None,
            original_risk_level: None,
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    pub fn with_resolved(mut self, resolved: bool) -> Self {
        self.resolved = Some(resolved);
        self
    }

    pub fn with_original(
        mut self,
        fingerprint: impl Into<String>,
        classification: &DecisionClassification,
        risk_level: RiskLevel,
    ) -> Self {
        self.original_sql_fingerprint = Some(fingerprint.into());
        self.original_operation = Some(classification.operation);
        self.original_query_type = Some(classification.query_type);
        self.original_risk_level = Some(risk_level);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedRequestContext {
    pub source: String,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_type: Option<ActorType>,
    pub app: String,
    pub tenant: String,
    pub role: String,
    pub environment: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub expiry: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedIdentityConflict {
    pub field: String,
    pub body_value: String,
    pub trusted_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestContext<T = EffectSet> {
    pub request_id: Uuid,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_type: Option<ActorType>,
    pub app: String,
    pub tenant: String,
    pub role: String,
    pub host: String,
    pub env: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_statement: Option<PreparedStatementContext>,
    pub sql: String,
    pub sql_normalized: String,
    pub sql_fingerprint: String,
    pub query_type: QueryType,
    pub operation: Operation,
    pub target: T,
    pub scope: ScopeEstimate,
    pub risk_signals: Vec<String>,
    pub params: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_context: Option<TrustedRequestContext>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_conflicts: Vec<TrustedIdentityConflict>,
}

pub type LegacyRequestContext = RequestContext<SqlTarget>;

impl<T> RequestContext<T> {
    pub fn with_target<U>(&self, target: U) -> RequestContext<U> {
        RequestContext {
            request_id: self.request_id,
            actor: self.actor.clone(),
            actor_type: self.actor_type,
            app: self.app.clone(),
            tenant: self.tenant.clone(),
            role: self.role.clone(),
            host: self.host.clone(),
            env: self.env.clone(),
            session_id: self.session_id.clone(),
            prepared_statement: self.prepared_statement.clone(),
            sql: self.sql.clone(),
            sql_normalized: self.sql_normalized.clone(),
            sql_fingerprint: self.sql_fingerprint.clone(),
            query_type: self.query_type,
            operation: self.operation,
            target,
            scope: self.scope,
            risk_signals: self.risk_signals.clone(),
            params: self.params.clone(),
            trusted_context: self.trusted_context.clone(),
            identity_conflicts: self.identity_conflicts.clone(),
        }
    }
}

impl LegacyRequestContext {
    pub fn classification_summary(&self) -> DecisionClassification {
        DecisionClassification {
            operation: self.operation,
            query_type: self.query_type,
            scope: self.scope,
            env: self.env.clone(),
            actor_type: self.actor_type,
            target: self.target.clone(),
            risk_signals: self.risk_signals.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActivePolicyMetadata {
    pub manifest_version: u32,
    pub policy_id: String,
    pub policy_version: String,
    pub policy_path: PathBuf,
    pub policy_sha256: String,
    pub loaded_at: DateTime<Utc>,
    pub loaded_from_manifest: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_policy_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActivePolicy<P> {
    pub policy: P,
    pub metadata: ActivePolicyMetadata,
}

impl<P> ActivePolicy<P> {
    pub fn new(policy: P, metadata: ActivePolicyMetadata) -> Self {
        Self { policy, metadata }
    }

    pub fn version(&self) -> &str {
        &self.metadata.policy_version
    }

    pub fn policy_id(&self) -> &str {
        &self.metadata.policy_id
    }

    pub fn policy_sha256(&self) -> &str {
        &self.metadata.policy_sha256
    }
}

impl<P> std::ops::Deref for ActivePolicy<P> {
    type Target = P;

    fn deref(&self) -> &Self::Target {
        &self.policy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_behavior_surface_preserves_both_protocols() {
        assert!(!Operation::Read.is_write_path());
        assert!(Operation::Insert.is_write_path());
        assert!(!Decision::Allow.is_blocking());
        assert!(Decision::Block.is_blocking());
        assert_eq!(Decision::Allow.as_str(), "ALLOW");
        assert_eq!(Decision::Block.as_str(), "BLOCK");
        assert_eq!(Decision::RequireApproval.as_str(), "REQUIRE_APPROVAL");
    }

    #[test]
    fn moved_phase3_types_preserve_serde_labels() {
        assert_eq!(
            serde_json::to_string(&ActorType::AiAgent).unwrap(),
            "\"ai_agent\""
        );
        assert_eq!(
            serde_json::to_string(&OperatingMode::ApprovalFirst).unwrap(),
            "\"approval_first\""
        );
        assert!(matches!(
            "emergency-bypass".parse::<OperatingMode>().unwrap(),
            OperatingMode::EmergencyBypass
        ));
    }
}
