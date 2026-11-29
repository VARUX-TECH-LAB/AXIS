use serde::Deserialize;

use crate::security::auth::{TrustedIdentityConflict, TrustedRequestContext};

pub use axis_contract::{ActorType, LegacyRequestContext as RequestContext};

/// Incoming JSON payload for a query.
#[derive(Debug, Deserialize)]
pub struct QueryRequest {
    #[serde(default)]
    pub actor: String,
    #[serde(default)]
    pub actor_type: Option<ActorType>,
    #[serde(default)]
    pub app: String,
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub env: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub approval_id: Option<String>,
    pub sql: String,
    #[serde(default)]
    pub params: Option<serde_json::Value>,
    #[serde(skip)]
    pub trusted_context: Option<TrustedRequestContext>,
    #[serde(skip)]
    pub identity_conflicts: Vec<TrustedIdentityConflict>,
}
