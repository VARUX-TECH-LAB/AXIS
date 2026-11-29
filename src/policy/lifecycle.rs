use serde::{Deserialize, Serialize};

use crate::policy::store::PolicyVersionRecord;
use crate::policy::validator::PolicyValidationResult;

#[derive(Debug, Deserialize)]
pub struct PolicyPayload {
    pub policy: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub struct CreatePolicyCandidateRequest {
    pub policy: serde_json::Value,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ActivatePolicyRequest {
    pub candidate_id: String,
    pub expected_hash: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RollbackPolicyRequest {
    pub version: String,
    pub expected_hash: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CreatePolicyCandidateResponse {
    pub ok: bool,
    pub candidate: PolicyVersionRecord,
    pub validation: PolicyValidationResult,
}

#[derive(Debug, Serialize)]
pub struct PolicyVersionsResponse {
    pub ok: bool,
    pub active_version: Option<String>,
    pub versions: Vec<PolicyVersionRecord>,
}

#[derive(Debug, Serialize)]
pub struct PolicyVersionResponse {
    pub ok: bool,
    pub version: PolicyVersionDetail,
}

#[derive(Debug, Serialize)]
pub struct PolicyVersionDetail {
    #[serde(flatten)]
    pub record: PolicyVersionRecord,
    pub policy: serde_json::Value,
    pub validation: PolicyValidationResult,
}

#[derive(Debug, Serialize)]
pub struct ActivatePolicyResponse {
    pub ok: bool,
    pub activated: bool,
    pub previous_version: Option<String>,
    pub active_version: String,
    pub hash: String,
    pub warnings: Vec<crate::policy::validator::PolicyValidationIssue>,
}

#[derive(Debug, Serialize)]
pub struct RollbackPolicyResponse {
    pub ok: bool,
    pub rolled_back: bool,
    pub previous_version: Option<String>,
    pub active_version: String,
    pub hash: String,
}
