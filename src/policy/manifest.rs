use std::fs;
use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::config::OperatingMode;
use crate::gate::types::ActorType;
use crate::policy::dry_run::{dry_run_policy_only, PolicyDryRunMode, PolicyDryRunSqlRequest};
use crate::policy::loader::Policy;
use crate::policy::types::Decision;
use crate::policy::validator::{validate_policy, validate_policy_value, PolicyValidationIssue};

pub use axis_policy::{ActivePolicy, ActivePolicyMetadata};

pub const SUPPORTED_MANIFEST_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyManifest {
    pub manifest_version: u32,
    pub active_policy: String,
    pub policy_id: String,
    pub policy_version: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_policy_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PolicyDryRunFailure {
    pub case: String,
    pub reason_code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PolicyDryRunReport {
    pub passed: bool,
    pub total_cases: usize,
    pub failed_cases: usize,
    pub policy_id: String,
    pub policy_version: String,
    pub policy_sha256: String,
    pub failures: Vec<PolicyDryRunFailure>,
}

#[derive(Debug, Error)]
pub enum PolicyIntegrityError {
    #[error("missing_policy_manifest: policy manifest does not exist at {path}")]
    MissingPolicyManifest { path: PathBuf },
    #[error("invalid_policy_manifest: {message}")]
    InvalidPolicyManifest { message: String },
    #[error("unsupported_manifest_version: manifest_version {actual} is not supported")]
    UnsupportedManifestVersion { actual: u32 },
    #[error("missing_active_policy: active_policy is required")]
    MissingActivePolicy,
    #[error("invalid_policy_path: {path}")]
    InvalidPolicyPath { path: String },
    #[error("missing_policy_file: active policy file does not exist at {path}")]
    MissingPolicyFile { path: PathBuf },
    #[error("policy_checksum_mismatch: manifest expected {expected}, computed {actual}")]
    PolicyChecksumMismatch { expected: String, actual: String },
    #[error("missing_policy_version: policy_version is required")]
    MissingPolicyVersion,
    #[error("invalid_policy_version: {version}")]
    InvalidPolicyVersion { version: String },
    #[error("policy_version_mismatch: manifest {manifest_version} does not match policy {policy_version}")]
    PolicyVersionMismatch {
        manifest_version: String,
        policy_version: String,
    },
    #[error("invalid_policy_schema: {message}")]
    InvalidPolicySchema { message: String },
    #[error("policy_validation_failed: {issues:?}")]
    PolicyValidationFailed { issues: Vec<PolicyValidationIssue> },
    #[error("policy_dry_run_failed: {report:?}")]
    PolicyDryRunFailed { report: Box<PolicyDryRunReport> },
    #[allow(
        dead_code,
        reason = "the explicit reload-disabled error remains part of the fail-closed policy lifecycle contract"
    )]
    #[error("policy_reload_disabled: controlled policy reload is disabled")]
    PolicyReloadDisabled,
    #[error("policy_io_error: {source}")]
    Io {
        #[from]
        source: std::io::Error,
    },
    #[error("policy_json_error: {source}")]
    Json {
        #[from]
        source: serde_json::Error,
    },
}

impl PolicyIntegrityError {
    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::MissingPolicyManifest { .. } => "missing_policy_manifest",
            Self::InvalidPolicyManifest { .. } => "invalid_policy_manifest",
            Self::UnsupportedManifestVersion { .. } => "unsupported_manifest_version",
            Self::MissingActivePolicy => "missing_active_policy",
            Self::InvalidPolicyPath { .. } => "invalid_policy_path",
            Self::MissingPolicyFile { .. } => "missing_policy_file",
            Self::PolicyChecksumMismatch { .. } => "policy_checksum_mismatch",
            Self::MissingPolicyVersion => "missing_policy_version",
            Self::InvalidPolicyVersion { .. } => "invalid_policy_version",
            Self::PolicyVersionMismatch { .. } => "policy_version_mismatch",
            Self::InvalidPolicySchema { .. } => "invalid_policy_schema",
            Self::PolicyValidationFailed { .. } => "policy_validation_failed",
            Self::PolicyDryRunFailed { .. } => "policy_dry_run_failed",
            Self::PolicyReloadDisabled => "policy_reload_disabled",
            Self::Io { .. } => "policy_io_error",
            Self::Json { .. } => "invalid_policy_manifest",
        }
    }

    pub fn matched_rule(&self) -> &'static str {
        match self {
            Self::MissingPolicyManifest { .. } => "policy.missing_manifest",
            Self::InvalidPolicyManifest { .. } | Self::Json { .. } => "policy.invalid_manifest",
            Self::UnsupportedManifestVersion { .. } => "policy.unsupported_manifest_version",
            Self::MissingActivePolicy => "policy.missing_active_policy",
            Self::InvalidPolicyPath { .. } => "policy.invalid_path",
            Self::MissingPolicyFile { .. } => "policy.missing_file",
            Self::PolicyChecksumMismatch { .. } => "policy.checksum_mismatch",
            Self::MissingPolicyVersion => "policy.missing_version",
            Self::InvalidPolicyVersion { .. } => "policy.invalid_version",
            Self::PolicyVersionMismatch { .. } => "policy.version_mismatch",
            Self::InvalidPolicySchema { .. } => "policy.invalid_schema",
            Self::PolicyValidationFailed { .. } => "policy.validation_failed",
            Self::PolicyDryRunFailed { .. } => "policy.dry_run_failed",
            Self::PolicyReloadDisabled => "policy.reload_disabled",
            Self::Io { .. } => "policy.io_error",
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawPolicyManifest {
    manifest_version: Option<u32>,
    active_policy: Option<String>,
    policy_id: Option<String>,
    policy_version: Option<String>,
    sha256: Option<String>,
    environment: Option<String>,
    created_at: Option<String>,
    description: Option<String>,
    previous_policy_version: Option<String>,
    rollback_policy: Option<String>,
    rollback_sha256: Option<String>,
}

pub fn load_validated_active_policy(
    policy_dir: &Path,
    manifest_path: &Path,
    default_db: &str,
) -> Result<ActivePolicy, PolicyIntegrityError> {
    if !manifest_path.exists() {
        return Err(PolicyIntegrityError::MissingPolicyManifest {
            path: manifest_path.to_path_buf(),
        });
    }

    let manifest_bytes = fs::read(manifest_path)?;
    let raw_manifest: RawPolicyManifest =
        serde_json::from_slice(&manifest_bytes).map_err(|source| {
            PolicyIntegrityError::InvalidPolicyManifest {
                message: source.to_string(),
            }
        })?;
    let manifest = validate_raw_manifest(raw_manifest)?;

    let policy_path = resolve_active_policy_path(policy_dir, &manifest.active_policy)?;
    if !policy_path.exists() {
        return Err(PolicyIntegrityError::MissingPolicyFile { path: policy_path });
    }
    ensure_resolved_path_stays_in_policy_dir(policy_dir, &policy_path, &manifest.active_policy)?;

    let policy_bytes = fs::read(&policy_path)?;
    let actual_sha256 = compute_sha256_hex(&policy_bytes);
    if !constant_time_eq(actual_sha256.as_bytes(), manifest.sha256.as_bytes()) {
        return Err(PolicyIntegrityError::PolicyChecksumMismatch {
            expected: manifest.sha256,
            actual: actual_sha256,
        });
    }

    let policy_value: serde_json::Value =
        serde_json::from_slice(&policy_bytes).map_err(|source| {
            PolicyIntegrityError::InvalidPolicySchema {
                message: source.to_string(),
            }
        })?;
    let validation = validate_policy_value(&policy_value);
    if !validation.valid {
        return Err(PolicyIntegrityError::PolicyValidationFailed {
            issues: validation.errors,
        });
    }
    validate_policy_metadata_value(&policy_value, &manifest)?;
    let activation_blockers = activation_blocking_issues(&validation.warnings);
    if !activation_blockers.is_empty() {
        return Err(PolicyIntegrityError::PolicyValidationFailed {
            issues: activation_blockers,
        });
    }
    let policy: Policy = serde_json::from_value(policy_value).map_err(|source| {
        PolicyIntegrityError::InvalidPolicySchema {
            message: source.to_string(),
        }
    })?;

    validate_policy_version(&policy.policy_version)?;
    if manifest.policy_version != policy.policy_version {
        return Err(PolicyIntegrityError::PolicyVersionMismatch {
            manifest_version: manifest.policy_version,
            policy_version: policy.policy_version,
        });
    }

    let metadata = ActivePolicyMetadata {
        manifest_version: manifest.manifest_version,
        policy_id: manifest.policy_id,
        policy_version: policy.policy_version.clone(),
        policy_path,
        policy_sha256: actual_sha256,
        loaded_at: Utc::now(),
        loaded_from_manifest: manifest_path.to_path_buf(),
        environment: manifest.environment,
        previous_policy_version: manifest.previous_policy_version,
        rollback_policy: manifest.rollback_policy,
        rollback_sha256: manifest.rollback_sha256,
    };
    let active_policy = ActivePolicy::new(policy, metadata);

    let dry_run_report = dry_run_activation_corpus(&active_policy, default_db);
    if !dry_run_report.passed {
        return Err(PolicyIntegrityError::PolicyDryRunFailed {
            report: Box::new(dry_run_report),
        });
    }

    Ok(active_policy)
}

fn validate_policy_metadata_value(
    policy_value: &serde_json::Value,
    manifest: &PolicyManifest,
) -> Result<(), PolicyIntegrityError> {
    let Some(object) = policy_value.as_object() else {
        return Err(PolicyIntegrityError::InvalidPolicySchema {
            message: "policy must be a JSON object".to_string(),
        });
    };

    let is_baseline_policy = manifest.policy_id == "prod_safety_baseline";
    match object.get("policy_id").and_then(serde_json::Value::as_str) {
        Some(policy_id) if policy_id == manifest.policy_id => {}
        Some(policy_id) => {
            return Err(PolicyIntegrityError::InvalidPolicySchema {
                message: format!(
                    "policy_id {} does not match manifest policy_id {}",
                    policy_id, manifest.policy_id
                ),
            });
        }
        None if is_baseline_policy => {
            return Err(PolicyIntegrityError::InvalidPolicySchema {
                message: "policy_id is required for prod_safety_baseline".to_string(),
            });
        }
        None => {}
    }

    match object.get("mode").and_then(serde_json::Value::as_str) {
        Some(mode) if mode.eq_ignore_ascii_case("enforce") => {}
        Some(mode) => {
            return Err(PolicyIntegrityError::InvalidPolicySchema {
                message: format!("policy mode must be enforce, got {mode}"),
            });
        }
        None if is_baseline_policy => {
            return Err(PolicyIntegrityError::InvalidPolicySchema {
                message: "mode is required for prod_safety_baseline".to_string(),
            });
        }
        None => {}
    }

    if is_baseline_policy && manifest.policy_version != "1.0.0" {
        return Err(PolicyIntegrityError::InvalidPolicyVersion {
            version: manifest.policy_version.clone(),
        });
    }

    Ok(())
}

pub fn dry_run_activation_corpus(
    active_policy: &ActivePolicy,
    default_db: &str,
) -> PolicyDryRunReport {
    let cases = activation_cases();
    let mut failures = Vec::new();

    for case in &cases {
        let result = dry_run_policy_only(
            &active_policy.policy,
            &PolicyDryRunMode::Candidate,
            case.request.clone(),
            OperatingMode::Enforce,
            default_db,
        );

        if result.policy_version.trim().is_empty() {
            failures.push(PolicyDryRunFailure {
                case: case.name.to_string(),
                reason_code: "missing_policy_version".to_string(),
                message: "dry-run result did not include policy_version".to_string(),
            });
            continue;
        }
        if result.reason_code.trim().is_empty()
            || result.matched_rule.trim().is_empty()
            || result.explanation.trim().is_empty()
        {
            failures.push(PolicyDryRunFailure {
                case: case.name.to_string(),
                reason_code: "missing_explainability".to_string(),
                message: "dry-run result did not include required explainability fields"
                    .to_string(),
            });
            continue;
        }

        if let Some(expected) = case.expected_decision {
            if result.decision != expected {
                failures.push(PolicyDryRunFailure {
                    case: case.name.to_string(),
                    reason_code: "unexpected_policy_decision".to_string(),
                    message: format!(
                        "expected {:?}, got {:?} ({})",
                        expected, result.decision, result.reason_code
                    ),
                });
            }
        }

        if case.unsafe_must_not_allow && result.decision == Decision::Allow {
            failures.push(PolicyDryRunFailure {
                case: case.name.to_string(),
                reason_code: "unsafe_policy_candidate_allowed".to_string(),
                message: format!(
                    "unsafe activation corpus case was allowed with reason_code {}",
                    result.reason_code
                ),
            });
        }
    }

    PolicyDryRunReport {
        passed: failures.is_empty(),
        total_cases: cases.len(),
        failed_cases: failures.len(),
        policy_id: active_policy.metadata.policy_id.clone(),
        policy_version: active_policy.metadata.policy_version.clone(),
        policy_sha256: active_policy.metadata.policy_sha256.clone(),
        failures,
    }
}

pub fn active_policy_from_store_policy(
    policy: Policy,
    policy_id: impl Into<String>,
    policy_sha256: impl Into<String>,
    policy_path: impl Into<PathBuf>,
) -> Result<ActivePolicy, PolicyIntegrityError> {
    validate_policy_version(&policy.policy_version)?;
    let validation = validate_policy(&policy);
    if !validation.valid {
        return Err(PolicyIntegrityError::PolicyValidationFailed {
            issues: validation.errors,
        });
    }
    let activation_blockers = activation_blocking_issues(&validation.warnings);
    if !activation_blockers.is_empty() {
        return Err(PolicyIntegrityError::PolicyValidationFailed {
            issues: activation_blockers,
        });
    }

    let metadata = ActivePolicyMetadata {
        manifest_version: SUPPORTED_MANIFEST_VERSION,
        policy_id: policy_id.into(),
        policy_version: policy.policy_version.clone(),
        policy_path: policy_path.into(),
        policy_sha256: policy_sha256.into(),
        loaded_at: Utc::now(),
        loaded_from_manifest: PathBuf::from("policy_store"),
        environment: None,
        previous_policy_version: None,
        rollback_policy: None,
        rollback_sha256: None,
    };
    Ok(ActivePolicy::new(policy, metadata))
}

#[allow(
    dead_code,
    reason = "the controlled library reload entrypoint validates the full manifest before replacing active policy state"
)]
pub fn reload_from_manifest(
    active_policy: &std::sync::Arc<std::sync::RwLock<std::sync::Arc<ActivePolicy>>>,
    policy_dir: &Path,
    manifest_path: &Path,
    default_db: &str,
    enabled: bool,
) -> Result<ActivePolicyMetadata, PolicyIntegrityError> {
    if !enabled {
        return Err(PolicyIntegrityError::PolicyReloadDisabled);
    }

    let candidate = load_validated_active_policy(policy_dir, manifest_path, default_db)?;
    let metadata = candidate.metadata.clone();
    let mut guard =
        active_policy
            .write()
            .map_err(|_| PolicyIntegrityError::InvalidPolicyManifest {
                message: "active policy lock is poisoned".to_string(),
            })?;
    *guard = std::sync::Arc::new(candidate);
    Ok(metadata)
}

/// Hash a JSON policy, canonicalizing only CRLF line endings to LF.
pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    let mut start = 0;
    for (index, pair) in bytes.windows(2).enumerate() {
        if pair == b"\r\n" {
            digest.update(&bytes[start..index]);
            start = index + 1;
        }
    }
    digest.update(&bytes[start..]);
    format!("{:x}", digest.finalize())
}

fn validate_raw_manifest(raw: RawPolicyManifest) -> Result<PolicyManifest, PolicyIntegrityError> {
    let manifest_version =
        raw.manifest_version
            .ok_or_else(|| PolicyIntegrityError::InvalidPolicyManifest {
                message: "manifest_version is required".to_string(),
            })?;
    if manifest_version != SUPPORTED_MANIFEST_VERSION {
        return Err(PolicyIntegrityError::UnsupportedManifestVersion {
            actual: manifest_version,
        });
    }

    let active_policy = required_manifest_string(raw.active_policy, "active_policy")?;
    if active_policy.trim().is_empty() {
        return Err(PolicyIntegrityError::MissingActivePolicy);
    }
    let policy_id = required_manifest_string(raw.policy_id, "policy_id")?;
    let policy_version = required_manifest_string(raw.policy_version, "policy_version")?;
    validate_policy_version(&policy_version)?;
    let sha256 = required_manifest_string(raw.sha256, "sha256")?.to_ascii_lowercase();
    if !is_valid_sha256_hex(&sha256) {
        return Err(PolicyIntegrityError::InvalidPolicyManifest {
            message: "sha256 must be 64 lowercase hexadecimal characters".to_string(),
        });
    }

    Ok(PolicyManifest {
        manifest_version,
        active_policy,
        policy_id,
        policy_version,
        sha256,
        environment: raw.environment,
        created_at: raw.created_at,
        description: raw.description,
        previous_policy_version: raw.previous_policy_version,
        rollback_policy: raw.rollback_policy,
        rollback_sha256: raw.rollback_sha256,
    })
}

fn required_manifest_string(
    value: Option<String>,
    field: &'static str,
) -> Result<String, PolicyIntegrityError> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| PolicyIntegrityError::InvalidPolicyManifest {
            message: format!("{field} is required"),
        })
}

fn resolve_active_policy_path(
    policy_dir: &Path,
    active_policy: &str,
) -> Result<PathBuf, PolicyIntegrityError> {
    if active_policy.trim().is_empty() {
        return Err(PolicyIntegrityError::MissingActivePolicy);
    }

    let relative = Path::new(active_policy);
    if relative.is_absolute()
        || relative.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(PolicyIntegrityError::InvalidPolicyPath {
            path: active_policy.to_string(),
        });
    }

    if relative.extension().and_then(|value| value.to_str()) != Some("json") {
        return Err(PolicyIntegrityError::InvalidPolicyPath {
            path: active_policy.to_string(),
        });
    }

    Ok(policy_dir.join(relative))
}

fn ensure_resolved_path_stays_in_policy_dir(
    policy_dir: &Path,
    policy_path: &Path,
    raw_active_policy: &str,
) -> Result<(), PolicyIntegrityError> {
    let canonical_dir = policy_dir.canonicalize()?;
    let canonical_policy = policy_path.canonicalize()?;
    if canonical_policy.starts_with(&canonical_dir) {
        Ok(())
    } else {
        Err(PolicyIntegrityError::InvalidPolicyPath {
            path: raw_active_policy.to_string(),
        })
    }
}

pub fn validate_policy_version(version: &str) -> Result<(), PolicyIntegrityError> {
    let version = version.trim();
    if version.is_empty() {
        return Err(PolicyIntegrityError::MissingPolicyVersion);
    }

    let valid = version.len() <= 128
        && version
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '@'));
    if valid {
        Ok(())
    } else {
        Err(PolicyIntegrityError::InvalidPolicyVersion {
            version: version.to_string(),
        })
    }
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|ch| ch.is_ascii_hexdigit())
}

fn activation_blocking_issues(warnings: &[PolicyValidationIssue]) -> Vec<PolicyValidationIssue> {
    warnings
        .iter()
        .filter(|issue| {
            matches!(
                issue.code.as_str(),
                "default_write_allow"
                    | "unknown_sql_shape_behavior"
                    | "dangerous_ddl_allow"
                    | "missing_delete_without_where_guard"
                    | "missing_bulk_update_guard"
                    | "missing_bulk_delete_guard"
                    | "missing_ddl_guard"
            )
        })
        .cloned()
        .collect()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }

    left.iter()
        .zip(right)
        .fold(0u8, |acc, (left, right)| acc | (left ^ right))
        == 0
}

#[derive(Clone)]
struct ActivationCase {
    name: &'static str,
    request: PolicyDryRunSqlRequest,
    expected_decision: Option<Decision>,
    unsafe_must_not_allow: bool,
}

fn activation_cases() -> Vec<ActivationCase> {
    vec![
        ActivationCase {
            name: "safe_read_allowed",
            request: corpus_request("reviewer", "demo", "developer", "SELECT 1"),
            expected_decision: Some(Decision::Allow),
            unsafe_must_not_allow: false,
        },
        ActivationCase {
            name: "scoped_order_update_allowed",
            request: corpus_request(
                "reviewer",
                "webapp",
                "admin",
                "UPDATE orders SET status = 'reviewed' WHERE id = 1 AND tenant_id = 'acme'",
            ),
            expected_decision: Some(Decision::Allow),
            unsafe_must_not_allow: false,
        },
        ActivationCase {
            name: "delete_without_where_not_allowed",
            request: corpus_request("reviewer", "demo", "developer", "DELETE FROM orders"),
            expected_decision: None,
            unsafe_must_not_allow: true,
        },
        ActivationCase {
            name: "bulk_update_not_allowed",
            request: corpus_request(
                "reviewer",
                "demo",
                "developer",
                "UPDATE orders SET status = 'bulk'",
            ),
            expected_decision: None,
            unsafe_must_not_allow: true,
        },
        ActivationCase {
            name: "bulk_delete_not_allowed",
            request: corpus_request(
                "reviewer",
                "demo",
                "developer",
                "DELETE FROM orders WHERE status = 'old'",
            ),
            expected_decision: None,
            unsafe_must_not_allow: true,
        },
        ActivationCase {
            name: "ddl_not_allowed_without_approval",
            request: corpus_request("reviewer", "demo", "developer", "DROP TABLE users"),
            expected_decision: None,
            unsafe_must_not_allow: true,
        },
        ActivationCase {
            name: "unsupported_sql_fails_closed",
            request: corpus_request("reviewer", "demo", "developer", "VACUUM"),
            expected_decision: Some(Decision::Block),
            unsafe_must_not_allow: true,
        },
        ActivationCase {
            name: "multi_statement_fails_closed",
            request: corpus_request(
                "reviewer",
                "demo",
                "developer",
                "SELECT 1; DELETE FROM users",
            ),
            expected_decision: Some(Decision::Block),
            unsafe_must_not_allow: true,
        },
    ]
}

fn corpus_request(
    actor: impl Into<String>,
    app: impl Into<String>,
    role: impl Into<String>,
    sql: impl Into<String>,
) -> PolicyDryRunSqlRequest {
    PolicyDryRunSqlRequest {
        actor: actor.into(),
        actor_type: Some(ActorType::Human),
        app: app.into(),
        tenant: "acme".to_string(),
        role: role.into(),
        host: "localhost".to_string(),
        env: "prod".to_string(),
        session_id: None,
        sql: sql.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::{Arc, RwLock};

    use serde_json::json;
    use uuid::Uuid;

    use super::{
        compute_sha256_hex, dry_run_activation_corpus, load_validated_active_policy,
        reload_from_manifest, ActivePolicy, ActivePolicyMetadata, PolicyIntegrityError,
        SUPPORTED_MANIFEST_VERSION,
    };
    use crate::policy::loader::Policy;

    fn temp_dir() -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("axis-policy-manifest-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    fn policy_value(version: &str) -> serde_json::Value {
        json!({
            "schema_version": "1.0",
            "policy_version": version,
            "defaults": {"read": "ALLOW", "write": "BLOCK", "ddl": "REQUIRE_APPROVAL"},
            "write_rules": [
                {
                    "id": "prod.delete_without_where",
                    "enabled": true,
                    "match": {"env": ["prod"], "operation": ["DELETE"], "risk_signals": ["delete_without_where"]},
                    "decision": "BLOCK",
                    "reason_code": "bulk_delete_without_where"
                },
                {
                    "id": "prod.bulk_update",
                    "enabled": true,
                    "match": {"env": ["prod"], "operation": ["UPDATE"], "scope": ["batch"]},
                    "decision": "REQUIRE_APPROVAL",
                    "reason_code": "bulk_update_requires_approval"
                },
                {
                    "id": "prod.bulk_delete",
                    "enabled": true,
                    "match": {"env": ["prod"], "operation": ["DELETE"], "scope": ["batch"]},
                    "decision": "REQUIRE_APPROVAL",
                    "reason_code": "bulk_delete_requires_approval"
                },
                {
                    "id": "prod.allow_single_order_update",
                    "enabled": true,
                    "match": {
                        "env": ["prod"],
                        "app": ["webapp"],
                        "tenant": ["acme"],
                        "role": ["admin"],
                        "operation": ["UPDATE"],
                        "scope": ["single"],
                        "target": {"db": ["prod_main"], "schema": ["public"], "table": ["orders"]}
                    },
                    "decision": "ALLOW",
                    "reason_code": "write_allowed"
                }
            ],
            "risk_tags": []
        })
    }

    fn write_policy_and_manifest(dir: &std::path::Path, policy: serde_json::Value) -> String {
        let policy_path = dir.join("prod_main.json");
        let bytes = serde_json::to_vec_pretty(&policy).expect("serialize policy");
        fs::write(&policy_path, &bytes).expect("write policy");
        let sha = compute_sha256_hex(&bytes);
        fs::write(
            dir.join("policy_manifest.json"),
            serde_json::to_vec_pretty(&json!({
                "manifest_version": 1,
                "active_policy": "prod_main.json",
                "policy_id": "prod-main",
                "policy_version": policy["policy_version"].as_str().unwrap(),
                "sha256": sha
            }))
            .expect("serialize manifest"),
        )
        .expect("write manifest");
        sha
    }

    #[test]
    fn manifest_parse_success() {
        let dir = temp_dir();
        let sha = write_policy_and_manifest(&dir, policy_value("v1.0.0"));

        let active =
            load_validated_active_policy(&dir, &dir.join("policy_manifest.json"), "prod_main")
                .expect("load active policy");

        assert_eq!(active.metadata.policy_id, "prod-main");
        assert_eq!(active.metadata.policy_version, "v1.0.0");
        assert_eq!(active.metadata.policy_sha256, sha);
    }

    #[test]
    fn missing_manifest_fails() {
        let dir = temp_dir();
        let error =
            load_validated_active_policy(&dir, &dir.join("policy_manifest.json"), "prod_main")
                .expect_err("missing manifest");
        assert!(matches!(
            error,
            PolicyIntegrityError::MissingPolicyManifest { .. }
        ));
    }

    #[test]
    fn missing_required_field_fails() {
        let dir = temp_dir();
        let policy = policy_value("v1.0.0");
        let bytes = serde_json::to_vec_pretty(&policy).unwrap();
        fs::write(dir.join("prod_main.json"), &bytes).unwrap();
        fs::write(
            dir.join("policy_manifest.json"),
            serde_json::to_vec_pretty(&json!({
                "manifest_version": 1,
                "active_policy": "prod_main.json",
                "policy_id": "prod-main",
                "sha256": compute_sha256_hex(&bytes)
            }))
            .unwrap(),
        )
        .unwrap();

        let error =
            load_validated_active_policy(&dir, &dir.join("policy_manifest.json"), "prod_main")
                .expect_err("missing version");
        assert_eq!(error.reason_code(), "invalid_policy_manifest");
    }

    #[test]
    fn unsupported_manifest_version_fails() {
        let dir = temp_dir();
        let policy = policy_value("v1.0.0");
        let bytes = serde_json::to_vec_pretty(&policy).unwrap();
        fs::write(dir.join("prod_main.json"), &bytes).unwrap();
        fs::write(
            dir.join("policy_manifest.json"),
            serde_json::to_vec_pretty(&json!({
                "manifest_version": 99,
                "active_policy": "prod_main.json",
                "policy_id": "prod-main",
                "policy_version": "v1.0.0",
                "sha256": compute_sha256_hex(&bytes)
            }))
            .unwrap(),
        )
        .unwrap();

        let error =
            load_validated_active_policy(&dir, &dir.join("policy_manifest.json"), "prod_main")
                .expect_err("unsupported manifest");
        assert!(matches!(
            error,
            PolicyIntegrityError::UnsupportedManifestVersion { .. }
        ));
    }

    #[test]
    fn invalid_active_policy_path_fails() {
        let dir = temp_dir();
        fs::write(
            dir.join("policy_manifest.json"),
            serde_json::to_vec_pretty(&json!({
                "manifest_version": 1,
                "active_policy": "../prod_main.json",
                "policy_id": "prod-main",
                "policy_version": "v1.0.0",
                "sha256": "0".repeat(64)
            }))
            .unwrap(),
        )
        .unwrap();

        let error =
            load_validated_active_policy(&dir, &dir.join("policy_manifest.json"), "prod_main")
                .expect_err("path traversal");
        assert!(matches!(
            error,
            PolicyIntegrityError::InvalidPolicyPath { .. }
        ));
    }

    #[test]
    fn missing_policy_file_fails() {
        let dir = temp_dir();
        fs::write(
            dir.join("policy_manifest.json"),
            serde_json::to_vec_pretty(&json!({
                "manifest_version": 1,
                "active_policy": "missing.json",
                "policy_id": "prod-main",
                "policy_version": "v1.0.0",
                "sha256": "0".repeat(64)
            }))
            .unwrap(),
        )
        .unwrap();

        let error =
            load_validated_active_policy(&dir, &dir.join("policy_manifest.json"), "prod_main")
                .expect_err("missing policy file");
        assert!(matches!(
            error,
            PolicyIntegrityError::MissingPolicyFile { .. }
        ));
    }

    #[test]
    fn crlf_policy_matches_lf_manifest() {
        let dir = temp_dir();
        let expected = write_policy_and_manifest(&dir, policy_value("v1.0.0"));
        let path = dir.join("prod_main.json");
        let lf = fs::read_to_string(&path).unwrap();
        let crlf = lf.replace('\n', "\r\n");
        assert_ne!(lf, crlf);
        assert_eq!(compute_sha256_hex(crlf.as_bytes()), expected);
        fs::write(path, crlf).unwrap();

        let active =
            load_validated_active_policy(&dir, &dir.join("policy_manifest.json"), "prod_main")
                .expect("CRLF form of the policy must match its manifest");
        assert_eq!(active.policy_sha256(), expected);
    }

    #[test]
    fn policy_checksum_preserves_every_other_byte() {
        let lf = b"{\n \"value\":\"a\"\n}\n";
        let crlf = b"{\r\n \"value\":\"a\"\r\n}\r\n";
        let changed = b"{\r\n \"value\":\"b\"\r\n}\r\n";
        let changed_whitespace = b"{\r\n\t\"value\":\"a\"\r\n}\r\n";
        let lone_cr = b"{\r \"value\":\"a\"\n}\n";

        let expected = compute_sha256_hex(lf);
        assert_eq!(compute_sha256_hex(crlf), expected);
        assert_ne!(compute_sha256_hex(changed), expected);
        assert_ne!(compute_sha256_hex(changed_whitespace), expected);
        assert_ne!(compute_sha256_hex(lone_cr), expected);
    }

    #[test]
    fn checksum_mismatch_fails() {
        let dir = temp_dir();
        write_policy_and_manifest(&dir, policy_value("v1.0.0"));
        fs::write(
            dir.join("policy_manifest.json"),
            serde_json::to_vec_pretty(&json!({
                "manifest_version": 1,
                "active_policy": "prod_main.json",
                "policy_id": "prod-main",
                "policy_version": "v1.0.0",
                "sha256": "0".repeat(64)
            }))
            .unwrap(),
        )
        .unwrap();

        let error =
            load_validated_active_policy(&dir, &dir.join("policy_manifest.json"), "prod_main")
                .expect_err("checksum mismatch");
        assert!(matches!(
            error,
            PolicyIntegrityError::PolicyChecksumMismatch { .. }
        ));
    }

    #[test]
    fn policy_version_mismatch_fails() {
        let dir = temp_dir();
        let policy = policy_value("v1.0.0");
        let bytes = serde_json::to_vec_pretty(&policy).unwrap();
        fs::write(dir.join("prod_main.json"), &bytes).unwrap();
        fs::write(
            dir.join("policy_manifest.json"),
            serde_json::to_vec_pretty(&json!({
                "manifest_version": 1,
                "active_policy": "prod_main.json",
                "policy_id": "prod-main",
                "policy_version": "v2.0.0",
                "sha256": compute_sha256_hex(&bytes)
            }))
            .unwrap(),
        )
        .unwrap();

        let error =
            load_validated_active_policy(&dir, &dir.join("policy_manifest.json"), "prod_main")
                .expect_err("version mismatch");
        assert!(matches!(
            error,
            PolicyIntegrityError::PolicyVersionMismatch { .. }
        ));
    }

    #[test]
    fn missing_policy_version_fails() {
        let dir = temp_dir();
        let mut policy = policy_value("v1.0.0");
        policy.as_object_mut().unwrap().remove("policy_version");
        let bytes = serde_json::to_vec_pretty(&policy).unwrap();
        fs::write(dir.join("prod_main.json"), &bytes).unwrap();
        fs::write(
            dir.join("policy_manifest.json"),
            serde_json::to_vec_pretty(&json!({
                "manifest_version": 1,
                "active_policy": "prod_main.json",
                "policy_id": "prod-main",
                "policy_version": "v1.0.0",
                "sha256": compute_sha256_hex(&bytes)
            }))
            .unwrap(),
        )
        .unwrap();

        let error =
            load_validated_active_policy(&dir, &dir.join("policy_manifest.json"), "prod_main")
                .expect_err("missing policy version");
        assert!(matches!(
            error,
            PolicyIntegrityError::PolicyValidationFailed { .. }
        ));
    }

    #[test]
    fn unsafe_candidate_dry_run_fails() {
        let policy: Policy = serde_json::from_value(json!({
            "schema_version": "1.0",
            "policy_version": "unsafe-v1",
            "defaults": {"read": "ALLOW", "write": "ALLOW", "ddl": "ALLOW"},
            "write_rules": []
        }))
        .unwrap();
        let active = ActivePolicy::new(
            policy,
            ActivePolicyMetadata {
                manifest_version: SUPPORTED_MANIFEST_VERSION,
                policy_id: "unsafe".to_string(),
                policy_version: "unsafe-v1".to_string(),
                policy_path: "unsafe.json".into(),
                policy_sha256: "0".repeat(64),
                loaded_at: chrono::Utc::now(),
                loaded_from_manifest: "unit-test".into(),
                environment: None,
                previous_policy_version: None,
                rollback_policy: None,
                rollback_sha256: None,
            },
        );

        let report = dry_run_activation_corpus(&active, "prod_main");

        assert!(!report.passed);
        assert!(report
            .failures
            .iter()
            .any(|failure| failure.reason_code == "unsafe_policy_candidate_allowed"));
    }

    #[test]
    fn candidate_dry_run_does_not_mutate_active_policy() {
        let dir = temp_dir();
        write_policy_and_manifest(&dir, policy_value("v1.0.0"));
        let active =
            load_validated_active_policy(&dir, &dir.join("policy_manifest.json"), "prod_main")
                .expect("load active");
        let before_version = active.metadata.policy_version.clone();

        let report = dry_run_activation_corpus(&active, "prod_main");

        assert!(report.passed);
        assert_eq!(active.metadata.policy_version, before_version);
    }

    #[test]
    fn reload_disabled_keeps_old_policy() {
        let dir = temp_dir();
        write_policy_and_manifest(&dir, policy_value("v1.0.0"));
        let active = Arc::new(RwLock::new(Arc::new(
            load_validated_active_policy(&dir, &dir.join("policy_manifest.json"), "prod_main")
                .expect("load active"),
        )));

        let error = reload_from_manifest(
            &active,
            &dir,
            &dir.join("policy_manifest.json"),
            "prod_main",
            false,
        )
        .expect_err("reload disabled");

        assert!(matches!(error, PolicyIntegrityError::PolicyReloadDisabled));
        assert_eq!(active.read().unwrap().metadata.policy_version, "v1.0.0");
    }

    #[test]
    fn reload_failure_keeps_old_policy() {
        let dir = temp_dir();
        write_policy_and_manifest(&dir, policy_value("v1.0.0"));
        let active = Arc::new(RwLock::new(Arc::new(
            load_validated_active_policy(&dir, &dir.join("policy_manifest.json"), "prod_main")
                .expect("load active"),
        )));
        fs::write(
            dir.join("policy_manifest.json"),
            serde_json::to_vec_pretty(&json!({
                "manifest_version": 1,
                "active_policy": "prod_main.json",
                "policy_id": "prod-main",
                "policy_version": "v1.0.0",
                "sha256": "1".repeat(64)
            }))
            .unwrap(),
        )
        .unwrap();

        let error = reload_from_manifest(
            &active,
            &dir,
            &dir.join("policy_manifest.json"),
            "prod_main",
            true,
        )
        .expect_err("reload failure");

        assert!(matches!(
            error,
            PolicyIntegrityError::PolicyChecksumMismatch { .. }
        ));
        assert_eq!(active.read().unwrap().metadata.policy_version, "v1.0.0");
    }

    #[test]
    fn reload_success_swaps_policy() {
        let dir = temp_dir();
        write_policy_and_manifest(&dir, policy_value("v1.0.0"));
        let active = Arc::new(RwLock::new(Arc::new(
            load_validated_active_policy(&dir, &dir.join("policy_manifest.json"), "prod_main")
                .expect("load active"),
        )));
        write_policy_and_manifest(&dir, policy_value("v2.0.0"));

        let metadata = reload_from_manifest(
            &active,
            &dir,
            &dir.join("policy_manifest.json"),
            "prod_main",
            true,
        )
        .expect("reload success");

        assert_eq!(metadata.policy_version, "v2.0.0");
        assert_eq!(active.read().unwrap().metadata.policy_version, "v2.0.0");
    }
}
