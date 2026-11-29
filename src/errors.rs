use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::security::redaction;

const MAX_DETAIL_STRING_BYTES: usize = 256;
const MAX_DETAIL_FIELDS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AxisErrorCode {
    InvalidJson,
    InvalidRequestSchema,
    RequestBodyTooLarge,
    SqlTooLarge,
    InvalidPaginationCursor,
    InvalidQueryParameter,
    MissingRequiredField,
    MissingEnv,
    MissingActorType,
    EmptySql,
    MultiStatementRejected,
    UnsupportedSqlShape,
    ParserError,
    ParserUnsupportedSyntax,
    #[serde(rename = "PARSE_REJECTED_UNTRUSTED_INPUT")]
    ParseRejectedUntrustedInput,
    PreparedStatementRequiresSession,
    UnresolvedPreparedStatement,
    DuplicatePreparedStatement,
    UnsupportedPreparedStatement,
    UnsafeReadShape,
    PolicyNotLoaded,
    PolicyManifestMissing,
    PolicyManifestInvalid,
    PolicyChecksumMismatch,
    PolicyVersionMismatch,
    PolicyValidationFailed,
    PolicyDryRunFailed,
    PolicyActivationFailed,
    PolicyRollbackFailed,
    PolicyVersionConflict,
    PolicyBlock,
    ApprovalNotFound,
    ApprovalAlreadyResolved,
    ApprovalRejected,
    ApprovalStoreCorrupt,
    ApprovalResolutionFailed,
    ApprovalExecutionBlocked,
    ApprovalAuditFailed,
    AuditCommitFailed,
    AuditUnavailable,
    AuditWalCorrupt,
    AuditVerifyFailed,
    AuditIndexCorrupt,
    AuditIndexRebuildFailed,
    AuditEventNotFound,
    EvidenceBundleInvalid,
    EvidenceExportFailed,
    EvidenceSignatureInvalid,
    EvidenceSignatureRequired,
    DbUnavailable,
    DbPoolExhausted,
    DbTimeout,
    DbExecutionFailed,
    ExecutionStateUnknown,
    OperatorAuthRequired,
    OperatorAuthInvalid,
    OperatorAuthWeakConfig,
    RequestAuthRequired,
    RequestAuthInvalid,
    RequestTimeout,
    RateLimited,
    ConfigInvalid,
    RuntimeUnhealthy,
    NotFound,
    InternalError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AxisErrorCategory {
    Request,
    Sql,
    Policy,
    Approval,
    Audit,
    AuditIndex,
    Database,
    Auth,
    Runtime,
    Config,
    Evidence,
    Internal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AxisErrorSeverity {
    Info,
    Warning,
    Error,
    Critical,
    SecurityCritical,
}

#[allow(
    dead_code,
    reason = "typed operator metadata is retained for the public error-code compatibility table; it does not alter response mapping"
)]
#[derive(Debug, Clone, Serialize)]
pub struct AxisOperatorAction(pub &'static str);

#[allow(
    dead_code,
    reason = "typed HTTP mapping is retained for standalone compatibility tooling; runtime mappings use the same fields"
)]
#[derive(Debug, Clone, Serialize)]
pub struct AxisHttpStatusMapping {
    pub code: AxisErrorCode,
    pub status: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct AxisErrorResponse {
    pub error: AxisErrorBody,
}

#[derive(Debug, Clone, Serialize)]
pub struct AxisErrorBody {
    pub code: AxisErrorCode,
    pub message: String,
    pub category: AxisErrorCategory,
    pub severity: AxisErrorSeverity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub safe_to_retry: bool,
    pub operator_action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl AxisErrorResponse {
    pub fn new(code: AxisErrorCode, request_id: Option<String>, details: Option<Value>) -> Self {
        Self {
            error: code.to_body(request_id, details),
        }
    }
}

impl AxisErrorCode {
    pub fn to_body(self, request_id: Option<String>, details: Option<Value>) -> AxisErrorBody {
        AxisErrorBody {
            code: self,
            message: self.message().to_string(),
            category: self.category(),
            severity: self.severity(),
            request_id,
            safe_to_retry: self.safe_to_retry(),
            operator_action: self.operator_action().to_string(),
            details: details.and_then(sanitize_error_details),
        }
    }

    pub fn from_public_code(raw: &str) -> Self {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "invalid_json" | "invalid_request" | "malformed_json" => Self::InvalidJson,
            "invalid_request_schema"
            | "request_field_empty"
            | "invalid_session_id"
            | "request_field_too_large" => Self::InvalidRequestSchema,
            "request_body_too_large" => Self::RequestBodyTooLarge,
            "sql_too_large" => Self::SqlTooLarge,
            "invalid_pagination_cursor" => Self::InvalidPaginationCursor,
            "invalid_query_parameter"
            | "invalid_audit_filter"
            | "invalid_log_limit"
            | "invalid_log_level"
            | "invalid_log_category"
            | "invalid_log_since" => Self::InvalidQueryParameter,
            "missing_required_field" => Self::MissingRequiredField,
            "request_env_required" | "missing_env" => Self::MissingEnv,
            "missing_actor_type" => Self::MissingActorType,
            "empty_sql" | "sql_empty" => Self::EmptySql,
            "multi_statement_rejected" => Self::MultiStatementRejected,
            "unsupported_sql_shape" => Self::UnsupportedSqlShape,
            "parser_error" => Self::ParserError,
            "parser_unsupported_syntax" => Self::ParserUnsupportedSyntax,
            "parse_rejected_untrusted_input" => Self::ParseRejectedUntrustedInput,
            "prepared_statement_requires_session"
            | "missing_session_id_for_prepare"
            | "missing_session_id_for_execute"
            | "missing_session_id_for_deallocate" => Self::PreparedStatementRequiresSession,
            "unresolved_prepared_statement" | "unknown_prepared_execute_target" => {
                Self::UnresolvedPreparedStatement
            }
            "duplicate_prepared_statement" | "prepared_statement_already_exists" => {
                Self::DuplicatePreparedStatement
            }
            "unsupported_prepared_statement"
            | "unsupported_prepared_statement_name"
            | "prepared_statement_limit_exceeded"
            | "session_store_limit_exceeded" => Self::UnsupportedPreparedStatement,
            "unsafe_read_shape" => Self::UnsafeReadShape,
            "policy_not_loaded" => Self::PolicyNotLoaded,
            "policy_manifest_missing" | "missing_policy_manifest" => Self::PolicyManifestMissing,
            "policy_manifest_invalid"
            | "invalid_policy_manifest"
            | "unsupported_manifest_version"
            | "missing_active_policy"
            | "invalid_policy_path"
            | "missing_policy_file"
            | "invalid_policy_schema" => Self::PolicyManifestInvalid,
            "policy_checksum_mismatch" | "policy_hash_mismatch" => Self::PolicyChecksumMismatch,
            "policy_version_mismatch" | "missing_policy_version" | "invalid_policy_version" => {
                Self::PolicyVersionMismatch
            }
            "policy_validation_failed" | "policy_invalid" => Self::PolicyValidationFailed,
            "policy_dry_run_failed" | "policy_dry_run_request_invalid" => Self::PolicyDryRunFailed,
            "policy_activation_failed" | "policy_reload_failed" => Self::PolicyActivationFailed,
            "policy_rollback_failed" => Self::PolicyRollbackFailed,
            "policy_version_conflict" | "policy_version_status_invalid" => {
                Self::PolicyVersionConflict
            }
            "policy_block" | "dbguard_blocked" => Self::PolicyBlock,
            "approval_not_found" => Self::ApprovalNotFound,
            "approval_already_resolved" => Self::ApprovalAlreadyResolved,
            "approval_rejected" | "dbguard_approval_rejected" => Self::ApprovalRejected,
            "approval_store_corrupt" => Self::ApprovalStoreCorrupt,
            "approval_resolution_failed" | "dbguard_approval_error" => {
                Self::ApprovalResolutionFailed
            }
            "approval_execution_blocked" | "dbguard_prepared_execute_not_executed" => {
                Self::ApprovalExecutionBlocked
            }
            "approval_not_approved"
            | "approval_expired"
            | "approval_already_consumed"
            | "approval_execution_in_progress"
            | "approval_policy_changed"
            | "approval_sql_mismatch"
            | "approval_actor_mismatch"
            | "approval_actor_type_mismatch"
            | "approval_tenant_mismatch"
            | "approval_env_mismatch"
            | "approval_app_mismatch"
            | "approval_classification_changed"
            | "approval_execution_state_conflict" => Self::ApprovalExecutionBlocked,
            "approval_audit_failed" => Self::ApprovalAuditFailed,
            "audit_commit_failed"
            | "audit_storage_unavailable"
            | "dbguard_audit_error"
            | "result_evidence_commit_failed"
            | "execution_confirmed_evidence_failed" => Self::AuditCommitFailed,
            "audit_unavailable" | "audit_read_failed" => Self::AuditUnavailable,
            "audit_wal_corrupt"
            | "audit_storage_corrupt"
            | "audit_parse_failed"
            | "audit_wal_invalid" => Self::AuditWalCorrupt,
            "audit_verify_failed" => Self::AuditVerifyFailed,
            "audit_index_corrupt" => Self::AuditIndexCorrupt,
            "audit_index_rebuild_failed" | "audit_index_unavailable" => {
                Self::AuditIndexRebuildFailed
            }
            "audit_event_not_found" => Self::AuditEventNotFound,
            "evidence_bundle_invalid" => Self::EvidenceBundleInvalid,
            "evidence_export_failed" | "evidence_bundle_generation_failed" => {
                Self::EvidenceExportFailed
            }
            "evidence_signature_invalid" | "evidence_signing_config_invalid" => {
                Self::EvidenceSignatureInvalid
            }
            "evidence_signature_required" => Self::EvidenceSignatureRequired,
            "db_unavailable" => Self::DbUnavailable,
            "db_pool_exhausted" => Self::DbPoolExhausted,
            "db_timeout" => Self::DbTimeout,
            "db_execution_failed" | "db_execution_error" | "dbguard_db_error" => {
                Self::DbExecutionFailed
            }
            "execution_state_unknown"
            | "execution_result_unknown"
            | "dbguard_execution_unknown" => Self::ExecutionStateUnknown,
            "operator_auth_required" => Self::OperatorAuthRequired,
            "operator_auth_invalid" => Self::OperatorAuthInvalid,
            "operator_auth_weak_config" => Self::OperatorAuthWeakConfig,
            "request_auth_required" | "auth_required" | "missing_bearer_token" => {
                Self::RequestAuthRequired
            }
            "request_auth_invalid" | "auth_invalid" | "invalid_bearer_token" => {
                Self::RequestAuthInvalid
            }
            "request_timeout" => Self::RequestTimeout,
            "rate_limited" => Self::RateLimited,
            "config_invalid" => Self::ConfigInvalid,
            "runtime_unhealthy" | "runtime_stats_failed" => Self::RuntimeUnhealthy,
            "not_found" => Self::NotFound,
            _ => Self::InternalError,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidJson => "invalid_json",
            Self::InvalidRequestSchema => "invalid_request_schema",
            Self::RequestBodyTooLarge => "request_body_too_large",
            Self::SqlTooLarge => "sql_too_large",
            Self::InvalidPaginationCursor => "invalid_pagination_cursor",
            Self::InvalidQueryParameter => "invalid_query_parameter",
            Self::MissingRequiredField => "missing_required_field",
            Self::MissingEnv => "missing_env",
            Self::MissingActorType => "missing_actor_type",
            Self::EmptySql => "empty_sql",
            Self::MultiStatementRejected => "multi_statement_rejected",
            Self::UnsupportedSqlShape => "unsupported_sql_shape",
            Self::ParserError => "parser_error",
            Self::ParserUnsupportedSyntax => "parser_unsupported_syntax",
            Self::ParseRejectedUntrustedInput => "PARSE_REJECTED_UNTRUSTED_INPUT",
            Self::PreparedStatementRequiresSession => "prepared_statement_requires_session",
            Self::UnresolvedPreparedStatement => "unresolved_prepared_statement",
            Self::DuplicatePreparedStatement => "duplicate_prepared_statement",
            Self::UnsupportedPreparedStatement => "unsupported_prepared_statement",
            Self::UnsafeReadShape => "unsafe_read_shape",
            Self::PolicyNotLoaded => "policy_not_loaded",
            Self::PolicyManifestMissing => "policy_manifest_missing",
            Self::PolicyManifestInvalid => "policy_manifest_invalid",
            Self::PolicyChecksumMismatch => "policy_checksum_mismatch",
            Self::PolicyVersionMismatch => "policy_version_mismatch",
            Self::PolicyValidationFailed => "policy_validation_failed",
            Self::PolicyDryRunFailed => "policy_dry_run_failed",
            Self::PolicyActivationFailed => "policy_activation_failed",
            Self::PolicyRollbackFailed => "policy_rollback_failed",
            Self::PolicyVersionConflict => "policy_version_conflict",
            Self::PolicyBlock => "policy_block",
            Self::ApprovalNotFound => "approval_not_found",
            Self::ApprovalAlreadyResolved => "approval_already_resolved",
            Self::ApprovalRejected => "approval_rejected",
            Self::ApprovalStoreCorrupt => "approval_store_corrupt",
            Self::ApprovalResolutionFailed => "approval_resolution_failed",
            Self::ApprovalExecutionBlocked => "approval_execution_blocked",
            Self::ApprovalAuditFailed => "approval_audit_failed",
            Self::AuditCommitFailed => "audit_commit_failed",
            Self::AuditUnavailable => "audit_unavailable",
            Self::AuditWalCorrupt => "audit_wal_corrupt",
            Self::AuditVerifyFailed => "audit_verify_failed",
            Self::AuditIndexCorrupt => "audit_index_corrupt",
            Self::AuditIndexRebuildFailed => "audit_index_rebuild_failed",
            Self::AuditEventNotFound => "audit_event_not_found",
            Self::EvidenceBundleInvalid => "evidence_bundle_invalid",
            Self::EvidenceExportFailed => "evidence_export_failed",
            Self::EvidenceSignatureInvalid => "evidence_signature_invalid",
            Self::EvidenceSignatureRequired => "evidence_signature_required",
            Self::DbUnavailable => "db_unavailable",
            Self::DbPoolExhausted => "db_pool_exhausted",
            Self::DbTimeout => "db_timeout",
            Self::DbExecutionFailed => "db_execution_failed",
            Self::ExecutionStateUnknown => "execution_state_unknown",
            Self::OperatorAuthRequired => "operator_auth_required",
            Self::OperatorAuthInvalid => "operator_auth_invalid",
            Self::OperatorAuthWeakConfig => "operator_auth_weak_config",
            Self::RequestAuthRequired => "request_auth_required",
            Self::RequestAuthInvalid => "request_auth_invalid",
            Self::RequestTimeout => "request_timeout",
            Self::RateLimited => "rate_limited",
            Self::ConfigInvalid => "config_invalid",
            Self::RuntimeUnhealthy => "runtime_unhealthy",
            Self::NotFound => "not_found",
            Self::InternalError => "internal_error",
        }
    }

    pub fn status(self) -> StatusCode {
        match self {
            Self::InvalidJson
            | Self::InvalidRequestSchema
            | Self::InvalidQueryParameter
            | Self::MissingRequiredField
            | Self::MissingEnv
            | Self::MissingActorType
            | Self::EmptySql
            | Self::ParserError
            | Self::ParserUnsupportedSyntax
            | Self::ParseRejectedUntrustedInput
            | Self::UnsupportedSqlShape
            | Self::MultiStatementRejected
            | Self::PreparedStatementRequiresSession
            | Self::UnresolvedPreparedStatement
            | Self::DuplicatePreparedStatement
            | Self::UnsupportedPreparedStatement
            | Self::UnsafeReadShape
            | Self::InvalidPaginationCursor => StatusCode::BAD_REQUEST,
            Self::OperatorAuthRequired | Self::RequestAuthRequired | Self::RequestAuthInvalid => {
                StatusCode::UNAUTHORIZED
            }
            Self::OperatorAuthInvalid
            | Self::OperatorAuthWeakConfig
            | Self::PolicyBlock
            | Self::ApprovalRejected
            | Self::ApprovalExecutionBlocked
            | Self::EvidenceSignatureRequired => StatusCode::FORBIDDEN,
            Self::NotFound | Self::ApprovalNotFound | Self::AuditEventNotFound => {
                StatusCode::NOT_FOUND
            }
            Self::ApprovalAlreadyResolved
            | Self::PolicyVersionConflict
            | Self::PolicyActivationFailed
            | Self::PolicyRollbackFailed => StatusCode::CONFLICT,
            Self::RequestBodyTooLarge | Self::SqlTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::PolicyValidationFailed
            | Self::PolicyDryRunFailed
            | Self::PolicyManifestMissing
            | Self::PolicyManifestInvalid
            | Self::PolicyChecksumMismatch
            | Self::PolicyVersionMismatch
            | Self::EvidenceBundleInvalid
            | Self::EvidenceSignatureInvalid => StatusCode::UNPROCESSABLE_ENTITY,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::InternalError
            | Self::ApprovalResolutionFailed
            | Self::EvidenceExportFailed
            | Self::DbExecutionFailed => StatusCode::INTERNAL_SERVER_ERROR,
            Self::DbUnavailable
            | Self::DbPoolExhausted
            | Self::AuditUnavailable
            | Self::AuditCommitFailed
            | Self::AuditWalCorrupt
            | Self::AuditIndexCorrupt
            | Self::AuditIndexRebuildFailed
            | Self::ApprovalStoreCorrupt
            | Self::RuntimeUnhealthy
            | Self::PolicyNotLoaded
            | Self::ApprovalAuditFailed => StatusCode::SERVICE_UNAVAILABLE,
            Self::RequestTimeout | Self::DbTimeout | Self::ExecutionStateUnknown => {
                StatusCode::GATEWAY_TIMEOUT
            }
            Self::AuditVerifyFailed | Self::ConfigInvalid => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    #[allow(
        dead_code,
        reason = "standalone error-table tooling consumes this mapping in library builds; it does not change runtime error selection"
    )]
    pub fn status_mapping(self) -> AxisHttpStatusMapping {
        AxisHttpStatusMapping {
            code: self,
            status: self.status().as_u16(),
        }
    }

    pub fn category(self) -> AxisErrorCategory {
        match self {
            Self::InvalidJson
            | Self::InvalidRequestSchema
            | Self::RequestBodyTooLarge
            | Self::InvalidPaginationCursor
            | Self::InvalidQueryParameter
            | Self::MissingRequiredField
            | Self::MissingEnv
            | Self::MissingActorType => AxisErrorCategory::Request,
            Self::SqlTooLarge
            | Self::EmptySql
            | Self::MultiStatementRejected
            | Self::UnsupportedSqlShape
            | Self::ParserError
            | Self::ParserUnsupportedSyntax
            | Self::ParseRejectedUntrustedInput
            | Self::PreparedStatementRequiresSession
            | Self::UnresolvedPreparedStatement
            | Self::DuplicatePreparedStatement
            | Self::UnsupportedPreparedStatement
            | Self::UnsafeReadShape => AxisErrorCategory::Sql,
            Self::PolicyNotLoaded
            | Self::PolicyManifestMissing
            | Self::PolicyManifestInvalid
            | Self::PolicyChecksumMismatch
            | Self::PolicyVersionMismatch
            | Self::PolicyValidationFailed
            | Self::PolicyDryRunFailed
            | Self::PolicyActivationFailed
            | Self::PolicyRollbackFailed
            | Self::PolicyVersionConflict
            | Self::PolicyBlock => AxisErrorCategory::Policy,
            Self::ApprovalNotFound
            | Self::ApprovalAlreadyResolved
            | Self::ApprovalRejected
            | Self::ApprovalStoreCorrupt
            | Self::ApprovalResolutionFailed
            | Self::ApprovalExecutionBlocked
            | Self::ApprovalAuditFailed => AxisErrorCategory::Approval,
            Self::AuditCommitFailed
            | Self::AuditUnavailable
            | Self::AuditWalCorrupt
            | Self::AuditVerifyFailed
            | Self::AuditEventNotFound => AxisErrorCategory::Audit,
            Self::AuditIndexCorrupt | Self::AuditIndexRebuildFailed => {
                AxisErrorCategory::AuditIndex
            }
            Self::EvidenceBundleInvalid
            | Self::EvidenceExportFailed
            | Self::EvidenceSignatureInvalid
            | Self::EvidenceSignatureRequired => AxisErrorCategory::Evidence,
            Self::DbUnavailable
            | Self::DbPoolExhausted
            | Self::DbTimeout
            | Self::DbExecutionFailed
            | Self::ExecutionStateUnknown => AxisErrorCategory::Database,
            Self::OperatorAuthRequired
            | Self::OperatorAuthInvalid
            | Self::OperatorAuthWeakConfig
            | Self::RequestAuthRequired
            | Self::RequestAuthInvalid => AxisErrorCategory::Auth,
            Self::RequestTimeout | Self::RateLimited | Self::RuntimeUnhealthy | Self::NotFound => {
                AxisErrorCategory::Runtime
            }
            Self::ConfigInvalid => AxisErrorCategory::Config,
            Self::InternalError => AxisErrorCategory::Internal,
        }
    }

    pub fn severity(self) -> AxisErrorSeverity {
        match self {
            Self::AuditCommitFailed
            | Self::AuditWalCorrupt
            | Self::PolicyChecksumMismatch
            | Self::PolicyActivationFailed
            | Self::PolicyRollbackFailed
            | Self::ExecutionStateUnknown
            | Self::DbTimeout
            | Self::ApprovalAuditFailed
            | Self::ApprovalExecutionBlocked => AxisErrorSeverity::SecurityCritical,
            Self::AuditUnavailable
            | Self::AuditVerifyFailed
            | Self::AuditIndexCorrupt
            | Self::AuditIndexRebuildFailed
            | Self::ApprovalStoreCorrupt
            | Self::DbUnavailable
            | Self::RuntimeUnhealthy
            | Self::PolicyNotLoaded => AxisErrorSeverity::Critical,
            Self::PolicyBlock
            | Self::ApprovalRejected
            | Self::OperatorAuthInvalid
            | Self::OperatorAuthWeakConfig
            | Self::RequestAuthInvalid
            | Self::UnsafeReadShape
            | Self::MultiStatementRejected
            | Self::SqlTooLarge
            | Self::RequestBodyTooLarge
            | Self::RateLimited => AxisErrorSeverity::Warning,
            Self::NotFound | Self::ApprovalNotFound | Self::AuditEventNotFound => {
                AxisErrorSeverity::Info
            }
            _ => AxisErrorSeverity::Error,
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidJson => "Request body must be valid JSON.",
            Self::InvalidRequestSchema => "Request body failed AXIS schema validation.",
            Self::RequestBodyTooLarge => "Request body exceeds AXIS limit.",
            Self::SqlTooLarge => "SQL payload exceeds AXIS limit.",
            Self::InvalidPaginationCursor => "Pagination cursor is invalid.",
            Self::InvalidQueryParameter => "Query parameter is invalid.",
            Self::MissingRequiredField => "A required field is missing.",
            Self::MissingEnv => "The request environment is missing.",
            Self::MissingActorType => "Production request actor_type is missing.",
            Self::EmptySql => "SQL is empty and cannot be safely classified.",
            Self::MultiStatementRejected => "Multiple SQL statements are not allowed.",
            Self::UnsupportedSqlShape => {
                "SQL shape is unsupported and cannot be safely classified."
            }
            Self::ParserError => "SQL could not be parsed safely.",
            Self::ParserUnsupportedSyntax => {
                "SQL syntax is unsupported by the AXIS parser and cannot be safely classified."
            }
            Self::ParseRejectedUntrustedInput => {
                "SQL normalization or parsing failed and the request was blocked as untrusted input."
            }
            Self::PreparedStatementRequiresSession => {
                "Prepared statements require a session_id so statement state is scoped."
            }
            Self::UnresolvedPreparedStatement => {
                "Prepared statement could not be resolved for this session."
            }
            Self::DuplicatePreparedStatement => {
                "Prepared statement name already exists in this session."
            }
            Self::UnsupportedPreparedStatement => "Prepared statement shape is unsupported.",
            Self::UnsafeReadShape => "Read-like SQL has write-capable or locking behavior.",
            Self::PolicyNotLoaded => "Policy is not loaded.",
            Self::PolicyManifestMissing => "Policy manifest is missing.",
            Self::PolicyManifestInvalid => "Policy manifest is invalid.",
            Self::PolicyChecksumMismatch => "Policy checksum did not match manifest.",
            Self::PolicyVersionMismatch => "Policy version did not match manifest.",
            Self::PolicyValidationFailed => "Policy validation failed.",
            Self::PolicyDryRunFailed => "Policy dry-run failed.",
            Self::PolicyActivationFailed => "Policy activation failed.",
            Self::PolicyRollbackFailed => "Policy rollback failed.",
            Self::PolicyVersionConflict => {
                "Policy version state conflicted with requested operation."
            }
            Self::PolicyBlock => "Request was blocked by policy.",
            Self::ApprovalNotFound => "Approval was not found.",
            Self::ApprovalAlreadyResolved => "Approval is already resolved.",
            Self::ApprovalRejected => "Approval was rejected.",
            Self::ApprovalStoreCorrupt => "Approval store failed integrity checks.",
            Self::ApprovalResolutionFailed => "Approval resolution failed.",
            Self::ApprovalExecutionBlocked => {
                "Approved execution was blocked by AXIS safety checks."
            }
            Self::ApprovalAuditFailed => "Approval audit evidence could not be committed.",
            Self::AuditCommitFailed => {
                "Audit evidence could not be committed before protected write execution."
            }
            Self::AuditUnavailable => "Audit evidence is unavailable.",
            Self::AuditWalCorrupt => "Audit WAL failed integrity checks.",
            Self::AuditVerifyFailed => "Audit verification failed.",
            Self::AuditIndexCorrupt => "Derived audit index is corrupt.",
            Self::AuditIndexRebuildFailed => "Derived audit index could not be rebuilt.",
            Self::AuditEventNotFound => "Audit event was not found.",
            Self::EvidenceBundleInvalid => "Evidence bundle is invalid.",
            Self::EvidenceExportFailed => "Evidence export failed.",
            Self::EvidenceSignatureInvalid => "Evidence signature is invalid.",
            Self::EvidenceSignatureRequired => "Evidence signature is required.",
            Self::DbUnavailable => "Database is unavailable.",
            Self::DbPoolExhausted => "Database connection pool is exhausted.",
            Self::DbTimeout => "Database operation exceeded configured timeout.",
            Self::DbExecutionFailed => "Database execution failed before confirmation.",
            Self::ExecutionStateUnknown => "Execution state is unknown.",
            Self::OperatorAuthRequired => "Operator authorization is required.",
            Self::OperatorAuthInvalid => "Operator authorization is invalid.",
            Self::OperatorAuthWeakConfig => "Operator authorization configuration is unsafe.",
            Self::RequestAuthRequired => "Authenticated request context is required.",
            Self::RequestAuthInvalid => "Authenticated request context is invalid.",
            Self::RequestTimeout => "Request exceeded configured AXIS timeout.",
            Self::RateLimited => "Request rate limit exceeded.",
            Self::ConfigInvalid => "AXIS configuration is invalid.",
            Self::RuntimeUnhealthy => "AXIS runtime is unhealthy.",
            Self::NotFound => "Resource was not found.",
            Self::InternalError => "AXIS encountered an internal error.",
        }
    }

    pub fn operator_action(self) -> &'static str {
        match self {
            Self::AuditCommitFailed => "Keep protected write traffic disabled. Check audit WAL availability, disk space, and write permissions. Run audit verification before restoring protected write traffic.",
            Self::AuditWalCorrupt => "Preserve the WAL file before manual repair. Stop protected write traffic. Run audit verification and follow the audit recovery runbook.",
            Self::PolicyChecksumMismatch => "Do not serve traffic with this policy. Verify policy_manifest.json, active policy file bytes, and expected SHA-256. Regenerate manifest only after intentional policy review.",
            Self::ApprovalAlreadyResolved => "Do not retry resolution blindly. Refresh approval state and verify the final decision in audit evidence.",
            Self::DbTimeout => "Check database health and query latency. Treat execution state as unknown when reported. Do not automatically retry protected writes.",
            Self::RateLimited => "Reduce request rate or adjust rate-limit configuration after reviewing traffic source.",
            Self::OperatorAuthInvalid => "Verify server-side operator token configuration and client credential source. Do not expose tokens in browser or logs.",
            Self::InternalError => "Capture request_id and runtime logs. Do not expose stack traces to clients. Escalate with sanitized diagnostics.",
            Self::RequestBodyTooLarge | Self::SqlTooLarge => "Reduce payload size and retry only after confirming the request body is within configured AXIS limits.",
            Self::InvalidJson
            | Self::InvalidRequestSchema
            | Self::MissingRequiredField
            | Self::MissingEnv
            | Self::MissingActorType => "Correct the client request shape. Do not include secrets or raw SQL in troubleshooting tickets.",
            Self::InvalidPaginationCursor | Self::InvalidQueryParameter => "Refresh the view or correct the query parameter before retrying.",
            Self::EmptySql | Self::ParserError | Self::ParserUnsupportedSyntax | Self::ParseRejectedUntrustedInput | Self::UnsupportedSqlShape | Self::UnsafeReadShape | Self::MultiStatementRejected => "Review the submitted SQL shape. AXIS fails closed when SQL cannot be classified safely.",
            Self::PreparedStatementRequiresSession | Self::UnresolvedPreparedStatement | Self::DuplicatePreparedStatement | Self::UnsupportedPreparedStatement => "Refresh session state and retry with a valid AXIS session_id only when the prepared statement lifecycle is understood.",
            Self::PolicyManifestMissing | Self::PolicyManifestInvalid | Self::PolicyVersionMismatch => "Keep policy lifecycle changes paused. Verify policy manifest fields and active policy metadata before retrying.",
            Self::PolicyValidationFailed | Self::PolicyDryRunFailed => "Fix policy validation or dry-run findings before activation. Do not force activation around failed checks.",
            Self::PolicyActivationFailed | Self::PolicyRollbackFailed | Self::PolicyVersionConflict => "Refresh policy lifecycle state, verify expected hashes, and review audit evidence before retrying.",
            Self::PolicyNotLoaded => "Keep write-path traffic disabled until a validated policy is loaded.",
            Self::PolicyBlock => "Do not bypass AXIS. Review matched policy rule and audit evidence before changing policy.",
            Self::ApprovalNotFound => "Refresh approval state and verify the approval id before retrying.",
            Self::ApprovalRejected => "Do not execute the rejected request. Verify final decision in audit evidence.",
            Self::ApprovalStoreCorrupt => "Stop approval mutation. Preserve the approval store and inspect integrity before accepting new resolutions.",
            Self::ApprovalResolutionFailed => "Refresh approval state and retry only after checking runtime logs for the request_id.",
            Self::ApprovalExecutionBlocked => "Do not manually replay the approved request. Review prepared statement and execution safety notes.",
            Self::ApprovalAuditFailed => "Keep approval execution disabled. Verify audit WAL health before resolving more approvals.",
            Self::AuditUnavailable => "Check audit WAL availability and permissions. Treat protected write traffic as unsafe until WAL health is restored.",
            Self::AuditVerifyFailed => "Preserve current audit files and run the audit recovery runbook before using audit output for review.",
            Self::AuditIndexCorrupt | Self::AuditIndexRebuildFailed => "Treat the derived audit index as disposable. Rebuild from WAL only after WAL verification passes.",
            Self::AuditEventNotFound => "Verify the event id or hash against WAL-backed audit views.",
            Self::EvidenceBundleInvalid | Self::EvidenceExportFailed => "Retry export after verifying audit WAL health and filters. Do not treat partial exports as evidence.",
            Self::EvidenceSignatureInvalid | Self::EvidenceSignatureRequired => "Verify evidence signing configuration and public key material. Do not expose private keys.",
            Self::DbUnavailable | Self::DbPoolExhausted => "Check database connectivity and pool pressure. Do not blindly retry protected writes.",
            Self::DbExecutionFailed => "Check database error state and runtime logs. Retry only when the request was not forwarded.",
            Self::ExecutionStateUnknown => "Treat execution state as unknown. Reconcile database state and audit evidence before any retry.",
            Self::OperatorAuthRequired => "Provide operator authorization through the configured server-side path. Do not expose tokens in browser logs.",
            Self::OperatorAuthWeakConfig => "Replace weak operator token configuration before enabling mutating operator endpoints.",
            Self::RequestAuthRequired => "Provide a verified Authorization bearer token from the trusted identity layer. Do not send actor or role as a substitute.",
            Self::RequestAuthInvalid => "Refresh the request credential and verify issuer, expiry, and signing configuration. Do not retry with body-supplied identity fields.",
            Self::RequestTimeout => "Check backend saturation and database latency. Retry only idempotent requests automatically.",
            Self::ConfigInvalid => "Fix configuration and restart AXIS. Do not log environment values or secrets.",
            Self::RuntimeUnhealthy => "Check health, runtime logs, audit WAL status, and database connectivity before restoring traffic.",
            Self::NotFound => "Verify endpoint and identifier. No operator action is required unless repeated for known resources.",
        }
    }

    pub fn safe_to_retry(self) -> bool {
        matches!(
            self,
            Self::InvalidJson
                | Self::InvalidRequestSchema
                | Self::InvalidPaginationCursor
                | Self::InvalidQueryParameter
                | Self::MissingRequiredField
                | Self::MissingEnv
                | Self::MissingActorType
                | Self::EmptySql
                | Self::ParserError
                | Self::ParserUnsupportedSyntax
                | Self::ParseRejectedUntrustedInput
                | Self::UnsupportedSqlShape
                | Self::PreparedStatementRequiresSession
                | Self::UnresolvedPreparedStatement
                | Self::DuplicatePreparedStatement
                | Self::UnsupportedPreparedStatement
                | Self::RateLimited
                | Self::OperatorAuthRequired
                | Self::OperatorAuthInvalid
                | Self::RequestAuthRequired
                | Self::RequestAuthInvalid
                | Self::NotFound
                | Self::ApprovalNotFound
                | Self::AuditEventNotFound
        )
    }
}

impl AxisErrorCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Sql => "sql",
            Self::Policy => "policy",
            Self::Approval => "approval",
            Self::Audit => "audit",
            Self::AuditIndex => "audit_index",
            Self::Database => "database",
            Self::Auth => "auth",
            Self::Runtime => "runtime",
            Self::Config => "config",
            Self::Evidence => "evidence",
            Self::Internal => "internal",
        }
    }
}

impl AxisErrorSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
            Self::SecurityCritical => "security_critical",
        }
    }
}

pub fn safe_public_reason(reason: impl AsRef<str>) -> String {
    bounded_string(reason.as_ref())
}

pub fn bounded_string(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        if out.len() + ch.len_utf8() > MAX_DETAIL_STRING_BYTES {
            break;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    redact_sensitive_string(out.trim())
}

pub fn sanitize_error_details(details: Value) -> Option<Value> {
    let allowed = allowed_detail_keys();
    let sanitized = match details {
        Value::Object(object) => {
            let mut out = serde_json::Map::new();
            for (key, value) in object {
                if out.len() >= MAX_DETAIL_FIELDS {
                    break;
                }
                if !allowed.contains(key.as_str()) || looks_sensitive(&key) {
                    continue;
                }
                if let Some(value) = sanitize_detail_value(value) {
                    out.insert(key, value);
                }
            }
            Value::Object(out)
        }
        _ => json!({ "reason": "details omitted" }),
    };

    if sanitized
        .as_object()
        .is_some_and(|object| object.is_empty())
    {
        None
    } else {
        Some(redact_sensitive_fields(sanitized))
    }
}

pub fn redact_sensitive_fields(value: Value) -> Value {
    redaction::redact_value(value)
}

fn sanitize_detail_value(value: Value) -> Option<Value> {
    match value {
        Value::Null => None,
        Value::String(value) => Some(Value::String(bounded_string(&value))),
        Value::Number(_) | Value::Bool(_) => Some(value),
        Value::Array(values) => {
            let values = values
                .into_iter()
                .take(16)
                .filter_map(sanitize_detail_value)
                .collect();
            Some(Value::Array(values))
        }
        Value::Object(object) => {
            let allowed = allowed_detail_keys();
            let mut out = serde_json::Map::new();
            for (key, value) in object {
                if out.len() >= MAX_DETAIL_FIELDS {
                    break;
                }
                if allowed.contains(key.as_str()) && !looks_sensitive(&key) {
                    if let Some(value) = sanitize_detail_value(value) {
                        out.insert(key, value);
                    }
                }
            }
            Some(Value::Object(out))
        }
    }
}

fn redact_sensitive_string(value: &str) -> String {
    if contains_path(value) {
        redaction::REDACTED.to_string()
    } else {
        redaction::redact_string(value)
    }
}

fn looks_sensitive(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    redaction::is_sensitive_key(value)
        || redaction::contains_sensitive_marker(value)
        || lower.contains(".env")
        || lower.contains("stack")
        || lower.contains("backtrace")
        || lower.contains("raw_sql")
        || lower == "sql"
        || lower == "raw"
        || lower == "headers"
}

fn contains_path(value: &str) -> bool {
    let normalized = value.replace('\\', "/");
    normalized.contains("C:/")
        || normalized.contains("c:/")
        || normalized.contains("/tmp/")
        || normalized.contains("/var/")
        || normalized.contains("/home/")
        || normalized.contains("/users/")
        || normalized.contains("/app/")
}

fn allowed_detail_keys() -> BTreeSet<&'static str> {
    [
        "reason",
        "limit_bytes",
        "max_body_bytes",
        "max_sql_bytes",
        "timeout_ms",
        "acquire_timeout_ms",
        "retry_after_seconds",
        "category_hint",
        "endpoint",
        "method",
        "policy_id",
        "policy_version",
        "policy_sha256",
        "matched_rule",
        "decision",
        "policy_decision",
        "risk",
        "operation",
        "query_type",
        "scope",
        "sql_fingerprint",
        "session_id",
        "prepared_statement_name",
        "prepared_statement_command",
        "request_id",
        "approval_id",
        "event_id",
        "event_hash",
        "lookup_type",
        "lookup_value",
        "verification_status",
        "cursor_format",
        "safe_state",
        "integrity_state",
        "execution_state",
        "source",
        "validation",
        "issues",
        "status",
        "expected",
        "actual",
        "field",
        "limit",
        "format",
        "line",
    ]
    .into_iter()
    .collect()
}

#[allow(
    dead_code,
    reason = "standalone error-table export is a public library surface and does not participate in runtime enforcement"
)]
pub fn full_error_code_table() -> BTreeMap<&'static str, AxisHttpStatusMapping> {
    let mut table = BTreeMap::new();
    for code in ALL_AXIS_ERROR_CODES {
        table.insert(code.as_str(), code.status_mapping());
    }
    table
}

#[allow(
    dead_code,
    reason = "the exhaustive code inventory supports offline compatibility checks and cannot change runtime authorization"
)]
pub const ALL_AXIS_ERROR_CODES: &[AxisErrorCode] = &[
    AxisErrorCode::InvalidJson,
    AxisErrorCode::InvalidRequestSchema,
    AxisErrorCode::RequestBodyTooLarge,
    AxisErrorCode::SqlTooLarge,
    AxisErrorCode::InvalidPaginationCursor,
    AxisErrorCode::InvalidQueryParameter,
    AxisErrorCode::MissingRequiredField,
    AxisErrorCode::MissingEnv,
    AxisErrorCode::MissingActorType,
    AxisErrorCode::EmptySql,
    AxisErrorCode::MultiStatementRejected,
    AxisErrorCode::UnsupportedSqlShape,
    AxisErrorCode::ParserError,
    AxisErrorCode::ParserUnsupportedSyntax,
    AxisErrorCode::ParseRejectedUntrustedInput,
    AxisErrorCode::PreparedStatementRequiresSession,
    AxisErrorCode::UnresolvedPreparedStatement,
    AxisErrorCode::DuplicatePreparedStatement,
    AxisErrorCode::UnsupportedPreparedStatement,
    AxisErrorCode::UnsafeReadShape,
    AxisErrorCode::PolicyNotLoaded,
    AxisErrorCode::PolicyManifestMissing,
    AxisErrorCode::PolicyManifestInvalid,
    AxisErrorCode::PolicyChecksumMismatch,
    AxisErrorCode::PolicyVersionMismatch,
    AxisErrorCode::PolicyValidationFailed,
    AxisErrorCode::PolicyDryRunFailed,
    AxisErrorCode::PolicyActivationFailed,
    AxisErrorCode::PolicyRollbackFailed,
    AxisErrorCode::PolicyVersionConflict,
    AxisErrorCode::PolicyBlock,
    AxisErrorCode::ApprovalNotFound,
    AxisErrorCode::ApprovalAlreadyResolved,
    AxisErrorCode::ApprovalRejected,
    AxisErrorCode::ApprovalStoreCorrupt,
    AxisErrorCode::ApprovalResolutionFailed,
    AxisErrorCode::ApprovalExecutionBlocked,
    AxisErrorCode::ApprovalAuditFailed,
    AxisErrorCode::AuditCommitFailed,
    AxisErrorCode::AuditUnavailable,
    AxisErrorCode::AuditWalCorrupt,
    AxisErrorCode::AuditVerifyFailed,
    AxisErrorCode::AuditIndexCorrupt,
    AxisErrorCode::AuditIndexRebuildFailed,
    AxisErrorCode::AuditEventNotFound,
    AxisErrorCode::EvidenceBundleInvalid,
    AxisErrorCode::EvidenceExportFailed,
    AxisErrorCode::EvidenceSignatureInvalid,
    AxisErrorCode::EvidenceSignatureRequired,
    AxisErrorCode::DbUnavailable,
    AxisErrorCode::DbPoolExhausted,
    AxisErrorCode::DbTimeout,
    AxisErrorCode::DbExecutionFailed,
    AxisErrorCode::ExecutionStateUnknown,
    AxisErrorCode::OperatorAuthRequired,
    AxisErrorCode::OperatorAuthInvalid,
    AxisErrorCode::OperatorAuthWeakConfig,
    AxisErrorCode::RequestAuthRequired,
    AxisErrorCode::RequestAuthInvalid,
    AxisErrorCode::RequestTimeout,
    AxisErrorCode::RateLimited,
    AxisErrorCode::ConfigInvalid,
    AxisErrorCode::RuntimeUnhealthy,
    AxisErrorCode::NotFound,
    AxisErrorCode::InternalError,
];

#[cfg(test)]
mod tests {
    use super::{sanitize_error_details, AxisErrorCode, ALL_AXIS_ERROR_CODES};
    use serde_json::json;

    #[test]
    fn all_codes_have_required_metadata() {
        for code in ALL_AXIS_ERROR_CODES {
            assert!(!code.as_str().is_empty());
            assert!(!code.message().is_empty());
            assert!(!code.operator_action().is_empty());
            assert!(code.status().as_u16() >= 400);
        }
    }

    #[test]
    fn required_status_mappings_are_stable() {
        assert_eq!(AxisErrorCode::InvalidJson.status().as_u16(), 400);
        assert_eq!(AxisErrorCode::OperatorAuthRequired.status().as_u16(), 401);
        assert_eq!(AxisErrorCode::OperatorAuthInvalid.status().as_u16(), 403);
        assert_eq!(AxisErrorCode::RequestAuthRequired.status().as_u16(), 401);
        assert_eq!(AxisErrorCode::RequestAuthInvalid.status().as_u16(), 401);
        assert_eq!(AxisErrorCode::ApprovalNotFound.status().as_u16(), 404);
        assert_eq!(AxisErrorCode::PolicyVersionConflict.status().as_u16(), 409);
        assert_eq!(AxisErrorCode::SqlTooLarge.status().as_u16(), 413);
        assert_eq!(AxisErrorCode::PolicyValidationFailed.status().as_u16(), 422);
        assert_eq!(AxisErrorCode::RateLimited.status().as_u16(), 429);
        assert_eq!(AxisErrorCode::AuditCommitFailed.status().as_u16(), 503);
        assert_eq!(AxisErrorCode::DbTimeout.status().as_u16(), 504);
    }

    #[test]
    fn axis_error_body_builder_uses_central_metadata_and_redacts_details() {
        let body = AxisErrorCode::PolicyBlock.to_body(
            Some("req-1".to_string()),
            Some(json!({
                "reason": "bulk_delete_without_where",
                "matched_rule": "prod.bulk_delete_guard",
                "sql": "DELETE FROM users",
                "token": "secret",
            })),
        );

        assert_eq!(body.code, AxisErrorCode::PolicyBlock);
        assert_eq!(body.message, AxisErrorCode::PolicyBlock.message());
        assert_eq!(body.category, AxisErrorCode::PolicyBlock.category());
        assert_eq!(body.severity, AxisErrorCode::PolicyBlock.severity());
        assert_eq!(body.request_id.as_deref(), Some("req-1"));
        assert!(!body.safe_to_retry);
        assert_eq!(
            body.operator_action,
            AxisErrorCode::PolicyBlock.operator_action()
        );
        let details = body.details.expect("safe details");
        assert_eq!(details["reason"], "bulk_delete_without_where");
        assert_eq!(details["matched_rule"], "prod.bulk_delete_guard");
        assert!(details.get("sql").is_none());
        assert!(details.get("token").is_none());
    }

    #[test]
    fn details_redact_sensitive_fields() {
        let details = sanitize_error_details(json!({
            "reason": "safe",
            "token": "secret-token",
            "database_url": "postgres://user:pass@host/db",
            "limit_bytes": 10,
            "sql": "SELECT secret FROM table"
        }))
        .expect("details");
        let serialized = serde_json::to_string(&details).expect("serialize");
        assert!(serialized.contains("safe"));
        assert!(serialized.contains("limit_bytes"));
        assert!(!serialized.contains("secret-token"));
        assert!(!serialized.contains("postgres://"));
        assert!(!serialized.contains("SELECT secret"));
    }

    #[test]
    fn redacts_sensitive_material_in_allowed_detail_values() {
        let details = sanitize_error_details(json!({
            "reason": "failed Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJhY3RvciI6ImFsaWNlIn0.aaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "actual": "DATABASE_URL=postgres://user:pass@host/db token=abc",
        }))
        .expect("details");
        let serialized = serde_json::to_string(&details).expect("serialize");
        assert!(serialized.contains("<REDACTED>"));
        assert!(!serialized.contains("eyJhbGci"));
        assert!(!serialized.contains("postgres://user:pass"));
        assert!(!serialized.contains("token=abc"));
    }
}
