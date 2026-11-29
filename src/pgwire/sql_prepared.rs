use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::gate::classifier::{
    analyze_sql, ClassificationError, Operation, QueryType, ScopeEstimate, SqlCommandKind,
    SqlTarget,
};
use crate::pgwire::state::PgSessionState;
use crate::policy::types::RiskLevel;

#[derive(Debug, Clone, Serialize)]
pub struct PreparedSqlState {
    pub prepared_name: String,
    pub inner_sql_template: String,
    pub inner_command_kind: SqlCommandKind,
    pub parameter_type_names: Vec<String>,
    pub parameter_count: usize,
    pub created_at: DateTime<Utc>,
    pub original_normalized_sql: String,
    pub original_sql_fingerprint: String,
    pub original_operation: Operation,
    pub original_query_type: QueryType,
    pub original_scope: ScopeEstimate,
    pub original_target: SqlTarget,
    pub original_risk_signals: Vec<String>,
}

impl PreparedSqlState {
    pub fn new(
        prepared_name: impl Into<String>,
        inner_sql_template: impl Into<String>,
        parameter_type_names: Vec<String>,
        declared_parameter_count: usize,
        default_db: &str,
    ) -> Result<Self, ClassificationError> {
        let prepared_name = prepared_name.into();
        let inner_sql_template = inner_sql_template.into();
        let analysis = analyze_sql(&inner_sql_template, "prod", default_db)?;
        let parameter_count = if declared_parameter_count > 0 {
            declared_parameter_count
        } else {
            count_postgres_placeholders(&inner_sql_template)
        };

        Ok(Self {
            prepared_name,
            inner_sql_template,
            inner_command_kind: analysis.command_kind,
            parameter_type_names,
            parameter_count,
            created_at: Utc::now(),
            original_normalized_sql: analysis.sql_normalized,
            original_sql_fingerprint: analysis.sql_fingerprint,
            original_operation: analysis.operation,
            original_query_type: analysis.query_type,
            original_scope: analysis.scope,
            original_target: analysis.target,
            original_risk_signals: analysis.risk_signals,
        })
    }

    pub fn risk_level_hint(&self) -> RiskLevel {
        if matches!(self.original_operation, Operation::Delete | Operation::Ddl)
            || self
                .original_risk_signals
                .iter()
                .any(|signal| matches!(signal.as_str(), "unknown_scope" | "unknown_target"))
        {
            RiskLevel::High
        } else if self.original_operation.is_write_path() {
            RiskLevel::Medium
        } else {
            RiskLevel::Low
        }
    }
}

#[derive(Debug, Clone)]
#[expect(
    clippy::large_enum_variant,
    reason = "enum carries existing protocol state payloads; boxing/refactor deferred to avoid changing state-machine semantics during Round 6"
)]
pub enum PendingPreparedAction {
    Create(PreparedSqlState),
    Remove(String),
    Clear,
}

#[derive(Debug, Clone, Serialize)]
pub struct SqlPreparedPolicyRequest {
    pub query_mode: &'static str,
    pub prepared_name: String,
    pub sql_template: String,
    pub parameter_count: usize,
    pub argument_count: usize,
    pub parameters_hash: String,
    pub parameter_type_oids_or_names: Vec<String>,
    pub transaction_state: String,
    pub command_kind: SqlCommandKind,
    pub prepared_created_at: String,
}

impl SqlPreparedPolicyRequest {
    pub fn new(
        prepared: &PreparedSqlState,
        argument_count: usize,
        parameters_hash: String,
        transaction_state: PgSessionState,
    ) -> Self {
        Self {
            query_mode: "sql_prepared_execute",
            prepared_name: prepared.prepared_name.clone(),
            sql_template: prepared.inner_sql_template.clone(),
            parameter_count: prepared.parameter_count,
            argument_count,
            parameters_hash,
            parameter_type_oids_or_names: prepared.parameter_type_names.clone(),
            transaction_state: transaction_state.label().to_string(),
            command_kind: prepared.inner_command_kind,
            prepared_created_at: prepared.created_at.to_rfc3339(),
        }
    }
}

pub fn redacted_execute_arguments_hash(argument_count: usize) -> String {
    let mut hash = Sha256::new();
    hash.update(b"axis-sql-execute-redacted-args-v1");
    hash.update((argument_count as u64).to_be_bytes());
    format!("sha256:{:x}", hash.finalize())
}

pub(crate) fn count_postgres_placeholders(sql: &str) -> usize {
    let bytes = sql.as_bytes();
    let mut idx = 0usize;
    let mut max_seen = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;

    while idx < bytes.len() {
        let current = bytes[idx];
        let next = bytes.get(idx + 1).copied();

        if in_line_comment {
            if matches!(current, b'\n' | b'\r') {
                in_line_comment = false;
            }
            idx += 1;
            continue;
        }
        if in_block_comment {
            if current == b'*' && next == Some(b'/') {
                in_block_comment = false;
                idx += 2;
            } else {
                idx += 1;
            }
            continue;
        }
        if in_single {
            if current == b'\'' {
                if next == Some(b'\'') {
                    idx += 2;
                } else {
                    in_single = false;
                    idx += 1;
                }
            } else {
                idx += 1;
            }
            continue;
        }
        if in_double {
            if current == b'"' {
                in_double = false;
            }
            idx += 1;
            continue;
        }

        match (current, next) {
            (b'-', Some(b'-')) => {
                in_line_comment = true;
                idx += 2;
            }
            (b'/', Some(b'*')) => {
                in_block_comment = true;
                idx += 2;
            }
            (b'\'', _) => {
                in_single = true;
                idx += 1;
            }
            (b'"', _) => {
                in_double = true;
                idx += 1;
            }
            (b'$', Some(digit)) if digit.is_ascii_digit() => {
                idx += 1;
                let start = idx;
                while bytes.get(idx).is_some_and(|byte| byte.is_ascii_digit()) {
                    idx += 1;
                }
                if let Ok(value) = std::str::from_utf8(&bytes[start..idx])
                    .unwrap_or_default()
                    .parse::<usize>()
                {
                    max_seen = max_seen.max(value);
                }
            }
            _ => idx += 1,
        }
    }

    max_seen
}

#[cfg(test)]
mod tests {
    use super::{count_postgres_placeholders, redacted_execute_arguments_hash};

    #[test]
    fn counts_placeholders_outside_literals_and_comments() {
        assert_eq!(
            count_postgres_placeholders("SELECT '$9', \"$8\" FROM t WHERE a = $1 AND b = $2"),
            2
        );
        assert_eq!(
            count_postgres_placeholders("SELECT 1 -- $7\nWHERE id = $3 /* $8 */"),
            3
        );
    }

    #[test]
    fn execute_argument_hash_does_not_include_raw_values() {
        let hash = redacted_execute_arguments_hash(2);
        assert!(hash.starts_with("sha256:"));
        assert!(!hash.contains("AXIS_SECRET"));
    }
}
