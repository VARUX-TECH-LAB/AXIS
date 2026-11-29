use serde::Serialize;

use super::messages::BindMessage;
use super::statement::StatementState;
use crate::gate::classifier::{analyze_sql, SqlCommandKind};
use crate::pgwire::state::PgSessionState;

#[derive(Debug, Clone, Serialize)]
pub struct ExtendedPolicyRequest {
    pub query_mode: &'static str,
    pub sql_template: String,
    pub statement_name: String,
    pub portal_name: String,
    pub parameter_count: usize,
    pub total_parameter_bytes: usize,
    pub parameters_hash: String,
    pub parameter_hashes: Vec<Option<String>>,
    pub parameter_format_codes: Vec<i16>,
    pub parameter_type_oids: Vec<u32>,
    pub parameter_types_inferred: bool,
    pub parameter_type_oids_effective: Vec<u32>,
    pub transaction_state: String,
    pub statement_created_at: String,
    pub command_kind: SqlCommandKind,
    pub batch_item_index: usize,
    pub batch_size_limit: usize,
}

impl ExtendedPolicyRequest {
    pub fn from_bind(
        statement: &StatementState,
        bind: &BindMessage,
        transaction_state: PgSessionState,
        default_db: &str,
        batch_item_index: usize,
        batch_size_limit: usize,
    ) -> Self {
        Self {
            query_mode: "extended",
            sql_template: statement.sql_template.clone(),
            statement_name: statement.statement_name.clone(),
            portal_name: bind.portal_name.clone(),
            parameter_count: bind.parameter_count,
            total_parameter_bytes: bind.total_parameter_bytes,
            parameters_hash: bind.parameters_hash.clone(),
            parameter_hashes: bind.parameter_hashes.clone(),
            parameter_format_codes: bind.parameter_format_codes.clone(),
            parameter_type_oids: statement.parameter_type_oids.clone(),
            parameter_types_inferred: false,
            parameter_type_oids_effective: statement.parameter_type_oids.clone(),
            transaction_state: transaction_state.label().to_string(),
            statement_created_at: statement.created_at.to_rfc3339(),
            command_kind: analyze_sql(&statement.sql_template, "prod", default_db)
                .map(|analysis| analysis.command_kind)
                .unwrap_or(SqlCommandKind::Unknown),
            batch_item_index,
            batch_size_limit,
        }
    }
}
