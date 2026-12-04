//! Phase 7B: PostgreSQL adapter implementation of the shared masking contract.
//!
//! This is the only sanctioned way for evidence sinks (audit, approval) to mask
//! PostgreSQL SQL. It wraps the existing allowlisted `normalize_sql_with_status`
//! without changing its output: masked text and the fail-closed placeholder are
//! byte-identical to what signed audit history and the golden corpus contain.

use axis_contract::masking::{MaskContext, MaskFailure, MaskedSql, SqlDialect, SqlMasker};

use super::classifier::{normalize_sql_with_status, MAX_NORMALIZATION_INPUT_BYTES};

#[derive(Debug, Clone, Copy, Default)]
pub struct PgSqlMasker;

/// Shared instance for evidence sinks.
pub static PG_SQL_MASKER: PgSqlMasker = PgSqlMasker;

impl SqlMasker for PgSqlMasker {
    fn dialect(&self) -> SqlDialect {
        SqlDialect::Postgres
    }

    fn mask(&self, sql: &str, _ctx: &MaskContext) -> MaskedSql {
        let safe = normalize_sql_with_status(sql);
        if safe.normalization_failed {
            let failure = if sql.len() > MAX_NORMALIZATION_INPUT_BYTES {
                MaskFailure::TooLarge
            } else {
                MaskFailure::ParserRejected
            };
            return MaskedSql::fail_closed(failure);
        }
        MaskedSql::masked(safe.sql_normalized)
    }
}

/// Convenience for PostgreSQL-only evidence paths.
pub fn mask_pg_sql(sql: &str) -> MaskedSql {
    PG_SQL_MASKER.mask(sql, &MaskContext::default())
}
