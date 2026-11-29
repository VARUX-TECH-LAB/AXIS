use uuid::Uuid;

use crate::pgwire::responder::PgErrorResponse;

use super::{
    POLICY_DENY_MESSAGE, POLICY_DENY_SEMANTICS, POLICY_DENY_SQLSTATE,
    RESERVED_POLICY_DENY_PORTAL_PREFIX,
};

pub fn is_reserved_policy_portal(name: &str) -> bool {
    name.starts_with(RESERVED_POLICY_DENY_PORTAL_PREFIX)
}

pub fn new_fake_policy_portal_name() -> String {
    format!(
        "{}{}",
        RESERVED_POLICY_DENY_PORTAL_PREFIX,
        Uuid::new_v4().simple()
    )
}

pub fn policy_denied_error(
    axis_request_id: Option<&str>,
    reason: &str,
    batch_item_index: Option<usize>,
) -> PgErrorResponse {
    let request_detail = axis_request_id
        .map(|request_id| format!("axis_request_id={request_id}; "))
        .unwrap_or_default();
    let batch_detail = batch_item_index
        .map(|index| format!("batch_item_index={index}; "))
        .unwrap_or_default();
    PgErrorResponse {
        severity: "ERROR",
        sqlstate: POLICY_DENY_SQLSTATE,
        message: POLICY_DENY_MESSAGE.to_string(),
        detail: format!(
            "{request_detail}{batch_detail}source=pgwire; query_mode=extended; decision=BLOCK; reason={reason}; deny_semantics={POLICY_DENY_SEMANTICS}"
        ),
        hint: "AXIS MVP uses PostgreSQL-native error semantics. If this occurred inside a transaction, roll back before continuing.".to_string(),
    }
}

pub fn extended_protocol_error(sqlstate: &'static str, reason: &str) -> PgErrorResponse {
    PgErrorResponse {
        severity: "ERROR",
        sqlstate,
        message: "AXIS rejected an invalid PostgreSQL Extended Query message".to_string(),
        detail: format!("source=pgwire; query_mode=extended; decision=BLOCK; reason={reason}"),
        hint: "Retry after the client returns to a PostgreSQL Sync boundary.".to_string(),
    }
}

pub fn redacted_backend_error(sqlstate: &'static str) -> PgErrorResponse {
    PgErrorResponse {
        severity: "ERROR",
        sqlstate,
        message: "PostgreSQL extended-query error".to_string(),
        detail: "source=pgwire; query_mode=extended; backend_error_redacted=true".to_string(),
        hint: "AXIS redacted backend extended-query error text to avoid exposing parameter values."
            .to_string(),
    }
}
