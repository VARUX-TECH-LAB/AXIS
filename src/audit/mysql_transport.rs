//! Binary-side event template configuration; WAL transport is concrete.
use super::logger::{create_audit_event_with_masker, AuditEventType, AuditLogger};
use crate::gate::classifier::{Operation, QueryType, ScopeEstimate, SqlTarget};
use crate::gate::types::RequestContext;
use protocol_mysql::masking::MYSQL_SQL_MASKER;
pub use protocol_mysql::mysql_signed_audit::{MysqlAuditTransportSnapshot, MysqlSignedAudit};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

pub fn new_signed_audit(
    logger: Arc<AuditLogger>,
    capacity: usize,
    confirmation_timeout: Duration,
) -> Arc<MysqlSignedAudit> {
    let template = transport_template();
    let writer = logger.wal_writer();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        while let Ok(event) = rx.recv() {
            if let Err(error) = logger.observe_checkpoint_event(&event) {
                tracing::warn!(%error, "mysql post-WAL checkpoint observation failed");
            }
        }
    });
    MysqlSignedAudit::new(writer, template, Some(tx), capacity, confirmation_timeout)
}

/// Every MySQL event is a copy of this template. Its SQL evidence is masked by
/// the MySQL adapter's own masker (Phase 7B), never by the PostgreSQL parser.
/// The template carries no statement text, so the masked block stays the
/// historical constant `"<unparseable>"`.
fn transport_template() -> super::logger::AuditEvent {
    create_audit_event_with_masker(
        &MYSQL_SQL_MASKER,
        &transport_context(),
        AuditEventType::MysqlProtocolEvent,
        None,
        None,
        None,
        None,
        None,
        vec![],
        Value::Null,
    )
}

fn transport_context() -> RequestContext {
    RequestContext {
        request_id: uuid::Uuid::new_v4(),
        actor: "mysql-relay".into(),
        actor_type: None,
        app: "mysql-tap".into(),
        tenant: String::new(),
        role: String::new(),
        host: String::new(),
        env: "mysql".into(),
        session_id: None,
        prepared_statement: None,
        sql: String::new(),
        sql_normalized: String::new(),
        sql_fingerprint: String::new(),
        query_type: QueryType::Read,
        operation: Operation::Read,
        target: SqlTarget {
            db: None,
            schema: None,
            table: None,
        },
        scope: ScopeEstimate::Unknown,
        risk_signals: vec![],
        params: None,
        trusted_context: None,
        identity_conflicts: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 7B3 gate: switching the template to the MySQL masker must not change the
    /// signed `sql` block that every MySQL event (and the 7A WAL) carries.
    #[test]
    fn mysql_template_sql_block_is_unchanged_by_adapter_masker() {
        let event = transport_template();
        let sql = serde_json::to_value(&event.sql).unwrap();
        assert_eq!(
            sql,
            serde_json::json!({
                "operation": "Read",
                "classifier": "Read",
                "fingerprint": "a75ed12bc066540a3bc9e3365869c61e93ef402b6a0bfdb9190f396dd8642be8",
                "normalized": "<unparseable>",
                "raw": "<unparseable>",
                "params": null
            })
        );
        assert_eq!(
            event.sql_fingerprint.as_deref(),
            Some("a75ed12bc066540a3bc9e3365869c61e93ef402b6a0bfdb9190f396dd8642be8")
        );
        let pg = super::super::logger::create_audit_event(
            &transport_context(),
            AuditEventType::MysqlProtocolEvent,
            None,
            None,
            None,
            None,
            None,
            vec![],
            Value::Null,
        );
        assert_eq!(serde_json::to_value(&pg.sql).unwrap(), sql);
    }
}
