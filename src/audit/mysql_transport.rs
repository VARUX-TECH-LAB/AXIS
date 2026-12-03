//! Binary-side event template configuration; WAL transport is concrete.
use super::logger::{create_audit_event, AuditEventType, AuditLogger};
use crate::gate::classifier::{Operation, QueryType, ScopeEstimate, SqlTarget};
use crate::gate::types::RequestContext;
pub use protocol_mysql::mysql_signed_audit::{MysqlAuditTransportSnapshot, MysqlSignedAudit};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

pub fn new_signed_audit(
    logger: Arc<AuditLogger>,
    capacity: usize,
    confirmation_timeout: Duration,
) -> Arc<MysqlSignedAudit> {
    let template = create_audit_event(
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
