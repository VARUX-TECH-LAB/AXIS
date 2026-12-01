//! Transport only: protocol event payloads are passed through unchanged.
use std::future::Future;
use std::pin::Pin;

use crate::audit::AuditEvent;
use crate::observed_event::ObservedEvent;

#[derive(Debug)]
pub enum MysqlAuditRecord {
    Protocol(AuditEvent),
    Observed(ObservedEvent),
}

pub type AuditCommit<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

pub trait MysqlAuditSink: std::fmt::Debug + Send + Sync {
    /// Bounded, nonblocking observation submission. Errors must be signalled/counted.
    fn observe(&self, event: MysqlAuditRecord) -> Result<(), String>;
    /// Approval completion requires acknowledgement of the durable WAL commit.
    fn commit(&self, event: AuditEvent) -> AuditCommit<'_>;
}
