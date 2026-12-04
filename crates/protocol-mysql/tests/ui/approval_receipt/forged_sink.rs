use protocol_mysql::audit::AuditEvent;
use protocol_mysql::audit_transport::{MysqlAuditRecord, MysqlAuditSink};
use protocol_mysql::mysql_signed_audit::MysqlSignedAudit;
#[derive(Debug)]
struct AdapterSelectedAck;
impl MysqlAuditSink for AdapterSelectedAck {
    fn observe(&self, _: MysqlAuditRecord) -> Result<(), String> { Ok(()) }
}
impl AdapterSelectedAck {
    async fn commit(&self, _: AuditEvent) -> Result<(), String> { Ok(()) }
}
fn main() {
    let _ = async {
        let sink = AdapterSelectedAck;
        let event = AuditEvent::ApprovalGranted { approval_id: 42, hold_ms: 1, upstream_bytes_before_forward: 0, evidence: None };
        let receipt = MysqlSignedAudit::commit_approved(&sink, event, "session-a").await;
        assert!(receipt.is_err(), "UNFORGEABLE_RECEIPT_REQUIRED: adapter-selected Ok(()) minted a receipt without any WAL write");
    };
}
