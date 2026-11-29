//! Even the old mock-upstream tests acknowledge actual signed WAL commits.
//! The root dependency is dev-only; the protocol library retains the sink boundary.
use protocol_mysql::audit_transport::MysqlAuditSink;
use std::sync::Arc;
use std::time::Duration;
use varux_db_guard::audit::logger::AuditLogger;
use varux_db_guard::audit::mysql_transport::MysqlSignedAudit;

pub fn sink() -> Arc<dyn MysqlAuditSink> {
    let directory =
        std::env::temp_dir().join(format!("axis-protocol-audit-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    let logger = Arc::new(AuditLogger::new(&directory.join("audit.wal")).unwrap());
    MysqlSignedAudit::new(logger, 1024, Duration::from_secs(2))
}
