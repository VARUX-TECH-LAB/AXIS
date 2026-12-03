#![forbid(unsafe_code)]
//! The installing binary selects the WAL file and signing key. This is configuration.
//! A receipt proves a signed approval event was fsync'ed to THAT file; correctness
//! of the deployment configuration is outside this claim.
pub mod checkpoint;
#[cfg(feature = "crash-test-hooks")]
pub mod crash_test_hooks;
pub mod logger;
pub mod signing;
pub use logger::{ApprovalReceipt, AuditEvent, AuditEventType, AuditLogger, RunFlushReceipt};
