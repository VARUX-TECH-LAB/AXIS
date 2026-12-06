#![forbid(unsafe_code)]
#![deny(clippy::disallowed_methods, clippy::disallowed_types)]
//! protocol-mysql - AXIS MySQL Phase A Wire Observer
//! Transparent relay + parallel decode-log tap.
//! Phase A has no policy/enforcement, only observation.
//! See docs/technical/mysql/ 00-01-03-12-13-14

pub mod approval;
pub mod audit;
pub mod audit_transport;
pub mod binary_params;
mod builtin_functions;
mod catalog_effects;
pub mod charset;
pub mod classifier;
pub mod com_query;
pub mod command;
pub mod connection_state;
pub mod effects;
pub mod engine_metadata;
pub mod engine_safety;
pub mod error;
mod execution_gate;
pub mod framing;
pub mod implicit_commit;
pub mod masking;
pub mod observed_event;
pub mod policy_bridge;
mod prepare_only;
pub mod prepared_enforce;
pub mod prepared_lifecycle;
pub mod prepared_registry;
pub mod security;
pub mod session;
pub mod tap;
pub mod tls;
pub mod tls_stream;
pub mod tokenizer;

#[cfg(test)]
mod test_pki;

pub use approval::{ApprovalGate, ApprovalOutcome, ApprovalWaitResult};
pub use audit::{AuditEvent, EngineTag, MysqlAuditEvent};
pub use binary_params::{decode_execute_params, hex_sha256};
pub use charset::decode_sql_bytes;
pub use classifier::{classify_mysql_sql, MysqlCategory, MysqlClassification};
pub use com_query::{decide_com_query, ComQueryDecision, Decision};
pub use command::{CommandCode, RecognizedCommand};
pub use connection_state::{ConnectionPhase, ConnectionState, Direction};
pub use engine_metadata::{
    engine_category, BreakerState, EngineCategory, EngineMetadataResolver, EngineResolution,
    EngineSafetyConfig, ResolutionSource, ResolverStats,
};
pub use engine_safety::{
    assess_write, engine_safety_hard_deny, extract_referenced_tables, TableEngine, TableRef,
    TransactionEngineTracker,
};
pub use error::{encode_err_packet, synthesize_policy_block};
pub use framing::{FrameDecoder, FrameError, MySqlPacket};
pub use implicit_commit::{is_implicit_commit_statement, ImplicitCommitKind};
pub use observed_event::{build_observed_event, build_observed_event_with_plugins, ObservedEvent};
pub use policy_bridge::{
    MysqlDecisionPhase, MysqlPolicyEngine, MysqlPolicyOptions, MysqlPolicyRuntime,
};
pub use prepared_registry::{
    MySqlColumnType, PreparedRegistry, PreparedStatementEntry, SessionScopeSnapshot,
};
pub use security::{detect_file_io, is_load_data_local, is_local_infile_request, FileIoKind};
pub use session::{
    charset_id_to_name, MySqlSessionState, CLIENT_LOCAL_FILES, CLIENT_MULTI_STATEMENTS,
};
pub use tap::{
    is_database_allowed, relay_session, relay_session_linked, MySqlTapListener, PendingKind,
    TapConfig, TapSessionLinks,
};
pub use tls::{TapTlsConfig, TapTlsSpec, TlsConfigError};
pub use tls_stream::ClientStream;
pub mod upstream_channel;
pub use tokenizer::split_mysql_statements;

/// Crate-level version for evidence (audit)
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod test_support;

pub mod mysql_signed_audit;

pub mod digest;
