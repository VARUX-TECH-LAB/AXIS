pub mod abort;
pub mod messages;
pub mod policy;
pub mod portal;
pub mod resolver;
pub mod state;
pub mod statement;

#[cfg(test)]
mod tests;

// Extended Query handling is queue-based and pipeline-capable. Each frontend
// message that expects a backend response enqueues the exact response boundary
// needed to preserve backend/client ordering across a single Sync cycle.
pub const PIPELINING_SUPPORT: bool = true;

// AXIS only needs parameter metadata/hashes for policy evaluation. A 128 KiB
// aggregate value cap per Bind allows ordinary typed parameters while bounding
// the CPU and memory spent hashing client-controlled values. Bulk data should
// use COPY, which AXIS treats as a separate fail-closed protocol surface.
pub const MAX_BIND_PARAMETER_BYTES: usize = 128 * 1024;

// AXIS MVP uses PostgreSQL-native error semantics. If a policy denies a command
// inside an explicit transaction, the current transaction requires rollback.
// AXIS does not guarantee statement-only continuation in MVP.
pub const POLICY_DENY_SEMANTICS: &str = "postgres_abort";
pub const POLICY_DENY_SQLSTATE: &str = "42501";
pub const POLICY_DENY_MESSAGE: &str = "query blocked by policy";
pub const RESERVED_POLICY_DENY_PORTAL_PREFIX: &str = "_*axis_policy_deny*";
