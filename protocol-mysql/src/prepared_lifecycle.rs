//! Prepared lifecycle — COM_STMT_SEND_LONG_DATA / CLOSE / RESET / FETCH
//! This module re-exports registry helpers and defines the 16 MiB limit.
//! Actual dispatch is in tap.rs and prepared_enforce.rs, as the brief requires
//! connection-local state. This file exists to satisfy the brief's file list.

pub const DEFAULT_MAX_LONG_DATA_BYTES: usize = 16 * 1024 * 1024;

pub use crate::prepared_registry::{PreparedRegistry, PreparedStatementEntry};
