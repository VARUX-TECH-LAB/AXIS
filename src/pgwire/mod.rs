pub mod cancel;
pub mod envelope;
pub mod errors;
pub mod extended;
pub mod forwarder;
pub mod interceptor;
pub mod listener;
pub mod responder;
pub mod session;
pub mod sql_prepared;
pub mod state;
pub mod upstream;
pub mod upstream_permit;

#[cfg(test)]
mod tests;

use std::sync::{Arc, RwLock};

use crate::approval::store::ApprovalStore;
use crate::audit::logger::AuditLogger;
use crate::config::OperatingMode;
use crate::pgwire::cancel::CancelRegistry;
use crate::policy::manifest::ActivePolicy;

#[derive(Clone)]
pub struct PgwireServices {
    pub policy: Arc<RwLock<Arc<ActivePolicy>>>,
    pub audit_logger: Arc<AuditLogger>,
    pub approval_store: Arc<ApprovalStore>,
    pub operating_mode: OperatingMode,
    pub pg_catalog: Option<Arc<crate::gate::pg_catalog::CatalogResolver>>,
    pub default_db: String,
    pub max_sql_bytes: usize,
    pub max_batch_items: usize,
    pub cancel_registry: Arc<CancelRegistry>,
}
