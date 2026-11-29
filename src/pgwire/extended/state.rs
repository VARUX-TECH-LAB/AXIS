use std::collections::{HashMap, HashSet, VecDeque};

use crate::pgwire::responder::PgErrorResponse;
use crate::pgwire::sql_prepared::PendingPreparedAction;
use crate::pgwire::state::PendingTransactionAction;

use super::portal::PortalState;
use super::resolver::ParsedTemplateCache;
use super::statement::StatementState;
use super::PIPELINING_SUPPORT;

#[derive(Debug, Clone)]
#[expect(
    clippy::large_enum_variant,
    reason = "enum carries existing protocol state payloads; boxing/refactor deferred to avoid changing state-machine semantics during Round 6"
)]
pub enum BackendResponseBoundary {
    Parse {
        statement_name: String,
    },
    Bind {
        portal_name: String,
    },
    Describe,
    Execute {
        transaction_action: Option<PendingTransactionAction>,
        sql_prepared_action: Option<PendingPreparedAction>,
    },
    Close,
}

impl BackendResponseBoundary {
    pub fn is_complete_by(&self, tag: u8) -> bool {
        match self {
            Self::Parse { .. } => tag == b'1',
            Self::Bind { .. } => tag == b'2',
            Self::Describe => matches!(tag, b'T' | b'n'),
            Self::Execute { .. } => matches!(tag, b'C' | b'I' | b's'),
            Self::Close => tag == b'3',
        }
    }
}

#[derive(Debug, Clone)]
pub enum ResponseQueueEntry {
    ForwardUntil {
        boundary: BackendResponseBoundary,
    },
    SwallowNextBackendError {
        fake_portal_name: String,
    },
    SyntheticBackendAbort {
        sqlstate: &'static str,
        message: String,
        audit_id: Option<String>,
        error: PgErrorResponse,
    },
}

#[derive(Debug, Clone)]
pub struct PendingPolicyDeny {
    pub fake_portal_name: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct ExtendedQueryState {
    pub statements: HashMap<String, StatementState>,
    pub portals: HashMap<String, PortalState>,
    pub frontend_discard_until_sync: bool,
    pub response_queue: VecDeque<ResponseQueueEntry>,
    pub transaction_state_label: String,
    pub pipelining_support: bool,
    pub pending_policy_deny: Option<PendingPolicyDeny>,
    pub parse_seen_in_cycle: bool,
    pub bind_seen_in_cycle: bool,
    pub execute_seen_in_cycle: bool,
    pub bind_count_in_cycle: usize,
    pub parsed_template_cache: ParsedTemplateCache,
    pending_statement_names: HashSet<String>,
    pending_portal_names: HashSet<String>,
}

impl Default for ExtendedQueryState {
    fn default() -> Self {
        Self {
            statements: HashMap::new(),
            portals: HashMap::new(),
            frontend_discard_until_sync: false,
            response_queue: VecDeque::new(),
            transaction_state_label: "Idle".to_string(),
            pipelining_support: PIPELINING_SUPPORT,
            pending_policy_deny: None,
            parse_seen_in_cycle: false,
            bind_seen_in_cycle: false,
            execute_seen_in_cycle: false,
            bind_count_in_cycle: 0,
            parsed_template_cache: ParsedTemplateCache::default(),
            pending_statement_names: HashSet::new(),
            pending_portal_names: HashSet::new(),
        }
    }
}

impl ExtendedQueryState {
    pub fn note_transaction_state(&mut self, label: impl Into<String>) {
        self.transaction_state_label = label.into();
    }

    pub fn prepare_unnamed_statement_replacement(&mut self) {
        self.statements.remove("");
        self.portals
            .retain(|_, portal| !portal.statement_name.is_empty());
    }

    pub fn store_statement(&mut self, statement: StatementState, pending: bool) {
        if statement.statement_name.is_empty() {
            self.prepare_unnamed_statement_replacement();
        }
        if pending {
            self.pending_statement_names
                .insert(statement.statement_name.clone());
        }
        self.statements
            .insert(statement.statement_name.clone(), statement);
        self.parse_seen_in_cycle = true;
    }

    pub fn remove_statement(&mut self, statement_name: &str) {
        self.statements.remove(statement_name);
        self.portals
            .retain(|_, portal| portal.statement_name != statement_name);
    }

    pub fn prepare_unnamed_portal_replacement(&mut self) {
        self.portals.remove("");
    }

    pub fn store_portal(&mut self, portal: PortalState, pending: bool) {
        if portal.portal_name.is_empty() {
            self.prepare_unnamed_portal_replacement();
        }
        if pending {
            self.pending_portal_names.insert(portal.portal_name.clone());
        }
        self.portals.insert(portal.portal_name.clone(), portal);
        self.bind_seen_in_cycle = true;
    }

    pub fn next_bind_index(&mut self, max_batch_items: usize) -> Result<usize, &'static str> {
        let next = self
            .bind_count_in_cycle
            .checked_add(1)
            .ok_or("extended_batch_too_large")?;
        if next > max_batch_items {
            return Err("extended_batch_too_large");
        }
        self.bind_count_in_cycle = next;
        Ok(next)
    }

    pub fn remove_portal(&mut self, portal_name: &str) {
        self.portals.remove(portal_name);
    }

    pub fn portal_allowed(&self, portal_name: &str) -> bool {
        self.portals.get(portal_name).is_some_and(|portal| {
            let _ = (
                portal.parameter_count,
                portal.parameter_format_codes.len(),
                portal.parameter_type_oids.len(),
                portal.parameters_hash.as_str(),
            );
            portal.allowed_by_policy
        })
    }

    pub fn bind_would_pipeline(&self) -> bool {
        !self.pipelining_support && (self.bind_seen_in_cycle || self.execute_seen_in_cycle)
    }

    pub fn execute_would_pipeline(&self) -> bool {
        !self.pipelining_support && self.execute_seen_in_cycle
    }

    pub fn parse_would_pipeline(&self) -> bool {
        !self.pipelining_support && (self.bind_seen_in_cycle || self.execute_seen_in_cycle)
    }

    pub fn mark_execute(&mut self) {
        self.execute_seen_in_cycle = true;
    }

    pub fn queue_forward_until(&mut self, boundary: BackendResponseBoundary) {
        self.response_queue
            .push_back(ResponseQueueEntry::ForwardUntil { boundary });
    }

    pub fn has_pending_frontend_responses(&self) -> bool {
        self.response_queue
            .iter()
            .any(|entry| matches!(entry, ResponseQueueEntry::ForwardUntil { .. }))
    }

    pub fn complete_frontend_response(&mut self, tag: u8) -> Option<BackendResponseBoundary> {
        let Some(ResponseQueueEntry::ForwardUntil { boundary }) = self.response_queue.front()
        else {
            return None;
        };
        if !boundary.is_complete_by(tag) {
            return None;
        }
        let Some(ResponseQueueEntry::ForwardUntil { boundary }) = self.response_queue.pop_front()
        else {
            return None;
        };
        match boundary {
            BackendResponseBoundary::Parse { ref statement_name } => {
                self.pending_statement_names.remove(statement_name);
            }
            BackendResponseBoundary::Bind { ref portal_name } => {
                self.pending_portal_names.remove(portal_name);
            }
            BackendResponseBoundary::Describe
            | BackendResponseBoundary::Execute { .. }
            | BackendResponseBoundary::Close => {}
        }
        Some(boundary)
    }

    pub fn execution_actions(
        &self,
        portal_name: &str,
    ) -> (
        Option<PendingTransactionAction>,
        Option<PendingPreparedAction>,
    ) {
        self.portals
            .get(portal_name)
            .map(|portal| {
                (
                    portal.transaction_action.clone(),
                    portal.sql_prepared_action.clone(),
                )
            })
            .unwrap_or((None, None))
    }

    pub fn rollback_pending_frontend_state(&mut self) {
        for statement_name in self.pending_statement_names.drain() {
            self.statements.remove(&statement_name);
            self.portals
                .retain(|_, portal| portal.statement_name != statement_name);
        }
        for portal_name in self.pending_portal_names.drain() {
            self.portals.remove(&portal_name);
        }
        self.response_queue.clear();
    }

    pub fn reset_after_sync(&mut self) {
        self.frontend_discard_until_sync = false;
        self.response_queue.clear();
        if let Some(pending) = self.pending_policy_deny.take() {
            let _ = (pending.fake_portal_name, pending.reason);
        }
        self.pending_statement_names.clear();
        self.pending_portal_names.clear();
        self.parse_seen_in_cycle = false;
        self.bind_seen_in_cycle = false;
        self.execute_seen_in_cycle = false;
        self.bind_count_in_cycle = 0;
    }
}
