use crate::gate::types::RequestContext;
use crate::pgwire::sql_prepared::PendingPreparedAction;
use crate::pgwire::state::PendingTransactionAction;
use axis_contract::Decision;

#[derive(Debug, Clone)]
pub struct PortalState {
    pub portal_name: String,
    pub statement_name: String,
    pub parameter_count: usize,
    pub parameter_format_codes: Vec<i16>,
    pub parameter_type_oids: Vec<u32>,
    pub parameters_hash: String,
    pub allowed_by_policy: bool,
    pub sql_prepared_action: Option<PendingPreparedAction>,
    pub transaction_action: Option<PendingTransactionAction>,
    /// The exact request context Bind was decided on. Execute re-evaluates this
    /// context against live policy, catalog and session state, so a change
    /// between Bind and Execute cannot be smuggled through.
    pub policy_context: Option<RequestContext>,
    /// Bind-time decision. Execute may only tighten it, never relax it.
    pub admitted: Option<Decision>,
}

impl PortalState {
    pub fn allowed(
        portal_name: impl Into<String>,
        statement_name: impl Into<String>,
        parameter_count: usize,
        parameter_format_codes: Vec<i16>,
        parameter_type_oids: Vec<u32>,
        parameters_hash: impl Into<String>,
    ) -> Self {
        Self {
            portal_name: portal_name.into(),
            statement_name: statement_name.into(),
            parameter_count,
            parameter_format_codes,
            parameter_type_oids,
            parameters_hash: parameters_hash.into(),
            allowed_by_policy: true,
            sql_prepared_action: None,
            transaction_action: None,
            policy_context: None,
            admitted: None,
        }
    }

    /// Attaches the proof an Execute-time re-decision needs. A portal without it
    /// cannot obtain an execution permit.
    pub fn with_execution_proof(mut self, context: &RequestContext, admitted: Decision) -> Self {
        self.policy_context = Some(context.clone());
        self.admitted = Some(admitted);
        self
    }

    pub fn with_sql_prepared_action(mut self, action: Option<PendingPreparedAction>) -> Self {
        self.sql_prepared_action = action;
        self
    }

    pub fn with_transaction_action(mut self, action: Option<PendingTransactionAction>) -> Self {
        self.transaction_action = action;
        self
    }
}
