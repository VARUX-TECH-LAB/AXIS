use crate::config::OperatingMode;
use crate::gate::classifier::QueryType;
use crate::gate::types::RequestContext;
use crate::policy::loader::Policy;
use crate::policy::manifest::ActivePolicy;

pub use axis_policy::evaluator::{
    explanation_for_context, risk_level_for_context, Decision, EvaluationResult,
};

/// Compatibility adapter that preserves the existing classifier-override trace
/// event while the protocol-independent evaluator remains free of logging deps.
pub struct PolicyEvaluator<'a>(axis_policy::evaluator::PolicyEvaluator<'a>);

impl<'a> PolicyEvaluator<'a> {
    pub fn new(policy: &'a Policy) -> Self {
        Self(axis_policy::evaluator::PolicyEvaluator::new(policy))
    }

    pub fn new_active(active_policy: &'a ActivePolicy) -> Self {
        Self(axis_policy::evaluator::PolicyEvaluator::new_active(
            active_policy,
        ))
    }

    pub fn evaluate(&self, context: &RequestContext, mode: OperatingMode) -> EvaluationResult {
        if context.query_type == QueryType::Read
            && context
                .risk_signals
                .iter()
                .any(|signal| signal == "select_into" || signal == "cte_write")
        {
            tracing::warn!(
                operation = ?context.operation,
                query_type = ?context.query_type,
                risk_signals = ?context.risk_signals,
                "CLASSIFIER_OVERRIDE_TRIGGERED"
            );
        }
        self.0.evaluate(context, mode)
    }
}
