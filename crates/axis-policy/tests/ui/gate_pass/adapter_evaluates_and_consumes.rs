use axis_contract::{LegacyRequestContext, OperatingMode};
use axis_policy::evaluator::PolicyEvaluator;
use axis_policy::gate::{mint, MintError, PermitEpochs, PermitSession};

fn adapter_path(
    evaluator: &PolicyEvaluator<'_>,
    context: &LegacyRequestContext,
) -> Result<Vec<u8>, MintError> {
    let epochs = PermitEpochs { policy: 7, session_state: 11 };
    let decision = evaluator.evaluate_for_gate(context, OperatingMode::Enforce, epochs);
    let mut session = PermitSession::new("session-a", epochs);
    let permit = mint(decision, vec![0, 255, 3], &mut session)?;
    Ok(permit.into_bytes())
}

fn main() {
    let _ = adapter_path;
}
