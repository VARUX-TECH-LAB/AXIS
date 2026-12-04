use axis_policy::gate::{mint_approved, EvaluatedDecision, PermitSession};
struct FakeReceipt;
fn forge(decision: EvaluatedDecision, session: &mut PermitSession) {
    let _ = mint_approved(decision, FakeReceipt, vec![3, 1], session);
}
fn main() {}
