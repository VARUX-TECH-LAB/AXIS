use axis_policy::gate::{mint, EvaluatedDecision, PermitSession};

fn mint_twice(decision: EvaluatedDecision, session: &mut PermitSession) {
    let _first = mint(decision, vec![1], session);
    let _second = mint(decision, vec![1], session);
}

fn main() {}
