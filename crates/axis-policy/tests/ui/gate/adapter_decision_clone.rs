use axis_policy::gate::EvaluatedDecision;

fn duplicate(decision: EvaluatedDecision) {
    let _duplicate = decision.clone();
}

fn main() {}
