use axis_contract::Decision;
use axis_policy::gate::EvaluatedDecision;

fn relax(decision: EvaluatedDecision) {
    decision.result().decision = Decision::Allow;
}

fn main() {}
