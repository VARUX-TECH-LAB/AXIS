use axis_policy::evaluator::EvaluationResult;
use axis_policy::gate::EvaluatedDecision;

fn forge(result: EvaluationResult) -> EvaluatedDecision {
    result.into()
}

fn main() {}
