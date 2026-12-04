use axis_policy::evaluator::EvaluationResult;
use axis_policy::gate::{EvaluatedDecision, PermitEpochs};

fn forge(result: EvaluationResult, epochs: PermitEpochs) -> EvaluatedDecision {
    EvaluatedDecision { result, epochs }
}

fn main() {}
