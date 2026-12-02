use axis_policy::gate::{ExecutionPermit, PermitEpochs};

fn main() {
    let _permit = ExecutionPermit {
        bytes: vec![1], session_id: "forged".into(), seq: 1,
        decision_digest: [0; 32],
        epochs: PermitEpochs { policy: 0, session_state: 0 },
    };
}
