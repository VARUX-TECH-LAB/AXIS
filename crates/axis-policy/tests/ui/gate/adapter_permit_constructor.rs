use axis_policy::gate::{ExecutionPermit, PermitEpochs};

fn main() {
    let _permit = ExecutionPermit::new(
        vec![1], "forged".into(), 1, [0; 32],
        PermitEpochs { policy: 0, session_state: 0 },
    );
}
