use axis_policy::gate::ExecutionPermit;

fn duplicate(permit: ExecutionPermit) {
    let _duplicate = permit.clone();
}

fn main() {}
