use axis_policy::gate::ExecutionPermit;

fn forward(permit: ExecutionPermit) {
    let _bytes = permit.into_bytes();
}

fn forward_twice(permit: ExecutionPermit) {
    forward(permit);
    forward(permit);
}

fn main() {}
