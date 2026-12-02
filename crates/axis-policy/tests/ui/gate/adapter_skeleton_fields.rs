use axis_policy::gate::{HandshakePermit, LifecycleKind, LifecyclePermit, LongDataPermit};

fn main() {
    let _lifecycle = LifecyclePermit { kind: LifecycleKind::Quit };
    let _long_data = LongDataPermit { _sealed: () };
    let _handshake = HandshakePermit { _sealed: () };
}
