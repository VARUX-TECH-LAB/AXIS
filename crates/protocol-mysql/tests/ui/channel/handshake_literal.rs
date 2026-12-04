use protocol_mysql::connection_state::HandshakePermit;
fn main() {
    let _ = HandshakePermit { bytes: vec![], session_id: "s".into(), seq: 1 };
}
