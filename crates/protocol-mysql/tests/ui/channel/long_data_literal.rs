use protocol_mysql::prepared_registry::LongDataPermit;
fn main() {
    let _ = LongDataPermit { bytes: vec![], session_id: "s".into(), seq: 1 };
}
