use varux_db_guard::pgwire::upstream_permit::UpstreamPermit;
fn forbidden() { let _permit = UpstreamPermit::from_bytes(vec![0u8; 5]); }
fn main() {}
