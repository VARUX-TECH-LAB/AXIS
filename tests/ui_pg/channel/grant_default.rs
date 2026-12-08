use varux_db_guard::pgwire::upstream_permit::PermitGrant;
fn forbidden() { let _grant: PermitGrant = Default::default(); }
fn main() {}
