use axis_policy::gate::{PermitEpochs, PermitSession};
use varux_db_guard::pgwire::upstream_permit::mint_startup;
fn forbidden() {
    let mut session = PermitSession::new("s", PermitEpochs { policy: 0, session_state: 0 });
    let _ = mint_startup(&[0, 0, 0, 8, 0, 3, 0, 0], &mut session);
}
fn main() {}
