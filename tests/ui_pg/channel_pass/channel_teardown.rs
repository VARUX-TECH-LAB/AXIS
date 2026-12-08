use std::time::Duration;
use varux_db_guard::pgwire::forwarder::{BackendTransport, UpstreamChannel};
async fn allowed(mut channel: UpstreamChannel) {
    let _ = channel.read_frame().await;
    let _ = channel.shutdown_and_drain(Duration::from_millis(1)).await;
    let _: &mut axis_policy::gate::PermitSession = channel.permits();
}
fn main() {}
