use tokio::io::AsyncWriteExt;
use varux_db_guard::pgwire::forwarder::UpstreamChannel;
async fn forbidden(channel: &mut UpstreamChannel) { let _ = (&mut *channel).write_all(b"bypass").await; }
fn main() {}
