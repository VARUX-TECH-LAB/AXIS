use tokio::io::AsyncWriteExt;
use varux_db_guard::pgwire::forwarder::UpstreamChannel;
async fn forbidden(mut channel: UpstreamChannel) { let _ = channel.write_all(b"bypass").await; }
fn main() {}
