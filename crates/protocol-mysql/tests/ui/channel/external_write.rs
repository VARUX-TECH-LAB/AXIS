use protocol_mysql::upstream_channel::{UpstreamChannel, Command};
use tokio::io::AsyncWriteExt;
async fn forbidden(mut channel: UpstreamChannel<Command>) { channel.write_all(b"bypass").await.unwrap(); }
fn main() {}
