use protocol_mysql::upstream_channel::{UpstreamChannel, Handshake};
fn forbidden(mut channel: UpstreamChannel<Handshake>) { let _ = channel.get_mut(); }
fn main() {}
