use protocol_mysql::upstream_channel::{UpstreamChannel, Command};
fn forbidden(channel: UpstreamChannel<Command>) { let _ = channel.into_inner(); }
fn main() {}
