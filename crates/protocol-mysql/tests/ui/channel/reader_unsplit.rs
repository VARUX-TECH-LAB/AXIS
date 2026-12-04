use protocol_mysql::upstream_channel::{UpstreamChannel, Handshake, UpstreamReadHalf};
fn forbidden(reader: UpstreamReadHalf, channel: UpstreamChannel<Handshake>) { let _ = reader.unsplit(channel); }
fn main() {}
