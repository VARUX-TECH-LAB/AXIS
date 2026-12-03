use protocol_mysql::upstream_channel::{UpstreamChannel, Handshake, Command, UpstreamReadHalf};
use protocol_mysql::tls::TapTlsConfig;
use axis_policy::gate::ExecutionPermit;
async fn allowed(channel: UpstreamChannel<Handshake>, reader: UpstreamReadHalf, tls: &TapTlsConfig, permit: ExecutionPermit) {
    let (channel, _reader) = channel.upgrade_tls(reader, tls).await.unwrap();
    let mut channel: UpstreamChannel<Command> = channel.authentication_complete();
    channel.send_permitted(permit).await.unwrap();
    let _: UpstreamChannel<Handshake> = channel.begin_reauthentication();
}
fn main() {}
