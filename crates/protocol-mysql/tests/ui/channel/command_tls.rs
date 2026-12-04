use protocol_mysql::{upstream_channel::{UpstreamChannel, Command, UpstreamReadHalf}, tls::TapTlsConfig};
struct Adapter<T>(T);
impl<T> std::ops::Deref for Adapter<T> {
    type Target = T;
    fn deref(&self) -> &T { &self.0 }
}
impl<T> std::ops::DerefMut for Adapter<T> {
    fn deref_mut(&mut self) -> &mut T { &mut self.0 }
}
async fn forbidden(channel: UpstreamChannel<Command>, reader: UpstreamReadHalf, tls: &TapTlsConfig) { let channel = Adapter(channel); let _ = channel.upgrade_tls(reader, tls).await; }
fn main() {}
