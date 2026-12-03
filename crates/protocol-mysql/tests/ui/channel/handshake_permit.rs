use protocol_mysql::upstream_channel::{UpstreamChannel, Handshake};
use axis_policy::gate::ExecutionPermit;
struct Adapter<T>(T);
impl<T> std::ops::Deref for Adapter<T> {
    type Target = T;
    fn deref(&self) -> &T { &self.0 }
}
impl<T> std::ops::DerefMut for Adapter<T> {
    fn deref_mut(&mut self) -> &mut T { &mut self.0 }
}
async fn forbidden(channel: UpstreamChannel<Handshake>, permit: ExecutionPermit) { let mut channel = Adapter(channel); channel.send_permitted(permit).await.unwrap(); }
fn main() {}
