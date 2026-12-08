use tokio::io::AsyncReadExt;
use varux_db_guard::pgwire::upstream::BoxedBackendStream;
async fn allowed(mut stream: BoxedBackendStream) {
    let mut buffer = [0u8; 16];
    let _ = stream.read(&mut buffer).await;
}
fn main() {}
