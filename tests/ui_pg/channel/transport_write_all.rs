use tokio::io::AsyncWriteExt;
use varux_db_guard::pgwire::upstream::BoxedBackendStream;
async fn forbidden(mut stream: BoxedBackendStream) { let _ = stream.write_all(b"bypass").await; }
fn main() {}
