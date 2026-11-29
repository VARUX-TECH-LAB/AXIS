use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::pgwire::upstream::{BoxedBackendStream, PgwireUpstreamConnector};

pub type BackendIoFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

#[derive(Debug, Clone)]
pub struct BackendFrame {
    pub tag: u8,
    pub payload: Vec<u8>,
    pub raw: Vec<u8>,
}

pub trait BackendTransport: Send {
    fn write_all<'a>(&'a mut self, bytes: &'a [u8]) -> BackendIoFuture<'a, ()>;
    fn read_frame<'a>(&'a mut self) -> BackendIoFuture<'a, Option<BackendFrame>>;
    fn bytes_written(&self) -> usize;
    /// Graceful upstream teardown. Half-closes the write side (so the backend
    /// sees EOF on its read side), then drains any bytes the backend still has
    /// in flight, bounded by `drain_timeout`. This ensures the connection ends
    /// with a clean FIN instead of a kernel-generated RST caused by unread
    /// data sitting in the receive buffer when the socket is dropped.
    fn shutdown_and_drain<'a>(&'a mut self, drain_timeout: Duration) -> BackendIoFuture<'a, ()>;
}

pub struct BackendForwarder {
    stream: BoxedBackendStream,
    bytes_written: usize,
}

impl BackendForwarder {
    pub async fn connect(connector: &PgwireUpstreamConnector) -> io::Result<Self> {
        let stream = connector.connect().await?;
        Ok(Self {
            stream,
            bytes_written: 0,
        })
    }

    pub async fn write_startup_packet(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.stream.write_all(bytes).await?;
        self.bytes_written += bytes.len();
        Ok(())
    }
}

impl BackendTransport for BackendForwarder {
    fn write_all<'a>(&'a mut self, bytes: &'a [u8]) -> BackendIoFuture<'a, ()> {
        Box::pin(async move {
            self.stream.write_all(bytes).await?;
            self.bytes_written += bytes.len();
            Ok(())
        })
    }

    fn read_frame<'a>(&'a mut self) -> BackendIoFuture<'a, Option<BackendFrame>> {
        Box::pin(async move { read_backend_frame(&mut self.stream).await })
    }

    fn bytes_written(&self) -> usize {
        self.bytes_written
    }

    fn shutdown_and_drain<'a>(&'a mut self, drain_timeout: Duration) -> BackendIoFuture<'a, ()> {
        Box::pin(async move {
            // Drain inbound data FIRST — consume the peer's final messages
            // (e.g. PostgreSQL's teardown responses) before we signal our
            // intent to close. This avoids the peer having unread data in
            // its send buffer when it later receives our close_notify.
            let mut buffer = [0u8; 4096];
            let _ = tokio::time::timeout(drain_timeout, async {
                loop {
                    match self.stream.read(&mut buffer).await {
                        Ok(0) => break,
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
            })
            .await;
            // THEN send TLS close_notify via the TLS layer's own shutdown,
            // which also half-closes the underlying TCP write side.
            let _ = self.stream.shutdown_write().await;
            Ok(())
        })
    }
}

pub async fn read_backend_frame<R>(reader: &mut R) -> io::Result<Option<BackendFrame>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut tag = [0u8; 1];
    if let Err(error) = reader.read_exact(&mut tag).await {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            return Ok(None);
        }
        return Err(error);
    }
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = i32::from_be_bytes(len_buf);
    if len < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid PostgreSQL backend message length",
        ));
    }

    let mut payload = vec![0u8; len as usize - 4];
    reader.read_exact(&mut payload).await?;
    let mut raw = Vec::with_capacity(1 + len as usize);
    raw.push(tag[0]);
    raw.extend_from_slice(&len_buf);
    raw.extend_from_slice(&payload);

    Ok(Some(BackendFrame {
        tag: tag[0],
        payload,
        raw,
    }))
}

#[cfg(test)]
pub fn backend_message(tag: u8, payload: &[u8]) -> Vec<u8> {
    let len = (payload.len() + 4) as i32;
    let mut frame = Vec::with_capacity(1 + len as usize);
    frame.push(tag);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

pub fn command_complete_tag(frame: &BackendFrame) -> Option<String> {
    if frame.tag != b'C' || frame.payload.is_empty() || frame.payload.last() != Some(&0) {
        return None;
    }
    std::str::from_utf8(&frame.payload[..frame.payload.len() - 1])
        .ok()
        .map(ToString::to_string)
}

pub fn ready_for_query_status(frame: &BackendFrame) -> Option<u8> {
    if frame.tag == b'Z' && frame.payload.len() == 1 {
        Some(frame.payload[0])
    } else {
        None
    }
}
