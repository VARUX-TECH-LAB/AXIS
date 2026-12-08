//! The single PostgreSQL upstream writer.
//!
//! `UpstreamChannel` is the only type in this repository that owns a backend
//! socket, and `send` is its only byte sink. Writing requires consuming an
//! [`UpstreamPermit`]: the permit is checked (phase, session id, monotonic
//! sequence) and burned *before* any IO is attempted, so a failed or replayed
//! permit can never put bytes on the wire and a partially written frame can
//! never be re-authorised. This mirrors
//! `crates/protocol-mysql/src/upstream_channel.rs`.
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::Duration;

use axis_policy::gate::{PermitEpochs, PermitSession};
use tokio::io::AsyncReadExt;

use crate::pgwire::upstream::{BoxedBackendStream, PgwireUpstreamConnector};
use crate::pgwire::upstream_permit::{ChannelPhase, UpstreamPermit};

pub type BackendIoFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

#[derive(Debug, Clone)]
pub struct BackendFrame {
    pub tag: u8,
    pub payload: Vec<u8>,
    pub raw: Vec<u8>,
}

/// Transport seam used by the session handlers. `send` deliberately has no
/// `&[u8]` form: a handler that wants bytes on the backend must first produce a
/// permit, and producing a decision-bearing permit means running the policy
/// bridge.
pub trait BackendTransport: Send {
    /// Sequence authority for minting permits bound to this channel. Handing it
    /// out is safe: minting still validates the frame and the decision, and a
    /// permit reserved elsewhere fails this channel's session check on `send`.
    fn permits(&mut self) -> &mut PermitSession;

    /// Sole byte sink. The permit is consumed before IO.
    fn send<'a>(&'a mut self, permit: UpstreamPermit) -> BackendIoFuture<'a, ()>;

    fn read_frame<'a>(&'a mut self) -> BackendIoFuture<'a, Option<BackendFrame>>;

    fn bytes_written(&self) -> usize;

    /// Backend connection phase; enforced against every permit kind.
    fn phase(&self) -> ChannelPhase;

    /// Promotion from startup/auth pass-through to command traffic.
    fn note_authenticated(&mut self);

    /// Graceful upstream teardown. Half-closes the write side (so the backend
    /// sees EOF on its read side), then drains any bytes the backend still has
    /// in flight, bounded by `drain_timeout`. This ensures the connection ends
    /// with a clean FIN instead of a kernel-generated RST caused by unread
    /// data sitting in the receive buffer when the socket is dropped.
    fn shutdown_and_drain<'a>(&'a mut self, drain_timeout: Duration) -> BackendIoFuture<'a, ()>;
}

pub struct UpstreamChannel {
    stream: BoxedBackendStream,
    bytes_written: usize,
    session_id: String,
    permits: PermitSession,
    last_seq: u64,
    phase: ChannelPhase,
    sent: Vec<SentFrame>,
}

/// One entry per accepted `send`. This makes the "every upstream write is a
/// permit" claim observable at runtime rather than only in source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentFrame {
    pub kind: &'static str,
    pub seq: u64,
    pub bytes: usize,
    pub decision_digest: Option<[u8; 32]>,
}

/// Epochs are pinned per channel, exactly as MySQL pins them: the anti-TOCTOU
/// guarantee comes from re-deciding at forward time, not from epoch freshness.
const CHANNEL_EPOCHS: PermitEpochs = PermitEpochs {
    policy: 0,
    session_state: 0,
};

impl UpstreamChannel {
    pub async fn connect(
        connector: &PgwireUpstreamConnector,
        session_id: impl Into<String>,
    ) -> io::Result<Self> {
        let stream = connector.connect().await?;
        let session_id = session_id.into();
        let permits = PermitSession::new(session_id.clone(), CHANNEL_EPOCHS);
        Ok(Self {
            stream,
            bytes_written: 0,
            session_id,
            permits,
            last_seq: 0,
            phase: ChannelPhase::Handshake,
            sent: Vec::new(),
        })
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Every frame this channel put on the backend socket, in send order.
    pub fn sent_frames(&self) -> &[SentFrame] {
        &self.sent
    }

    pub fn sent_bytes(&self) -> usize {
        self.sent.iter().map(|frame| frame.bytes).sum()
    }

    /// Rejects a foreign, replayed or mistyped permit. Returns the payload size
    /// so byte accounting happens against the exact bytes being written.
    fn admit(&mut self, permit: &UpstreamPermit) -> io::Result<usize> {
        if permit.session_id() != self.session_id || self.permits.session_id() != self.session_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "upstream permit belongs to another session",
            ));
        }
        if permit.seq() <= self.last_seq {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "upstream permit sequence is not newer",
            ));
        }
        if !permit.kind().allowed_in(self.phase) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "upstream permit kind is not allowed in this connection phase",
            ));
        }
        Ok(permit.len())
    }
}

impl BackendTransport for UpstreamChannel {
    fn permits(&mut self) -> &mut PermitSession {
        &mut self.permits
    }

    fn send<'a>(&'a mut self, permit: UpstreamPermit) -> BackendIoFuture<'a, ()> {
        Box::pin(async move {
            let written = self.admit(&permit)?;
            let record = SentFrame {
                kind: permit.kind().label(),
                seq: permit.seq(),
                bytes: written,
                decision_digest: permit.decision_digest(),
            };
            let grant = permit.into_grant();
            // Burn the sequence before IO: a partial write must never make this
            // sequence reusable, even when the socket fails.
            self.last_seq = record.seq;
            self.stream.write_grant(grant).await?;
            self.bytes_written += written;
            self.sent.push(record);
            Ok(())
        })
    }

    fn read_frame<'a>(&'a mut self) -> BackendIoFuture<'a, Option<BackendFrame>> {
        Box::pin(async move { read_backend_frame(&mut self.stream).await })
    }

    fn bytes_written(&self) -> usize {
        self.bytes_written
    }

    fn phase(&self) -> ChannelPhase {
        self.phase
    }

    fn note_authenticated(&mut self) {
        self.phase = ChannelPhase::Command;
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
