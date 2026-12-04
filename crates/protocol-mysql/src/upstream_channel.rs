//! Sole owner of the MySQL upstream transport and all writes to it.
use std::io;
use std::marker::PhantomData;
use std::pin::Pin;
use std::task::{Context, Poll};

use axis_policy::gate::{
    ExecutionPermit, LifecyclePermit, PermitEpochs, PermitSession, ProtocolPermit,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream as ClientTlsStream;

use crate::connection_state::HandshakePermit;
use crate::prepare_only::PrepareOnlyPermit;
use crate::prepared_registry::LongDataPermit;
use crate::tls::TapTlsConfig;

enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<ClientTlsStream<TcpStream>>),
}
type UpstreamWriteHalf = WriteHalf<UpstreamStream>;

macro_rules! delegate_rw {
    ($enum_name:ident) => {
        impl AsyncRead for $enum_name {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                match self.get_mut() {
                    Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
                    Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
                }
            }
        }

        impl AsyncWrite for $enum_name {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                match self.get_mut() {
                    Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
                    Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
                }
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                match self.get_mut() {
                    Self::Plain(s) => Pin::new(s).poll_flush(cx),
                    Self::Tls(s) => Pin::new(s).poll_flush(cx),
                }
            }

            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                match self.get_mut() {
                    Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
                    Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
                }
            }
        }
    };
}

delegate_rw!(UpstreamStream);

impl UpstreamStream {
    fn tls_info(&self) -> Option<(String, String)> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(s) => {
                let conn = s.get_ref().1;
                let version = conn
                    .protocol_version()
                    .map(|v| format!("{v:?}"))
                    .unwrap_or_else(|| "unknown".to_string());
                let cipher = conn
                    .negotiated_cipher_suite()
                    .and_then(|c| c.suite().as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                Some((version, cipher))
            }
        }
    }
}

/// Opaque read-only half. It cannot be unsplit or used to recover a socket.
pub struct UpstreamReadHalf(ReadHalf<UpstreamStream>, Option<(String, String)>);
impl AsyncRead for UpstreamReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

pub struct Handshake;
pub struct Command;

/// Move-only upstream owner. Only this module can name or access the transport.
pub struct UpstreamChannel<State> {
    writer: UpstreamWriteHalf,
    session_id: String,
    last_seq: u64,
    permits: PermitSession,
    state: PhantomData<State>,
}

impl UpstreamChannel<Handshake> {
    async fn send_handshake(&mut self, permit: HandshakePermit) -> io::Result<()> {
        if permit.session_id() != self.session_id || permit.seq() <= self.last_seq {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "protocol permit session or sequence mismatch",
            ));
        }
        self.last_seq = permit.seq();
        self.writer.write_all(&permit.into_bytes()).await?;
        self.writer.flush().await
    }

    pub fn new(stream: TcpStream, session_id: impl Into<String>) -> (Self, UpstreamReadHalf) {
        let session_id = session_id.into();
        let permits = PermitSession::new(
            session_id.clone(),
            PermitEpochs {
                policy: 0,
                session_state: 0,
            },
        );
        let (reader, writer) = tokio::io::split(UpstreamStream::Plain(stream));
        (
            Self {
                writer,
                session_id,
                last_seq: 0,
                permits,
                state: PhantomData,
            },
            UpstreamReadHalf(reader, None),
        )
    }

    pub fn authentication_complete(self) -> UpstreamChannel<Command> {
        UpstreamChannel {
            writer: self.writer,
            session_id: self.session_id,
            last_seq: self.last_seq,
            permits: self.permits,
            state: PhantomData,
        }
    }

    /// Consumes both halves. A failed rustls handshake consumes and drops the socket.
    pub async fn upgrade_tls(
        self,
        reader: UpstreamReadHalf,
        tls: &TapTlsConfig,
    ) -> io::Result<(Self, UpstreamReadHalf)> {
        let stream = reader.0.unsplit(self.writer);
        let plain = match stream {
            UpstreamStream::Plain(t) => t,
            UpstreamStream::Tls(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "upstream already TLS",
                ))
            }
        };
        let upgraded = tls
            .upstream_connector()
            .connect(tls.upstream_server_name().clone(), plain)
            .await?;
        let stream = UpstreamStream::Tls(Box::new(upgraded));
        let tls_info = stream.tls_info();
        let (reader, writer) = tokio::io::split(stream);
        Ok((
            Self {
                writer,
                session_id: self.session_id,
                last_seq: self.last_seq,
                permits: self.permits,
                state: PhantomData,
            },
            UpstreamReadHalf(reader, tls_info),
        ))
    }
}

impl UpstreamChannel<Command> {
    async fn send_long_data(&mut self, permit: LongDataPermit) -> io::Result<()> {
        if permit.session_id() != self.session_id || permit.seq() <= self.last_seq {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "protocol permit session or sequence mismatch",
            ));
        }
        self.last_seq = permit.seq();
        self.writer.write_all(&permit.into_bytes()).await?;
        self.writer.flush().await
    }

    /// Forwards an admitted PREPARE frame. Never authorizes an EXECUTE.
    async fn send_prepare_only(&mut self, permit: PrepareOnlyPermit) -> io::Result<()> {
        if permit.session_id() != self.session_id || permit.seq() <= self.last_seq {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "prepare permit session or sequence mismatch",
            ));
        }
        self.last_seq = permit.seq();
        self.writer.write_all(&permit.into_bytes()).await?;
        self.writer.flush().await
    }

    pub fn begin_reauthentication(self) -> UpstreamChannel<Handshake> {
        UpstreamChannel {
            writer: self.writer,
            session_id: self.session_id,
            last_seq: self.last_seq,
            permits: self.permits,
            state: PhantomData,
        }
    }

    /// The permit owns the exact bytes sent; consumption precedes IO.
    pub async fn send_permitted(&mut self, permit: ExecutionPermit) -> io::Result<()> {
        if permit.session_id() != self.session_id || permit.seq() <= self.last_seq {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "upstream permit session or sequence mismatch",
            ));
        }
        self.last_seq = permit.seq();
        self.writer.write_all(&permit.into_bytes()).await?;
        self.writer.flush().await
    }
}

impl<State> UpstreamChannel<State> {
    async fn send_protocol<T>(&mut self, permit: ProtocolPermit<T>) -> io::Result<()> {
        if permit.session_id() != self.session_id || permit.seq() <= self.last_seq {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "protocol permit session or sequence mismatch",
            ));
        }
        // Consume before IO: a partial write must never make this sequence reusable.
        self.last_seq = permit.seq();
        self.writer.write_all(&permit.into_bytes()).await?;
        self.writer.flush().await
    }
}

impl UpstreamReadHalf {
    pub(crate) fn tls_info(&self) -> Option<(String, String)> {
        self.1.clone()
    }
}

/// Relay storage for by-value typestate transitions; exposes no transport.
pub enum RelayChannel {
    Handshake(UpstreamChannel<Handshake>),
    Command(UpstreamChannel<Command>),
    Closed,
}

pub(crate) enum CommandPermit {
    Execution(ExecutionPermit),
    PrepareOnly(PrepareOnlyPermit),
    Lifecycle(ProtocolPermit<LifecyclePermit>),
    LongData(LongDataPermit),
}
impl CommandPermit {
    pub(crate) fn seq(&self) -> u64 {
        match self {
            Self::Execution(p) => p.seq(),
            Self::PrepareOnly(p) => p.seq(),
            Self::Lifecycle(p) => p.seq(),
            Self::LongData(p) => p.seq(),
        }
    }
}
impl RelayChannel {
    pub(crate) fn permits(&mut self) -> io::Result<&mut PermitSession> {
        match self {
            Self::Handshake(c) => Ok(&mut c.permits),
            Self::Command(c) => Ok(&mut c.permits),
            Self::Closed => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "closed channel",
            )),
        }
    }
    pub(crate) fn session_id(&self) -> &str {
        match self {
            Self::Handshake(c) => &c.session_id,
            Self::Command(c) => &c.session_id,
            Self::Closed => "",
        }
    }
    pub(crate) fn authentication_complete(&mut self) -> io::Result<()> {
        match std::mem::replace(self, Self::Closed) {
            Self::Handshake(channel) => {
                *self = Self::Command(channel.authentication_complete());
                Ok(())
            }
            other => {
                drop(other);
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "authentication typestate mismatch",
                ))
            }
        }
    }
    pub(crate) fn into_handshake(self) -> io::Result<UpstreamChannel<Handshake>> {
        match self {
            Self::Handshake(channel) => Ok(channel),
            Self::Command(_) | Self::Closed => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS outside handshake phase",
            )),
        }
    }
    pub(crate) async fn send_handshake(&mut self, permit: HandshakePermit) -> io::Result<()> {
        match self {
            Self::Handshake(c) => c.send_handshake(permit).await,
            Self::Command(_) | Self::Closed => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "handshake typestate mismatch",
            )),
        }
    }
    pub(crate) async fn send_permitted(&mut self, permit: CommandPermit) -> io::Result<()> {
        let Self::Command(channel) = self else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "command typestate mismatch",
            ));
        };
        match permit {
            CommandPermit::Execution(p) => channel.send_permitted(p).await,
            CommandPermit::PrepareOnly(p) => channel.send_prepare_only(p).await,
            CommandPermit::Lifecycle(p) => channel.send_protocol(p).await,
            CommandPermit::LongData(p) => channel.send_long_data(p).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axis_contract::{
        ActorType, Decision, LegacyRequestContext, OperatingMode, Operation, QueryType,
        ScopeEstimate, SqlTarget,
    };
    use axis_policy::{
        evaluator::PolicyEvaluator,
        gate::{mint, PermitEpochs, PermitSession},
        loader::Policy,
    };
    use tokio::{
        io::AsyncReadExt,
        net::TcpListener,
        time::{timeout, Duration},
    };
    fn context() -> LegacyRequestContext {
        LegacyRequestContext {
            request_id: uuid::Uuid::nil(),
            actor: "alice".into(),
            actor_type: Some(ActorType::Human),
            app: "gate-test".into(),
            tenant: "tenant-a".into(),
            role: "developer".into(),
            host: "localhost".into(),
            env: "prod".into(),
            session_id: Some("session-a".into()),
            prepared_statement: None,
            sql: "SELECT 1".into(),
            sql_normalized: "select 1".into(),
            sql_fingerprint: "test-fingerprint".into(),
            query_type: QueryType::Read,
            operation: Operation::Read,
            target: SqlTarget::default(),
            scope: ScopeEstimate::Single,
            risk_signals: vec![],
            params: None,
            trusted_context: None,
            identity_conflicts: vec![],
        }
    }

    fn permit(session: &mut PermitSession, bytes: &[u8]) -> ExecutionPermit {
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "schema_version": "1.0", "policy_version": "channel-test",
            "defaults": {"read": "ALLOW", "write": "BLOCK", "ddl": "BLOCK"}, "write_rules": []
        }))
        .unwrap();
        let decision = PolicyEvaluator::new(&policy).evaluate_for_gate(
            &context(),
            OperatingMode::Enforce,
            PermitEpochs {
                policy: 7,
                session_state: 11,
            },
        );
        assert_eq!(decision.result().decision, Decision::Allow);
        mint(decision, bytes.to_vec(), session).unwrap()
    }
    fn session(id: &str) -> PermitSession {
        PermitSession::new(
            id,
            PermitEpochs {
                policy: 7,
                session_state: 11,
            },
        )
    }
    async fn pair() -> (UpstreamChannel<Handshake>, UpstreamReadHalf, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let (channel, reader) = UpstreamChannel::new(stream, "session-a");
        (channel, reader, peer)
    }
    async fn assert_no_bytes(peer: &mut TcpStream) {
        assert!(timeout(Duration::from_millis(30), peer.read(&mut [0; 1]))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn permitted_bytes_are_verbatim_and_reader_is_read_only() {
        let (channel, mut reader, mut peer) = pair().await;
        let mut channel = channel.authentication_complete();
        let mut permits = session("session-a");
        let bytes = [0, 255, 3, 13, 10];
        channel
            .send_permitted(permit(&mut permits, &bytes))
            .await
            .unwrap();
        let mut received = [0; 5];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(received, bytes);
        peer.write_all(b"reply").await.unwrap();
        reader.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"reply");
        channel
            .send_permitted(permit(&mut permits, &[]))
            .await
            .unwrap();
        assert_eq!(channel.last_seq, 2);
    }

    #[tokio::test]
    async fn wrong_session_equal_and_decreasing_sequences_write_nothing() {
        let (channel, _reader, mut peer) = pair().await;
        let mut channel = channel.authentication_complete();
        let mut other = session("other");
        assert_eq!(
            channel
                .send_permitted(permit(&mut other, b"wrong"))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_no_bytes(&mut peer).await;
        let mut permits = session("session-a");
        let first = permit(&mut permits, b"stale");
        let second = permit(&mut permits, b"ok");
        channel.send_permitted(second).await.unwrap();
        let mut received = [0; 2];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"ok");
        // State transitions preserve the previous successful sequence.
        let mut channel = channel.begin_reauthentication().authentication_complete();
        assert!(channel.send_permitted(first).await.is_err());
        let mut duplicate = session("session-a");
        let _ = permit(&mut duplicate, b"unused");
        assert!(channel
            .send_permitted(permit(&mut duplicate, b"equal"))
            .await
            .is_err());
        assert_eq!(channel.last_seq, 2);
        assert_no_bytes(&mut peer).await;
        channel
            .send_permitted(permit(&mut permits, b"next"))
            .await
            .unwrap();
        let mut next = [0; 4];
        peer.read_exact(&mut next).await.unwrap();
        assert_eq!(&next, b"next");
    }
    #[tokio::test]
    async fn upstream_reset_after_consumption_never_reuses_sequence() {
        let (channel, mut reader, peer) = pair().await;
        #[allow(
            deprecated,
            reason = "test-only SO_LINGER zero forces a real kernel TCP reset"
        )]
        fn reset(peer: TcpStream) {
            peer.set_linger(Some(Duration::ZERO)).unwrap();
        }
        reset(peer);
        let _ = timeout(Duration::from_secs(1), reader.read(&mut [0; 1]))
            .await
            .unwrap();
        let mut channel = channel.authentication_complete();
        let mut permits = session("session-a");
        let permit = permit(&mut permits, b"must fail after reset");
        assert!(channel.send_permitted(permit).await.is_err());
        assert_eq!(channel.last_seq, 1);
        println!("UPSTREAM_WRITE_FAULT real_tcp_reset=true consumed_seq=1 success_frames=0 sequence_reusable=false");
    }
}
