//! FAZ H (O-G1-TLS) - Upgradeable transport streams for the relay loop.
//!
//! The tap terminates TLS MID-PROTOCOL (MySQL TLS is an upgrade after the
//! server greeting, not TLS-first). The relay loop therefore transports a
//! stream that can start as plaintext and become a TLS stream exactly once.
//! Both enums implement AsyncRead + AsyncWrite so the existing drain
//! functions keep working unchanged.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;

/// Downstream leg (client -> tap). Starts plaintext; upgrades to TLS when
/// the client sends an SSLRequest and TLS termination is configured. The TLS
/// stream is boxed to keep the enum small (clippy::large_enum_variant).
pub enum ClientStream {
    Plain(TcpStream),
    Tls(Box<ServerTlsStream<TcpStream>>),
}

/// Upstream leg (tap -> MySQL). Starts plaintext; upgrades to TLS (tap acts
/// as TLS client) after the tap relays the SSLRequest upstream.
pub enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<ClientTlsStream<TcpStream>>),
}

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

delegate_rw!(ClientStream);
delegate_rw!(UpstreamStream);

impl ClientStream {
    pub fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    /// Some TLS metadata after a successful handshake (for audit evidence):
    /// (negotiated protocol version, cipher suite name, peer client certs
    /// present). SNI is intentionally NOT exposed here: rustls 0.23 does not
    /// surface the client SNI from a ServerConnection after the handshake;
    /// SNI behavior is proven by certificate-selection tests instead.
    pub fn tls_info(&self) -> Option<(String, String, bool)> {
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
                let client_cert = conn.peer_certificates().is_some();
                Some((version, cipher, client_cert))
            }
        }
    }
}

impl UpstreamStream {
    pub fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    pub fn tls_info(&self) -> Option<(String, String)> {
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

/// Re-export the split halves so tap.rs ctx types stay concrete.
pub type ClientReadHalf = ReadHalf<ClientStream>;
pub type ClientWriteHalf = WriteHalf<ClientStream>;
pub type UpstreamReadHalf = ReadHalf<UpstreamStream>;
pub type UpstreamWriteHalf = WriteHalf<UpstreamStream>;
