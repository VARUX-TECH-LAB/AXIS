use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::config::{PgwireConfig, PgwireUpstreamTlsMode, TlsConfig};
use crate::pgwire::upstream_permit::PermitGrant;
use crate::security::tls::build_upstream_rustls_client_config;

const POSTGRES_SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];

/// Backend transport. Deliberately NOT an `AsyncWrite` implementor: the only
/// write entry point takes a [`PermitGrant`], and a grant can only be produced
/// by consuming an `UpstreamPermit` inside `crate::pgwire`. Nothing outside the
/// pgwire module can put bytes on a backend socket, and nothing inside it can
/// do so without a permit.
pub trait BackendStream: AsyncRead + Unpin + Send {
    /// Writes exactly the permitted bytes and flushes them.
    fn write_grant<'a>(
        &'a mut self,
        grant: PermitGrant,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;
    /// Gracefully shuts down the write side. For TLS streams this sends a
    /// proper TLS close_notify alert via the TLS layer's own shutdown, then
    /// half-closes the underlying TCP connection. Callers MUST drain inbound
    /// data BEFORE calling this, so the peer has no unread data in its send
    /// buffer that could trigger an RST.
    fn shutdown_write<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;
}

impl BackendStream for TcpStream {
    fn write_grant<'a>(
        &'a mut self,
        grant: PermitGrant,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.write_all(grant.bytes()).await?;
            self.flush().await
        })
    }

    fn shutdown_write<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move { self.shutdown().await })
    }
}

impl BackendStream for tokio_rustls::client::TlsStream<TcpStream> {
    fn write_grant<'a>(
        &'a mut self,
        grant: PermitGrant,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.write_all(grant.bytes()).await?;
            self.flush().await
        })
    }

    fn shutdown_write<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move { AsyncWriteExt::shutdown(self).await })
    }
}

pub type BoxedBackendStream = Box<dyn BackendStream>;

/// Transport establishment, not a policy dispatch point: this is the only raw
/// socket write left in the pgwire module and it takes no caller bytes at all —
/// it can only ever emit the fixed 8-byte SSLRequest and read the one-byte
/// answer. TLS records that follow are produced inside rustls, which owns the
/// stream by value.
async fn send_ssl_request(stream: &mut TcpStream) -> io::Result<[u8; 1]> {
    stream.write_all(&POSTGRES_SSL_REQUEST).await?;
    stream.flush().await?;
    let mut response = [0u8; 1];
    stream.read_exact(&mut response).await?;
    Ok(response)
}

#[derive(Clone)]
pub struct PgwireUpstreamConnector {
    backend_addr: String,
    mode: PgwireUpstreamTlsMode,
    server_name: Option<String>,
    tls_config: Option<Arc<ClientConfig>>,
}

impl fmt::Debug for PgwireUpstreamConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PgwireUpstreamConnector")
            .field("backend_addr", &self.backend_addr)
            .field("mode", &self.mode)
            .field("server_name", &self.server_name)
            .field("tls_configured", &self.tls_config.is_some())
            .finish()
    }
}

impl PgwireUpstreamConnector {
    pub fn from_config(config: &PgwireConfig, tls: &TlsConfig) -> anyhow::Result<Self> {
        if config.upstream_tls_mode == PgwireUpstreamTlsMode::Require {
            let server_name = config
                .upstream_server_name
                .clone()
                .ok_or_else(|| anyhow::anyhow!("AXIS_PGWIRE_UPSTREAM_SERVER_NAME is required"))?;
            ServerName::try_from(server_name).map_err(|error| {
                anyhow::anyhow!("invalid AXIS_PGWIRE_UPSTREAM_SERVER_NAME: {error}")
            })?;
        }
        let tls_config = match config.upstream_tls_mode {
            PgwireUpstreamTlsMode::Require => Some(Arc::new(
                build_upstream_rustls_client_config(tls)?.ok_or_else(|| {
                    anyhow::anyhow!(
                        "pgwire_upstream_tls_required: AXIS_TLS_UPSTREAM_CA_BUNDLE_PATH and AXIS_TLS_UPSTREAM_CLIENT_CERT_PATH/AXIS_TLS_UPSTREAM_CLIENT_KEY_PATH are required"
                    )
                })?,
            )),
            PgwireUpstreamTlsMode::Disable => None,
        };

        if config.upstream_tls_mode == PgwireUpstreamTlsMode::Require
            && (!tls.upstream_client_auth_configured() || tls.upstream_ca_bundle_path.is_none())
        {
            anyhow::bail!(
                "pgwire_upstream_mtls_required: explicit CA and client certificate/key are required"
            );
        }

        Ok(Self {
            backend_addr: config.backend_addr.clone(),
            mode: config.upstream_tls_mode,
            server_name: config.upstream_server_name.clone(),
            tls_config,
        })
    }

    pub fn backend_addr(&self) -> &str {
        &self.backend_addr
    }

    pub async fn connect(&self) -> io::Result<BoxedBackendStream> {
        let mut stream = TcpStream::connect(&self.backend_addr).await?;
        if self.mode == PgwireUpstreamTlsMode::Disable {
            return Ok(Box::new(stream));
        }

        let response = send_ssl_request(&mut stream).await?;
        if response != *b"S" {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "pgwire_upstream_tls_required: backend rejected PostgreSQL SSLRequest with byte 0x{:02x}",
                    response[0]
                ),
            ));
        }

        let server_name = self.server_name.clone().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "AXIS_PGWIRE_UPSTREAM_SERVER_NAME is required",
            )
        })?;
        let server_name = ServerName::try_from(server_name).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid AXIS_PGWIRE_UPSTREAM_SERVER_NAME: {error}"),
            )
        })?;
        let tls_config = self.tls_config.clone().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "pgwire upstream TLS client configuration is missing",
            )
        })?;
        let tls_stream = TlsConnector::from(tls_config)
            .connect(server_name, stream)
            .await?;
        Ok(Box::new(tls_stream))
    }
}
