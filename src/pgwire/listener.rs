use std::sync::Arc;

use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::config::{PgwireConfig, TlsConfig};
use crate::pgwire::session::{PgwireSession, PgwireSessionConfig};
use crate::pgwire::upstream::PgwireUpstreamConnector;
use crate::pgwire::PgwireServices;
use crate::security::tls::build_pgwire_server_config;

pub struct PreparedPgwireListener {
    config: PgwireConfig,
    listener: TcpListener,
    tls_acceptor: Option<TlsAcceptor>,
}

pub async fn prepare_listener(
    config: PgwireConfig,
    tls_config: &TlsConfig,
) -> anyhow::Result<PreparedPgwireListener> {
    anyhow::ensure!(config.enabled, "PG wire listener is disabled");

    // Load and validate all frontend PKI before the listener is detached into a
    // background task. Production must never report healthy while its native
    // mTLS identity failed to initialize.
    let tls_acceptor = build_pgwire_server_config(tls_config)?.map(TlsAcceptor::from);
    if tls_config.require_client_cert {
        tracing::info!(
            listen_addr = %config.listen_addr,
            "PG wire listener requires mutual TLS client certificates"
        );
    } else {
        tracing::warn!(
            listen_addr = %config.listen_addr,
            "PG wire listener client-certificate enforcement is disabled; this is allowed only for local development"
        );
    }

    let listener = TcpListener::bind(config.listen_addr).await?;
    tracing::info!(
        listen_addr = %listener.local_addr()?,
        backend_addr = %config.backend_addr,
        "AXIS Native PostgreSQL Wire Simple Query laboratory PoC listener enabled"
    );

    Ok(PreparedPgwireListener {
        config,
        listener,
        tls_acceptor,
    })
}

pub async fn run_listener(
    prepared: PreparedPgwireListener,
    services: PgwireServices,
    upstream_connector: Arc<PgwireUpstreamConnector>,
) -> anyhow::Result<()> {
    let PreparedPgwireListener {
        config,
        listener,
        tls_acceptor,
    } = prepared;

    loop {
        let (client, peer_addr) = listener.accept().await?;
        let session_config = PgwireSessionConfig {
            upstream_connector: upstream_connector.clone(),
            lab_mode: config.lab_mode,
            tls_acceptor: tls_acceptor.clone(),
        };
        let services = services.clone();
        tokio::spawn(async move {
            if let Err(error) =
                PgwireSession::run(client, peer_addr, session_config, services).await
            {
                tracing::warn!(error = %error, "PG wire lab session closed with error");
            }
        });
    }
}
