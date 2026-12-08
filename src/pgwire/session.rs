use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail};
use chrono::{TimeDelta, Utc};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

use crate::approval::store::ApprovalStore;
use crate::audit::logger::{
    create_audit_event, AuditEvent, AuditEventType, AUDIT_STORAGE_CORRUPT,
    AUDIT_STORAGE_UNAVAILABLE,
};
use crate::gate::classifier::{analyze_sql_statement_batch, SqlCommandKind, SqlStatementBatch};
use crate::gate::types::RequestContext;
use crate::pgwire::cancel::{
    build_backend_key_data, forward_cancel_to_backend, parse_backend_key_data,
    parse_cancel_request, CancelKey, CancelRegistration, CancelResolution, CANCEL_RESPONSE_FLOOR,
};
use crate::pgwire::envelope::{
    build_envelope, build_envelope_for_mode, build_envelope_from_analysis, classification_explain,
    AxisRequestEnvelope, ClassificationFailure, EnvelopeBuild, PgwireSessionMetadata,
};
use crate::pgwire::errors::{pg_error, PgwireErrorKind};
use crate::pgwire::extended::abort::{
    extended_protocol_error, is_reserved_policy_portal, new_fake_policy_portal_name,
    policy_denied_error, redacted_backend_error,
};
use crate::pgwire::extended::messages::{
    backend_error_sqlstate, decode_bind_payload, decode_close_payload, decode_describe_payload,
    decode_execute_payload, decode_parse_payload, BindMessage, CloseTarget, DescribeTarget,
    ExtendedProtocolError,
};
use crate::pgwire::extended::policy::ExtendedPolicyRequest;
use crate::pgwire::extended::portal::PortalState;
use crate::pgwire::extended::resolver::analyze_bind_with_typed_parameters;
use crate::pgwire::extended::state::{
    BackendResponseBoundary, ExtendedQueryState, PendingPolicyDeny, ResponseQueueEntry,
};
use crate::pgwire::extended::statement::StatementState;
use crate::pgwire::extended::{PIPELINING_SUPPORT, POLICY_DENY_MESSAGE, POLICY_DENY_SQLSTATE};
use crate::pgwire::forwarder::{
    command_complete_tag, ready_for_query_status, BackendFrame, BackendTransport, UpstreamChannel,
};
use crate::pgwire::interceptor::{
    build_simple_query_frame, classify_frontend, classify_startup, extract_simple_query,
    read_frontend_frame, read_startup_packet, FrontendFrame, FrontendMessageKind,
    SimpleQueryMessage, StartupKind, StartupParams, UnsupportedFrontendMessage,
    DEFAULT_STARTUP_MAX_BYTES,
};
use crate::pgwire::responder::{write_error, write_error_and_ready};
use crate::pgwire::sql_prepared::{
    count_postgres_placeholders, redacted_execute_arguments_hash, PendingPreparedAction,
    PreparedSqlState, SqlPreparedPolicyRequest,
};
use crate::pgwire::state::PgSessionState;
use crate::pgwire::state::{parse_transaction_action, PendingTransactionAction, SavepointStack};
use crate::pgwire::upstream::PgwireUpstreamConnector;
use crate::pgwire::upstream_permit::{
    mint_auth, mint_bind, mint_close, mint_describe, mint_empty_query, mint_execute, mint_flush,
    mint_parse, mint_query, mint_safety_rollback, mint_search_path_probe, mint_startup, mint_sync,
    mint_synthetic_abort, mint_terminate, QueryProof,
};
use crate::pgwire::PgwireServices;
use crate::policy::evaluator::{Decision, EvaluationResult};
use crate::policy::manifest::ActivePolicy;
use crate::policy::types::{DecisionClassification, DecisionExplain, RiskLevel};
use crate::session::parser::{parse_prepared_command, PreparedCommand};
use crate::session::types::{PreparedCommandType, PreparedStatementContext};

#[derive(Clone)]
pub struct PgwireSessionConfig {
    pub upstream_connector: Arc<PgwireUpstreamConnector>,
    pub lab_mode: bool,
    pub tls_acceptor: Option<TlsAcceptor>,
}

enum PgwireClientStream {
    Plain(TcpStream),
    Tls(Box<ServerTlsStream<TcpStream>>),
    Upgrading,
}

impl PgwireClientStream {
    fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    async fn accept_tls(&mut self, acceptor: TlsAcceptor) -> anyhow::Result<()> {
        let plain = match std::mem::replace(self, Self::Upgrading) {
            Self::Plain(stream) => stream,
            Self::Tls(stream) => {
                *self = Self::Tls(stream);
                bail!("nested PostgreSQL SSLRequest is not supported");
            }
            Self::Upgrading => bail!("PostgreSQL TLS upgrade already in progress"),
        };

        match acceptor.accept(plain).await {
            Ok(tls_stream) => {
                *self = Self::Tls(Box::new(tls_stream));
                Ok(())
            }
            Err(error) => {
                *self = Self::Upgrading;
                Err(anyhow!("client_mtls_handshake_failed: {error}"))
            }
        }
    }
}

impl AsyncRead for PgwireClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Upgrading => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "PostgreSQL client TLS upgrade is not complete",
            ))),
        }
    }
}

impl AsyncWrite for PgwireClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, bytes),
            Self::Tls(stream) => Pin::new(stream).poll_write(cx, bytes),
            Self::Upgrading => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "PostgreSQL client TLS upgrade is not complete",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream).poll_flush(cx),
            Self::Upgrading => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "PostgreSQL client TLS upgrade is not complete",
            ))),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Upgrading => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "PostgreSQL client TLS upgrade is not complete",
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionControl {
    Continue,
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtendedDrainTarget {
    QueuedResponses,
    ReadyForQuery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtendedDrainOutcome {
    Complete,
    BackendError,
    ReadyForQuery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackendFrameAction {
    Forwarded,
    SyntheticErrorReplaced,
}

pub struct PgwireSession {
    services: PgwireServices,
    metadata: PgwireSessionMetadata,
    transaction_state: PgSessionState,
    savepoints: SavepointStack,
    extended: ExtendedQueryState,
    prepared_sql_statements: HashMap<String, PreparedSqlState>,
    pending_simple_prepared_action: Option<PendingPreparedAction>,
    cancel_registration: Option<CancelRegistration>,
    backend_search_path: Option<String>,
    pending_search_path_reprobe: bool,
}

impl PgwireSession {
    pub fn new(
        services: PgwireServices,
        client_addr: String,
        transaction_state: PgSessionState,
    ) -> Self {
        let session_id = format!("pgwire-{}", Uuid::new_v4());
        Self {
            services,
            metadata: PgwireSessionMetadata {
                session_id,
                client_addr,
                target_database: None,
                unauthenticated_claimed_db_user: None,
                application_name_client_claimed: None,
            },
            transaction_state,
            savepoints: SavepointStack::default(),
            extended: ExtendedQueryState::default(),
            prepared_sql_statements: HashMap::new(),
            pending_simple_prepared_action: None,
            cancel_registration: None,
            backend_search_path: None,
            pending_search_path_reprobe: false,
        }
    }

    pub async fn run(
        client: TcpStream,
        peer_addr: SocketAddr,
        config: PgwireSessionConfig,
        services: PgwireServices,
    ) -> anyhow::Result<()> {
        let mut session = Self::new(services, peer_addr.to_string(), PgSessionState::Idle);

        let mut client_stream = PgwireClientStream::Plain(client);
        let mut backend = match session
            .startup_passthrough(&mut client_stream, &config)
            .await
        {
            Ok(Some(backend)) => backend,
            Ok(None) => {
                session.transaction_state = PgSessionState::Closed;
                session
                    .log_connection_event(AuditEventType::PgwireConnectionClosed, json!({}))
                    .ok();
                return Ok(());
            }
            Err(error) => {
                tracing::warn!(error = %error, "PG wire startup failed closed");
                return Ok(());
            }
        };
        if session.search_path_unsafe() {
            session
                .close_unsafe_search_path(&mut client_stream)
                .await
                .ok();
            let _ = backend
                .shutdown_and_drain(Duration::from_millis(1000))
                .await;
            session.transaction_state = PgSessionState::Closed;
            return Ok(());
        }
        let (mut client_reader, mut client_writer) = tokio::io::split(client_stream);

        loop {
            if session.search_path_unsafe() {
                session
                    .close_unsafe_search_path(&mut client_writer)
                    .await
                    .ok();
                break;
            }
            let max_len = session.max_frontend_frame_len();
            let frame = match read_frontend_frame(&mut client_reader, max_len).await {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                Err(error) => {
                    let request_id = Uuid::new_v4().to_string();
                    let error_text = error.to_string();
                    let kind = if error_text.contains("exceeds AXIS lab limit") {
                        PgwireErrorKind::QueryTooLarge
                    } else {
                        PgwireErrorKind::ProtocolViolation
                    };
                    let err = pg_error(kind, &request_id, "BLOCK", "protocol_violation", None);
                    let _ = write_error(&mut client_writer, &err).await;
                    session
                        .log_connection_event(
                            AuditEventType::PgwireUnsupportedProtocol,
                            json!({
                                "source": "pgwire",
                                "reason": error_text,
                                "backend_forwarded": false,
                                "tcp_bytes_forwarded": 0,
                            }),
                        )
                        .ok();
                    break;
                }
            };

            match session
                .handle_frontend_frame(&mut client_writer, &mut backend, frame)
                .await
            {
                Ok(SessionControl::Continue) => {}
                Ok(SessionControl::Close) => break,
                Err(error) => {
                    tracing::warn!(error = %error, "PG wire session failed closed");
                    break;
                }
            }
        }

        // Downstream session is over; tear down the upstream backend
        // gracefully. Drain inbound data first (PostgreSQL may send a final
        // batch of messages), then send TLS close_notify + TCP FIN. Draining
        // before signalling close prevents a kernel-generated RST from unread
        // receive-buffer data.
        let _ = backend
            .shutdown_and_drain(Duration::from_millis(1000))
            .await;

        session.transaction_state = PgSessionState::Closed;
        session
            .log_connection_event(AuditEventType::PgwireConnectionClosed, json!({}))
            .ok();
        Ok(())
    }

    pub async fn handle_frontend_frame<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        frame: FrontendFrame,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        if let Some(proxy_key) = self
            .cancel_registration
            .as_ref()
            .map(|registration| registration.proxy_key)
        {
            if !self.services.cancel_registry.is_active(proxy_key) {
                self.services.cancel_registry.unregister(proxy_key);
                self.cancel_registration = None;
            }
        }
        match classify_frontend(&frame) {
            FrontendMessageKind::SimpleQuery => {
                let query = match extract_simple_query(&frame) {
                    Ok(query) => query,
                    Err(error) => {
                        let request_id = Uuid::new_v4().to_string();
                        self.emit_protocol_reject(
                            client,
                            &request_id,
                            "invalid_simple_query",
                            &error.to_string(),
                        )
                        .await?;
                        return Ok(SessionControl::Close);
                    }
                };
                self.handle_simple_query(client, backend, query).await
            }
            FrontendMessageKind::Terminate => {
                // Best effort, exactly as before: a frame AXIS cannot prove is
                // simply not forwarded, and the session still closes.
                if let Ok(permit) = mint_terminate(&frame.raw, backend.permits()) {
                    let _ = backend.send(permit).await;
                }
                Ok(SessionControl::Close)
            }
            FrontendMessageKind::Unsupported(UnsupportedFrontendMessage::ExtendedQuery {
                ..
            }) => self.handle_extended_query(client, backend, frame).await,
            FrontendMessageKind::Unsupported(unsupported) => {
                self.handle_unsupported_frontend(client, unsupported).await
            }
        }
    }

    pub async fn handle_simple_query<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        query: SimpleQueryMessage,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let active_policy = match self.active_policy() {
            Ok(policy) => policy,
            Err(error) => {
                let fallback = self.fallback_context(&query.sql);
                let explain = fallback_explain(
                    &fallback.context,
                    Decision::Block,
                    "policy_unavailable",
                    "policy.unavailable",
                    "AXIS policy is unavailable; request failed closed.",
                );
                self.try_log(pgwire_event(
                    &fallback.context,
                    AuditEventType::PgwireQueryReceived,
                    None,
                    None,
                    None,
                    None,
                    None,
                    vec![],
                    common_payload(
                        &fallback.envelope,
                        "UNKNOWN",
                        "policy_unavailable",
                        "policy_unavailable",
                        false,
                        0,
                    ),
                ))
                .ok();
                self.try_log(pgwire_event(
                    &fallback.context,
                    AuditEventType::PgwirePolicyEvaluated,
                    Some(Decision::Block),
                    Some(Decision::Block),
                    Some("policy_unavailable".to_string()),
                    Some("policy_unavailable".to_string()),
                    Some(&explain),
                    vec!["policy_unavailable".to_string()],
                    common_payload(
                        &fallback.envelope,
                        "BLOCK",
                        "policy_unavailable",
                        "policy_unavailable",
                        false,
                        0,
                    ),
                ))
                .ok();
                let err = pg_error(
                    PgwireErrorKind::PolicyUnavailable,
                    &fallback.context.request_id.to_string(),
                    "BLOCK",
                    &error.to_string(),
                    None,
                );
                write_error_and_ready(client, &err, self.transaction_state).await?;
                return Ok(SessionControl::Close);
            }
        };

        match parse_prepared_command(&query.sql) {
            Ok(PreparedCommand::NotPreparedCommand) => {}
            Ok(command) => {
                return self
                    .handle_simple_prepared_command(client, backend, query, active_policy, command)
                    .await;
            }
            Err(error) => {
                return self
                    .reject_simple_prepared_command(
                        client,
                        backend,
                        &query.sql,
                        query.message_len_bytes,
                        &active_policy,
                        error.reason_code(),
                        error.matched_rule(),
                        error.explanation(),
                        Some(PreparedStatementContext::new(error.command_type())),
                        None,
                    )
                    .await;
            }
        }

        if let Ok(statement_batch) = analyze_sql_statement_batch(
            &query.sql,
            "prod",
            self.metadata
                .target_database
                .as_deref()
                .unwrap_or(&self.services.default_db),
        ) {
            if statement_batch.statements.is_empty() {
                return self
                    .forward_empty_simple_query(client, backend, query)
                    .await;
            }
            if statement_batch.needs_batch_policy_path() {
                return self
                    .handle_simple_query_statement_batch(
                        client,
                        backend,
                        query,
                        active_policy,
                        statement_batch,
                    )
                    .await;
            }
        }

        let built = match build_envelope(
            &query.sql,
            &self.metadata,
            self.transaction_state,
            &self.services.default_db,
        ) {
            Ok(built) => built,
            Err(failure) => {
                let explain = classification_explain(
                    &failure,
                    active_policy.version(),
                    active_policy.policy_id(),
                    active_policy.policy_sha256(),
                );
                if let Err(error) = self
                    .log_query_received(
                        &failure.context,
                        &failure.envelope,
                        query.message_len_bytes,
                    )
                    .await
                {
                    return self
                        .emit_audit_fail_closed(client, &failure.context, &error)
                        .await;
                }
                if let Err(error) = self
                    .log_policy_evaluated(
                        &failure.context,
                        &failure.envelope,
                        Decision::Block,
                        Decision::Block,
                        &failure.reason_code,
                        &explain,
                        vec!["sql_rejected".to_string()],
                    )
                    .await
                {
                    return self
                        .emit_audit_fail_closed(client, &failure.context, &error)
                        .await;
                }
                if let Err(error) = self
                    .log_decision_applied(
                        &failure.context,
                        &failure.envelope,
                        Decision::Block,
                        &failure.reason_code,
                        &explain,
                        false,
                        0,
                        None,
                    )
                    .await
                {
                    return self
                        .emit_audit_fail_closed(client, &failure.context, &error)
                        .await;
                }
                if let Err(error) = self
                    .log_block_applied(
                        &failure.context,
                        &failure.envelope,
                        &failure.reason_code,
                        &explain,
                    )
                    .await
                {
                    return self
                        .emit_audit_fail_closed(client, &failure.context, &error)
                        .await;
                }
                let control = self
                    .emit_policy_reject(
                        client,
                        backend,
                        &failure.context,
                        Decision::Block,
                        &failure.reason_code,
                        &explain,
                        None,
                        PgwireErrorKind::Block,
                    )
                    .await?;
                return Ok(control);
            }
        };

        if let Err(error) = self
            .log_query_received(&built.context, &built.envelope, query.message_len_bytes)
            .await
        {
            return self
                .emit_audit_fail_closed(client, &built.context, &error)
                .await;
        }
        let sealed = self.evaluate_pg_context(&built.context, &active_policy);
        let evaluation = sealed.result().clone();
        let evaluation_explain = evaluation.explain();
        let policy_decision = evaluation.policy_decision;
        let decision = evaluation.decision;
        let reason_code = evaluation.reason_code.clone();

        if let Err(error) = self
            .log_policy_evaluated(
                &built.context,
                &built.envelope,
                decision,
                policy_decision,
                &reason_code,
                &evaluation_explain,
                evaluation.risk_tags.clone(),
            )
            .await
        {
            return self
                .emit_audit_fail_closed(client, &built.context, &error)
                .await;
        }

        match decision {
            Decision::Allow => {
                if let Err(error) = self
                    .log_decision_applied(
                        &built.context,
                        &built.envelope,
                        Decision::Allow,
                        &reason_code,
                        &evaluation_explain,
                        true,
                        query.original_frame.len(),
                        None,
                    )
                    .await
                {
                    return self
                        .emit_audit_fail_closed(client, &built.context, &error)
                        .await;
                }
                self.forward_allowed_query(
                    client,
                    backend,
                    &built.context,
                    &built.envelope,
                    &query.original_frame,
                    &evaluation,
                    &evaluation_explain,
                    QueryProof {
                        frame_sql: &query.sql,
                        sealed: std::slice::from_ref(&sealed),
                    },
                )
                .await
            }
            Decision::Block => {
                if let Err(error) = self
                    .log_decision_applied(
                        &built.context,
                        &built.envelope,
                        Decision::Block,
                        &reason_code,
                        &evaluation_explain,
                        false,
                        0,
                        None,
                    )
                    .await
                {
                    return self
                        .emit_audit_fail_closed(client, &built.context, &error)
                        .await;
                }
                if let Err(error) = self
                    .log_block_applied(
                        &built.context,
                        &built.envelope,
                        &reason_code,
                        &evaluation_explain,
                    )
                    .await
                {
                    return self
                        .emit_audit_fail_closed(client, &built.context, &error)
                        .await;
                }
                self.emit_policy_reject(
                    client,
                    backend,
                    &built.context,
                    Decision::Block,
                    &reason_code,
                    &evaluation_explain,
                    None,
                    PgwireErrorKind::Block,
                )
                .await
            }
            Decision::RequireApproval => {
                self.apply_approval_required(
                    client,
                    backend,
                    &active_policy,
                    built,
                    &evaluation,
                    &evaluation_explain,
                )
                .await
            }
        }
    }

    async fn handle_simple_query_statement_batch<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        query: SimpleQueryMessage,
        active_policy: Arc<ActivePolicy>,
        statement_batch: SqlStatementBatch,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        if statement_batch.statements.iter().any(|statement| {
            matches!(
                statement.analysis.command_kind,
                SqlCommandKind::PrepareSql
                    | SqlCommandKind::ExecutePreparedSql
                    | SqlCommandKind::DeallocatePreparedSql
            )
        }) {
            return self
                .reject_simple_prepared_command(
                    client,
                    backend,
                    &query.sql,
                    query.message_len_bytes,
                    &active_policy,
                    "multi_statement_prepared_lifecycle_unsupported",
                    "parser.multi_statement_prepared_lifecycle_unsupported",
                    "SQL-level PREPARE/EXECUTE/DEALLOCATE must be sent as a single Simple Query statement.",
                    None,
                    None,
                )
                .await;
        }

        // PostgreSQL reports ParameterStatus(search_path) only at the end of a
        // Simple Query cycle, so a function body that poisons search_path in an
        // earlier statement cannot be caught before later statements' rows are
        // forwarded. Reject multi-statement batches containing function calls.
        if statement_batch.statements.len() > 1
            && statement_batch.statements.iter().any(|statement| {
                statement
                    .analysis
                    .risk_signals
                    .contains(&"function_call".to_string())
            })
        {
            return self
                .reject_simple_prepared_command(
                    client,
                    backend,
                    &query.sql,
                    query.message_len_bytes,
                    &active_policy,
                    "multi_statement_function_call_unsupported",
                    "parser.multi_statement_function_call_unsupported",
                    "Multi-statement Simple Query batches containing function calls are rejected: a function body can change session search_path after the batch was classified.",
                    None,
                    None,
                )
                .await;
        }

        let mut allowed = Vec::with_capacity(statement_batch.statements.len());

        for statement in statement_batch.statements {
            let built = build_envelope_from_analysis(
                &statement.sql,
                &self.metadata,
                self.transaction_state,
                &self.services.default_db,
                "simple",
                statement.analysis,
            );
            if let Err(error) = self
                .log_query_received(&built.context, &built.envelope, query.message_len_bytes)
                .await
            {
                return self
                    .emit_audit_fail_closed(client, &built.context, &error)
                    .await;
            }

            let sealed = self.evaluate_pg_context(&built.context, &active_policy);
            let evaluation = sealed.result().clone();
            let explain = evaluation.explain();
            if let Err(error) = self
                .log_policy_evaluated(
                    &built.context,
                    &built.envelope,
                    evaluation.decision,
                    evaluation.policy_decision,
                    &evaluation.reason_code,
                    &explain,
                    evaluation.risk_tags.clone(),
                )
                .await
            {
                return self
                    .emit_audit_fail_closed(client, &built.context, &error)
                    .await;
            }

            // A RESET ALL inside this frame invalidates the probed session
            // value before PostgreSQL has run it, so every later statement in
            // the same batch loses its schema proof and fails closed.
            if is_reset_all_sql(&built.context.sql) {
                self.pending_search_path_reprobe = true;
            }
            match evaluation.decision {
                Decision::Allow => {
                    allowed.push((built, evaluation, explain, sealed));
                }
                Decision::Block => {
                    if let Err(error) = self
                        .log_decision_applied(
                            &built.context,
                            &built.envelope,
                            Decision::Block,
                            &evaluation.reason_code,
                            &explain,
                            false,
                            0,
                            None,
                        )
                        .await
                    {
                        return self
                            .emit_audit_fail_closed(client, &built.context, &error)
                            .await;
                    }
                    if let Err(error) = self
                        .log_block_applied(
                            &built.context,
                            &built.envelope,
                            &evaluation.reason_code,
                            &explain,
                        )
                        .await
                    {
                        return self
                            .emit_audit_fail_closed(client, &built.context, &error)
                            .await;
                    }
                    return self
                        .emit_policy_reject(
                            client,
                            backend,
                            &built.context,
                            Decision::Block,
                            &evaluation.reason_code,
                            &explain,
                            None,
                            PgwireErrorKind::Block,
                        )
                        .await;
                }
                Decision::RequireApproval => {
                    return self
                        .apply_approval_required(
                            client,
                            backend,
                            &active_policy,
                            built,
                            &evaluation,
                            &explain,
                        )
                        .await;
                }
            }
        }

        let Some((first_built, first_evaluation, first_explain, _)) = allowed.first().cloned()
        else {
            return self
                .forward_empty_simple_query(client, backend, query)
                .await;
        };
        let batch_sealed: Vec<_> = allowed.iter().map(|entry| entry.3.clone()).collect();

        self.forward_allowed_query(
            client,
            backend,
            &first_built.context,
            &first_built.envelope,
            &query.original_frame,
            &first_evaluation,
            &first_explain,
            QueryProof {
                frame_sql: &query.sql,
                sealed: &batch_sealed,
            },
        )
        .await
    }

    async fn forward_empty_simple_query<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        query: SimpleQueryMessage,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let default_db = self
            .metadata
            .target_database
            .as_deref()
            .unwrap_or(&self.services.default_db)
            .to_string();
        let permit = mint_empty_query(
            &query.sql,
            "prod",
            &default_db,
            &query.original_frame,
            backend.permits(),
        )?;
        if let Err(error) = backend.send(permit).await {
            self.transaction_state = PgSessionState::ExecutionUnknown;
            let request_id = Uuid::new_v4().to_string();
            let err = pg_error(
                PgwireErrorKind::BackendUnavailable,
                &request_id,
                "BLOCK",
                "backend_write_failed",
                None,
            );
            write_error(client, &err).await?;
            tracing::warn!(error = %error, "PG wire empty Simple Query backend write failed");
            return Ok(SessionControl::Close);
        }

        loop {
            let Some(frame) = backend.read_frame().await? else {
                self.transaction_state = PgSessionState::ExecutionUnknown;
                return Ok(SessionControl::Close);
            };
            self.observe_backend_parameter_status(&frame);
            if self.search_path_unsafe() {
                client.write_all(&frame.raw).await.ok();
                client.flush().await.ok();
                self.close_unsafe_search_path(client).await?;
                return Ok(SessionControl::Close);
            }
            let ready_status = ready_for_query_status(&frame);
            client.write_all(&frame.raw).await?;
            client.flush().await.ok();
            if let Some(status) = ready_status {
                self.observe_ready_for_query_status(status);
                return Ok(SessionControl::Continue);
            }
        }
    }

    async fn handle_simple_prepared_command<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        query: SimpleQueryMessage,
        active_policy: Arc<ActivePolicy>,
        command: PreparedCommand,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        match command {
            PreparedCommand::Prepare {
                name,
                inner_sql,
                parameter_type_names,
                parameter_count,
            } => {
                if self.prepared_sql_statements.contains_key(&name) {
                    return self
                        .reject_simple_prepared_command(
                            client,
                            backend,
                            &query.sql,
                            query.message_len_bytes,
                            &active_policy,
                            "duplicate_prepared_statement",
                            "session.duplicate_prepared_statement",
                            "Prepared statement name already exists in this pgwire session.",
                            Some(
                                PreparedStatementContext::new(PreparedCommandType::Prepare)
                                    .with_name(name),
                            ),
                            None,
                        )
                        .await;
                }

                let pending_state = match PreparedSqlState::new(
                    name.clone(),
                    inner_sql.clone(),
                    parameter_type_names,
                    parameter_count,
                    &self.services.default_db,
                ) {
                    Ok(state) => state,
                    Err(error) => {
                        return self
                            .reject_prepared_inner_classification(
                                client,
                                backend,
                                &query.sql,
                                query.message_len_bytes,
                                &active_policy,
                                PreparedStatementContext::new(PreparedCommandType::Prepare)
                                    .with_name(name),
                                error,
                            )
                            .await;
                    }
                };

                self.pending_simple_prepared_action =
                    Some(PendingPreparedAction::Create(pending_state));
                self.forward_prepared_lifecycle_query(
                    client,
                    backend,
                    query,
                    active_policy,
                    PreparedStatementContext::new(PreparedCommandType::Prepare)
                        .with_name(name)
                        .with_session_id(self.metadata.session_id.clone()),
                )
                .await
            }
            PreparedCommand::Execute {
                name,
                argument_count,
            } => {
                let Some(prepared) = self.prepared_sql_statements.get(&name).cloned() else {
                    return self
                        .reject_simple_prepared_command(
                            client,
                            backend,
                            &query.sql,
                            query.message_len_bytes,
                            &active_policy,
                            "unknown_prepared_execute_target",
                            "session.unknown_prepared_execute_target",
                            "Prepared EXECUTE target is unknown for this pgwire session.",
                            Some(
                                PreparedStatementContext::new(PreparedCommandType::Execute)
                                    .with_name(name)
                                    .with_session_id(self.metadata.session_id.clone())
                                    .with_resolved(false),
                            ),
                            None,
                        )
                        .await;
                };
                self.handle_simple_prepared_execute(
                    client,
                    backend,
                    query,
                    active_policy,
                    prepared,
                    argument_count,
                    redacted_execute_arguments_hash(argument_count),
                )
                .await
            }
            PreparedCommand::Deallocate { name } => {
                self.pending_simple_prepared_action =
                    Some(PendingPreparedAction::Remove(name.clone()));
                self.forward_prepared_lifecycle_query(
                    client,
                    backend,
                    query,
                    active_policy,
                    PreparedStatementContext::new(PreparedCommandType::Deallocate)
                        .with_name(name)
                        .with_session_id(self.metadata.session_id.clone()),
                )
                .await
            }
            PreparedCommand::DeallocateAll => {
                self.pending_simple_prepared_action = Some(PendingPreparedAction::Clear);
                self.forward_prepared_lifecycle_query(
                    client,
                    backend,
                    query,
                    active_policy,
                    PreparedStatementContext::new(PreparedCommandType::DeallocateAll)
                        .with_session_id(self.metadata.session_id.clone()),
                )
                .await
            }
            PreparedCommand::NotPreparedCommand => unreachable!("checked by caller"),
        }
    }

    async fn forward_prepared_lifecycle_query<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        query: SimpleQueryMessage,
        active_policy: Arc<ActivePolicy>,
        prepared_context: PreparedStatementContext,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let mut built = match build_envelope(
            &query.sql,
            &self.metadata,
            self.transaction_state,
            &self.services.default_db,
        ) {
            Ok(built) => built,
            Err(failure) => {
                self.pending_simple_prepared_action = None;
                return self
                    .reject_classification_failure(client, backend, failure, &active_policy)
                    .await;
            }
        };
        built.context.prepared_statement = Some(prepared_context);

        self.log_query_received(&built.context, &built.envelope, query.message_len_bytes)
            .await?;
        let sealed = self.evaluate_pg_context(&built.context, &active_policy);
        let evaluation = sealed.result().clone();
        let explain = evaluation.explain();
        self.log_policy_evaluated(
            &built.context,
            &built.envelope,
            evaluation.decision,
            evaluation.policy_decision,
            &evaluation.reason_code,
            &explain,
            evaluation.risk_tags.clone(),
        )
        .await?;

        match evaluation.decision {
            Decision::Allow => {
                self.log_decision_applied(
                    &built.context,
                    &built.envelope,
                    Decision::Allow,
                    &evaluation.reason_code,
                    &explain,
                    true,
                    query.original_frame.len(),
                    None,
                )
                .await?;
                self.forward_allowed_query(
                    client,
                    backend,
                    &built.context,
                    &built.envelope,
                    &query.original_frame,
                    &evaluation,
                    &explain,
                    QueryProof {
                        frame_sql: &query.sql,
                        sealed: std::slice::from_ref(&sealed),
                    },
                )
                .await
            }
            Decision::Block => {
                self.pending_simple_prepared_action = None;
                self.log_decision_applied(
                    &built.context,
                    &built.envelope,
                    Decision::Block,
                    &evaluation.reason_code,
                    &explain,
                    false,
                    0,
                    None,
                )
                .await?;
                self.log_block_applied(
                    &built.context,
                    &built.envelope,
                    &evaluation.reason_code,
                    &explain,
                )
                .await?;
                self.emit_policy_reject(
                    client,
                    backend,
                    &built.context,
                    Decision::Block,
                    &evaluation.reason_code,
                    &explain,
                    None,
                    PgwireErrorKind::Block,
                )
                .await
            }
            Decision::RequireApproval => {
                self.pending_simple_prepared_action = None;
                self.apply_approval_required(
                    client,
                    backend,
                    &active_policy,
                    built,
                    &evaluation,
                    &explain,
                )
                .await
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn handle_simple_prepared_execute<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        query: SimpleQueryMessage,
        active_policy: Arc<ActivePolicy>,
        prepared: PreparedSqlState,
        argument_count: usize,
        parameters_hash: String,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let policy_request = SqlPreparedPolicyRequest::new(
            &prepared,
            argument_count,
            parameters_hash,
            self.transaction_state,
        );
        let mut built = match build_envelope_for_mode(
            &prepared.inner_sql_template,
            &self.metadata,
            self.transaction_state,
            &self.services.default_db,
            "sql_prepared_execute",
        ) {
            Ok(built) => built,
            Err(failure) => {
                return self
                    .reject_classification_failure(client, backend, failure, &active_policy)
                    .await;
            }
        };
        attach_sql_prepared_policy_context(
            &mut built.context,
            &policy_request,
            &prepared,
            &self.metadata.session_id,
        )?;

        self.log_sql_prepared_query_received(
            &built.context,
            &built.envelope,
            query.message_len_bytes,
            &policy_request,
        )
        .await?;
        let sealed = self.evaluate_pg_context(&built.context, &active_policy);
        let evaluation = sealed.result().clone();
        let explain = evaluation.explain();
        self.log_sql_prepared_policy_evaluated(
            &built.context,
            &built.envelope,
            evaluation.decision,
            evaluation.policy_decision,
            &evaluation.reason_code,
            &explain,
            evaluation.risk_tags.clone(),
            &policy_request,
        )
        .await?;

        match evaluation.decision {
            Decision::Allow => {
                self.log_sql_prepared_decision_applied(
                    &built.context,
                    &built.envelope,
                    Decision::Allow,
                    &evaluation.reason_code,
                    &explain,
                    true,
                    query.original_frame.len(),
                    &policy_request,
                )
                .await?;
                self.forward_allowed_query(
                    client,
                    backend,
                    &built.context,
                    &built.envelope,
                    &query.original_frame,
                    &evaluation,
                    &explain,
                    QueryProof {
                        frame_sql: &query.sql,
                        sealed: std::slice::from_ref(&sealed),
                    },
                )
                .await
            }
            Decision::Block => {
                self.log_sql_prepared_decision_applied(
                    &built.context,
                    &built.envelope,
                    Decision::Block,
                    &evaluation.reason_code,
                    &explain,
                    false,
                    0,
                    &policy_request,
                )
                .await?;
                self.log_sql_prepared_block_applied(
                    &built.context,
                    &built.envelope,
                    &evaluation.reason_code,
                    &explain,
                    &policy_request,
                )
                .await?;
                self.emit_policy_reject(
                    client,
                    backend,
                    &built.context,
                    Decision::Block,
                    &evaluation.reason_code,
                    &explain,
                    None,
                    PgwireErrorKind::Block,
                )
                .await
            }
            Decision::RequireApproval => {
                self.apply_approval_required(
                    client,
                    backend,
                    &active_policy,
                    built,
                    &evaluation,
                    &explain,
                )
                .await
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn reject_prepared_inner_classification<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        sql: &str,
        message_len_bytes: usize,
        active_policy: &ActivePolicy,
        prepared_context: PreparedStatementContext,
        error: crate::gate::classifier::ClassificationError,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let (reason, matched_rule, explanation) = match error {
            crate::gate::classifier::ClassificationError::Parse(_) => (
                "PARSE_REJECTED_UNTRUSTED_INPUT",
                "parser.parse_rejected_untrusted_input",
                "PREPARE inner SQL normalization or parsing failed and was blocked as untrusted input.",
            ),
            crate::gate::classifier::ClassificationError::MultipleStatements => (
                "multi_statement_rejected",
                "parser.multi_statement_rejected",
                "PREPARE inner SQL must be exactly one statement.",
            ),
            crate::gate::classifier::ClassificationError::Empty => (
                "empty_sql",
                "parser.empty_sql",
                "PREPARE inner SQL is empty.",
            ),
            crate::gate::classifier::ClassificationError::Ambiguous(_) => (
                "ambiguous_classification",
                "parser.ambiguous_classification",
                "PREPARE inner SQL classification was ambiguous.",
            ),
            crate::gate::classifier::ClassificationError::Unsupported(_) => (
                "unsupported_sql_shape",
                "parser.unsupported_sql_shape",
                "PREPARE inner SQL shape is unsupported.",
            ),
        };
        self.reject_simple_prepared_command(
            client,
            backend,
            sql,
            message_len_bytes,
            active_policy,
            reason,
            matched_rule,
            explanation,
            Some(prepared_context),
            None,
        )
        .await
    }

    async fn reject_classification_failure<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        failure: ClassificationFailure,
        active_policy: &ActivePolicy,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let explain = classification_explain(
            &failure,
            active_policy.version(),
            active_policy.policy_id(),
            active_policy.policy_sha256(),
        );
        self.log_query_received(&failure.context, &failure.envelope, 0)
            .await?;
        self.log_policy_evaluated(
            &failure.context,
            &failure.envelope,
            Decision::Block,
            Decision::Block,
            &failure.reason_code,
            &explain,
            vec!["sql_rejected".to_string()],
        )
        .await?;
        self.log_decision_applied(
            &failure.context,
            &failure.envelope,
            Decision::Block,
            &failure.reason_code,
            &explain,
            false,
            0,
            None,
        )
        .await?;
        self.log_block_applied(
            &failure.context,
            &failure.envelope,
            &failure.reason_code,
            &explain,
        )
        .await?;
        self.emit_policy_reject(
            client,
            backend,
            &failure.context,
            Decision::Block,
            &failure.reason_code,
            &explain,
            None,
            PgwireErrorKind::Block,
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn reject_extended_classification_failure<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        mut failure: ClassificationFailure,
        active_policy: &ActivePolicy,
        policy_request: &ExtendedPolicyRequest,
        message_len_bytes: usize,
        batch_item_index: usize,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        attach_extended_policy_context(
            &mut failure.context,
            policy_request,
            &self.metadata.session_id,
        )?;
        let explain = classification_explain(
            &failure,
            active_policy.version(),
            active_policy.policy_id(),
            active_policy.policy_sha256(),
        );
        self.log_extended_query_received(
            &failure.context,
            &failure.envelope,
            message_len_bytes,
            policy_request,
        )
        .await?;
        self.log_extended_policy_evaluated(
            &failure.context,
            &failure.envelope,
            Decision::Block,
            Decision::Block,
            &failure.reason_code,
            &explain,
            vec!["sql_rejected".to_string()],
            policy_request,
        )
        .await?;
        self.log_extended_decision_applied(
            &failure.context,
            &failure.envelope,
            Decision::Block,
            &failure.reason_code,
            &explain,
            false,
            0,
            policy_request,
        )
        .await?;
        self.log_extended_block_applied(
            &failure.context,
            &failure.envelope,
            &failure.reason_code,
            &explain,
            policy_request,
        )
        .await?;

        let request_id = failure.context.request_id.to_string();
        self.start_extended_synthetic_abort(
            client,
            backend,
            Some(request_id),
            &failure.reason_code,
            Some(batch_item_index),
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn reject_simple_prepared_command<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        sql: &str,
        message_len_bytes: usize,
        active_policy: &ActivePolicy,
        reason_code: &str,
        matched_rule: &str,
        explanation: &str,
        prepared_context: Option<PreparedStatementContext>,
        params: Option<serde_json::Value>,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        self.pending_simple_prepared_action = None;
        let mut built = self.fallback_context(sql);
        built.context.prepared_statement = prepared_context;
        built.context.params = params;
        let explain = DecisionExplain::new(
            Decision::Block,
            reason_code,
            matched_rule,
            active_policy.version(),
            RiskLevel::Critical,
            explanation,
            built.context.classification_summary(),
        )
        .with_policy_integrity(active_policy.policy_id(), active_policy.policy_sha256());

        self.log_query_received(&built.context, &built.envelope, message_len_bytes)
            .await?;
        self.log_policy_evaluated(
            &built.context,
            &built.envelope,
            Decision::Block,
            Decision::Block,
            reason_code,
            &explain,
            vec!["prepared_statement_rejected".to_string()],
        )
        .await?;
        self.log_decision_applied(
            &built.context,
            &built.envelope,
            Decision::Block,
            reason_code,
            &explain,
            false,
            0,
            None,
        )
        .await?;
        self.log_block_applied(&built.context, &built.envelope, reason_code, &explain)
            .await?;
        self.emit_policy_reject(
            client,
            backend,
            &built.context,
            Decision::Block,
            reason_code,
            &explain,
            None,
            PgwireErrorKind::Block,
        )
        .await
    }

    async fn handle_extended_query<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        frame: FrontendFrame,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        self.extended
            .note_transaction_state(self.transaction_state.label());

        if self.extended.frontend_discard_until_sync {
            return match frame.tag {
                b'S' => self.handle_extended_sync(client, backend, &frame).await,
                b'P' | b'B' | b'D' | b'E' | b'C' | b'H' => {
                    self.log_extended_frontend_discarded(frame.tag, frame.raw.len())
                        .ok();
                    Ok(SessionControl::Continue)
                }
                _ => {
                    self.handle_unsupported_frontend(
                        client,
                        UnsupportedFrontendMessage::Unknown(frame.tag),
                    )
                    .await
                }
            };
        }

        match frame.tag {
            b'P' => self.handle_extended_parse(client, backend, frame).await,
            b'B' => self.handle_extended_bind(client, backend, frame).await,
            b'D' => self.handle_extended_describe(client, backend, frame).await,
            b'E' => self.handle_extended_execute(client, backend, frame).await,
            b'S' => self.handle_extended_sync(client, backend, &frame).await,
            b'H' => self.handle_extended_flush(client, backend, &frame).await,
            b'C' => self.handle_extended_close(client, backend, frame).await,
            _ => {
                self.handle_unsupported_frontend(
                    client,
                    UnsupportedFrontendMessage::Unknown(frame.tag),
                )
                .await
            }
        }
    }

    async fn handle_extended_parse<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        frame: FrontendFrame,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let parse = match decode_parse_payload(&frame.payload) {
            Ok(parse) => parse,
            Err(error) => {
                return self
                    .emit_extended_protocol_decode_reject(client, error)
                    .await
            }
        };

        if self.extended.parse_would_pipeline() {
            return self
                .start_extended_synthetic_abort(
                    client,
                    backend,
                    None,
                    "unsupported_extended_pipeline",
                    None,
                )
                .await;
        }

        let statement = StatementState::new(
            parse.statement_name.clone(),
            parse.sql_template.clone(),
            parse.parameter_type_oids.clone(),
        );
        let should_store = parse.statement_name.is_empty()
            || !self.extended.statements.contains_key(&parse.statement_name);
        if should_store {
            self.extended.store_statement(statement, true);
        } else {
            self.extended.parse_seen_in_cycle = true;
        }

        let parsed_statement_name = parse.statement_name.clone();
        self.extended
            .queue_forward_until(BackendResponseBoundary::Parse {
                statement_name: parse.statement_name,
            });
        // Parse registers a statement upstream; it is lifecycle only. The
        // authoritative decision for this statement is taken at Execute.
        let permit = mint_parse(&parsed_statement_name, &frame.raw, backend.permits())?;
        backend.send(permit).await?;
        Ok(SessionControl::Continue)
    }

    async fn handle_extended_bind<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        frame: FrontendFrame,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        // Bind is the first point where the SQL template and parameter metadata
        // are both available. Policy evaluates the template plus hashes/counts,
        // never a reconstructed SQL string with literal parameter values.
        let bind = match decode_bind_payload(&frame.payload) {
            Ok(bind) => bind,
            Err(error) => {
                return self
                    .emit_extended_protocol_decode_reject(client, error)
                    .await
            }
        };

        if self.extended.bind_would_pipeline() {
            return self
                .start_extended_synthetic_abort(
                    client,
                    backend,
                    None,
                    "unsupported_extended_pipeline",
                    None,
                )
                .await;
        }
        let batch_item_index = match self.extended.next_bind_index(self.services.max_batch_items) {
            Ok(index) => index,
            Err(reason) => {
                return self
                    .start_extended_synthetic_abort(client, backend, None, reason, None)
                    .await;
            }
        };
        if is_reserved_policy_portal(&bind.portal_name) {
            return self
                .start_extended_synthetic_abort(
                    client,
                    backend,
                    None,
                    "reserved_axis_policy_portal",
                    Some(batch_item_index),
                )
                .await;
        }
        if !bind.portal_name.is_empty() && self.extended.portals.contains_key(&bind.portal_name) {
            return self
                .start_extended_synthetic_abort(
                    client,
                    backend,
                    None,
                    "duplicate_extended_portal",
                    Some(batch_item_index),
                )
                .await;
        }

        let Some(statement) = self.extended.statements.get(&bind.statement_name).cloned() else {
            return self
                .start_extended_synthetic_abort(
                    client,
                    backend,
                    None,
                    "unresolved_extended_statement",
                    Some(batch_item_index),
                )
                .await;
        };
        let active_policy = match self.active_policy() {
            Ok(policy) => policy,
            Err(_) => {
                return self
                    .start_extended_synthetic_abort(
                        client,
                        backend,
                        None,
                        "policy_unavailable",
                        Some(batch_item_index),
                    )
                    .await;
            }
        };

        let prepared_command = match parse_prepared_command(&statement.sql_template) {
            Ok(command) => command,
            Err(error) => {
                return self
                    .start_extended_synthetic_abort(
                        client,
                        backend,
                        None,
                        error.reason_code(),
                        Some(batch_item_index),
                    )
                    .await;
            }
        };
        if !matches!(prepared_command, PreparedCommand::Prepare { .. })
            && !bind_parameter_count_matches_statement(&statement, &bind)
        {
            return self
                .start_extended_synthetic_abort(
                    client,
                    backend,
                    None,
                    "bind_parameter_count_mismatch",
                    Some(batch_item_index),
                )
                .await;
        }

        match prepared_command {
            PreparedCommand::NotPreparedCommand => {}
            command => {
                return self
                    .handle_extended_sql_prepared_bind(
                        client,
                        backend,
                        &frame.raw,
                        &statement,
                        &bind,
                        active_policy,
                        command,
                        batch_item_index,
                    )
                    .await;
            }
        }

        let mut policy_request = ExtendedPolicyRequest::from_bind(
            &statement,
            &bind,
            self.transaction_state,
            &self.services.default_db,
            batch_item_index,
            self.services.max_batch_items,
        );

        let resolved = match analyze_bind_with_typed_parameters(
            &mut self.extended.parsed_template_cache,
            &statement,
            &bind,
            "prod",
            self.metadata
                .target_database
                .as_deref()
                .unwrap_or(&self.services.default_db),
        ) {
            Ok(resolved) => resolved,
            Err(error) => {
                if is_extended_classification_rejection_reason(error.reason()) {
                    let failure = match build_envelope_for_mode(
                        &statement.sql_template,
                        &self.metadata,
                        self.transaction_state,
                        &self.services.default_db,
                        "extended",
                    ) {
                        Err(failure) => failure,
                        Ok(built) => ClassificationFailure {
                            envelope: built.envelope,
                            context: built.context,
                            reason_code: error.reason().to_string(),
                            matched_rule: "parser.extended_bind_rejected".to_string(),
                            explanation:
                                "Extended Query Bind was rejected during typed SQL analysis."
                                    .to_string(),
                        },
                    };
                    return self
                        .reject_extended_classification_failure(
                            client,
                            backend,
                            failure,
                            active_policy.as_ref(),
                            &policy_request,
                            frame.raw.len(),
                            batch_item_index,
                        )
                        .await;
                }
                return self
                    .start_extended_synthetic_abort(
                        client,
                        backend,
                        None,
                        error.reason(),
                        Some(batch_item_index),
                    )
                    .await;
            }
        };

        policy_request.command_kind = resolved.analysis.command_kind;
        policy_request.parameter_types_inferred = resolved.parameter_types_inferred;
        policy_request.parameter_type_oids_effective = resolved.effective_parameter_type_oids;

        let mut built = build_envelope_from_analysis(
            &statement.sql_template,
            &self.metadata,
            self.transaction_state,
            &self.services.default_db,
            "extended",
            resolved.analysis,
        );
        attach_extended_policy_context(
            &mut built.context,
            &policy_request,
            &self.metadata.session_id,
        )?;

        self.log_extended_query_received(
            &built.context,
            &built.envelope,
            frame.raw.len(),
            &policy_request,
        )
        .await?;
        let sealed = self.evaluate_pg_context(&built.context, &active_policy);
        let evaluation = sealed.result().clone();
        let explain = evaluation.explain();
        self.log_extended_policy_evaluated(
            &built.context,
            &built.envelope,
            evaluation.decision,
            evaluation.policy_decision,
            &evaluation.reason_code,
            &explain,
            evaluation.risk_tags.clone(),
            &policy_request,
        )
        .await?;

        if evaluation.decision != Decision::Allow {
            self.log_extended_decision_applied(
                &built.context,
                &built.envelope,
                evaluation.decision,
                &evaluation.reason_code,
                &explain,
                false,
                0,
                &policy_request,
            )
            .await?;
            self.log_extended_block_applied(
                &built.context,
                &built.envelope,
                &evaluation.reason_code,
                &explain,
                &policy_request,
            )
            .await?;
            return self
                .start_extended_synthetic_abort(
                    client,
                    backend,
                    Some(built.context.request_id.to_string()),
                    &evaluation.reason_code,
                    Some(batch_item_index),
                )
                .await;
        }

        self.log_extended_decision_applied(
            &built.context,
            &built.envelope,
            Decision::Allow,
            &evaluation.reason_code,
            &explain,
            true,
            frame.raw.len(),
            &policy_request,
        )
        .await?;

        let permit = mint_bind(
            &sealed,
            &bind.portal_name,
            &bind.statement_name,
            &frame.raw,
            backend.permits(),
        )?;
        self.store_allowed_extended_portal(
            &statement,
            &bind,
            None,
            &built.context,
            sealed.decision(),
        );
        self.extended
            .queue_forward_until(BackendResponseBoundary::Bind {
                portal_name: bind.portal_name,
            });
        backend.send(permit).await?;
        Ok(SessionControl::Continue)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn handle_extended_sql_prepared_bind<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        frame_raw: &[u8],
        statement: &StatementState,
        bind: &BindMessage,
        active_policy: Arc<ActivePolicy>,
        command: PreparedCommand,
        batch_item_index: usize,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        match command {
            PreparedCommand::Prepare {
                name,
                inner_sql,
                parameter_type_names,
                parameter_count,
            } => {
                if self.prepared_sql_statements.contains_key(&name) {
                    return self
                        .start_extended_synthetic_abort(
                            client,
                            backend,
                            None,
                            "duplicate_prepared_statement",
                            Some(batch_item_index),
                        )
                        .await;
                }
                let pending = match PreparedSqlState::new(
                    name.clone(),
                    inner_sql,
                    parameter_type_names,
                    parameter_count,
                    &self.services.default_db,
                ) {
                    Ok(state) => Some(PendingPreparedAction::Create(state)),
                    Err(_) => {
                        return self
                            .start_extended_synthetic_abort(
                                client,
                                backend,
                                None,
                                "unsupported_sql_shape",
                                Some(batch_item_index),
                            )
                            .await;
                    }
                };
                let prepared_context = PreparedStatementContext::new(PreparedCommandType::Prepare)
                    .with_name(name)
                    .with_session_id(self.metadata.session_id.clone());
                self.forward_extended_prepared_lifecycle_bind(
                    client,
                    backend,
                    frame_raw,
                    statement,
                    bind,
                    active_policy,
                    prepared_context,
                    pending,
                    batch_item_index,
                )
                .await
            }
            PreparedCommand::Deallocate { name } => {
                let prepared_context =
                    PreparedStatementContext::new(PreparedCommandType::Deallocate)
                        .with_name(name.clone())
                        .with_session_id(self.metadata.session_id.clone());
                self.forward_extended_prepared_lifecycle_bind(
                    client,
                    backend,
                    frame_raw,
                    statement,
                    bind,
                    active_policy,
                    prepared_context,
                    Some(PendingPreparedAction::Remove(name)),
                    batch_item_index,
                )
                .await
            }
            PreparedCommand::DeallocateAll => {
                let prepared_context =
                    PreparedStatementContext::new(PreparedCommandType::DeallocateAll)
                        .with_session_id(self.metadata.session_id.clone());
                self.forward_extended_prepared_lifecycle_bind(
                    client,
                    backend,
                    frame_raw,
                    statement,
                    bind,
                    active_policy,
                    prepared_context,
                    Some(PendingPreparedAction::Clear),
                    batch_item_index,
                )
                .await
            }
            PreparedCommand::Execute {
                name,
                argument_count,
            } => {
                let Some(prepared) = self.prepared_sql_statements.get(&name).cloned() else {
                    return self
                        .start_extended_synthetic_abort(
                            client,
                            backend,
                            None,
                            "unknown_prepared_execute_target",
                            Some(batch_item_index),
                        )
                        .await;
                };
                self.forward_extended_prepared_execute_bind(
                    client,
                    backend,
                    frame_raw,
                    statement,
                    bind,
                    active_policy,
                    prepared,
                    argument_count,
                    batch_item_index,
                )
                .await
            }
            PreparedCommand::NotPreparedCommand => unreachable!("checked by caller"),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn forward_extended_prepared_lifecycle_bind<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        frame_raw: &[u8],
        statement: &StatementState,
        bind: &BindMessage,
        active_policy: Arc<ActivePolicy>,
        prepared_context: PreparedStatementContext,
        pending_action: Option<PendingPreparedAction>,
        batch_item_index: usize,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let policy_request = ExtendedPolicyRequest::from_bind(
            statement,
            bind,
            self.transaction_state,
            &self.services.default_db,
            batch_item_index,
            self.services.max_batch_items,
        );
        let mut built = match build_envelope_for_mode(
            &statement.sql_template,
            &self.metadata,
            self.transaction_state,
            &self.services.default_db,
            "extended",
        ) {
            Ok(built) => built,
            Err(failure) => {
                let explain = classification_explain(
                    &failure,
                    active_policy.version(),
                    active_policy.policy_id(),
                    active_policy.policy_sha256(),
                );
                self.log_extended_query_received(
                    &failure.context,
                    &failure.envelope,
                    frame_raw.len(),
                    &policy_request,
                )
                .await?;
                self.log_extended_policy_evaluated(
                    &failure.context,
                    &failure.envelope,
                    Decision::Block,
                    Decision::Block,
                    &failure.reason_code,
                    &explain,
                    vec!["sql_rejected".to_string()],
                    &policy_request,
                )
                .await?;
                return self
                    .start_extended_synthetic_abort(
                        client,
                        backend,
                        Some(failure.context.request_id.to_string()),
                        &failure.reason_code,
                        Some(batch_item_index),
                    )
                    .await;
            }
        };
        built.context.params = Some(serde_json::to_value(&policy_request)?);
        built.context.prepared_statement = Some(prepared_context);

        self.log_extended_query_received(
            &built.context,
            &built.envelope,
            frame_raw.len(),
            &policy_request,
        )
        .await?;
        let sealed = self.evaluate_pg_context(&built.context, &active_policy);
        let evaluation = sealed.result().clone();
        let explain = evaluation.explain();
        self.log_extended_policy_evaluated(
            &built.context,
            &built.envelope,
            evaluation.decision,
            evaluation.policy_decision,
            &evaluation.reason_code,
            &explain,
            evaluation.risk_tags.clone(),
            &policy_request,
        )
        .await?;
        if evaluation.decision != Decision::Allow {
            self.log_extended_decision_applied(
                &built.context,
                &built.envelope,
                evaluation.decision,
                &evaluation.reason_code,
                &explain,
                false,
                0,
                &policy_request,
            )
            .await?;
            self.log_extended_block_applied(
                &built.context,
                &built.envelope,
                &evaluation.reason_code,
                &explain,
                &policy_request,
            )
            .await?;
            return self
                .start_extended_synthetic_abort(
                    client,
                    backend,
                    Some(built.context.request_id.to_string()),
                    &evaluation.reason_code,
                    Some(batch_item_index),
                )
                .await;
        }

        self.log_extended_decision_applied(
            &built.context,
            &built.envelope,
            Decision::Allow,
            &evaluation.reason_code,
            &explain,
            true,
            frame_raw.len(),
            &policy_request,
        )
        .await?;
        let permit = mint_bind(
            &sealed,
            &bind.portal_name,
            &bind.statement_name,
            frame_raw,
            backend.permits(),
        )?;
        self.store_allowed_extended_portal(
            statement,
            bind,
            pending_action,
            &built.context,
            sealed.decision(),
        );
        self.extended
            .queue_forward_until(BackendResponseBoundary::Bind {
                portal_name: bind.portal_name.clone(),
            });
        backend.send(permit).await?;
        Ok(SessionControl::Continue)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn forward_extended_prepared_execute_bind<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        frame_raw: &[u8],
        statement: &StatementState,
        bind: &BindMessage,
        active_policy: Arc<ActivePolicy>,
        prepared: PreparedSqlState,
        argument_count: usize,
        batch_item_index: usize,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let policy_request = SqlPreparedPolicyRequest::new(
            &prepared,
            argument_count,
            bind.parameters_hash.clone(),
            self.transaction_state,
        );
        let mut built = match build_envelope_for_mode(
            &prepared.inner_sql_template,
            &self.metadata,
            self.transaction_state,
            &self.services.default_db,
            "sql_prepared_execute",
        ) {
            Ok(built) => built,
            Err(failure) => {
                return self
                    .reject_classification_failure(client, backend, failure, &active_policy)
                    .await;
            }
        };
        attach_sql_prepared_policy_context(
            &mut built.context,
            &policy_request,
            &prepared,
            &self.metadata.session_id,
        )?;

        self.log_sql_prepared_query_received(
            &built.context,
            &built.envelope,
            frame_raw.len(),
            &policy_request,
        )
        .await?;
        let sealed = self.evaluate_pg_context(&built.context, &active_policy);
        let evaluation = sealed.result().clone();
        let explain = evaluation.explain();
        self.log_sql_prepared_policy_evaluated(
            &built.context,
            &built.envelope,
            evaluation.decision,
            evaluation.policy_decision,
            &evaluation.reason_code,
            &explain,
            evaluation.risk_tags.clone(),
            &policy_request,
        )
        .await?;

        if evaluation.decision != Decision::Allow {
            self.log_sql_prepared_decision_applied(
                &built.context,
                &built.envelope,
                evaluation.decision,
                &evaluation.reason_code,
                &explain,
                false,
                0,
                &policy_request,
            )
            .await?;
            self.log_sql_prepared_block_applied(
                &built.context,
                &built.envelope,
                &evaluation.reason_code,
                &explain,
                &policy_request,
            )
            .await?;
            return self
                .start_extended_synthetic_abort(
                    client,
                    backend,
                    Some(built.context.request_id.to_string()),
                    &evaluation.reason_code,
                    Some(batch_item_index),
                )
                .await;
        }

        self.log_sql_prepared_decision_applied(
            &built.context,
            &built.envelope,
            Decision::Allow,
            &evaluation.reason_code,
            &explain,
            true,
            frame_raw.len(),
            &policy_request,
        )
        .await?;
        let permit = mint_bind(
            &sealed,
            &bind.portal_name,
            &bind.statement_name,
            frame_raw,
            backend.permits(),
        )?;
        self.store_allowed_extended_portal(
            statement,
            bind,
            None,
            &built.context,
            sealed.decision(),
        );
        self.extended
            .queue_forward_until(BackendResponseBoundary::Bind {
                portal_name: bind.portal_name.clone(),
            });
        backend.send(permit).await?;
        Ok(SessionControl::Continue)
    }

    async fn handle_extended_execute<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        frame: FrontendFrame,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let execute = match decode_execute_payload(&frame.payload) {
            Ok(execute) => execute,
            Err(error) => {
                return self
                    .emit_extended_protocol_decode_reject(client, error)
                    .await
            }
        };

        if self.extended.execute_would_pipeline() {
            return self
                .start_extended_synthetic_abort(
                    client,
                    backend,
                    None,
                    "unsupported_extended_pipeline",
                    None,
                )
                .await;
        }
        if is_reserved_policy_portal(&execute.portal_name)
            || !self.extended.portal_allowed(&execute.portal_name)
        {
            return self
                .start_extended_synthetic_abort(
                    client,
                    backend,
                    None,
                    "unallowed_extended_portal",
                    None,
                )
                .await;
        }

        // The authoritative PostgreSQL decision is taken here, at Execute.
        // Bind stays a lifecycle admission: this re-runs the full IR + catalog
        // + bridge path against the *current* active policy, catalog state and
        // session search_path, and the stricter of the two decisions wins. A
        // portal that carries no admission proof cannot obtain a permit.
        let active_policy = match self.active_policy() {
            Ok(policy) => policy,
            Err(_) => {
                return self
                    .start_extended_synthetic_abort(
                        client,
                        backend,
                        None,
                        "policy_unavailable",
                        None,
                    )
                    .await;
            }
        };
        let Some((admitted_context, admitted)) = self.portal_execution_proof(&execute.portal_name)
        else {
            return self
                .start_extended_synthetic_abort(
                    client,
                    backend,
                    None,
                    "portal_without_admission_proof",
                    None,
                )
                .await;
        };
        let sealed = self.evaluate_pg_context(&admitted_context, &active_policy);
        let revalidated = sealed.result();
        // Stricter of the two, never relaxed. The mint demands Allow from BOTH
        // proofs, which is exactly `max(bind, execute) == Allow`; keeping them
        // as two independent gates also keeps each one individually testable.
        let final_decision = if revalidated.decision.severity() >= admitted.severity() {
            revalidated.decision
        } else {
            admitted
        };
        let permit = match mint_execute(
            &sealed,
            admitted,
            &execute.portal_name,
            &frame.raw,
            backend.permits(),
        ) {
            Ok(permit) => permit,
            Err(_) => {
                self.log_execute_revalidation_denied(
                    &admitted_context,
                    admitted,
                    final_decision,
                    revalidated,
                    &execute.portal_name,
                    frame.raw.len(),
                )?;
                return self
                    .start_extended_synthetic_abort(
                        client,
                        backend,
                        Some(admitted_context.request_id.to_string()),
                        &revalidated.reason_code,
                        None,
                    )
                    .await;
            }
        };
        backend.send(permit).await?;
        self.extended.mark_execute();
        let (transaction_action, sql_prepared_action) =
            self.extended.execution_actions(&execute.portal_name);
        self.extended
            .queue_forward_until(BackendResponseBoundary::Execute {
                transaction_action,
                sql_prepared_action,
            });
        Ok(SessionControl::Continue)
    }

    async fn handle_extended_describe<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        frame: FrontendFrame,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let describe = match decode_describe_payload(&frame.payload) {
            Ok(describe) => describe,
            Err(error) => {
                return self
                    .emit_extended_protocol_decode_reject(client, error)
                    .await
            }
        };
        if matches!(&describe, DescribeTarget::Portal(name) if is_reserved_policy_portal(name)) {
            return self
                .start_extended_synthetic_abort(
                    client,
                    backend,
                    None,
                    "reserved_axis_policy_portal",
                    None,
                )
                .await;
        }
        if !self.describe_target_exists(&describe) {
            return self
                .start_extended_synthetic_abort(
                    client,
                    backend,
                    None,
                    "unresolved_extended_describe_target",
                    None,
                )
                .await;
        }

        let permit = mint_describe(&frame.raw, backend.permits())?;
        backend.send(permit).await?;
        self.extended
            .queue_forward_until(BackendResponseBoundary::Describe);
        Ok(SessionControl::Continue)
    }

    async fn handle_extended_close<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        frame: FrontendFrame,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let close = match decode_close_payload(&frame.payload) {
            Ok(close) => close,
            Err(error) => {
                return self
                    .emit_extended_protocol_decode_reject(client, error)
                    .await
            }
        };
        if matches!(&close, CloseTarget::Portal(name) if is_reserved_policy_portal(name)) {
            return self
                .start_extended_synthetic_abort(
                    client,
                    backend,
                    None,
                    "reserved_axis_policy_portal",
                    None,
                )
                .await;
        }
        match &close {
            CloseTarget::Statement(name) => self.extended.remove_statement(name),
            CloseTarget::Portal(name) => self.extended.remove_portal(name),
        }

        let permit = mint_close(&frame.raw, backend.permits())?;
        backend.send(permit).await?;
        self.extended
            .queue_forward_until(BackendResponseBoundary::Close);
        Ok(SessionControl::Continue)
    }

    async fn handle_extended_flush<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        frame: &FrontendFrame,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let permit = mint_flush(&frame.raw, backend.permits())?;
        backend.send(permit).await?;
        if self.extended.has_pending_frontend_responses() {
            self.drain_extended_backend_until(
                client,
                backend,
                ExtendedDrainTarget::QueuedResponses,
            )
            .await?;
        }
        Ok(SessionControl::Continue)
    }

    async fn handle_extended_sync<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        frame: &FrontendFrame,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let permit = mint_sync(&frame.raw, backend.permits())?;
        backend.send(permit).await?;
        self.drain_extended_backend_until(client, backend, ExtendedDrainTarget::ReadyForQuery)
            .await?;
        self.extended.reset_after_sync();
        self.extended
            .note_transaction_state(self.transaction_state.label());
        Ok(SessionControl::Continue)
    }

    async fn start_extended_synthetic_abort<W, B>(
        &mut self,
        _client: &mut W,
        backend: &mut B,
        axis_request_id: Option<String>,
        reason: &str,
        batch_item_index: Option<usize>,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        // Do not send the AXIS policy ErrorResponse directly. The fake Execute
        // drives PostgreSQL into its native extended-query error/discard state;
        // the response queue then replaces that backend error with the clean
        // AXIS policy error. ReadyForQuery is forwarded from the backend, never
        // forged by AXIS, so transaction status stays authoritative.
        let fake_portal_name = new_fake_policy_portal_name();
        let error = policy_denied_error(axis_request_id.as_deref(), reason, batch_item_index);
        self.extended.frontend_discard_until_sync = true;
        self.extended.pending_policy_deny = Some(PendingPolicyDeny {
            fake_portal_name: fake_portal_name.clone(),
            reason: reason.to_string(),
        });
        self.extended
            .response_queue
            .push_back(ResponseQueueEntry::SwallowNextBackendError {
                fake_portal_name: fake_portal_name.clone(),
            });
        self.extended
            .response_queue
            .push_back(ResponseQueueEntry::SyntheticBackendAbort {
                sqlstate: POLICY_DENY_SQLSTATE,
                message: POLICY_DENY_MESSAGE.to_string(),
                audit_id: axis_request_id,
                error,
            });

        let permit = mint_synthetic_abort(&fake_portal_name, backend.permits())?;
        backend.send(permit).await?;
        Ok(SessionControl::Continue)
    }

    async fn drain_extended_backend_until<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        target: ExtendedDrainTarget,
    ) -> anyhow::Result<ExtendedDrainOutcome>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        loop {
            let Some(frame) = backend.read_frame().await? else {
                bail!("backend closed during Extended Query response drain");
            };
            self.observe_backend_parameter_status(&frame);
            let tag = frame.tag;
            let action = self.forward_extended_backend_frame(client, &frame).await?;
            let ready_status = ready_for_query_status(&frame);
            if let Some(status) = ready_status {
                self.observe_ready_for_query_status(status);
                self.extended
                    .note_transaction_state(self.transaction_state.label());
                if std::mem::take(&mut self.pending_search_path_reprobe) {
                    self.probe_backend_search_path(backend).await?;
                }
            }

            if action == BackendFrameAction::SyntheticErrorReplaced {
                if target != ExtendedDrainTarget::ReadyForQuery {
                    return Ok(ExtendedDrainOutcome::BackendError);
                }
                continue;
            }
            if tag == b'E' {
                if target != ExtendedDrainTarget::ReadyForQuery {
                    return Ok(ExtendedDrainOutcome::BackendError);
                }
                continue;
            }
            if ready_status.is_some() {
                return Ok(ExtendedDrainOutcome::ReadyForQuery);
            }

            if target == ExtendedDrainTarget::QueuedResponses
                && !self.extended.has_pending_frontend_responses()
            {
                return Ok(ExtendedDrainOutcome::Complete);
            }
        }
    }

    async fn forward_extended_backend_frame<W>(
        &mut self,
        client: &mut W,
        frame: &BackendFrame,
    ) -> anyhow::Result<BackendFrameAction>
    where
        W: AsyncWrite + Unpin + Send,
    {
        if frame.tag == b'E' {
            if matches!(
                self.extended.response_queue.front(),
                Some(ResponseQueueEntry::SwallowNextBackendError { .. })
            ) {
                if let Some(ResponseQueueEntry::SwallowNextBackendError { fake_portal_name }) =
                    self.extended.response_queue.pop_front()
                {
                    let _ = fake_portal_name;
                }
                if let Some(ResponseQueueEntry::SyntheticBackendAbort {
                    sqlstate,
                    message,
                    audit_id,
                    error,
                }) = self.extended.response_queue.pop_front()
                {
                    let _ = (sqlstate, message, audit_id);
                    client.write_all(&error.to_bytes()).await?;
                    client.flush().await?;
                    return Ok(BackendFrameAction::SyntheticErrorReplaced);
                }
                return Ok(BackendFrameAction::SyntheticErrorReplaced);
            }

            let sqlstate = backend_error_sqlstate(&frame.payload);
            let redacted = redacted_backend_error(sqlstate);
            client.write_all(&redacted.to_bytes()).await?;
            client.flush().await?;
            self.extended.frontend_discard_until_sync = true;
            self.extended.rollback_pending_frontend_state();
            return Ok(BackendFrameAction::Forwarded);
        }

        client.write_all(&frame.raw).await?;
        client.flush().await?;
        if let Some(BackendResponseBoundary::Execute {
            transaction_action,
            sql_prepared_action,
        }) = self.extended.complete_frontend_response(frame.tag)
        {
            if frame.tag == b'C' {
                if let Some(action) = transaction_action {
                    self.apply_successful_transaction_action(&action);
                }
                if let Some(action) = sql_prepared_action {
                    self.apply_prepared_action(action);
                }
            }
        }
        Ok(BackendFrameAction::Forwarded)
    }

    async fn emit_extended_protocol_decode_reject<W>(
        &mut self,
        client: &mut W,
        error: ExtendedProtocolError,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
    {
        let err = extended_protocol_error("08P01", error.reason());
        write_error(client, &err).await?;
        Ok(SessionControl::Close)
    }

    async fn startup_passthrough(
        &mut self,
        client: &mut PgwireClientStream,
        config: &PgwireSessionConfig,
    ) -> anyhow::Result<Option<UpstreamChannel>> {
        let startup = loop {
            let packet = read_startup_packet(client, DEFAULT_STARTUP_MAX_BYTES)
                .await?
                .ok_or_else(|| anyhow!("client closed before startup"))?;
            match classify_startup(&packet) {
                StartupKind::SslRequest if config.tls_acceptor.is_some() => {
                    let acceptor = config.tls_acceptor.clone().ok_or_else(|| {
                        anyhow!(
                            "SSLRequest received but AXIS client-certificate TLS is not configured"
                        )
                    })?;
                    client.write_all(b"S").await?;
                    client.flush().await?;
                    client.accept_tls(acceptor).await?;
                    self.log_connection_event(
                        AuditEventType::PgwireConnectionAccepted,
                        json!({
                            "source": "pgwire",
                            "tls": "mutual_tls",
                            "client_certificate_verified": true,
                            "startup_message_parsed": false,
                        }),
                    )?;
                }
                StartupKind::SslRequest if config.lab_mode => {
                    client.write_all(b"N").await?;
                    self.log_connection_event(
                        AuditEventType::PgwireUnsupportedProtocol,
                        json!({
                            "source": "pgwire",
                            "reason": "ssl_request_denied_lab_cleartext_only",
                            "backend_forwarded": false,
                            "tcp_bytes_forwarded": 0,
                        }),
                    )?;
                }
                StartupKind::SslRequest => {
                    bail!("SSLRequest is unsupported because AXIS client-certificate TLS is not configured");
                }
                StartupKind::Startup => {
                    if config.tls_acceptor.is_some() && !client.is_tls() {
                        bail!(
                            "client_mtls_required: PostgreSQL SSLRequest and a successful mutual TLS handshake are required before StartupMessage"
                        );
                    }
                    validate_startup_params(&packet.params)?;
                    self.metadata.target_database = packet.params.database.clone();
                    self.metadata.unauthenticated_claimed_db_user = packet.params.user.clone();
                    self.metadata.application_name_client_claimed =
                        packet.params.application_name.clone();
                    if let Err(error) = self.log_connection_event(
                        AuditEventType::PgwireConnectionAccepted,
                        json!({
                            "source": "pgwire",
                            "target_database": self.metadata.target_database.clone(),
                            "unauthenticated_claimed_db_user": self.metadata.unauthenticated_claimed_db_user.clone(),
                            "application_name_client_claimed": self.metadata.application_name_client_claimed.clone(),
                        }),
                    ) {
                        self.emit_startup_audit_fail_closed(client, &error)
                            .await?;
                        return Err(error);
                    }
                    break packet;
                }
                StartupKind::GssEncRequest => {
                    bail!("gssenc request is unsupported in AXIS PG wire lab mode");
                }
                StartupKind::CancelRequest => {
                    if config.tls_acceptor.is_some() && !client.is_tls() {
                        bail!(
                            "client_mtls_required: PostgreSQL SSLRequest and a successful mutual TLS handshake are required before CancelRequest"
                        );
                    }
                    self.handle_cancel_request(&packet, config).await;
                    return Ok(None);
                }
                StartupKind::Unsupported(code) => {
                    bail!("unsupported PostgreSQL startup protocol code {code}");
                }
            }
        };

        let mut backend = match UpstreamChannel::connect(
            &config.upstream_connector,
            self.metadata.session_id.clone(),
        )
        .await
        {
            Ok(backend) => backend,
            Err(error) => {
                let request_id = Uuid::new_v4().to_string();
                self.log_connection_event(
                    AuditEventType::PgwireBackendFailed,
                    json!({
                        "source": "pgwire",
                        "axis_request_id": request_id,
                        "reason": "backend_unavailable",
                        "backend_addr": config.upstream_connector.backend_addr(),
                        "error": error.to_string(),
                        "backend_forwarded": false,
                        "tcp_bytes_forwarded": 0,
                    }),
                )
                .ok();
                let err = pg_error(
                    PgwireErrorKind::BackendUnavailable,
                    &request_id,
                    "BLOCK",
                    "backend_unavailable",
                    None,
                );
                let _ = write_error(client, &err).await;
                bail!(
                    "backend unavailable: {}",
                    config.upstream_connector.backend_addr()
                );
            }
        };
        if let Err(error) = self.log_connection_event(
            AuditEventType::PgwireBackendConnected,
            json!({
                "source": "pgwire",
                "backend_addr": config.upstream_connector.backend_addr(),
            }),
        ) {
            self.emit_startup_audit_fail_closed(client, &error).await?;
            return Err(error);
        }
        if let Err(error) = self.log_connection_event(
            AuditEventType::PgwireStartupPassthrough,
            json!({
                "source": "pgwire",
                "lab_only": true,
                "unauthenticated_claimed_db_user": self.metadata.unauthenticated_claimed_db_user.clone(),
                "target_database": self.metadata.target_database.clone(),
                "backend_forwarded": true,
                "tcp_bytes_forwarded": startup.raw.len(),
            }),
        ) {
            self.emit_startup_audit_fail_closed(client, &error)
                .await?;
            return Err(error);
        }
        let permit = mint_startup(&startup.raw, backend.permits())?;
        backend.send(permit).await?;

        loop {
            tokio::select! {
                backend_frame = backend.read_frame() => {
                    let Some(frame) = backend_frame? else {
                        bail!("backend closed during startup/auth pass-through");
                    };
                    self.observe_backend_parameter_status(&frame);
                    if let Some(backend_key) = parse_backend_key_data(&frame)? {
                        let proxy_frame = self.intercept_backend_key_data(backend_key, config)?;
                        client.write_all(&proxy_frame).await?;
                        client.flush().await?;
                        continue;
                    }
                    if let Some(status) = ready_for_query_status(&frame) {
                        self.observe_ready_for_query_status(status);
                        if let Err(error) = self.log_connection_event(
                            AuditEventType::PgwireReadyForQueryObserved,
                            json!({
                                "source": "pgwire",
                                "transaction_state": self.transaction_state.label(),
                            }),
                        ) {
                            self.emit_startup_audit_fail_closed(client, &error)
                                .await?;
                            return Err(error);
                        }
                        client.write_all(&frame.raw).await?;
                        client.flush().await?;
                        break;
                    }
                    client.write_all(&frame.raw).await?;
                    client.flush().await?;
                }
                client_frame = read_frontend_frame(client, self.max_frontend_frame_len()) => {
                    let Some(frame) = client_frame? else {
                        bail!("client closed during startup/auth pass-through");
                    };
                    if frame.tag == b'p' {
                        if let Err(error) = self.log_connection_event(
                            AuditEventType::PgwireAuthPassthroughObserved,
                            json!({
                                "source": "pgwire",
                                "message": "password_or_sasl_message_forwarded_lab_only",
                                "backend_forwarded": true,
                                "tcp_bytes_forwarded": frame.raw.len(),
                            }),
                        ) {
                            self.emit_startup_audit_fail_closed(client, &error)
                                .await?;
                            return Err(error);
                        }
                        let permit = mint_auth(&frame.raw, backend.permits())?;
                        backend.send(permit).await?;
                    } else if frame.tag == b'X' {
                        if let Ok(permit) = mint_terminate(&frame.raw, backend.permits()) {
                            let _ = backend.send(permit).await.ok();
                        }
                        bail!("client terminated during startup/auth pass-through");
                    } else {
                        bail!("unsupported frontend message during startup/auth pass-through");
                    }
                }
            }
        }

        // Authentication is complete: startup/auth permits stop being accepted
        // and query permits start.
        backend.note_authenticated();

        // Session search_path sync (FINDING-1): PostgreSQL <= 17 never sends a
        // search_path ParameterStatus, so without this probe every unqualified
        // relation/routine would be permanently SearchPathUnknown in enforce
        // mode. The client already received ReadyForQuery; the probe's frames
        // are consumed here and never forwarded.
        if self.backend_search_path.is_none() {
            self.probe_backend_search_path(&mut backend).await?;
        }

        Ok(Some(backend))
    }

    fn intercept_backend_key_data(
        &mut self,
        backend_key: CancelKey,
        config: &PgwireSessionConfig,
    ) -> anyhow::Result<Vec<u8>> {
        let registration = self.services.cancel_registry.register(
            backend_key,
            config.upstream_connector.backend_addr().to_string(),
            self.metadata.session_id.clone(),
        )?;
        if let Some(previous) = self.cancel_registration.replace(registration.clone()) {
            self.services.cancel_registry.unregister(previous.proxy_key);
        }

        let audit_result = self
            .log_connection_event(
                AuditEventType::PgwireBackendKeyDataIntercepted,
                json!({
                    "source": "pgwire",
                    "backend_key_present": true,
                    "backend_key_logged": false,
                    "backend_addr": config.upstream_connector.backend_addr(),
                }),
            )
            .and_then(|_| {
                self.log_connection_event(
                    AuditEventType::PgwireBackendKeyDataSubstituted,
                    json!({
                        "source": "pgwire",
                        "proxy_process_id": registration.proxy_key.process_id,
                        "proxy_key_fingerprint": registration.proxy_key_fingerprint,
                        "real_backend_key_disclosed": false,
                    }),
                )
            });
        if let Err(error) = audit_result {
            self.services
                .cancel_registry
                .unregister(registration.proxy_key);
            self.cancel_registration = None;
            return Err(error);
        }

        Ok(build_backend_key_data(registration.proxy_key))
    }

    async fn handle_cancel_request(
        &self,
        packet: &crate::pgwire::interceptor::StartupPacket,
        config: &PgwireSessionConfig,
    ) {
        let started_at = Instant::now();
        let proxy_key = match parse_cancel_request(packet) {
            Ok(proxy_key) => proxy_key,
            Err(error) => {
                self.log_connection_event(
                    AuditEventType::PgwireCancelRejected,
                    json!({
                        "source": "pgwire",
                        "result": "invalid_cancel_packet",
                        "error": error.to_string(),
                        "backend_forwarded": false,
                        "tcp_bytes_forwarded": 0,
                    }),
                )
                .ok();
                sleep_to_cancel_response_floor(started_at).await;
                return;
            }
        };
        let proxy_key_fingerprint = proxy_key.fingerprint();
        if self
            .log_connection_event(
                AuditEventType::PgwireCancelRequestReceived,
                json!({
                    "source": "pgwire",
                    "proxy_process_id": proxy_key.process_id,
                    "proxy_key_fingerprint": proxy_key_fingerprint,
                    "backend_forwarded": false,
                    "tcp_bytes_forwarded": 0,
                }),
            )
            .is_err()
        {
            sleep_to_cancel_response_floor(started_at).await;
            return;
        }

        let source_ip = self
            .metadata
            .client_addr
            .parse::<SocketAddr>()
            .map(|addr| addr.ip())
            .unwrap_or_else(|_| "0.0.0.0".parse().expect("static IP"));
        match self.services.cancel_registry.resolve(proxy_key, source_ip) {
            CancelResolution::Rejected(reason) => {
                self.log_connection_event(
                    AuditEventType::PgwireCancelRejected,
                    json!({
                        "source": "pgwire",
                        "proxy_process_id": proxy_key.process_id,
                        "proxy_key_fingerprint": proxy_key_fingerprint,
                        "result": reason.label(),
                        "backend_forwarded": false,
                        "tcp_bytes_forwarded": 0,
                    }),
                )
                .ok();
            }
            CancelResolution::DuplicateSuppressed(target) => {
                self.log_connection_event(
                    AuditEventType::PgwireCancelRequestValidated,
                    json!({
                        "source": "pgwire",
                        "proxy_process_id": target.proxy_key.process_id,
                        "proxy_key_fingerprint": target.proxy_key_fingerprint,
                        "target_session_id": target.session_id,
                        "authorization": "cancel_key_possession",
                    }),
                )
                .ok();
                self.log_connection_event(
                    AuditEventType::PgwireCancelBackendResult,
                    json!({
                        "source": "pgwire",
                        "proxy_process_id": target.proxy_key.process_id,
                        "proxy_key_fingerprint": target.proxy_key_fingerprint,
                        "target_session_id": target.session_id,
                        "result": "duplicate_suppressed",
                        "backend_forwarded": false,
                        "tcp_bytes_forwarded": 0,
                    }),
                )
                .ok();
            }
            CancelResolution::Forward(target) => {
                if self
                    .log_connection_event(
                        AuditEventType::PgwireCancelRequestValidated,
                        json!({
                            "source": "pgwire",
                            "proxy_process_id": target.proxy_key.process_id,
                            "proxy_key_fingerprint": target.proxy_key_fingerprint,
                            "target_session_id": target.session_id,
                            "authorization": "cancel_key_possession",
                        }),
                    )
                    .is_err()
                {
                    sleep_to_cancel_response_floor(started_at).await;
                    return;
                }
                if !self.services.cancel_registry.is_active(target.proxy_key) {
                    self.log_connection_event(
                        AuditEventType::PgwireCancelRejected,
                        json!({
                            "source": "pgwire",
                            "proxy_process_id": target.proxy_key.process_id,
                            "proxy_key_fingerprint": target.proxy_key_fingerprint,
                            "target_session_id": target.session_id,
                            "result": "session_closed_race",
                            "backend_forwarded": false,
                            "tcp_bytes_forwarded": 0,
                        }),
                    )
                    .ok();
                    sleep_to_cancel_response_floor(started_at).await;
                    return;
                }

                match forward_cancel_to_backend(&target, &config.upstream_connector).await {
                    Ok(()) => {
                        self.log_connection_event(
                            AuditEventType::PgwireCancelForwardedToBackend,
                            json!({
                                "source": "pgwire",
                                "proxy_process_id": target.proxy_key.process_id,
                                "proxy_key_fingerprint": target.proxy_key_fingerprint,
                                "target_session_id": target.session_id,
                                "backend_addr": target.backend_addr,
                                "backend_forwarded": true,
                                "tcp_bytes_forwarded": 16,
                            }),
                        )
                        .ok();
                        self.log_connection_event(
                            AuditEventType::PgwireCancelBackendResult,
                            json!({
                                "source": "pgwire",
                                "proxy_process_id": target.proxy_key.process_id,
                                "proxy_key_fingerprint": target.proxy_key_fingerprint,
                                "target_session_id": target.session_id,
                                "result": "cancel_packet_sent_no_response_expected",
                                "backend_forwarded": true,
                                "tcp_bytes_forwarded": 16,
                            }),
                        )
                        .ok();
                    }
                    Err(error) => {
                        self.log_connection_event(
                            AuditEventType::PgwireCancelBackendResult,
                            json!({
                                "source": "pgwire",
                                "proxy_process_id": target.proxy_key.process_id,
                                "proxy_key_fingerprint": target.proxy_key_fingerprint,
                                "target_session_id": target.session_id,
                                "result": "backend_cancel_delivery_failed",
                                "error": error.to_string(),
                                "backend_forwarded": false,
                                "tcp_bytes_forwarded": 0,
                            }),
                        )
                        .ok();
                    }
                }
            }
        }
        sleep_to_cancel_response_floor(started_at).await;
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn forward_allowed_query<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        context: &RequestContext,
        envelope: &AxisRequestEnvelope,
        original_frame: &[u8],
        evaluation: &EvaluationResult,
        explain: &DecisionExplain,
        proof: QueryProof<'_>,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        if let Err(error) = self.try_log(pgwire_event(
            context,
            AuditEventType::PgwireBackendDispatchIntent,
            Some(Decision::Allow),
            Some(evaluation.policy_decision),
            Some(evaluation.reason_code.clone()),
            Some(evaluation.policy_version.clone()),
            Some(explain),
            evaluation.risk_tags.clone(),
            common_payload(
                envelope,
                "ALLOW",
                &evaluation.reason_code,
                &evaluation.matched_rule,
                true,
                original_frame.len(),
            ),
        )) {
            return self.emit_audit_fail_closed(client, context, &error).await;
        }

        let permit = mint_query(proof, original_frame, backend.permits())?;
        if let Err(error) = backend.send(permit).await {
            self.transaction_state = PgSessionState::ExecutionUnknown;
            self.try_log(pgwire_event(
                context,
                AuditEventType::PgwireBackendFailed,
                Some(Decision::Allow),
                Some(evaluation.policy_decision),
                Some("backend_write_failed".to_string()),
                Some(evaluation.policy_version.clone()),
                Some(explain),
                evaluation.risk_tags.clone(),
                common_payload(
                    envelope,
                    "ALLOW",
                    "backend_write_failed",
                    &evaluation.matched_rule,
                    true,
                    backend.bytes_written(),
                )
                .with_extra(json!({
                    "error": error.to_string(),
                    "execution_state": "unknown",
                })),
            ))
            .ok();
            let err = pg_error(
                PgwireErrorKind::BackendUnavailable,
                &context.request_id.to_string(),
                "BLOCK",
                "backend_write_failed",
                None,
            );
            write_error(client, &err).await?;
            return Ok(SessionControl::Close);
        }

        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwireBackendDispatched,
            Some(Decision::Allow),
            Some(evaluation.policy_decision),
            Some(evaluation.reason_code.clone()),
            Some(evaluation.policy_version.clone()),
            Some(explain),
            evaluation.risk_tags.clone(),
            common_payload(
                envelope,
                "ALLOW",
                &evaluation.reason_code,
                &evaluation.matched_rule,
                true,
                original_frame.len(),
            ),
        ))?;

        let mut command_tag = None;
        loop {
            let frame = match backend.read_frame().await {
                Ok(Some(frame)) => frame,
                Ok(None) => {
                    self.transaction_state = PgSessionState::ExecutionUnknown;
                    self.log_execution_unknown(
                        context,
                        envelope,
                        evaluation,
                        explain,
                        "backend_closed_before_ready_for_query",
                        original_frame.len(),
                    )
                    .ok();
                    return Ok(SessionControl::Close);
                }
                Err(error) => {
                    self.transaction_state = PgSessionState::ExecutionUnknown;
                    self.log_execution_unknown(
                        context,
                        envelope,
                        evaluation,
                        explain,
                        &error.to_string(),
                        original_frame.len(),
                    )
                    .ok();
                    return Ok(SessionControl::Close);
                }
            };

            self.observe_backend_parameter_status(&frame);
            if self.search_path_unsafe() {
                client.write_all(&frame.raw).await.ok();
                client.flush().await.ok();
                self.close_unsafe_search_path(client).await?;
                return Ok(SessionControl::Close);
            }

            if command_tag.is_none() {
                command_tag = command_complete_tag(&frame);
            }

            let ready_status = ready_for_query_status(&frame);
            if client.write_all(&frame.raw).await.is_err() {
                self.transaction_state = PgSessionState::ExecutionUnknown;
                return Ok(SessionControl::Close);
            }
            client.flush().await.ok();

            if let Some(status) = ready_status {
                self.observe_ready_for_query_status(status);
                if command_tag.is_some() {
                    self.apply_pending_simple_prepared_action();
                    self.apply_successful_transaction_action_from_sql(&context.sql);
                    // A batch whose RESET ALL is not the first statement is not
                    // caught by the frame-level test, so a pending re-probe is
                    // honoured here too and clears the fail-closed window.
                    if is_reset_all_sql(&context.sql) || self.pending_search_path_reprobe {
                        self.probe_backend_search_path(backend).await?;
                    }
                } else {
                    self.pending_simple_prepared_action = None;
                }
                self.try_log(pgwire_event(
                    context,
                    AuditEventType::PgwireBackendCompleted,
                    Some(Decision::Allow),
                    Some(evaluation.policy_decision),
                    Some(evaluation.reason_code.clone()),
                    Some(evaluation.policy_version.clone()),
                    Some(explain),
                    evaluation.risk_tags.clone(),
                    common_payload(
                        envelope,
                        "ALLOW",
                        &evaluation.reason_code,
                        &evaluation.matched_rule,
                        true,
                        original_frame.len(),
                    )
                    .with_extra(json!({
                        "command_tag": command_tag,
                        "ready_for_query_status": status as char,
                        "transaction_state": self.transaction_state.label(),
                    })),
                ))?;
                self.log_client_response_emitted(
                    context,
                    envelope,
                    Decision::Allow,
                    evaluation.policy_decision,
                    &evaluation.reason_code,
                    explain,
                    true,
                    original_frame.len(),
                    None,
                )
                .await?;
                return Ok(SessionControl::Continue);
            }
        }
    }

    async fn apply_approval_required<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        active_policy: &ActivePolicy,
        built: EnvelopeBuild,
        evaluation: &EvaluationResult,
        explain: &DecisionExplain,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let approval_id = ApprovalStore::new_approval_id();
        if let Err(error) = self
            .log_decision_applied(
                &built.context,
                &built.envelope,
                Decision::RequireApproval,
                &evaluation.reason_code,
                explain,
                false,
                0,
                Some(&approval_id),
            )
            .await
        {
            return self
                .emit_audit_fail_closed(client, &built.context, &error)
                .await;
        }

        let expires_at = (Utc::now()
            + TimeDelta::seconds(self.services.approval_store.ttl_seconds()))
        .to_rfc3339();
        let approval_event_id = match self.try_log(pgwire_event(
            &built.context,
            AuditEventType::PgwireApprovalIssued,
            Some(Decision::RequireApproval),
            Some(evaluation.policy_decision),
            Some(evaluation.reason_code.clone()),
            Some(evaluation.policy_version.clone()),
            Some(explain),
            evaluation.risk_tags.clone(),
            common_payload(
                &built.envelope,
                "REQUIRE_APPROVAL",
                &evaluation.reason_code,
                &evaluation.matched_rule,
                false,
                0,
            )
            .with_extra(json!({
                "approval_ticket_id": approval_id,
                "expires_at": expires_at,
                "backend_forwarded": false,
                "tcp_bytes_forwarded": 0,
            })),
        )) {
            Ok(event_id) => event_id,
            Err(error) => {
                return self
                    .emit_audit_fail_closed(client, &built.context, &error)
                    .await;
            }
        };

        let approval_policy = evaluation.approval.clone().unwrap_or_default();
        if self
            .services
            .approval_store
            .create_with_audit_id(
                approval_id.clone(),
                &built.context,
                explain,
                approval_policy,
                Some(approval_event_id),
            )
            .is_err()
        {
            let err = pg_error(
                PgwireErrorKind::InternalFailClosed,
                &built.context.request_id.to_string(),
                "BLOCK",
                "approval_ticket_creation_failed",
                None,
            );
            write_error(client, &err).await?;
            return Ok(SessionControl::Close);
        }

        let control = self
            .emit_policy_reject(
                client,
                backend,
                &built.context,
                Decision::RequireApproval,
                &evaluation.reason_code,
                explain,
                Some(&approval_id),
                PgwireErrorKind::ApprovalRequired,
            )
            .await?;

        let _ = active_policy;
        Ok(control)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn emit_policy_reject<W, B>(
        &mut self,
        client: &mut W,
        backend: &mut B,
        context: &RequestContext,
        decision: Decision,
        reason_code: &str,
        explain: &DecisionExplain,
        approval_id: Option<&str>,
        error_kind: PgwireErrorKind,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
        B: BackendTransport,
    {
        let decision_label = decision_label(decision);
        let err = pg_error(
            error_kind,
            &context.request_id.to_string(),
            decision_label,
            reason_code,
            approval_id,
        );
        if self.transaction_state.safe_to_continue_after_local_reject() {
            write_error_and_ready(client, &err, self.transaction_state).await?;
            self.log_client_response_emitted_for_context(
                context,
                decision,
                reason_code,
                explain,
                approval_id,
                false,
                0,
            )
            .await?;
            Ok(SessionControl::Continue)
        } else {
            write_error(client, &err).await?;
            self.transaction_state = PgSessionState::PoisonedByAXIS;
            self.attempt_safety_rollback(backend, context, decision, reason_code, explain)
                .await
                .ok();
            self.log_client_response_emitted_for_context(
                context,
                decision,
                reason_code,
                explain,
                approval_id,
                false,
                0,
            )
            .await
            .ok();
            Ok(SessionControl::Close)
        }
    }

    async fn handle_unsupported_frontend<W>(
        &mut self,
        client: &mut W,
        unsupported: UnsupportedFrontendMessage,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
    {
        let request_id = Uuid::new_v4().to_string();
        self.log_connection_event(
            AuditEventType::PgwireUnsupportedProtocol,
            json!({
                "source": "pgwire",
                "axis_request_id": request_id,
                "query_mode": "simple",
                "decision": "BLOCK",
                "reason": unsupported.label(),
                "backend_forwarded": false,
                "tcp_bytes_forwarded": 0,
                "transaction_state": self.transaction_state.label(),
            }),
        )?;
        let err = pg_error(
            PgwireErrorKind::UnsupportedFeature,
            &request_id,
            "BLOCK",
            &unsupported.label(),
            None,
        );
        write_error_and_ready(client, &err, self.transaction_state).await?;
        Ok(SessionControl::Close)
    }

    async fn emit_protocol_reject<W>(
        &mut self,
        client: &mut W,
        request_id: &str,
        reason_code: &str,
        detail: &str,
    ) -> anyhow::Result<()>
    where
        W: AsyncWrite + Unpin + Send,
    {
        self.log_connection_event(
            AuditEventType::PgwireUnsupportedProtocol,
            json!({
                "source": "pgwire",
                "axis_request_id": request_id,
                "query_mode": "simple",
                "decision": "BLOCK",
                "reason": reason_code,
                "detail": detail,
                "backend_forwarded": false,
                "tcp_bytes_forwarded": 0,
                "transaction_state": self.transaction_state.label(),
            }),
        )?;
        let err = pg_error(
            PgwireErrorKind::ProtocolViolation,
            request_id,
            "BLOCK",
            reason_code,
            None,
        );
        write_error_and_ready(client, &err, self.transaction_state).await?;
        Ok(())
    }

    async fn emit_audit_fail_closed<W>(
        &mut self,
        client: &mut W,
        context: &RequestContext,
        error: &anyhow::Error,
    ) -> anyhow::Result<SessionControl>
    where
        W: AsyncWrite + Unpin + Send,
    {
        let err = pg_error(
            PgwireErrorKind::AuditUnavailable,
            &context.request_id.to_string(),
            "BLOCK",
            audit_error_reason(error),
            None,
        );
        if self.transaction_state.safe_to_continue_after_local_reject() {
            write_error_and_ready(client, &err, self.transaction_state).await?;
        } else {
            write_error(client, &err).await?;
        }
        Ok(SessionControl::Close)
    }

    async fn emit_startup_audit_fail_closed<W>(
        &self,
        client: &mut W,
        error: &anyhow::Error,
    ) -> anyhow::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let request_id = Uuid::new_v4().to_string();
        let reason = audit_error_reason(error);
        tracing::warn!(
            error = %error,
            reason = reason,
            session_id = %self.metadata.session_id,
            client_addr = %self.metadata.client_addr,
            "PG wire startup failed closed because audit storage is unhealthy"
        );
        let err = pg_error(
            PgwireErrorKind::AuditUnavailable,
            &request_id,
            "BLOCK",
            reason,
            None,
        );
        write_error(client, &err).await?;
        client.flush().await?;
        Ok(())
    }

    async fn attempt_safety_rollback<B>(
        &mut self,
        backend: &mut B,
        context: &RequestContext,
        decision: Decision,
        reason_code: &str,
        explain: &DecisionExplain,
    ) -> anyhow::Result<()>
    where
        B: BackendTransport,
    {
        self.transaction_state = PgSessionState::ResetAttempted;
        self.try_log(create_audit_event(
            context,
            AuditEventType::PgwireSafetyRollbackIssued,
            Some(decision),
            Some(decision),
            Some(reason_code.to_string()),
            Some(explain.policy_version.clone()),
            Some(explain),
            vec!["axis_safety_rollback".to_string()],
            json!({
                "source": "pgwire",
                "query_mode": "simple",
                "axis_request_id": context.request_id.to_string(),
                "axis_generated": true,
                "policy_exempt": true,
                "audit_recorded": true,
                "reason": "transaction_poisoned_by_axis_policy_decision",
                "original_decision": decision_label(decision),
                "backend_forwarded": true,
                "tcp_bytes_forwarded": build_simple_query_frame("ROLLBACK").len(),
                "transaction_state": self.transaction_state.label(),
            }),
        ))?;

        let permit = mint_safety_rollback(backend.permits())?;
        if let Err(error) = backend.send(permit).await {
            self.transaction_state = PgSessionState::ExecutionUnknown;
            self.try_log(create_audit_event(
                context,
                AuditEventType::PgwireSafetyRollbackResult,
                Some(decision),
                Some(decision),
                Some("rollback_unknown".to_string()),
                Some(explain.policy_version.clone()),
                Some(explain),
                vec!["axis_safety_rollback".to_string()],
                json!({
                    "source": "pgwire",
                    "query_mode": "simple",
                    "axis_request_id": context.request_id.to_string(),
                    "rollback_result": "rollback_unknown",
                    "error": error.to_string(),
                    "transaction_state": self.transaction_state.label(),
                }),
            ))
            .ok();
            return Ok(());
        }

        loop {
            let Some(frame) = backend.read_frame().await? else {
                self.transaction_state = PgSessionState::ExecutionUnknown;
                break;
            };
            self.observe_backend_parameter_status(&frame);
            if let Some(status) = ready_for_query_status(&frame) {
                self.observe_ready_for_query_status(status);
                if self.transaction_state == PgSessionState::Idle {
                    self.transaction_state = PgSessionState::ResetConfirmed;
                }
                break;
            }
        }

        self.try_log(create_audit_event(
            context,
            AuditEventType::PgwireSafetyRollbackResult,
            Some(decision),
            Some(decision),
            Some(
                if self.transaction_state == PgSessionState::ResetConfirmed {
                    "rollback_confirmed".to_string()
                } else {
                    "rollback_unknown".to_string()
                },
            ),
            Some(explain.policy_version.clone()),
            Some(explain),
            vec!["axis_safety_rollback".to_string()],
            json!({
                "source": "pgwire",
                "query_mode": "simple",
                "axis_request_id": context.request_id.to_string(),
                "rollback_result": if self.transaction_state == PgSessionState::ResetConfirmed {
                    "rollback_confirmed"
                } else {
                    "rollback_unknown"
                },
                "transaction_state": self.transaction_state.label(),
            }),
        ))?;
        Ok(())
    }

    async fn log_query_received(
        &self,
        context: &RequestContext,
        envelope: &AxisRequestEnvelope,
        message_len_bytes: usize,
    ) -> anyhow::Result<()> {
        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwireQueryReceived,
            None,
            None,
            None,
            None,
            None,
            vec![],
            common_payload(
                envelope,
                "UNKNOWN",
                "query_received",
                "query_received",
                false,
                0,
            )
            .with_extra(json!({
                "message_len_bytes": message_len_bytes,
                "transaction_state_before": self.transaction_state.label(),
            })),
        ))?;
        Ok(())
    }

    async fn log_extended_query_received(
        &self,
        context: &RequestContext,
        envelope: &AxisRequestEnvelope,
        message_len_bytes: usize,
        policy_request: &ExtendedPolicyRequest,
    ) -> anyhow::Result<()> {
        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwireQueryReceived,
            None,
            None,
            None,
            None,
            None,
            vec![],
            common_payload(
                envelope,
                "UNKNOWN",
                "query_received",
                "query_received",
                false,
                0,
            )
            .with_extra(json!({
                "message_len_bytes": message_len_bytes,
                "transaction_state_before": self.transaction_state.label(),
                "pipelining_support": PIPELINING_SUPPORT,
                "deny_semantics": crate::pgwire::extended::POLICY_DENY_SEMANTICS,
                "extended_query": policy_request,
            })),
        ))?;
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn log_policy_evaluated(
        &self,
        context: &RequestContext,
        envelope: &AxisRequestEnvelope,
        decision: Decision,
        policy_decision: Decision,
        reason_code: &str,
        explain: &DecisionExplain,
        risk_tags: Vec<String>,
    ) -> anyhow::Result<()> {
        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwirePolicyEvaluated,
            Some(decision),
            Some(policy_decision),
            Some(reason_code.to_string()),
            Some(explain.policy_version.clone()),
            Some(explain),
            risk_tags,
            common_payload(
                envelope,
                decision_label(decision),
                reason_code,
                &explain.matched_rule,
                decision == Decision::Allow,
                0,
            )
            .with_extra(json!({
                "approval_required": decision == Decision::RequireApproval,
                "policy_id": explain.policy_id,
                "policy_version": explain.policy_version,
                "policy_sha256": explain.policy_sha256,
            })),
        ))?;
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn log_extended_policy_evaluated(
        &self,
        context: &RequestContext,
        envelope: &AxisRequestEnvelope,
        decision: Decision,
        policy_decision: Decision,
        reason_code: &str,
        explain: &DecisionExplain,
        risk_tags: Vec<String>,
        policy_request: &ExtendedPolicyRequest,
    ) -> anyhow::Result<()> {
        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwirePolicyEvaluated,
            Some(decision),
            Some(policy_decision),
            Some(reason_code.to_string()),
            Some(explain.policy_version.clone()),
            Some(explain),
            risk_tags,
            common_payload(
                envelope,
                decision_label(decision),
                reason_code,
                &explain.matched_rule,
                decision == Decision::Allow,
                0,
            )
            .with_extra(json!({
                "approval_required": decision == Decision::RequireApproval,
                "policy_id": explain.policy_id,
                "policy_version": explain.policy_version,
                "policy_sha256": explain.policy_sha256,
                "extended_query": policy_request,
            })),
        ))?;
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn log_decision_applied(
        &self,
        context: &RequestContext,
        envelope: &AxisRequestEnvelope,
        decision: Decision,
        reason_code: &str,
        explain: &DecisionExplain,
        backend_forwarded: bool,
        tcp_bytes_forwarded: usize,
        approval_id: Option<&str>,
    ) -> anyhow::Result<()> {
        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwireDecisionApplied,
            Some(decision),
            Some(decision),
            Some(reason_code.to_string()),
            Some(explain.policy_version.clone()),
            Some(explain),
            context.risk_signals.clone(),
            common_payload(
                envelope,
                decision_label(decision),
                reason_code,
                &explain.matched_rule,
                backend_forwarded,
                tcp_bytes_forwarded,
            )
            .with_extra(json!({
                "approval_ticket_id": approval_id,
            })),
        ))?;
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn log_extended_decision_applied(
        &self,
        context: &RequestContext,
        envelope: &AxisRequestEnvelope,
        decision: Decision,
        reason_code: &str,
        explain: &DecisionExplain,
        backend_forwarded: bool,
        tcp_bytes_forwarded: usize,
        policy_request: &ExtendedPolicyRequest,
    ) -> anyhow::Result<()> {
        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwireDecisionApplied,
            Some(decision),
            Some(decision),
            Some(reason_code.to_string()),
            Some(explain.policy_version.clone()),
            Some(explain),
            context.risk_signals.clone(),
            common_payload(
                envelope,
                decision_label(decision),
                reason_code,
                &explain.matched_rule,
                backend_forwarded,
                tcp_bytes_forwarded,
            )
            .with_extra(json!({
                "extended_query": policy_request,
            })),
        ))?;
        Ok(())
    }

    async fn log_block_applied(
        &self,
        context: &RequestContext,
        envelope: &AxisRequestEnvelope,
        reason_code: &str,
        explain: &DecisionExplain,
    ) -> anyhow::Result<()> {
        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwireBlockApplied,
            Some(Decision::Block),
            Some(Decision::Block),
            Some(reason_code.to_string()),
            Some(explain.policy_version.clone()),
            Some(explain),
            context.risk_signals.clone(),
            common_payload(
                envelope,
                "BLOCK",
                reason_code,
                &explain.matched_rule,
                false,
                0,
            )
            .with_extra(json!({
                "error_sqlstate": "42501",
                "proof_scope": "AXIS forwarder did not receive blocked query bytes",
            })),
        ))?;
        Ok(())
    }

    async fn log_extended_block_applied(
        &self,
        context: &RequestContext,
        envelope: &AxisRequestEnvelope,
        reason_code: &str,
        explain: &DecisionExplain,
        policy_request: &ExtendedPolicyRequest,
    ) -> anyhow::Result<()> {
        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwireBlockApplied,
            Some(Decision::Block),
            Some(Decision::Block),
            Some(reason_code.to_string()),
            Some(explain.policy_version.clone()),
            Some(explain),
            context.risk_signals.clone(),
            common_payload(
                envelope,
                "BLOCK",
                reason_code,
                &explain.matched_rule,
                false,
                0,
            )
            .with_extra(json!({
                "error_sqlstate": POLICY_DENY_SQLSTATE,
                "proof_scope": "AXIS did not forward the denied Bind payload",
                "extended_query": policy_request,
            })),
        ))?;
        Ok(())
    }

    async fn log_sql_prepared_query_received(
        &self,
        context: &RequestContext,
        envelope: &AxisRequestEnvelope,
        message_len_bytes: usize,
        policy_request: &SqlPreparedPolicyRequest,
    ) -> anyhow::Result<()> {
        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwireQueryReceived,
            None,
            None,
            None,
            None,
            None,
            vec![],
            common_payload(
                envelope,
                "UNKNOWN",
                "query_received",
                "query_received",
                false,
                0,
            )
            .with_extra(json!({
                "message_len_bytes": message_len_bytes,
                "transaction_state_before": self.transaction_state.label(),
                "sql_prepared_execute": policy_request,
            })),
        ))?;
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn log_sql_prepared_policy_evaluated(
        &self,
        context: &RequestContext,
        envelope: &AxisRequestEnvelope,
        decision: Decision,
        policy_decision: Decision,
        reason_code: &str,
        explain: &DecisionExplain,
        risk_tags: Vec<String>,
        policy_request: &SqlPreparedPolicyRequest,
    ) -> anyhow::Result<()> {
        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwirePolicyEvaluated,
            Some(decision),
            Some(policy_decision),
            Some(reason_code.to_string()),
            Some(explain.policy_version.clone()),
            Some(explain),
            risk_tags,
            common_payload(
                envelope,
                decision_label(decision),
                reason_code,
                &explain.matched_rule,
                decision == Decision::Allow,
                0,
            )
            .with_extra(json!({
                "approval_required": decision == Decision::RequireApproval,
                "policy_id": explain.policy_id,
                "policy_version": explain.policy_version,
                "policy_sha256": explain.policy_sha256,
                "sql_prepared_execute": policy_request,
            })),
        ))?;
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn log_sql_prepared_decision_applied(
        &self,
        context: &RequestContext,
        envelope: &AxisRequestEnvelope,
        decision: Decision,
        reason_code: &str,
        explain: &DecisionExplain,
        backend_forwarded: bool,
        tcp_bytes_forwarded: usize,
        policy_request: &SqlPreparedPolicyRequest,
    ) -> anyhow::Result<()> {
        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwireDecisionApplied,
            Some(decision),
            Some(decision),
            Some(reason_code.to_string()),
            Some(explain.policy_version.clone()),
            Some(explain),
            context.risk_signals.clone(),
            common_payload(
                envelope,
                decision_label(decision),
                reason_code,
                &explain.matched_rule,
                backend_forwarded,
                tcp_bytes_forwarded,
            )
            .with_extra(json!({
                "sql_prepared_execute": policy_request,
            })),
        ))?;
        Ok(())
    }

    async fn log_sql_prepared_block_applied(
        &self,
        context: &RequestContext,
        envelope: &AxisRequestEnvelope,
        reason_code: &str,
        explain: &DecisionExplain,
        policy_request: &SqlPreparedPolicyRequest,
    ) -> anyhow::Result<()> {
        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwireBlockApplied,
            Some(Decision::Block),
            Some(Decision::Block),
            Some(reason_code.to_string()),
            Some(explain.policy_version.clone()),
            Some(explain),
            context.risk_signals.clone(),
            common_payload(
                envelope,
                "BLOCK",
                reason_code,
                &explain.matched_rule,
                false,
                0,
            )
            .with_extra(json!({
                "error_sqlstate": "42501",
                "proof_scope": "AXIS did not forward the SQL-level prepared EXECUTE when blocked",
                "sql_prepared_execute": policy_request,
            })),
        ))?;
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn log_client_response_emitted(
        &self,
        context: &RequestContext,
        envelope: &AxisRequestEnvelope,
        decision: Decision,
        policy_decision: Decision,
        reason_code: &str,
        explain: &DecisionExplain,
        backend_forwarded: bool,
        tcp_bytes_forwarded: usize,
        approval_id: Option<&str>,
    ) -> anyhow::Result<()> {
        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwireClientResponseEmitted,
            Some(decision),
            Some(policy_decision),
            Some(reason_code.to_string()),
            Some(explain.policy_version.clone()),
            Some(explain),
            context.risk_signals.clone(),
            common_payload(
                envelope,
                decision_label(decision),
                reason_code,
                &explain.matched_rule,
                backend_forwarded,
                tcp_bytes_forwarded,
            )
            .with_extra(json!({
                "approval_ticket_id": approval_id,
            })),
        ))?;
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    async fn log_client_response_emitted_for_context(
        &self,
        context: &RequestContext,
        decision: Decision,
        reason_code: &str,
        explain: &DecisionExplain,
        approval_id: Option<&str>,
        backend_forwarded: bool,
        tcp_bytes_forwarded: usize,
    ) -> anyhow::Result<()> {
        let envelope = AxisRequestEnvelope {
            request_id: context.request_id.to_string(),
            source: "pgwire",
            query_mode: "simple",
            client_addr: self.metadata.client_addr.clone(),
            target_database: self.metadata.target_database.clone(),
            unauthenticated_claimed_db_user: self.metadata.unauthenticated_claimed_db_user.clone(),
            application_name_client_claimed: self.metadata.application_name_client_claimed.clone(),
            transaction_state: self.transaction_state.label().to_string(),
            sql_hash: format!("sha256:{}", context.sql_fingerprint),
            sql_text: context.sql.clone(),
            normalized_sql: context.sql_normalized.clone(),
            fingerprint: context.sql_fingerprint.clone(),
        };
        self.log_client_response_emitted(
            context,
            &envelope,
            decision,
            decision,
            reason_code,
            explain,
            backend_forwarded,
            tcp_bytes_forwarded,
            approval_id,
        )
        .await
    }

    fn log_execution_unknown(
        &self,
        context: &RequestContext,
        envelope: &AxisRequestEnvelope,
        evaluation: &EvaluationResult,
        explain: &DecisionExplain,
        error: &str,
        bytes_written: usize,
    ) -> anyhow::Result<String> {
        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwireExecutionUnknown,
            Some(Decision::Allow),
            Some(evaluation.policy_decision),
            Some("execution_result_unknown".to_string()),
            Some(evaluation.policy_version.clone()),
            Some(explain),
            evaluation.risk_tags.clone(),
            common_payload(
                envelope,
                "ALLOW",
                "execution_result_unknown",
                &evaluation.matched_rule,
                true,
                bytes_written,
            )
            .with_extra(json!({
                "error": error,
                "cannot_confirm_non_execution": true,
            })),
        ))
    }

    fn try_log(&self, event: AuditEvent) -> anyhow::Result<String> {
        self.services.audit_logger.log(event)
    }

    fn active_policy(&self) -> anyhow::Result<Arc<ActivePolicy>> {
        self.services
            .policy
            .read()
            .map(|policy| policy.clone())
            .map_err(|_| anyhow!("active policy lock poisoned"))
    }

    fn fallback_context(&self, sql: &str) -> EnvelopeBuild {
        build_envelope(
            sql,
            &self.metadata,
            self.transaction_state,
            &self.services.default_db,
        )
        .unwrap_or_else(|failure| EnvelopeBuild {
            envelope: failure.envelope,
            context: failure.context,
        })
    }

    fn apply_pending_simple_prepared_action(&mut self) {
        let Some(action) = self.pending_simple_prepared_action.take() else {
            return;
        };
        self.apply_prepared_action(action);
    }

    fn apply_prepared_action(&mut self, action: PendingPreparedAction) {
        match action {
            PendingPreparedAction::Create(state) => {
                self.prepared_sql_statements
                    .insert(state.prepared_name.clone(), state);
            }
            PendingPreparedAction::Remove(name) => {
                self.prepared_sql_statements.remove(&name);
            }
            PendingPreparedAction::Clear => {
                self.prepared_sql_statements.clear();
            }
        }
    }

    fn observe_ready_for_query_status(&mut self, status: u8) {
        self.transaction_state = PgSessionState::from_ready_for_query(status)
            .unwrap_or(PgSessionState::ExecutionUnknown);
        if self.transaction_state == PgSessionState::Idle {
            self.savepoints.clear();
        }
    }

    #[cfg(test)]
    pub(super) fn fixture_backend_session(&mut self, role: &str, status: &BackendFrame) {
        self.metadata.unauthenticated_claimed_db_user = Some(role.into());
        self.observe_backend_parameter_status(status);
    }

    #[cfg(test)]
    pub(super) fn extended_for_tests(
        &mut self,
        mutate: impl FnOnce(&mut crate::pgwire::extended::state::ExtendedQueryState),
    ) {
        mutate(&mut self.extended);
    }

    #[cfg(test)]
    pub(super) fn pending_search_path_reprobe_for_tests(&self) -> bool {
        self.pending_search_path_reprobe
    }

    fn evaluate_pg_context(
        &self,
        context: &RequestContext,
        active: &ActivePolicy,
    ) -> crate::gate::pg_policy_bridge::SealedPgDecision {
        crate::gate::pg_policy_bridge::evaluate_pg_sealed(
            context,
            active,
            self.services.operating_mode,
            self.services.pg_catalog.as_deref(),
            self.effective_search_path(),
            self.metadata.unauthenticated_claimed_db_user.as_deref(),
        )
    }

    /// A search_path that is known to be stale fails closed: while a RESET ALL
    /// issued in this Sync cycle has not been re-probed, the session reports no
    /// path at all, which drives unqualified names to SearchPathUnknown.
    fn effective_search_path(&self) -> Option<&str> {
        if self.pending_search_path_reprobe {
            return None;
        }
        self.backend_search_path.as_deref()
    }

    fn observe_backend_parameter_status(&mut self, frame: &BackendFrame) {
        if let Some(value) = parse_search_path_parameter_status(frame) {
            self.backend_search_path = Some(value);
        }
    }

    /// Read the effective search_path from this session's own backend connection.
    /// PostgreSQL <= 17 does not mark search_path GUC_REPORT, so a ParameterStatus
    /// never arrives there and unqualified relations would stay unproven
    /// (SearchPathUnknown); StartupMessage overrides can also change the session
    /// value before AXIS observes any statement. The proxy-originated SHOW runs
    /// on the authenticated backend session, so its result is that session's
    /// effective setting; the response is consumed internally and never
    /// forwarded to the client.
    async fn probe_backend_search_path<B>(&mut self, backend: &mut B) -> anyhow::Result<()>
    where
        B: BackendTransport,
    {
        let permit = mint_search_path_probe(backend.permits())?;
        backend.send(permit).await?;
        let mut probed: Option<String> = None;
        loop {
            let frame =
                match tokio::time::timeout(SEARCH_PATH_PROBE_TIMEOUT, backend.read_frame()).await {
                    Ok(result) => result?,
                    Err(_) => bail!("backend search_path probe timed out"),
                };
            let Some(frame) = frame else {
                bail!("backend closed during search_path probe");
            };
            if frame.tag == b'D' && probed.is_none() {
                probed = parse_show_search_path_value(&frame.payload);
            }
            if let Some(status) = ready_for_query_status(&frame) {
                self.observe_ready_for_query_status(status);
                break;
            }
        }
        self.backend_search_path = probed.clone();
        // A completed probe is what makes the path usable again: until this
        // point any decision in the same cycle fails closed.
        self.pending_search_path_reprobe = false;
        self.log_connection_event(
            AuditEventType::PgwireSearchPathProbed,
            json!({
                "source": "pgwire",
                "axis_generated": true,
                "policy_exempt": true,
                "backend_search_path": probed,
                "proven": probed.is_some(),
                "transaction_state": self.transaction_state.label(),
            }),
        )?;
        Ok(())
    }

    fn search_path_unsafe(&self) -> bool {
        self.backend_search_path
            .as_deref()
            .is_some_and(|value| !search_path_matches_public_assumption(value))
    }

    async fn close_unsafe_search_path<W>(&mut self, client: &mut W) -> anyhow::Result<()>
    where
        W: AsyncWrite + Unpin + Send,
    {
        let request_id = Uuid::new_v4().to_string();
        let value = self.backend_search_path.clone().unwrap_or_default();
        tracing::warn!(
            search_path = %value,
            session_id = %self.metadata.session_id,
            "PG wire session failed closed: backend search_path deviates from the public-schema assumption"
        );
        let err = pg_error(
            PgwireErrorKind::Block,
            &request_id,
            "BLOCK",
            "session_search_path_unsafe",
            None,
        );
        write_error(client, &err).await?;
        client.flush().await?;
        self.log_connection_event(
            AuditEventType::PgwireConnectionClosed,
            json!({
                "source": "pgwire",
                "reason": "session_search_path_unsafe",
                "backend_search_path": value,
                "backend_forwarded": false,
            }),
        )?;
        Ok(())
    }

    fn apply_successful_transaction_action(&mut self, action: &PendingTransactionAction) {
        self.savepoints.apply(action);
    }

    fn apply_successful_transaction_action_from_sql(&mut self, sql: &str) {
        if let Some(action) = parse_transaction_action(sql) {
            self.apply_successful_transaction_action(&action);
        }
    }

    /// The proof an Execute-time re-decision needs. `None` means the portal was
    /// never admitted through the policy bridge, so no permit can be minted.
    fn portal_execution_proof(&self, portal_name: &str) -> Option<(RequestContext, Decision)> {
        let portal = self.extended.portals.get(portal_name)?;
        Some((portal.policy_context.clone()?, portal.admitted?))
    }

    /// Only emitted when the Execute-time decision is stricter than Bind, so
    /// existing Allow-through decision traces keep their exact event shape.
    fn log_execute_revalidation_denied(
        &self,
        context: &RequestContext,
        admitted: Decision,
        final_decision: Decision,
        revalidated: &EvaluationResult,
        portal_name: &str,
        message_len_bytes: usize,
    ) -> anyhow::Result<()> {
        let explain = revalidated.explain();
        self.try_log(pgwire_event(
            context,
            AuditEventType::PgwireDecisionApplied,
            Some(revalidated.decision),
            Some(revalidated.policy_decision),
            Some(revalidated.reason_code.clone()),
            Some(revalidated.policy_version.clone()),
            Some(&explain),
            revalidated.risk_tags.clone(),
            json!({
                "source": "pgwire",
                "query_mode": "extended_execute_revalidation",
                "axis_request_id": context.request_id.to_string(),
                "portal_name": portal_name,
                "bind_decision": decision_label(admitted),
                "execute_decision": decision_label(revalidated.decision),
                "effective_decision": decision_label(final_decision),
                "decision": decision_label(revalidated.decision),
                "reason": revalidated.reason_code,
                "matched_rule": revalidated.matched_rule,
                "backend_forwarded": false,
                "tcp_bytes_forwarded": 0,
                "client_message_bytes": message_len_bytes,
            }),
        ))
        .map(|_| ())
    }

    fn store_allowed_extended_portal(
        &mut self,
        statement: &StatementState,
        bind: &BindMessage,
        pending_action: Option<PendingPreparedAction>,
        policy_context: &RequestContext,
        admitted: Decision,
    ) {
        let transaction_action = parse_transaction_action(&statement.sql_template);
        if is_reset_all_sql(&statement.sql_template) {
            self.pending_search_path_reprobe = true;
        }
        if bind.portal_name.is_empty() {
            self.extended.prepare_unnamed_portal_replacement();
        }
        self.extended.store_portal(
            PortalState::allowed(
                bind.portal_name.clone(),
                bind.statement_name.clone(),
                bind.parameter_count,
                bind.parameter_format_codes.clone(),
                statement.parameter_type_oids.clone(),
                bind.parameters_hash.clone(),
            )
            .with_sql_prepared_action(pending_action)
            .with_transaction_action(transaction_action)
            .with_execution_proof(policy_context, admitted),
            true,
        );
    }

    fn log_extended_frontend_discarded(
        &self,
        tag: u8,
        message_len_bytes: usize,
    ) -> anyhow::Result<String> {
        self.log_connection_event(
            AuditEventType::PgwireUnsupportedProtocol,
            json!({
                "source": "pgwire",
                "query_mode": "extended",
                "decision": "BLOCK",
                "reason": "frontend_discard_until_sync",
                "frontend_message_tag": format!("0x{tag:02x}"),
                "frontend_message_name": extended_frontend_tag_name(tag),
                "message_len_bytes": message_len_bytes,
                "backend_forwarded": false,
                "tcp_bytes_forwarded": 0,
                "discarded_without_decoding": true,
            }),
        )
    }

    fn describe_target_exists(&self, describe: &DescribeTarget) -> bool {
        match describe {
            DescribeTarget::Statement(name) => self.extended.statements.contains_key(name),
            DescribeTarget::Portal(name) => self.extended.portals.contains_key(name),
        }
    }

    fn log_connection_event(
        &self,
        event_type: AuditEventType,
        payload: serde_json::Value,
    ) -> anyhow::Result<String> {
        let fallback = self.fallback_context("PGWIRE CONNECTION EVENT");
        self.try_log(create_audit_event(
            &fallback.context,
            event_type,
            None,
            None,
            None,
            None,
            None,
            vec![],
            payload.with_extra(json!({
                "session_id": self.metadata.session_id.clone(),
                "client_addr": self.metadata.client_addr.clone(),
                "transaction_state": self.transaction_state.label(),
            })),
        ))
    }

    fn max_frontend_frame_len(&self) -> usize {
        self.services.max_sql_bytes.saturating_add(5)
    }

    #[cfg(test)]
    pub(crate) fn transaction_state(&self) -> PgSessionState {
        self.transaction_state
    }

    #[cfg(test)]
    pub(crate) fn extended_pipelining_support(&self) -> bool {
        self.extended.pipelining_support
    }

    #[cfg(test)]
    pub(crate) fn prepared_sql_count(&self) -> usize {
        self.prepared_sql_statements.len()
    }

    #[cfg(test)]
    pub(crate) fn has_prepared_sql(&self, name: &str) -> bool {
        self.prepared_sql_statements.contains_key(name)
    }

    #[cfg(test)]
    pub(crate) fn prepared_sql_parameter_count(&self, name: &str) -> Option<usize> {
        self.prepared_sql_statements
            .get(name)
            .map(|state| state.parameter_count)
    }

    #[cfg(test)]
    pub(crate) fn insert_prepared_sql_for_test(&mut self, state: PreparedSqlState) {
        self.prepared_sql_statements
            .insert(state.prepared_name.clone(), state);
    }

    #[cfg(test)]
    pub(crate) fn savepoint_names(&self) -> Vec<String> {
        self.savepoints.names()
    }

    #[cfg(test)]
    pub(crate) fn savepoint_count(&self) -> usize {
        self.savepoints.len()
    }
}

impl Drop for PgwireSession {
    fn drop(&mut self) {
        if let Some(registration) = self.cancel_registration.take() {
            self.services
                .cancel_registry
                .unregister(registration.proxy_key);
        }
    }
}

async fn sleep_to_cancel_response_floor(started_at: Instant) {
    if let Some(remaining) = CANCEL_RESPONSE_FLOOR.checked_sub(started_at.elapsed()) {
        tokio::time::sleep(remaining).await;
    }
}

fn validate_startup_params(params: &StartupParams) -> anyhow::Result<()> {
    if params
        .replication
        .as_deref()
        .is_some_and(|value| !matches!(value, "false" | "0"))
    {
        bail!("replication startup is unsupported in AXIS PG wire lab mode");
    }
    if let Some(options) = params.all.get("options") {
        ensure_startup_options_allowed(options)?;
    }
    Ok(())
}

// Startup options reach the backend before any SQL classification; apply the
// same GUC allowlist as SET so search_path cannot be preset at connect time.
fn ensure_startup_options_allowed(options: &str) -> anyhow::Result<()> {
    let mut tokens = options.split_whitespace();
    while let Some(token) = tokens.next() {
        let setting = if token == "-c" {
            tokens
                .next()
                .ok_or_else(|| anyhow!("disallowed_startup_options: missing -c argument"))?
        } else if let Some(setting) = token.strip_prefix("--") {
            setting
        } else {
            bail!("disallowed_startup_options: unsupported token {token}");
        };
        let (name, _value) = setting
            .split_once('=')
            .ok_or_else(|| anyhow!("disallowed_startup_options: malformed setting {setting}"))?;
        let name = name.trim().to_ascii_lowercase();
        if !crate::gate::classifier::allowed_session_guc(&name) {
            bail!("disallowed_session_parameter:{name}");
        }
    }
    Ok(())
}

// The classifier resolves unqualified tables as schema=public; only these
// backend search_path values keep that assumption true. Anything else (UDF
// bodies, ALTER ROLE defaults, ...) fails the session closed.
fn search_path_matches_public_assumption(value: &str) -> bool {
    let normalized = value
        .split(',')
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(",");
    matches!(normalized.as_str(), "public" | "\"$user\",public")
}

fn parse_search_path_parameter_status(frame: &BackendFrame) -> Option<String> {
    if frame.tag != b'S' {
        return None;
    }
    let payload = &frame.payload;
    let name_end = payload.iter().position(|&byte| byte == 0)?;
    if &payload[..name_end] != b"search_path" {
        return None;
    }
    let rest = &payload[name_end + 1..];
    let value_end = rest.iter().position(|&byte| byte == 0)?;
    std::str::from_utf8(&rest[..value_end])
        .ok()
        .map(ToString::to_string)
}

const SEARCH_PATH_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// RESET ALL is the only allowed statement that can change search_path
/// without a ParameterStatus on PostgreSQL <= 17, so it is the only
/// statement after which the probed session value must be re-read.
/// Detection runs on the parse tree (comments and casing cannot evade it).
fn is_reset_all_sql(sql: &str) -> bool {
    if !sql
        .trim_start()
        .get(..5)
        .is_some_and(|head| head.eq_ignore_ascii_case("reset"))
    {
        // A leading comment still parses to a VariableSetStmt below, so the
        // cheap guard only skips obvious non-RESET traffic.
        if !sql.trim_start().starts_with("/*") && !sql.trim_start().starts_with("--") {
            return false;
        }
    }
    crate::gate::ast_normalizer::normalize_and_parse(sql)
        .map(|normalized| {
            normalized.parse.stmts.iter().any(|raw| {
                matches!(
                    raw.stmt.as_ref().and_then(|stmt| stmt.node.as_ref()),
                    Some(pg_query::NodeEnum::VariableSetStmt(set))
                        if set.kind == pg_query::protobuf::VariableSetKind::VarResetAll as i32
                )
            })
        })
        .unwrap_or(false)
}

fn parse_show_search_path_value(payload: &[u8]) -> Option<String> {
    let field_count = i16::from_be_bytes(payload.get(0..2)?.try_into().ok()?) as usize;
    if field_count != 1 {
        return None;
    }
    let rest = payload.get(2..)?;
    let length = i32::from_be_bytes(rest.get(0..4)?.try_into().ok()?);
    if length < 0 {
        return None;
    }
    let end = 4usize.checked_add(usize::try_from(length).ok()?)?;
    String::from_utf8(rest.get(4..end)?.to_vec()).ok()
}

fn bind_parameter_count_matches_statement(statement: &StatementState, bind: &BindMessage) -> bool {
    if !statement.parameter_type_oids.is_empty()
        && statement.parameter_type_oids.len() != bind.parameter_count
    {
        return false;
    }

    let placeholder_count = count_postgres_placeholders(&statement.sql_template);
    placeholder_count == 0 || placeholder_count == bind.parameter_count
}

fn is_extended_classification_rejection_reason(reason: &str) -> bool {
    matches!(
        reason,
        "empty_sql"
            | "multi_statement_rejected"
            | "PARSE_REJECTED_UNTRUSTED_INPUT"
            | "ambiguous_classification"
            | "unsafe_read_shape"
            | "unsupported_sql_shape"
    ) || reason.starts_with("disallowed_session_parameter:")
}

fn attach_extended_policy_context(
    context: &mut RequestContext,
    policy_request: &ExtendedPolicyRequest,
    session_id: &str,
) -> anyhow::Result<()> {
    context.params = Some(serde_json::to_value(policy_request)?);
    context.prepared_statement = Some(
        PreparedStatementContext::new(PreparedCommandType::Execute)
            .with_name(policy_request.statement_name.clone())
            .with_session_id(session_id.to_string())
            .with_resolved(true),
    );
    Ok(())
}

fn attach_sql_prepared_policy_context(
    context: &mut RequestContext,
    policy_request: &SqlPreparedPolicyRequest,
    prepared: &PreparedSqlState,
    session_id: &str,
) -> anyhow::Result<()> {
    context.params = Some(serde_json::to_value(policy_request)?);
    let classification = DecisionClassification {
        operation: prepared.original_operation,
        query_type: prepared.original_query_type,
        scope: prepared.original_scope,
        env: context.env.clone(),
        actor_type: context.actor_type,
        target: prepared.original_target.clone(),
        risk_signals: prepared.original_risk_signals.clone(),
    };
    context.prepared_statement = Some(
        PreparedStatementContext::new(PreparedCommandType::Execute)
            .with_name(prepared.prepared_name.clone())
            .with_session_id(session_id.to_string())
            .with_resolved(true)
            .with_original(
                prepared.original_sql_fingerprint.clone(),
                &classification,
                prepared.risk_level_hint(),
            ),
    );
    Ok(())
}

fn extended_frontend_tag_name(tag: u8) -> &'static str {
    match tag {
        b'P' => "Parse",
        b'B' => "Bind",
        b'D' => "Describe",
        b'E' => "Execute",
        b'C' => "Close",
        b'H' => "Flush",
        b'S' => "Sync",
        _ => "Unknown",
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
)]
fn pgwire_event(
    context: &RequestContext,
    event_type: AuditEventType,
    decision: Option<Decision>,
    policy_decision: Option<Decision>,
    reason_code: Option<String>,
    policy_version: Option<String>,
    explain: Option<&DecisionExplain>,
    risk_tags: Vec<String>,
    payload: serde_json::Value,
) -> AuditEvent {
    create_audit_event(
        context,
        event_type,
        decision,
        policy_decision,
        reason_code,
        policy_version,
        explain,
        risk_tags,
        payload,
    )
}

fn common_payload(
    envelope: &AxisRequestEnvelope,
    decision: &str,
    reason: &str,
    matched_rule: &str,
    backend_forwarded: bool,
    tcp_bytes_forwarded: usize,
) -> serde_json::Value {
    json!({
        "axis_request_id": envelope.request_id,
        "source": "pgwire",
        "query_mode": envelope.query_mode,
        "decision": decision,
        "reason": reason,
        "matched_rule": matched_rule,
        "backend_forwarded": backend_forwarded,
        "tcp_bytes_forwarded": tcp_bytes_forwarded,
        "transaction_state": envelope.transaction_state,
        "target_database": envelope.target_database,
        "unauthenticated_claimed_db_user": envelope.unauthenticated_claimed_db_user,
        "application_name_client_claimed": envelope.application_name_client_claimed,
        "sql_hash": envelope.sql_hash,
        "sql_fingerprint": envelope.fingerprint,
    })
}

fn fallback_explain(
    context: &RequestContext,
    decision: Decision,
    reason_code: &str,
    matched_rule: &str,
    explanation: &str,
) -> DecisionExplain {
    DecisionExplain::new(
        decision,
        reason_code,
        matched_rule,
        "policy_unavailable",
        RiskLevel::Critical,
        explanation,
        context.classification_summary(),
    )
    .with_policy_integrity("policy_unavailable", "policy_unavailable")
}

fn decision_label(decision: Decision) -> &'static str {
    match decision {
        Decision::Allow => "ALLOW",
        Decision::Block => "BLOCK",
        Decision::RequireApproval => "REQUIRE_APPROVAL",
    }
}

fn audit_error_reason(error: &anyhow::Error) -> &'static str {
    let error = error.to_string();
    if error.contains(AUDIT_STORAGE_CORRUPT) {
        AUDIT_STORAGE_CORRUPT
    } else {
        AUDIT_STORAGE_UNAVAILABLE
    }
}

trait JsonExt {
    fn with_extra(self, extra: serde_json::Value) -> serde_json::Value;
}

impl JsonExt for serde_json::Value {
    fn with_extra(mut self, extra: serde_json::Value) -> serde_json::Value {
        if let (Some(base), Some(extra)) = (self.as_object_mut(), extra.as_object()) {
            for (key, value) in extra {
                base.insert(key.clone(), value.clone());
            }
        }
        self
    }
}

#[cfg(test)]
mod startup_options_tests {
    use super::*;

    fn params_with_options(options: &str) -> StartupParams {
        let mut params = StartupParams::default();
        params
            .all
            .insert("options".to_string(), options.to_string());
        params
    }

    #[test]
    fn startup_options_search_path_is_rejected() {
        let error = validate_startup_params(&params_with_options("-c search_path=private,public"))
            .expect_err("search_path must fail closed");
        assert!(error
            .to_string()
            .contains("disallowed_session_parameter:search_path"));
        assert!(
            validate_startup_params(&params_with_options("--search_path=private,public")).is_err()
        );
    }

    #[test]
    fn startup_options_disallowed_and_unknown_gucs_are_rejected() {
        assert!(validate_startup_params(&params_with_options("-c role=admin")).is_err());
        assert!(validate_startup_params(&params_with_options("-c row_security=off")).is_err());
        assert!(validate_startup_params(&params_with_options("-c axis_unknown_guc=x")).is_err());
    }

    #[test]
    fn startup_options_malformed_fails_closed() {
        assert!(validate_startup_params(&params_with_options("-c")).is_err());
        assert!(validate_startup_params(&params_with_options("-c search_path")).is_err());
        assert!(validate_startup_params(&params_with_options("-B 64")).is_err());
        assert!(validate_startup_params(&params_with_options("-csearch_path=private")).is_err());
    }

    #[test]
    fn startup_options_whitelisted_gucs_pass() {
        validate_startup_params(&params_with_options("-c statement_timeout=5000"))
            .expect("whitelisted -c form");
        validate_startup_params(&params_with_options("--application_name=psql"))
            .expect("whitelisted -- form");
        validate_startup_params(&params_with_options("")).expect("empty options");
        validate_startup_params(&StartupParams::default()).expect("no options");
    }

    #[test]
    fn replication_startup_is_still_rejected() {
        let params = StartupParams {
            replication: Some("database".to_string()),
            ..Default::default()
        };
        assert!(validate_startup_params(&params).is_err());
    }
}

#[cfg(test)]
mod search_path_invariant_tests {
    use super::*;

    fn parameter_status(name: &str, value: &str) -> BackendFrame {
        let mut payload = name.as_bytes().to_vec();
        payload.push(0);
        payload.extend_from_slice(value.as_bytes());
        payload.push(0);
        BackendFrame {
            tag: b'S',
            raw: Vec::new(),
            payload,
        }
    }

    #[test]
    fn safe_search_path_values_match_public_assumption() {
        assert!(search_path_matches_public_assumption("public"));
        assert!(search_path_matches_public_assumption("\"$user\", public"));
        assert!(search_path_matches_public_assumption(
            " \"$user\" , public "
        ));
    }

    #[test]
    fn unsafe_search_path_values_fail_closed() {
        assert!(!search_path_matches_public_assumption("private,public"));
        assert!(!search_path_matches_public_assumption("public,private"));
        assert!(!search_path_matches_public_assumption("private"));
        assert!(!search_path_matches_public_assumption(""));
        assert!(!search_path_matches_public_assumption("PUBLIC"));
        assert!(!search_path_matches_public_assumption(
            "\"$user\",public,private"
        ));
    }

    #[test]
    fn parses_only_search_path_parameter_status() {
        assert_eq!(
            parse_search_path_parameter_status(&parameter_status("search_path", "private,public")),
            Some("private,public".to_string())
        );
        assert_eq!(
            parse_search_path_parameter_status(&parameter_status("statement_timeout", "5s")),
            None
        );
        let not_status = BackendFrame {
            tag: b'C',
            raw: Vec::new(),
            payload: b"SELECT 1\0".to_vec(),
        };
        assert_eq!(parse_search_path_parameter_status(&not_status), None);
        let truncated = BackendFrame {
            tag: b'S',
            raw: Vec::new(),
            payload: b"search_path".to_vec(),
        };
        assert_eq!(parse_search_path_parameter_status(&truncated), None);
    }
}
