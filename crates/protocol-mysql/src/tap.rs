//! Bileşen 4 - Tap / relay döngüsü (tap.rs)
//! Phase A: transparent relay + parallel decode-log tap
//! Phase B: active proxy for COM_QUERY (policy decision, BLOCK/REQUIRE_APPROVAL synth ERR)
//! Phase D: session model with pending state (COM_INIT_DB, COM_RESET_CONNECTION, charset/sql_mode/txn)
//! Phase E: engine metadata resolution (E1), mixed-engine detection (E2),
//!          implicit-commit boundaries (E3) and pre-execution approval holds (E4).
//!          Engine risk escalation and hard denies are enabled by default.
//!          Catalog refinement and some lifecycle bookkeeping depend on session
//!          links, which can also exist with engine_safety.enabled == false.

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use axis_contract::masking::{MaskContext, SqlMasker};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::approval::{
    ApprovalGate, ApprovalOutcome, ApprovalPayload, ApprovalReview, ApprovalScope,
    ApprovalWaitResult,
};
use crate::audit::{ApprovalAuditBinding, ApprovalAuditOutcome, AuditEvent};
use crate::audit_transport::{MysqlAuditRecord, MysqlAuditSink};
use crate::catalog_effects::{catalog_charset_known, may_shadow_relations};
use crate::charset::decode_sql_bytes;
use crate::com_query::{decide_com_query_with_catalog, Decision};
use crate::command::CommandCode;
use crate::connection_state::{ConnectionState, Direction};
use crate::engine_metadata::{EngineMetadataResolver, EngineSafetyConfig, ResolutionSource};
use crate::engine_safety::{
    assess_write, extract_referenced_tables, TableEngine, TransactionEngineTracker,
};
use crate::error::{synthesize_approval_required, synthesize_policy_block};
use crate::framing::{FrameDecoder, MAX_PAYLOAD_PER_PACKET};
use crate::implicit_commit::{is_implicit_commit_statement, ImplicitCommitKind};
use crate::observed_event::{build_observed_event_with_plugins, ObservedEvent};
use crate::policy_bridge::{MysqlDecisionPhase, MysqlPolicyOptions, MysqlPolicyRuntime};
use crate::prepared_enforce::{
    admit_prepare, decide_execute_with_policy, evaluate_prepared_catalog,
};
use crate::prepared_registry::PreparedRegistry;
use crate::session::{charset_id_to_name, parse_handshake_response, MySqlSessionState};
use crate::tls_stream::ClientStream;
use crate::upstream_channel::{
    CommandPermit, Handshake, RelayChannel, UpstreamChannel, UpstreamReadHalf,
};
use axis_policy::gate::{mint, mint_lifecycle};

// ---- Phase D pending session changes ----
#[derive(Debug, Clone)]
pub enum PendingKind {
    Database(String), // USE
    InitDb(String),   // COM_INIT_DB
    Charset(u8, String),
    SqlMode(String),
    Autocommit(bool),
    TransactionBegin,
    TransactionCommit,
    TransactionRollback,
    ResetConnection,
    Prepare(String), // PREPARE sql
    // ---- Phase E ----
    /// Record executed (upstream OK) table engine categories for mixed detection.
    EngineTrack {
        tables: Vec<TableEngine>,
    },
    /// §15.3.3 implicit-commit boundary crossed when this statement's OK arrives.
    ImplicitCommit {
        kind: ImplicitCommitKind,
        tx_was_active: bool,
        statement_digest: String,
    },
}

pub fn is_database_allowed(db: &str) -> bool {
    crate::policy_bridge::mysql_database_security_hard_deny(db).is_none()
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionFaultStage {
    BeforeMint,
    MintToSend,
    SendToOutcome,
}
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
pub struct ExecutionFault {
    pub stage: ExecutionFaultStage,
    pub logger: Arc<axis_audit::AuditLogger>,
}
#[cfg(any(test, feature = "test-support"))]
impl std::fmt::Debug for ExecutionFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ExecutionFault").field(&self.stage).finish()
    }
}
#[cfg(any(test, feature = "test-support"))]
fn execution_fault(config: &TapConfig, stage: ExecutionFaultStage) {
    if let Some(fault) = &config.execution_fault {
        if fault.stage == stage {
            fault.logger.set_fail_commits(true);
        }
    }
}

#[derive(Debug, Clone)]
pub struct TapConfig {
    #[cfg(any(test, feature = "test-support"))]
    pub execution_fault: Option<ExecutionFault>,
    pub max_logical_message_size: usize,
    pub event_channel_capacity: usize,
    pub log_events: bool,
    pub default_db: String,
    /// Test-only override: when true, allow WRITE to tx_test table for ITEM 3
    /// This is isolated to the TapConfig instance of that test, not global.
    pub test_allow_tx_write: bool,
    /// Phase E engine-safety config (default: disabled).
    pub engine_safety: EngineSafetyConfig,
    /// Phase E test-policy affordance: writes touching these tables flip BLOCK ->
    /// ALLOW (models a permissive allow-rule policy so engine-safety escalation
    /// can be exercised on top of an ALLOW decision).
    pub test_allow_write_tables: Vec<String>,
    /// Phase E test-policy affordance: writes touching these tables flip
    /// ALLOW -> REQUIRE_APPROVAL (models an approval policy).
    pub test_require_approval_write_tables: Vec<String>,
    /// Phase E test affordance: DDL decisions become ALLOW (needed for E3
    /// evidence where the implicit-commit DDL must actually execute upstream).
    pub test_allow_ddl: bool,
    /// FAZ F (F2) test-policy affordance: FileIo BLOCK decisions flip to
    /// REQUIRE_APPROVAL so the approval-grant (executes) / reject (denied)
    /// paths can be proven against a real server. Isolated to this TapConfig
    /// instance (Faz D `test_allow_tx_write` deseni); default false keeps the
    /// production default (FileIo -> BLOCK).
    pub test_file_io_require_approval: bool,
    /// FAZ G.1.2 strict TLS enforcement — since the 2026-09-04 decision this
    /// flag controls ONLY the plaintext-HandshakeResponse rejection (opt-in,
    /// default false keeps plaintext-relay deployments working).
    ///
    /// The SSLRequest rejection is NO LONGER gated by this flag: it is
    /// unconditional (see the deny block in `drain_client_buffer_active`).
    /// The downstream greeting also no longer advertises CLIENT_SSL (see
    /// `rewrite_server_handshake_downstream_strip`), so a spec-following
    /// client never sends an SSLRequest in the first place; any SSLRequest
    /// is an undocumented upgrade attempt and gets ERR 1047 + close with 0
    /// bytes forwarded upstream.
    ///
    /// v1 honest scope note: the tap is a plaintext relay — it cannot
    /// terminate TLS (no certs). This is NOT X.509 client-certificate
    /// validation; real TLS termination is Faz H work. The name mirrors
    /// axis-core's `AXIS_TLS_REQUIRE_CLIENT_CERT` vocabulary for the strict
    /// profile.
    ///
    /// FAZ H (O-G1-TLS): the semantics above are UNCHANGED. mTLS (real X.509
    /// client-certificate validation) lives on the NEW `tls` config below.
    pub require_client_cert: bool,
    /// FAZ H (O-G1-TLS): real TLS termination. `None` (default) keeps the
    /// byte-identical plaintext profile of all prior phases (SSLRequest
    /// denied unconditionally, CLIENT_SSL stripped from the downstream
    /// greeting). `Some(cfg)` (built via `TapTlsConfig::load`, fail-closed)
    /// enables: a downstream TLS server (optional mTLS through the client
    /// CA bundle), upstream re-encryption to MySQL (K2), CLIENT_SSL kept
    /// advertised downstream (K3), and the SSLRequest relay + dual upgrade.
    pub tls: Option<Arc<crate::tls::TapTlsConfig>>,
    /// Phase 4 shared policy runtime. A failed load remains represented here
    /// and causes every SQL command to fail closed; there is no hardcoded
    /// decision fallback.
    pub mysql_policy: MysqlPolicyRuntime,
    /// Trusted in-process recipient for held approvals and secondary SQL evidence.
    pub approval_review_tx: Option<mpsc::Sender<ApprovalReview>>,
    /// Signed WAL transport installed by the hosting application.
    pub audit_digest_salt: crate::digest::AuditDigestSalt,
    pub audit_sink: Option<Arc<dyn MysqlAuditSink>>,
    pub approval_writer: Option<Arc<crate::mysql_signed_audit::MysqlSignedAudit>>,
}

impl TapConfig {
    fn audit_salt(&self) -> &crate::digest::AuditDigestSalt {
        self.approval_writer
            .as_ref()
            .map_or(&self.audit_digest_salt, |writer| writer.digest_salt())
    }
}

impl Default for TapConfig {
    fn default() -> Self {
        Self {
            #[cfg(any(test, feature = "test-support"))]
            execution_fault: None,
            max_logical_message_size: 16 * 1024 * 1024,
            event_channel_capacity: 1024,
            log_events: true,
            default_db: "testdb".to_string(),
            test_allow_tx_write: false,
            engine_safety: EngineSafetyConfig::default(),
            test_allow_write_tables: Vec::new(),
            test_require_approval_write_tables: Vec::new(),
            test_allow_ddl: false,
            test_file_io_require_approval: false,
            require_client_cert: false,
            tls: None,
            mysql_policy: MysqlPolicyRuntime::default(),
            approval_review_tx: None,
            audit_digest_salt: Default::default(),
            audit_sink: None,
            approval_writer: None,
        }
    }
}

fn mysql_policy_options(config: &TapConfig) -> MysqlPolicyOptions {
    MysqlPolicyOptions {
        allow_tx_write: config.test_allow_tx_write,
        allow_write_tables: config.test_allow_write_tables.clone(),
        require_approval_write_tables: config.test_require_approval_write_tables.clone(),
        allow_ddl: config.test_allow_ddl,
        file_io_require_approval: config.test_file_io_require_approval,
    }
}

/// Phase E per-session shared handles (resolver + approval gate + evidence
/// counter + structured audit channel). Created automatically by `relay_session`
/// when engine-safety is enabled, or supplied explicitly by tests via
/// `relay_session_linked`.
pub struct TapSessionLinks {
    pub resolver: Arc<EngineMetadataResolver>,
    pub gate: Arc<ApprovalGate>,
    /// Total upstream-forwarded byte count for this session (E4 evidence:
    /// must be 0 while a statement is held pending approval).
    pub upstream_forward_bytes: Arc<AtomicU64>,
    /// Structured Phase E audit events (implicit_commit_boundary, approval_*,
    /// engine_*). None when the caller does not collect them.
    pub audit_tx: Option<mpsc::Sender<AuditEvent>>,
    pub audit_sink: Option<Arc<dyn MysqlAuditSink>>,
    pub approval_writer: Option<Arc<crate::mysql_signed_audit::MysqlSignedAudit>>,
    /// Engine-safety snapshot (timeout, bounds).
    pub config: EngineSafetyConfig,
}

fn emit_audit(links: &TapSessionLinks, ev: AuditEvent) {
    let json = ev.to_json();
    info!(target: "axis_mysql_audit", event = %json, "phase_e_audit_event");
    if let Some(sink) = &links.audit_sink {
        if let Err(error) = sink.observe(MysqlAuditRecord::Protocol(ev.clone())) {
            warn!(%error, "mysql audit observation lost; transport counts the gap");
        }
    } else {
        warn!("mysql audit sink unconfigured; signed evidence unavailable");
    }
    if let Some(tx) = &links.audit_tx {
        if let Err(error) = tx.try_send(ev) {
            warn!(%error, "mysql audit observer channel unavailable; WAL transport is independent");
        }
    }
}

// Cancellation-safe disclosure: dropping an acknowledged but unused approval is
// observable even when the relay task is aborted during the fresh resolve.
struct PendingApproval {
    receipt: Option<axis_audit::ApprovalReceipt>,
    writer: Option<Arc<crate::mysql_signed_audit::MysqlSignedAudit>>,
    session_id: String,
    wire_hash: String,
    phase: &'static str,
    armed: bool,
}
impl PendingApproval {
    fn new(receipt: axis_audit::ApprovalReceipt, links: Option<&TapSessionLinks>) -> Self {
        Self {
            session_id: receipt.session_id().to_owned(),
            wire_hash: receipt.wire_hash().to_owned(),
            receipt: Some(receipt),
            writer: links.and_then(|l| l.approval_writer.clone()),
            phase: "approval acknowledged; execution not attempted",
            armed: true,
        }
    }
}
impl Drop for PendingApproval {
    fn drop(&mut self) {
        if self.armed {
            if let Some(writer) = &self.writer {
                let _ = writer.observe(MysqlAuditRecord::Protocol(
                    AuditEvent::ApprovalExecutionFailed {
                        session_id: self.session_id.clone(),
                        wire_hash: self.wire_hash.clone(),
                        reason: self.phase.to_owned(),
                    },
                ));
            }
        }
    }
}

fn emit_execution_failure(
    links: Option<&TapSessionLinks>,
    session_id: &str,
    wire_hash: &str,
    reason: &str,
) {
    if let Some(links) = links {
        emit_audit(
            links,
            AuditEvent::ApprovalExecutionFailed {
                session_id: session_id.to_owned(),
                wire_hash: wire_hash.to_owned(),
                reason: reason.to_owned(),
            },
        );
    }
}
fn unused_approval(links: Option<&TapSessionLinks>, receipt: &PendingApproval, reason: &str) {
    emit_execution_failure(links, &receipt.session_id, &receipt.wire_hash, reason);
}

async fn commit_approval_audit(links: &TapSessionLinks, event: AuditEvent) -> bool {
    let Some(sink) = &links.approval_writer else {
        warn!("mysql approval audit sink unconfigured; resolution denied");
        return false;
    };
    if let Err(error) = sink.commit(event.clone()).await {
        warn!(%error, "mysql approval audit uncommitted; resolution denied");
        return false;
    }
    if let Some(tx) = &links.audit_tx {
        if let Err(error) = tx.try_send(event) {
            warn!(%error, "mysql audit observer unavailable after durable approval commit");
        }
    }
    true
}

fn emit_permit_decision(config: &TapConfig, links: Option<&TapSessionLinks>, event: AuditEvent) {
    if let Some(links) = links {
        emit_audit(links, event);
    } else if let Some(sink) = &config.audit_sink {
        let _ = sink.observe(MysqlAuditRecord::Protocol(event));
    }
}

fn observe_packet(config: &TapConfig, event: &ObservedEvent) {
    if let Some(sink) = &config.audit_sink {
        if let Err(error) = sink.observe(MysqlAuditRecord::Observed(event.clone())) {
            debug!(%error, "mysql packet observation lost; transport counts the gap");
        }
    }
}

/// Split "host:port" (or "[v6]:port") into (host, port).
fn split_host_port(addr: &str) -> (String, u16) {
    match addr.rsplit_once(':') {
        Some((h, p)) => {
            let host = h.trim_matches(|c| c == '[' || c == ']').to_string();
            let port = p.parse().unwrap_or(3306);
            (host, port)
        }
        None => (addr.to_string(), 3306),
    }
}

/// FAZ H relay-loop outcome: either the session closed, or the client's
/// SSLRequest was relayed and the dual TLS upgrade must run before any
/// further reads.
// The pumps keep closure detection alive during approval waits. Dropping the
// relay aborts both pumps, so a cancelled session cannot retain a socket.
struct ReadPump<R> {
    closed: Arc<AtomicBool>,
    rx: mpsc::Receiver<std::io::Result<Vec<u8>>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<(R, Vec<u8>)>>,
}
impl<R: tokio::io::AsyncRead + Unpin + Send + 'static> ReadPump<R> {
    fn start(mut reader: R) -> Self {
        let closed = Arc::new(AtomicBool::new(false));
        let reader_closed = closed.clone();
        let (tx, rx) = mpsc::channel(2);
        let (stop, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let mut bytes = vec![0u8; 8192];
            let mut residual = Vec::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    result = reader.read(&mut bytes) => match result {
                        Ok(0) => { reader_closed.store(true, Ordering::Release); break; }
                        Ok(n) => {
                            tokio::select! {
                                biased;
                                _ = &mut stop_rx => { residual.extend_from_slice(&bytes[..n]); break; },
                                sent = tx.send(Ok(bytes[..n].to_vec())) => if sent.is_err() { break; },
                            }
                        }
                        Err(error) => { reader_closed.store(true, Ordering::Release); let _ = tx.try_send(Err(error)); break; }
                    }
                }
            }
            (reader, residual)
        });
        Self {
            closed,
            rx,
            stop: Some(stop),
            task: Some(task),
        }
    }
    async fn finish(mut self, remaining: &mut Vec<u8>) -> std::io::Result<R> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let task = self
            .task
            .take()
            .ok_or_else(|| std::io::Error::other("reader task unavailable"))?;
        let (reader, residual) = task.await.map_err(std::io::Error::other)?;
        while let Ok(chunk) = self.rx.try_recv() {
            if let Ok(bytes) = chunk {
                remaining.extend_from_slice(&bytes);
            }
        }
        remaining.extend_from_slice(&residual);
        Ok(reader)
    }
}
impl<R> Drop for ReadPump<R> {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

enum RelayOutcome {
    Closed,
    UpgradeClient,
}

/// FAZ H (O-G1-TLS): perform the dual TLS upgrade after the client's
/// SSLRequest packet was relayed upstream verbatim.
///
/// Order and failure semantics (fail-closed everywhere, the G.1 silent-
/// downgrade bug class is structurally impossible):
/// 1. Upstream residual check — the real server must have nothing queued
///    beyond the greeting; unexpected plaintext bytes -> deny + close.
/// 2. Downstream rustls handshake (server side). Any TLS records pipelined
///    behind the SSLRequest in the same TCP segment are pre-fed into a fresh
///    ServerConnection so no byte is lost. Handshake failure -> audit +
///    close (no plaintext channel exists anymore to answer with).
/// 3. Upstream rustls handshake (client side, re-encryption, K2). Failure ->
///    audit + ERR to the client OVER the established downstream TLS + close.
///
/// Returns (possibly upgraded) streams and whether the session may continue.
/// On failure the corresponding socket has been consumed by the failed rustls
/// handshake and is dropped (connection closes) - the Option is None for that
/// leg, and the caller MUST close the session (ok == false). Fail-closed
/// everywhere: no plaintext fallback exists in any failure path.
#[allow(clippy::too_many_arguments)]
async fn perform_tls_upgrade(
    client_stream: ClientStream,
    upstream_channel: RelayChannel,
    upstream_read: UpstreamReadHalf,
    client_buf: &mut Vec<u8>,
    server_buf: &mut [u8],
    state: &mut ConnectionState,
    session: &MySqlSessionState,
    links: Option<&TapSessionLinks>,
    tls: &Arc<crate::tls::TapTlsConfig>,
) -> (
    Option<ClientStream>,
    Option<(RelayChannel, UpstreamReadHalf)>,
    bool,
) {
    let active_db = session.active_database.clone();

    // 1. Upstream residual plaintext check (fail-closed). Both sockets are
    // still healthy here; they are returned (caller closes them).
    if !server_buf.is_empty() {
        warn!(
            residual = server_buf.len(),
            "FAZ H: unexpected plaintext bytes from upstream behind greeting during TLS upgrade - closing (fail-closed)"
        );
        if let Some(lks) = links {
            emit_audit(
                lks,
                AuditEvent::SecurityBlocked {
                    kind: "tls_upgrade_residual_bytes".to_string(),
                    detail: format!(
                        "upstream pipelined {} plaintext bytes behind the greeting",
                        server_buf.len()
                    ),
                    statement_digest: None,
                    active_database: active_db.clone(),
                },
            );
        }
        return (
            Some(client_stream),
            Some((upstream_channel, upstream_read)),
            false,
        );
    }

    // 2. Downstream TLS handshake. Any TLS records pipelined behind the
    // SSLRequest (same TCP segment) are pre-fed into the ServerConnection
    // via the accept_with config callback, so no byte is lost and record
    // boundaries never need guessing. Invalid pipelined records fail the
    // handshake (fail-closed).
    let plain_client = match client_stream {
        ClientStream::Plain(t) => t,
        ClientStream::Tls(_) => {
            return (
                Some(client_stream),
                Some((upstream_channel, upstream_read)),
                false,
            );
        }
    };
    let acceptor = tls.tls_acceptor();
    // The accept_with callback cannot return an error, so a read_tls failure
    // on pre-fed records is carried out via this cell and turns into the
    // explicit fail-closed return below (the handshake result is also
    // rejected in that case).
    let prefeed_error = std::cell::Cell::new(None::<String>);
    let handshake_result = acceptor
        .accept_with(plain_client, |conn| {
            let mut slice: &[u8] = client_buf;
            while !slice.is_empty() {
                match conn.read_tls(&mut slice) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) => {
                        prefeed_error.set(Some(format!(
                            "pipelined bytes behind SSLRequest rejected as TLS records: {e}"
                        )));
                        break;
                    }
                }
            }
            // read_tls queues records. Process them before accept_with polls
            // the socket again, since the client is waiting for our response.
            if let Err(error) = conn.process_new_packets() {
                prefeed_error.set(Some(format!(
                    "pipelined TLS records failed validation: {error}"
                )));
            }
        })
        .await;
    client_buf.clear();
    if let Some(pe) = prefeed_error.take() {
        warn!(error = %pe, "FAZ H: TLS upgrade failed - closing (fail-closed, no plaintext fallback)");
        if let Some(lks) = links {
            emit_audit(
                lks,
                AuditEvent::SecurityBlocked {
                    kind: "tls_upgrade_residual_bytes".to_string(),
                    detail: pe,
                    statement_digest: None,
                    active_database: active_db.clone(),
                },
            );
        }
        return (None, Some((upstream_channel, upstream_read)), false);
    }
    let tls_client = match handshake_result {
        Ok(t) => ClientStream::Tls(Box::new(t)),
        Err(e) => {
            warn!(error = %e, "FAZ H: downstream TLS handshake failed - closing (fail-closed, no plaintext fallback)");
            if let Some(lks) = links {
                emit_audit(
                    lks,
                    AuditEvent::SecurityBlocked {
                        kind: "tls_handshake_failed".to_string(),
                        detail: e.to_string(),
                        statement_digest: None,
                        active_database: active_db.clone(),
                    },
                );
            }
            // The client socket was consumed by the failed handshake and is
            // dropped; the upstream socket is still open (caller closes it).
            return (None, Some((upstream_channel, upstream_read)), false);
        }
    };
    let (d_version, d_cipher, client_cert_present) = tls_client
        .tls_info()
        .unwrap_or_else(|| ("unknown".to_string(), "unknown".to_string(), false));

    // 3. Upstream TLS re-encryption (K2). The SSLRequest was already relayed
    // upstream verbatim, so the server is waiting for TLS ClientHello now.
    let upstream_channel = match upstream_channel.into_handshake() {
        Ok(channel) => channel,
        Err(_) => return (Some(tls_client), None, false),
    };
    match upstream_channel.upgrade_tls(upstream_read, tls).await {
        Ok((upstream_channel, upstream_read)) => {
            state.observe(crate::connection_state::ConnectionEvent::TlsHandshakeCompleted);
            let (u_version, u_cipher) = upstream_read
                .tls_info()
                .unwrap_or_else(|| ("unknown".to_string(), "unknown".to_string()));
            if let Some(lks) = links {
                emit_audit(
                    lks,
                    AuditEvent::TlsEstablished {
                        leg: "downstream".to_string(),
                        negotiated_version: d_version,
                        cipher_suite: d_cipher,
                        client_cert_present,
                        // rustls 0.23 does not surface the client SNI from a
                        // ServerConnection after the handshake; SNI selection
                        // behavior is proven by certificate-selection tests
                        // (evidence report) instead of this audit field.
                        server_name: None,
                    },
                );
                emit_audit(
                    lks,
                    AuditEvent::TlsEstablished {
                        leg: "upstream".to_string(),
                        negotiated_version: u_version,
                        cipher_suite: u_cipher,
                        client_cert_present: false,
                        server_name: Some(tls.upstream_server_name().to_str().into_owned()),
                    },
                );
            }
            info!(
                client_cert = client_cert_present,
                "FAZ H: dual TLS upgrade complete (downstream + upstream re-encryption)"
            );
            (
                Some(tls_client),
                Some((RelayChannel::Handshake(upstream_channel), upstream_read)),
                true,
            )
        }
        Err(e) => {
            warn!(error = %e, "FAZ H: upstream TLS connect failed - denying session (fail-closed, no plaintext fallback)");
            if let Some(lks) = links {
                emit_audit(
                    lks,
                    AuditEvent::SecurityBlocked {
                        kind: "upstream_tls_failed".to_string(),
                        detail: e.to_string(),
                        statement_digest: None,
                        active_database: active_db.clone(),
                    },
                );
            }
            // Client answered the greeting at seq 2 (greeting 0, SSLRequest 1):
            // answer with a handshake-phase ERR over the ESTABLISHED TLS, then
            // close. The failed upstream socket was consumed by connect() and
            // is dropped (None).
            let mut cs = tls_client;
            let err = crate::error::encode_err_packet(
                1047,
                "HY000",
                "BLOCKED by AXIS: upstream TLS upgrade failed - connection denied (no plaintext fallback)",
                2,
            );
            let _ = cs.write_all(&err).await;
            let _ = cs.flush().await;
            (Some(cs), None, false)
        }
    }
}

pub(crate) struct HoldOutcome {
    pub receipt: Option<axis_audit::ApprovalReceipt>,
    pub forward: bool,
    pub err: Option<Vec<u8>>,
    pub close: bool,
}

/// E4 pre-execution hold: register the statement on the gate, emit
/// ApprovalRequested, then wait. Approved -> forward the ORIGINAL packet.
/// Rejected -> deny ERR. Timed out -> deny ERR + close connection (SPEC DECISION).
struct HeldCommand<'a> {
    session_id: &'a str,
    payload: ApprovalPayload,
    sql_evidence: &'a [String],
    reason_code: &'a str,
    err_seq: u8,
}

async fn run_approval_hold(
    links: &TapSessionLinks,
    review_tx: Option<&mpsc::Sender<ApprovalReview>>,
    command: HeldCommand<'_>,
    session: &MySqlSessionState,
) -> HoldOutcome {
    let HeldCommand {
        session_id,
        payload,
        sql_evidence,
        reason_code,
        err_seq,
    } = command;
    let digest = payload.statement_digest.clone();
    let audit_binding = ApprovalAuditBinding::new(&payload);
    let started = Instant::now();
    match links.gate.create_bound(payload, reason_code.to_string()) {
        Some((approval_id, rx)) => {
            if let Some(tx) = review_tx {
                let Some(pending_payload) = links.gate.pending_payload(approval_id) else {
                    return HoldOutcome {
                        receipt: None,
                        forward: false,
                        err: Some(synthesize_policy_block(err_seq, "approval cancelled")),
                        close: true,
                    };
                };
                let request = ApprovalReview::new(
                    pending_payload,
                    sql_evidence.to_vec(),
                    approval_id,
                    Arc::clone(&links.gate),
                    links.approval_writer.clone(),
                    session_id.to_owned(),
                );
                if tx.try_send(request).is_err() {
                    links.gate.cancel(approval_id);
                    return HoldOutcome {
                        receipt: None,
                        forward: false,
                        err: Some(synthesize_policy_block(
                            err_seq,
                            "BLOCKED by AXIS: approval reviewer unavailable",
                        )),
                        close: false,
                    };
                }
            }
            emit_audit(
                links,
                AuditEvent::ApprovalRequested {
                    approval_id,
                    reason_code: reason_code.to_string(),
                    statement_digest: digest,
                    active_database: session.active_database.clone(),
                    transaction_active: session.transaction_active,
                },
            );
            let bytes_before = links.upstream_forward_bytes.load(Ordering::Relaxed);
            match ApprovalGate::wait(rx, started, links.config.approval_timeout).await {
                ApprovalWaitResult::Resolved(mut resolution) => {
                    let evidence = Some(audit_binding.evidence(
                        resolution.outcome.into(),
                        resolution.operator_identity.as_ref(),
                    ));
                    let event = match resolution.outcome {
                        ApprovalOutcome::Approved => AuditEvent::ApprovalGranted {
                            approval_id,
                            hold_ms: started.elapsed().as_millis(),
                            upstream_bytes_before_forward: bytes_before,
                            evidence,
                        },
                        ApprovalOutcome::Rejected => AuditEvent::ApprovalRejected {
                            approval_id,
                            hold_ms: started.elapsed().as_millis(),
                            evidence,
                        },
                    };
                    let mut receipt = None;
                    let committed = if resolution.operator_identity.is_none() {
                        false
                    } else if resolution.outcome == ApprovalOutcome::Approved {
                        match &links.approval_writer {
                            Some(writer) => {
                                match writer.commit_approved(event.clone(), session_id).await {
                                    Ok(proof) => {
                                        receipt = Some(proof);
                                        if let Some(tx) = &links.audit_tx {
                                            let _ = tx.try_send(event);
                                        }
                                        true
                                    }
                                    Err(error) => {
                                        emit_audit(links, AuditEvent::ApprovalExecutionFailed {
                                        session_id: session_id.to_owned(),
                                        wire_hash: audit_binding.wire_hash().to_owned(),
                                        reason: format!("approval commit failed or timed out; execution not attempted; late commit possible: {error}"),
                                    });
                                        false
                                    }
                                }
                            }
                            None => false,
                        }
                    } else {
                        commit_approval_audit(links, event).await
                    };
                    resolution.confirm(committed);
                    if !committed {
                        return HoldOutcome {
                            receipt: None,
                            forward: false,
                            err: Some(synthesize_policy_block(
                                err_seq,
                                "BLOCKED by AXIS: approval audit commit unavailable",
                            )),
                            close: false,
                        };
                    }
                    if resolution.outcome == ApprovalOutcome::Approved {
                        HoldOutcome {
                            receipt,
                            forward: true,
                            err: None,
                            close: false,
                        }
                    } else {
                        let msg = format!("BLOCKED by AXIS: approval REJECTED ({})", reason_code);
                        HoldOutcome {
                            receipt: None,
                            forward: false,
                            err: Some(crate::error::encode_err_packet(
                                1142, "42000", &msg, err_seq,
                            )),
                            close: false,
                        }
                    }
                }
                ApprovalWaitResult::TimedOut => {
                    let meta = links.gate.pending_metadata(approval_id);
                    links.gate.cancel(approval_id);
                    let (digest, hold_start) = match &meta {
                        Some((d, _, started)) => (Some(d.clone()), *started),
                        None => (None, started),
                    };
                    let committed = commit_approval_audit(
                        links,
                        AuditEvent::ApprovalTimeoutDenied {
                            approval_id,
                            timeout_ms: hold_start
                                .elapsed()
                                .as_millis()
                                .max(links.config.approval_timeout.as_millis()),
                            connection_closed: true,
                            statement_digest: digest,
                            evidence: Some(
                                audit_binding.evidence(ApprovalAuditOutcome::Timeout, None),
                            ),
                        },
                    )
                    .await;
                    if !committed {
                        warn!(approval_id, "mysql timeout remains unresolved in WAL; command denied and connection closed");
                    }
                    HoldOutcome {
                        receipt: None,                        forward: false,
                        err: Some(crate::error::encode_err_packet(1142, "42000", "BLOCKED by AXIS: approval TIMEOUT - statement denied, connection will be closed", err_seq)),
                        close: true,
                    }
                }
            }
        }
        None => {
            emit_audit(
                links,
                AuditEvent::ApprovalBoundExceeded {
                    max_pending: links.config.max_pending_approvals_per_connection,
                    statement_digest: digest,
                },
            );
            HoldOutcome {
                receipt: None,
                forward: false,
                err: Some(crate::error::encode_err_packet(
                    1142,
                    "42000",
                    "BLOCKED by AXIS: approval bound exceeded",
                    err_seq,
                )),
                close: false,
            }
        }
    }
}

pub async fn relay_session(
    client: TcpStream,
    upstream: TcpStream,
    config: TapConfig,
    event_tx: mpsc::Sender<ObservedEvent>,
) -> std::io::Result<()> {
    let peer = upstream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let (channel, reader) =
        UpstreamChannel::<Handshake>::new(upstream, uuid::Uuid::new_v4().to_string());
    // Phase E: when engine-safety is enabled, auto-build per-session links from
    // the upstream peer address (resolver connects there with the configured
    // service account).
    let links = if config.engine_safety.enabled
        || config.approval_review_tx.is_some()
        || (config.engine_safety.introspection_user.is_some()
            && config.engine_safety.introspection_password.is_some())
    {
        let (host, port) = split_host_port(&peer);
        info!(upstream = %peer, engine_safety_enabled = config.engine_safety.enabled, "building MySQL session links");
        Some(TapSessionLinks {
            resolver: EngineMetadataResolver::new(host, port, &config.engine_safety),
            gate: Arc::new(ApprovalGate::new(
                config.engine_safety.max_pending_approvals_per_connection,
            )),
            upstream_forward_bytes: Arc::new(AtomicU64::new(0)),
            audit_tx: None,
            audit_sink: config.audit_sink.clone(),
            approval_writer: config.approval_writer.clone(),
            config: config.engine_safety.clone(),
        })
    } else {
        None
    };
    relay_session_owned(
        client,
        (RelayChannel::Handshake(channel), reader),
        config,
        event_tx,
        links,
    )
    .await
}

/// relay_session with explicit Phase E links (tests share the gate/resolver/
/// counter/audit channel this way).
pub async fn relay_session_linked(
    client: TcpStream,
    upstream: TcpStream,
    config: TapConfig,
    event_tx: mpsc::Sender<ObservedEvent>,
    links: Option<TapSessionLinks>,
) -> std::io::Result<()> {
    let (channel, reader) =
        UpstreamChannel::<Handshake>::new(upstream, uuid::Uuid::new_v4().to_string());
    relay_session_owned(
        client,
        (RelayChannel::Handshake(channel), reader),
        config,
        event_tx,
        links,
    )
    .await
}

async fn relay_session_owned(
    client: TcpStream,
    upstream: (RelayChannel, UpstreamReadHalf),
    config: TapConfig,
    event_tx: mpsc::Sender<ObservedEvent>,
    links: Option<TapSessionLinks>,
) -> std::io::Result<()> {
    let mut config = config;
    if config.audit_sink.is_none() {
        config.audit_sink = links.as_ref().and_then(|links| links.audit_sink.clone());
    }
    if config.approval_writer.is_none() {
        config.approval_writer = links
            .as_ref()
            .and_then(|links| links.approval_writer.clone());
    }
    if config.audit_sink.is_none() {
        warn!("mysql signed audit transport unconfigured; observations unsigned and approval resolution fail-closed");
    }
    // Faz E.2 (O9): route resolver-emitted IntrospectionHealth events into the
    // session audit channel when one is attached. The resolver is shared per
    // listener, so the last registrant receives the transitions; the resolver's
    // bounded raw log remains the authoritative record either way.
    if let Some(lks) = &links {
        if let Some(tx) = &lks.audit_tx {
            lks.resolver.set_audit_channel(tx.clone());
        }
        if let Some(sink) = &lks.audit_sink {
            lks.resolver.set_audit_sink(sink.clone());
        }
    }
    // FAZ H (O-G1-TLS): the legs are upgradeable streams. The default
    // profile (config.tls = None) keeps them Plain for the whole session -
    // byte-identical behavior to all prior phases. With TLS configured, the
    // client's SSLRequest triggers ONE mid-loop dual upgrade (downstream
    // rustls server handshake + upstream re-encryption). The Options express
    // ownership: after a failed upgrade a consumed socket is genuinely None.
    let mut client_stream: Option<ClientStream> = Some(ClientStream::Plain(client));
    let mut upstream_stream = Some(upstream);
    let mut tls_upgrade_requested = false;

    let mut client_decoder = FrameDecoder::new(config.max_logical_message_size);
    let mut server_decoder = FrameDecoder::new(config.max_logical_message_size);
    let mut conn_state = ConnectionState::new();
    let mut session_state = MySqlSessionState::default();
    let mut prepared_registry = PreparedRegistry::default();
    let mut catalog_scope_tainted = false;
    let mut engine_tracker = TransactionEngineTracker::default();
    // Faz E.3 (O8-FRESH): tables authoritatively (freshly) resolved during the
    // CURRENT explicit transaction of this session. Non-empty only while
    // `transaction_active`; cleared at every transaction boundary so a memo
    // entry can never outlive the transaction whose fresh resolve produced it.
    let mut fresh_resolve_memo: HashSet<(String, String)> = HashSet::new();
    let mut global_next_seq: u8 = 0;
    let mut pending_queue: VecDeque<PendingKind> = VecDeque::new();
    let mut close_requested = false;
    let long_data_max: usize = 16 * 1024 * 1024;

    let mut client_buf: Vec<u8> = Vec::with_capacity(8192);
    let mut server_buf: Vec<u8> = Vec::with_capacity(8192);

    server_decoder.reset_sequence();
    client_decoder.reset_sequence();

    // FAZ H connection loop: one iteration per transport layer. Normally a
    // single iteration (plaintext); with TLS termination a second iteration
    // runs the same relay loop over the TLS transports after the upgrade.
    // The Option holders make ownership explicit: after a failed upgrade the
    // corresponding socket was consumed by rustls and is genuinely gone.
    'conn: loop {
        let cur_client = client_stream
            .take()
            .expect("loop invariant: client stream present");
        let cur_upstream = upstream_stream
            .take()
            .expect("loop invariant: upstream stream present");
        let (client_read, mut client_write) = tokio::io::split(cur_client);
        let mut client_pump = ReadPump::start(client_read);
        let (mut upstream_write, upstream_read) = cur_upstream;
        let mut upstream_pump = ReadPump::start(upstream_read);

        let outcome = 'relay: loop {
            tokio::select! {
                res = client_pump.rx.recv() => {
                    match res {
                        None => { debug!("client closed"); break 'relay RelayOutcome::Closed; }
                        Some(Ok(chunk)) => {
                            client_buf.extend_from_slice(&chunk);
                            if let Err(e) = drain_client_buffer_active(DrainClientCtx {
                                client_closed: &client_pump.closed,
                                upstream_closed: &upstream_pump.closed,
                                buf: &mut client_buf,
                                decoder: &mut client_decoder,
                                state: &mut conn_state,
                                session: &mut session_state,
                                registry: &mut prepared_registry,
                                catalog_scope_tainted: &mut catalog_scope_tainted,
                                pending_queue: &mut pending_queue,
                                long_data_max,
                                global_next: &mut global_next_seq,
                                upstream_writer: &mut upstream_write,
                                client_writer: &mut client_write,
                                tx: &event_tx,
                                config: &config,
                                links: links.as_ref(),
                                tracker: &mut engine_tracker,
                                fresh_memo: &mut fresh_resolve_memo,
                                close_requested: &mut close_requested,
                                tls_upgrade_requested: &mut tls_upgrade_requested,
                            })
                            .await
                            {
                                warn!(error=%e, "client buffer drain error");
                                close_requested = true;
                            }
                            if close_requested {
                                info!("E4: close requested (approval timeout) - terminating relay loop");
                                break 'relay RelayOutcome::Closed;
                            }
                            if tls_upgrade_requested {
                                break 'relay RelayOutcome::UpgradeClient;
                            }
                        }
                        Some(Err(e)) => { warn!(error=%e, "client read error"); break 'relay RelayOutcome::Closed; }
                    }
                }
                res = upstream_pump.rx.recv() => {
                    match res {
                        None => { debug!("upstream closed"); break 'relay RelayOutcome::Closed; }
                        Some(Ok(chunk)) => {
                            server_buf.extend_from_slice(&chunk);
                            if let Err(e) = drain_server_buffer_active(DrainServerCtx {
                                buf: &mut server_buf,
                                upstream_writer: &mut upstream_write,
                                decoder: &mut server_decoder,
                                state: &mut conn_state,
                                session: &mut session_state,
                                registry: &mut prepared_registry,
                                pending_queue: &mut pending_queue,
                                global_next: &mut global_next_seq,
                                client_writer: &mut client_write,
                                tx: &event_tx,
                                config: &config,
                                links: links.as_ref(),
                                tracker: &mut engine_tracker,
                                fresh_memo: &mut fresh_resolve_memo,
                            })
                            .await
                            {
                                warn!(error=%e, "server buffer drain error");
                                break 'relay RelayOutcome::Closed;
                            }
                        }
                        Some(Err(e)) => { warn!(error=%e, "upstream read error"); break 'relay RelayOutcome::Closed; }
                    }
                }
            }
        };

        let peer_closed = client_pump.closed.load(Ordering::Acquire)
            || upstream_pump.closed.load(Ordering::Acquire);
        let client_read = client_pump.finish(&mut client_buf).await?;
        let upstream_read = upstream_pump.finish(&mut server_buf).await?;
        if peer_closed {
            close_requested = true;
        }
        match outcome {
            RelayOutcome::Closed => {
                close_requested = true;
                client_stream = Some(client_read.unsplit(client_write));
                upstream_stream = Some((upstream_write, upstream_read));
                break 'conn;
            }
            RelayOutcome::UpgradeClient => {
                // Consume the flag: without this reset the next 'relay
                // iteration would re-trigger the upgrade immediately (the
                // flag is checked after every client read).
                tls_upgrade_requested = false;
                client_stream = Some(client_read.unsplit(client_write));
                let tls_cfg = match &config.tls {
                    Some(t) => Arc::clone(t),
                    None => {
                        warn!("FAZ H: TLS upgrade requested without TLS config - closing (fail-closed)");
                        upstream_stream = Some((upstream_write, upstream_read));
                        break 'conn;
                    }
                };
                let (new_client, new_upstream, ok) = perform_tls_upgrade(
                    client_stream.take().expect("just restored client stream"),
                    upstream_write,
                    upstream_read,
                    &mut client_buf,
                    &mut server_buf,
                    &mut conn_state,
                    &session_state,
                    links.as_ref(),
                    &tls_cfg,
                )
                .await;
                if !ok {
                    // Fail-closed: sockets consumed/dropped inside the failed
                    // upgrade; session must not continue in any other mode.
                    break 'conn;
                }
                let (Some(new_client), Some(new_upstream)) = (new_client, new_upstream) else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "TLS upgrade state mismatch",
                    ));
                };
                client_stream = Some(new_client);
                upstream_stream = Some(new_upstream);
                // Continue 'conn: the next iteration re-splits both legs over
                // the TLS transports and re-enters the unchanged relay loop.
            }
        }
    }

    // Drain remaining (skipped when E4 requested a hard close so held/queued
    // client data can never reach upstream after a denial). Also skipped when
    // a failed TLS upgrade consumed a socket (Option is None).
    if !close_requested {
        let (cur_client, cur_upstream) = match (client_stream.take(), upstream_stream.take()) {
            (Some(c), Some(u)) => (c, u),
            _ => {
                debug!("FAZ H: socket consumed by failed TLS upgrade - nothing left to drain");
                return Ok(());
            }
        };
        let (_client_read, mut client_write) = tokio::io::split(cur_client);
        let (mut upstream_write, _upstream_read) = cur_upstream;
        tls_upgrade_requested = false;
        let _ = drain_client_buffer_active(DrainClientCtx {
            client_closed: &AtomicBool::new(false),
            upstream_closed: &AtomicBool::new(false),
            buf: &mut client_buf,
            decoder: &mut client_decoder,
            state: &mut conn_state,
            session: &mut session_state,
            registry: &mut prepared_registry,
            catalog_scope_tainted: &mut catalog_scope_tainted,
            pending_queue: &mut pending_queue,
            long_data_max,
            global_next: &mut global_next_seq,
            upstream_writer: &mut upstream_write,
            client_writer: &mut client_write,
            tx: &event_tx,
            config: &config,
            links: links.as_ref(),
            tracker: &mut engine_tracker,
            fresh_memo: &mut fresh_resolve_memo,
            close_requested: &mut close_requested,
            tls_upgrade_requested: &mut tls_upgrade_requested,
        })
        .await;
        let _ = drain_server_buffer_active(DrainServerCtx {
            buf: &mut server_buf,
            upstream_writer: &mut upstream_write,
            decoder: &mut server_decoder,
            state: &mut conn_state,
            session: &mut session_state,
            registry: &mut prepared_registry,
            pending_queue: &mut pending_queue,
            global_next: &mut global_next_seq,
            client_writer: &mut client_write,
            tx: &event_tx,
            config: &config,
            links: links.as_ref(),
            tracker: &mut engine_tracker,
            fresh_memo: &mut fresh_resolve_memo,
        })
        .await;
        // Split halves drop here (no unsplit needed): both halves dropping
        // closes the stream, which is exactly what the session end means.
    }

    Ok(())
}

/// COM_FIELD_LIST is a wire identifier, not SQL: never interpolate it into SQL.
pub(crate) fn field_list_effects(
    payload: &[u8],
    session: &MySqlSessionState,
) -> Result<axis_contract::EffectSet, &'static str> {
    let bytes = payload.get(1..).ok_or("malformed_field_list")?;
    let end = bytes
        .iter()
        .position(|b| *b == 0)
        .ok_or("malformed_field_list")?;
    let table = decode_sql_bytes(&bytes[..end], session.charset_client)
        .map_err(|_| "field_list_charset_decode")?;
    if table.is_empty() || bytes[end + 1..].contains(&0) {
        return Err("malformed_field_list");
    }
    let mut target = axis_contract::Target::new(axis_contract::TargetKind::Table, table);
    target.db.clone_from(&session.active_database);
    Ok(crate::effects::wire_effect(
        target,
        axis_contract::Effect::Read,
    ))
}

pub struct DrainClientCtx<'a> {
    pub upstream_closed: &'a AtomicBool,
    pub client_closed: &'a AtomicBool,
    pub buf: &'a mut Vec<u8>,
    pub decoder: &'a mut FrameDecoder,
    pub state: &'a mut ConnectionState,
    pub session: &'a mut MySqlSessionState,
    pub registry: &'a mut PreparedRegistry,
    pub catalog_scope_tainted: &'a mut bool,
    pub pending_queue: &'a mut VecDeque<PendingKind>,
    pub long_data_max: usize,
    pub global_next: &'a mut u8,
    pub upstream_writer: &'a mut RelayChannel,
    pub client_writer: &'a mut crate::tls_stream::ClientWriteHalf,
    pub tx: &'a mpsc::Sender<ObservedEvent>,
    pub config: &'a TapConfig,
    /// Phase E links (None when engine-safety disabled).
    pub links: Option<&'a TapSessionLinks>,
    pub tracker: &'a mut TransactionEngineTracker,
    /// Faz E.3 (O8-FRESH): per-transaction set of tables already resolved
    /// authoritatively (see relay_session_linked). Shared with DrainServerCtx
    /// so tx-boundary handlers can clear it.
    pub fresh_memo: &'a mut HashSet<(String, String)>,
    pub close_requested: &'a mut bool,
    /// FAZ H: set when the client's SSLRequest was relayed upstream (TLS
    /// termination configured); the drain then returns so the relay loop can
    /// run the dual TLS upgrade before any further plaintext reads.
    pub tls_upgrade_requested: &'a mut bool,
}

async fn drain_client_buffer_active(ctx: DrainClientCtx<'_>) -> std::io::Result<()> {
    let DrainClientCtx {
        client_closed,
        upstream_closed,
        buf,
        decoder,
        state,
        session,
        registry,
        catalog_scope_tainted,
        pending_queue,
        long_data_max,
        global_next,
        upstream_writer,
        client_writer,
        tx,
        config,
        links,
        tracker,
        fresh_memo,
        close_requested,
        tls_upgrade_requested,
    } = ctx;
    loop {
        if buf.len() < 4 {
            if let Ok(None) = decoder.decode(buf) {
                break;
            }
            break;
        }
        let actual = buf[3];
        let phase = state.phase();
        let is_new_command_reset =
            phase == crate::connection_state::ConnectionPhase::CommandReady && actual == 0;
        let expected = if is_new_command_reset {
            0
        } else {
            *global_next
        };
        let seq_mismatch = if is_new_command_reset {
            false
        } else {
            actual != expected
        };
        decoder.set_expected_sequence(actual);
        match decoder.decode(buf) {
            Ok(Some((packet, consumed))) => {
                let phase_before = state.phase();
                let is_command_phase =
                    phase_before == crate::connection_state::ConnectionPhase::CommandReady;
                if !is_command_phase && !state.accepts_client_packet(&packet.payload, seq_mismatch)
                {
                    *close_requested = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unexpected or malformed handshake packet",
                    ));
                }
                let (recognized, unknown) = if is_command_phase && !packet.payload.is_empty() {
                    let raw = packet.payload[0];
                    match CommandCode::from_byte(raw) {
                        Some(c) => (Some(c), false),
                        None => (None, true),
                    }
                } else {
                    (None, false)
                };

                let gate_session_id = upstream_writer.session_id().to_owned();
                let scope_was_tainted = *catalog_scope_tainted;
                let mut approved_receipt = None;
                let mut gate_decision = None;
                let mut prepare_admission = None;
                let gate_epochs = upstream_writer.permits()?.epochs();
                let mut should_forward: bool;
                let mut synthesized_err: Option<Vec<u8>> = None;
                let mut control_reason: Option<String> = None;
                let mut statement_reason: Option<String> = None;
                let mut statement_masked: Option<String> = None;
                let mut event_override: Option<crate::connection_state::ConnectionEvent> = None;
                // FAZ F (F1): when set, forward this rewritten client payload
                // instead of the raw bytes (capability stripping).
                let mut rewritten_forward: Option<Vec<u8>> = None;

                // Classify event (may be overridden for deny cases)
                let event =
                    state.classify_packet(Direction::ClientToServer, &packet.payload, recognized);
                // Handshake-leg TLS handling. Two INDEPENDENT triggers:
                //
                // 1. SSLRequest — conditionally accepted since Faz H
                //    (O-G1-TLS): with `config.tls = Some` the packet is
                //    relayed upstream verbatim and the dual TLS upgrade runs
                //    (see the branch below and `perform_tls_upgrade`).
                //    WITHOUT TLS config (default profile) the SSLRequest is
                //    still denied unconditionally: the tap is a plaintext
                //    relay, the downstream greeting does not advertise
                //    CLIENT_SSL, and an upgrade attempt is an undocumented
                //    client behavior denied fail-closed.
                //
                // 2. plaintext HandshakeResponse (client skipped TLS) — still
                //    opt-in via `require_client_cert` (default false keeps
                //    plaintext-relay deployments working; semantics UNCHANGED
                //    in Faz H, mTLS is a separate mechanism).
                let mut tls_enforced_deny: Option<Vec<u8>> = None;
                let mut charset_deny: Option<Vec<u8>> = None;
                if matches!(
                    event,
                    crate::connection_state::ConnectionEvent::ClientSslRequest
                ) && config.tls.is_some()
                {
                    // FAZ H (O-G1-TLS): TLS termination IS configured. The
                    // SSLRequest is relayed upstream VERBATIM (seq symmetry:
                    // greeting 0, SSLRequest 1, HandshakeResponse 2 on BOTH
                    // legs - no seq rewriting needed anywhere), the state
                    // machine moves ServerHandshakeSent -> TlsUpgradeRequested
                    // via the normal observe below, and the drain returns so
                    // the relay loop can run the dual TLS upgrade
                    // (downstream accept + upstream re-encryption) before any
                    // further bytes are read. Bytes pipelined behind the
                    // SSLRequest in the same TCP segment are pre-fed into the
                    // rustls ServerConnection (no byte loss; invalid records
                    // fail the handshake -> fail-closed).
                    *tls_upgrade_requested = true;
                    info!("FAZ H: SSLRequest accepted (TLS termination configured) - relaying upstream verbatim, starting dual TLS upgrade");
                } else if matches!(
                    event,
                    crate::connection_state::ConnectionEvent::ClientSslRequest
                ) {
                    let err_seq = packet.sequence_id.wrapping_add(1);
                    let msg = "BLOCKED by AXIS: TLS upgrade denied - tap cannot terminate TLS (SSLRequest always rejected in v1)";
                    tls_enforced_deny =
                        Some(crate::error::encode_err_packet(1047, "HY000", msg, err_seq));
                    if let Some(lks) = links {
                        emit_audit(
                            lks,
                            AuditEvent::SecurityBlocked {
                                kind: "ssl_request_denied".to_string(),
                                detail: msg.to_string(),
                                statement_digest: None,
                                active_database: session.active_database.clone(),
                            },
                        );
                    }
                    info!(
                        decision = "BLOCK",
                        close = true,
                        "SSLRequest denied unconditionally (ERR+close, 0 bytes upstream)"
                    );
                    *close_requested = true;
                } else if config.require_client_cert
                    && matches!(
                        event,
                        crate::connection_state::ConnectionEvent::ClientHandshakeResponse
                    )
                {
                    let err_seq = packet.sequence_id.wrapping_add(1);
                    let msg = "BLOCKED by AXIS: plaintext handshake denied - TLS required (require_client_cert=true)";
                    tls_enforced_deny =
                        Some(crate::error::encode_err_packet(1047, "HY000", msg, err_seq));
                    if let Some(lks) = links {
                        emit_audit(
                            lks,
                            AuditEvent::SecurityBlocked {
                                kind: "tls_required".to_string(),
                                detail: msg.to_string(),
                                statement_digest: None,
                                active_database: session.active_database.clone(),
                            },
                        );
                    }
                    info!(decision = "BLOCK", close = true, "FAZ G.1.2: strict TLS enforcement denied plaintext handshake (ERR+close, 0 bytes upstream)");
                    *close_requested = true;
                }
                // If this is a handshake response, extract caps/charset/db and update session
                // (skipped entirely under G.1.2 enforcement-deny: no session
                // mutation for a handshake that will never reach upstream).
                if tls_enforced_deny.is_none()
                    && matches!(
                        event,
                        crate::connection_state::ConnectionEvent::ClientHandshakeResponse
                    )
                {
                    if let Some((caps, charset, db)) = parse_handshake_response(&packet.payload) {
                        // Parse-state gate: charset ids that AXIS does not decode
                        // as their own family are re-labelled utf8mb4 by
                        // charset_id_to_name, so the SQL bytes would be split and
                        // quoted under a model the server does not use (the
                        // 0xBF 0x5C class of bugs). The connection is refused
                        // instead of being mislabelled.
                        if crate::security::charset_family(charset).is_none() {
                            let err_seq = packet.sequence_id.wrapping_add(1);
                            let msg = format!(
                                "BLOCKED by AXIS: handshake charset id {charset} is not a character set AXIS decodes (allowed families: latin1, utf8mb3, utf8mb4, binary)"
                            );
                            charset_deny = Some(crate::error::encode_err_packet(
                                1047, "HY000", &msg, err_seq,
                            ));
                            if let Some(lks) = links {
                                emit_audit(
                                    lks,
                                    AuditEvent::SecurityBlocked {
                                        kind: "charset_unsupported".to_string(),
                                        detail: msg.clone(),
                                        statement_digest: None,
                                        active_database: session.active_database.clone(),
                                    },
                                );
                            }
                            info!(decision = "BLOCK", close = true, charset = %charset,
                                "parse-state gate: handshake charset refused (ERR+close, 0 bytes upstream)");
                            *close_requested = true;
                        } else {
                            session.client_capabilities = caps;
                            session.effective_capabilities = caps; // simplified
                            session.charset_client = charset;
                            session.character_set_client_str =
                                charset_id_to_name(charset).to_string();
                            if let Some(db_name) = db {
                                session.active_database = Some(db_name);
                            }
                            info!(caps=%caps, charset=%charset, db=?session.active_database, "handshake response parsed");
                        }
                    }
                    // FAZ F (F1 upstream leg, MUST): clear CLIENT_LOCAL_FILES
                    // before the bytes reach upstream, even when both ends
                    // advertise it. The session view is updated to the
                    // stripped set so effective_caps never claims LOCAL.
                    if let Some(stripped) =
                        crate::security::rewrite_client_handshake_payload_strip_local(
                            &packet.payload,
                        )
                    {
                        if let Some((caps2, _, _)) = parse_handshake_response(&stripped) {
                            session.client_capabilities = caps2;
                            session.effective_capabilities = caps2;
                        } else {
                            session.client_capabilities &= !crate::session::CLIENT_LOCAL_FILES;
                            session.effective_capabilities &= !crate::session::CLIENT_LOCAL_FILES;
                        }
                        if let Some(lks) = links {
                            emit_audit(
                                lks,
                                AuditEvent::SecurityBlocked {
                                    kind: "capability_stripped".to_string(),
                                    detail: "CLIENT_LOCAL_FILES cleared (client handshake)"
                                        .to_string(),
                                    statement_digest: None,
                                    active_database: session.active_database.clone(),
                                },
                            );
                        }
                        info!("FAZ F: stripped CLIENT_LOCAL_FILES from client handshake response (upstream leg)");
                        // Re-frame: same length, same seq, new payload.
                        let seq = packet.sequence_id;
                        let len = stripped.len();
                        let mut raw = Vec::with_capacity(4 + len);
                        raw.push((len & 0xFF) as u8);
                        raw.push(((len >> 8) & 0xFF) as u8);
                        raw.push(((len >> 16) & 0xFF) as u8);
                        raw.push(seq);
                        raw.extend_from_slice(&stripped);
                        rewritten_forward = Some(raw);
                    }
                }
                // NOTE: the former F1 "strip CLIENT_LOCAL_FILES from an SSL
                // request forwarded upstream" block is GONE: SSLRequest is now
                // denied unconditionally above, so an SSL request can never
                // reach upstream and there is nothing left to rewrite.

                // Phase B/C/D: intercept commands in command phase
                if is_command_phase && (packet.is_continuation || !pending_queue.is_empty()) {
                    should_forward = false;
                    *close_requested = true;
                    synthesized_err = Some(synthesize_policy_block(
                        packet.sequence_id.wrapping_add(1),
                        "BLOCKED by AXIS: incomplete command or command pending upstream response",
                    ));
                } else if is_command_phase {
                    match recognized {
                        Some(CommandCode::ChangeUser) => {
                            // Part 04 §12: DENY
                            should_forward = false;
                            let err_seq = packet.sequence_id.wrapping_add(1);
                            let msg = "BLOCKED by AXIS: COM_CHANGE_USER denied in v1 - require new connection";
                            let err_pkt =
                                crate::error::encode_err_packet(1047, "HY000", msg, err_seq);
                            synthesized_err = Some(err_pkt);
                            // Override event to avoid AuthInProgress transition
                            event_override =
                                Some(crate::connection_state::ConnectionEvent::ClientCommand {
                                    raw_byte: Some(0x11),
                                });
                            info!(
                                decision = "BLOCK",
                                command = "COM_CHANGE_USER",
                                "denied COM_CHANGE_USER"
                            );
                        }
                        Some(CommandCode::Ping) => {
                            let sql = "COM_PING".to_owned();
                            let effects = crate::effects::ping_effects();
                            let mut cls = crate::classifier::classify_mysql_sql("SELECT 1", "")
                                .expect("constant valid health query");
                            cls.sql_normalized.clone_from(&sql);
                            let result = config.mysql_policy.evaluate_effects(
                                &cls,
                                &sql,
                                MysqlDecisionPhase::ComQuery,
                                &MysqlPolicyOptions::default(),
                                effects,
                            );
                            if result.decision == Decision::Allow {
                                gate_decision = Some(crate::execution_gate::seal(
                                    &cls,
                                    &sql,
                                    result.effects.clone(),
                                    MysqlDecisionPhase::ComQuery,
                                    config,
                                    gate_epochs,
                                )?);
                            }
                            should_forward =
                                packet.payload.len() == 1 && result.decision == Decision::Allow;
                            if !should_forward {
                                synthesized_err = Some(synthesize_policy_block(
                                    packet.sequence_id.wrapping_add(1),
                                    "BLOCKED by AXIS: COM_PING denied or malformed",
                                ));
                            }
                        }
                        Some(CommandCode::InitDb) => {
                            // COM_INIT_DB payload: 0x02 + db name bytes
                            let db_bytes = if packet.payload.len() > 1 {
                                &packet.payload[1..]
                            } else {
                                &[][..]
                            };
                            let decoded = decode_sql_bytes(db_bytes, session.charset_client);
                            match decoded {
                                Ok(db_name) => {
                                    if let Some(deny) =
                                        crate::policy_bridge::mysql_database_security_hard_deny(
                                            &db_name,
                                        )
                                    {
                                        should_forward = false;
                                        let err_seq = packet.sequence_id.wrapping_add(1);
                                        let msg = format!(
                                            "BLOCKED by AXIS invariant: database '{}' not allowed ({})",
                                            db_name, deny.reason_code
                                        );
                                        let err_pkt = crate::error::encode_err_packet(
                                            1044, "42000", &msg, err_seq,
                                        );
                                        synthesized_err = Some(err_pkt);
                                        info!(
                                            decision = "BLOCK",
                                            reason_code = deny.reason_code,
                                            matched_rule = deny.matched_rule,
                                            db = %db_name,
                                            "COM_INIT_DB database invariant denied"
                                        );
                                    } else {
                                        let mut target = axis_contract::Target::new(
                                            axis_contract::TargetKind::Schema,
                                            &db_name,
                                        );
                                        target.db = Some(db_name.clone());
                                        let effects = crate::effects::wire_effect(
                                            target,
                                            axis_contract::Effect::SessionState,
                                        );
                                        let mut cls =
                                            crate::classifier::classify_mysql_sql("USE db", "")
                                                .expect("constant valid session query");
                                        cls.sql_normalized = "COM_INIT_DB".to_owned();
                                        let result = config.mysql_policy.evaluate_effects(
                                            &cls,
                                            "COM_INIT_DB",
                                            MysqlDecisionPhase::ComQuery,
                                            &MysqlPolicyOptions::default(),
                                            effects,
                                        );
                                        if result.decision == Decision::Allow {
                                            gate_decision = Some(crate::execution_gate::seal(
                                                &cls,
                                                "COM_INIT_DB",
                                                result.effects.clone(),
                                                MysqlDecisionPhase::ComQuery,
                                                config,
                                                gate_epochs,
                                            )?);
                                        }
                                        should_forward = result.decision == Decision::Allow;
                                        if should_forward {
                                            pending_queue.push_back(PendingKind::InitDb(db_name));
                                        } else {
                                            synthesized_err = Some(synthesize_policy_block(
                                                packet.sequence_id.wrapping_add(1),
                                                &format!(
                                                    "BLOCKED by AXIS: COM_INIT_DB {}",
                                                    result.reason_code
                                                ),
                                            ));
                                        }
                                    }
                                }
                                Err(e) => {
                                    should_forward = false;
                                    let err_seq = packet.sequence_id.wrapping_add(1);
                                    let err_pkt = crate::error::encode_err_packet(
                                        1044,
                                        "42000",
                                        &format!("BLOCKED by AXIS: charset decode failed: {}", e),
                                        err_seq,
                                    );
                                    synthesized_err = Some(err_pkt);
                                }
                            }
                        }
                        Some(CommandCode::Query) => {
                            let payload_with_cmd = &packet.payload;
                            let policy_options = mysql_policy_options(config);
                            // Parse-state startup gate: prove once per session
                            // that the session being relayed parses SQL the way
                            // tokenizer.rs and effects.rs assume. A session can
                            // inherit a parse-affecting state from the server
                            // without ever issuing a SET (GLOBAL sql_mode,
                            // init_connect), and AXIS cannot see that from the
                            // wire. The proof needs the introspection
                            // connection, so it follows the documented
                            // AXIS_MYSQL_ENGINE_SAFETY=off opt-out; Unknown and
                            // Unsafe both fail the session closed.
                            let parse_state_gate = if config.engine_safety.enabled {
                                links.map(|lks| lks.resolver.parse_state_gate())
                            } else {
                                None
                            };
                            let parse_state_gate = match parse_state_gate {
                                Some(future) => Some(future.await),
                                None => None,
                            };
                            match decide_com_query_with_catalog(
                                payload_with_cmd,
                                session,
                                &config.mysql_policy,
                                &policy_options,
                                links
                                    .filter(|_| !*catalog_scope_tainted)
                                    .map(|lks| lks.resolver.as_ref()),
                            )
                            .await
                            {
                                Ok(mut decision) => {
                                    if let Some(gate) = parse_state_gate.filter(|gate| {
                                        *gate != crate::engine_metadata::ParseStateGate::Safe
                                    }) {
                                        info!(
                                            gate = gate.as_str(),
                                            "PARSE STATE: startup gate failed closed (ERR+close)"
                                        );
                                        if let Some(lks) = links {
                                            emit_audit(
                                                lks,
                                                AuditEvent::SecurityBlocked {
                                                    kind: "parse_state_startup".to_string(),
                                                    detail: format!(
                                                        "session parse state is not provable as parse-neutral (gate={})",
                                                        gate.as_str()
                                                    ),
                                                    statement_digest: None,
                                                    active_database: session.active_database.clone(),
                                                },
                                            );
                                        }
                                        decision.decision = Decision::Block;
                                        decision.reason_code =
                                            "parse_state_startup_gate".to_string();
                                        decision.matched_rule =
                                            crate::security::PARSE_STATE_HARD_DENY_RULE.to_string();
                                        *close_requested = true;
                                    }
                                    // ---- Faz E.1: Engine Safety Contract ----
                                    // Placed AFTER every test/policy override so
                                    // nothing can flip it: O4/O7 hard denies are
                                    // owned by the crate while engine_safety is
                                    // enabled (helper takes no policy input).
                                    if let Some(deny_reason) =
                                        crate::engine_safety::engine_safety_hard_deny(
                                            config.engine_safety.enabled,
                                            decision.statements.len(),
                                            decision.category,
                                        )
                                    {
                                        info!(
                                            reason = %deny_reason,
                                            statements = decision.statements.len(),
                                            "PHASE E.1: engine safety hard-deny (policy-independent)"
                                        );
                                        if let Some(lks) = links {
                                            emit_audit(
                                                lks,
                                                AuditEvent::EngineSafetyHardDeny {
                                                    kind: if deny_reason
                                                        == "engine.multi_statement_hard_deny"
                                                    {
                                                        "multi_statement".to_string()
                                                    } else {
                                                        "unsupported_statement".to_string()
                                                    },
                                                    statement_count: Some(
                                                        decision.statements.len(),
                                                    ),
                                                    statement_digest: config
                                                        .audit_salt()
                                                        .digest(&buf[..consumed]),
                                                    active_database: session
                                                        .active_database
                                                        .clone(),
                                                },
                                            );
                                        }
                                        decision.decision = Decision::Block;
                                        decision.reason_code = deny_reason.to_string();
                                        decision.matched_rule =
                                            "engine_safety.hard_deny".to_string();
                                    }

                                    if decision.decision != Decision::Block {
                                        for (sql, item) in decision
                                            .statements
                                            .iter()
                                            .zip(&decision.statement_decisions)
                                        {
                                            let d = crate::execution_gate::seal_sql(
                                                sql,
                                                item.effects.clone(),
                                                MysqlDecisionPhase::ComQuery,
                                                config,
                                                gate_epochs,
                                                session.active_database.as_deref().unwrap_or(""),
                                            )?;
                                            if gate_decision.as_ref().is_none_or(
                                                |old: &axis_policy::gate::EvaluatedDecision| {
                                                    old.result().decision.severity()
                                                        < d.result().decision.severity()
                                                },
                                            ) {
                                                gate_decision = Some(d);
                                            }
                                        }
                                        if decision.decision == Decision::RequireApproval {
                                            gate_decision = gate_decision.map(|d| {
                                                d.tighten_to_approval(
                                                    "packet effect floor requires approval",
                                                )
                                            });
                                        }
                                    }
                                    info!(
                                        target: "axis_mysql_policy_evidence",
                                        ir_version = axis_contract::IR_VERSION,
                                        wire_hash = %config.audit_salt().digest(&buf[..consumed]),
                                        packet_decision = decision.decision.as_str(),
                                        packet_rule = %decision.matched_rule,
                                        statement_decisions = %serde_json::to_string(&decision.statement_decisions).expect("serialize statement decisions"),
                                        "mysql statement policy evidence",
                                    );

                                    statement_reason =
                                        Some(if decision.decision == Decision::RequireApproval {
                                            "mysql.approval_not_granted".to_owned()
                                        } else {
                                            decision.reason_code.clone()
                                        });
                                    match decision.decision {
                                        Decision::Allow | Decision::RequireApproval => {
                                            let pending_count = pending_queue.len();
                                            let mut approval_reason = (decision.decision
                                                == Decision::RequireApproval)
                                                .then(|| decision.reason_code.clone());
                                            let sql = decision.sql.clone();
                                            if let Some((cid, name)) =
                                                crate::session::parse_set_names(&sql)
                                            {
                                                pending_queue.push_back(PendingKind::Charset(
                                                    cid,
                                                    name.clone(),
                                                ));
                                                info!(charset=%name, id=%cid, "SET NAMES queued pending");
                                            } else if let Some((cid, name)) =
                                                crate::session::parse_set_character_set(&sql)
                                            {
                                                pending_queue.push_back(PendingKind::Charset(
                                                    cid,
                                                    name.clone(),
                                                ));
                                                info!(charset=%name, id=%cid, "SET CHARACTER SET queued pending");
                                            } else if let Some(mode) =
                                                crate::session::parse_sql_mode(&sql)
                                            {
                                                pending_queue
                                                    .push_back(PendingKind::SqlMode(mode.clone()));
                                                info!("SET sql_mode queued pending");
                                            } else if let Some(ac) =
                                                crate::session::parse_autocommit(&sql)
                                            {
                                                // Phase E3: SET autocommit=1 while a
                                                // transaction is active is a §15.3.3
                                                // implicit-commit boundary.
                                                if ac
                                                    && session.transaction_active
                                                    && links.is_some()
                                                {
                                                    pending_queue.push_back(
                                                        PendingKind::ImplicitCommit {
                                                            kind: ImplicitCommitKind::AutocommitEnable,
                                                            tx_was_active: session
                                                                .transaction_active,
                                                            statement_digest:
                                                                config.audit_salt().digest(&buf[..consumed]),
                                                        },
                                                    );
                                                    info!("SET autocommit=1 inside active tx: implicit commit boundary queued");
                                                } else {
                                                    pending_queue
                                                        .push_back(PendingKind::Autocommit(ac));
                                                    info!(autocommit=%ac, "SET autocommit queued pending");
                                                }
                                            } else if let Some(db) =
                                                crate::session::is_use_statement(&sql)
                                            {
                                                debug_assert!(is_database_allowed(&db));
                                                pending_queue
                                                    .push_back(PendingKind::Database(db.clone()));
                                                info!(db=%db, "USE db queued pending scope transition");
                                            } else if crate::session::is_begin_statement(&sql) {
                                                // Phase E3: BEGIN while a transaction
                                                // is active commits the current tx and
                                                // starts a new one (§15.3.3).
                                                if session.transaction_active && links.is_some() {
                                                    pending_queue.push_back(
                                                        PendingKind::ImplicitCommit {
                                                            kind: ImplicitCommitKind::TransactionStart,
                                                            tx_was_active: session
                                                                .transaction_active,
                                                            statement_digest:
                                                                config.audit_salt().digest(&buf[..consumed]),
                                                        },
                                                    );
                                                    info!("BEGIN inside active tx: implicit commit boundary queued (prior tx committed, new tx starts)");
                                                } else {
                                                    pending_queue
                                                        .push_back(PendingKind::TransactionBegin);
                                                    info!("BEGIN queued pending");
                                                }
                                            } else if crate::session::is_commit_statement(&sql) {
                                                pending_queue
                                                    .push_back(PendingKind::TransactionCommit);
                                                info!("COMMIT queued pending");
                                            } else if crate::session::is_rollback_statement(&sql) {
                                                pending_queue
                                                    .push_back(PendingKind::TransactionRollback);
                                                info!("ROLLBACK queued pending");
                                            } else {
                                                // generic ALLOW without session change
                                                // ---- Phase E: E1/E2/E3/E4 engine-safety
                                                // evaluation for write/DDL/implicit-commit
                                                // statements (only when links present).
                                                if let Some(lks) =
                                                    links.filter(|_| config.engine_safety.enabled)
                                                {
                                                    let implicit = if session.transaction_active {
                                                        is_implicit_commit_statement(&sql)
                                                    } else {
                                                        None
                                                    };
                                                    let risky_class = decision.category
                                                        == crate::classifier::MysqlCategory::Write
                                                        || decision.category
                                                            == crate::classifier::MysqlCategory::Ddl
                                                        || implicit.is_some();
                                                    if risky_class {
                                                        // E1: resolve engines for referenced tables
                                                        let refs = extract_referenced_tables(&sql);
                                                        let mut tables: Vec<TableEngine> =
                                                            Vec::new();
                                                        let mut introspection_unavailable = false;
                                                        for r in &refs {
                                                            let schema = r
                                                                .schema
                                                                .clone()
                                                                .or_else(|| {
                                                                    session.active_database.clone()
                                                                })
                                                                .unwrap_or_else(|| {
                                                                    config.default_db.clone()
                                                                });
                                                            // Faz E.3 (O8-FRESH): write-path
                                                            // decisions use an authoritative
                                                            // fresh resolve on first touch per
                                                            // explicit transaction (autocommit
                                                            // statements are their own tx ->
                                                            // always fresh). Memo hit -> the tx's
                                                            // earlier authoritative value is
                                                            // reused (cache-served). The fresh
                                                            // override itself degrades to
                                                            // cache-first while the breaker is not
                                                            // Closed (O9 SPEC-lock, see
                                                            // resolve_fresh).
                                                            let memo_key = (
                                                                schema.to_ascii_lowercase(),
                                                                r.table.to_ascii_lowercase(),
                                                            );
                                                            let res = if let Some(resolution) =
                                                                decision.catalog.engine_resolution(
                                                                    &schema, &r.table,
                                                                ) {
                                                                resolution.clone()
                                                            } else if session.transaction_active
                                                                && fresh_memo.contains(&memo_key)
                                                            {
                                                                lks.resolver
                                                                    .resolve(&schema, &r.table)
                                                                    .await
                                                            } else {
                                                                lks.resolver
                                                                    .resolve_fresh(
                                                                        &schema, &r.table,
                                                                    )
                                                                    .await
                                                            };
                                                            if res.source
                                                                == ResolutionSource::Introspection
                                                                && session.transaction_active
                                                            {
                                                                fresh_memo.insert(memo_key);
                                                            }
                                                            if res.source
                                                                == ResolutionSource::BreakerOpen
                                                            {
                                                                introspection_unavailable = true;
                                                            }
                                                            if res.source != ResolutionSource::Cache
                                                            {
                                                                emit_audit(
                                                                    lks,
                                                                    AuditEvent::EngineResolved {
                                                                        schema: res.schema.clone(),
                                                                        table: res.table.clone(),
                                                                        engine: res.engine.clone(),
                                                                        category: res
                                                                            .category
                                                                            .as_str()
                                                                            .to_string(),
                                                                        source: res
                                                                            .source
                                                                            .as_str()
                                                                            .to_string(),
                                                                        elapsed_ms: res.elapsed_ms,
                                                                    },
                                                                );
                                                            }
                                                            tables.push(TableEngine {
                                                                schema: Some(schema),
                                                                table: r.table.clone(),
                                                                engine: res.engine,
                                                                category: res.category,
                                                            });
                                                        }
                                                        // ---- Faz E.2 (O9): circuit breaker Open ----
                                                        // A referenced engine category could not be
                                                        // resolved because the introspection breaker
                                                        // is open: deny NOW with reject-path semantics.
                                                        // SPEC (değiştirilemez): anında deny ERR,
                                                        // approval hold'a hiç girmez, pending slot
                                                        // tüketilmez, bağlantı AÇIK kalır. DDL
                                                        // invalidation da atlanır — statement
                                                        // çalışmayacağı için schema değişmez ve
                                                        // cache geçerli kalır.
                                                        if introspection_unavailable {
                                                            emit_audit(
                                                                lks,
                                                                AuditEvent::IntrospectionFailClosedDeny {
                                                                    statement_digest: config.audit_salt().digest(&buf[..consumed]),
                                                                    active_database: session
                                                                        .active_database
                                                                        .clone(),
                                                                },
                                                            );
                                                            info!(

                                                                "PHASE E.2 (O9): introspection breaker open - write denied fail-closed (no hold, connection alive)"
                                                            );
                                                            let err_seq =
                                                                packet.sequence_id.wrapping_add(1);
                                                            synthesized_err = Some(
                                                                crate::error::encode_err_packet(
                                                                    1142,
                                                                    "42000",
                                                                    "BLOCKED by AXIS: engine.introspection_unavailable_fail_closed (introspection circuit breaker open; statement denied, connection alive)",
                                                                    err_seq,
                                                                ),
                                                            );
                                                        } else {
                                                            // E1(c): synchronous invalidation for
                                                            // DDL BEFORE forward.
                                                            if decision.category
                                                            == crate::classifier::MysqlCategory::Ddl
                                                        {
                                                            for t in &tables {
                                                                if lks.resolver.invalidate(
                                                                    t.schema.as_deref().unwrap_or(""),
                                                                    &t.table,
                                                                ) {
                                                                    emit_audit(
                                                                        lks,
                                                                        AuditEvent::EngineCacheInvalidated {
                                                                            schema: t.schema.clone().unwrap_or_default(),
                                                                            table: t.table.clone(),
                                                                        },
                                                                    );
                                                                    info!(db=%t.schema.clone().unwrap_or_default(), table=%t.table, "PHASE E1(c): engine cache invalidated by DDL before forward");
                                                                }
                                                            }
                                                        }
                                                            // E2 + E3: assess against tx tracker
                                                            let assessment = assess_write(
                                                                tracker, &tables, implicit,
                                                            );
                                                            if assessment.escalate {
                                                                approval_reason = Some(
                                                                    assessment
                                                                        .reason_codes
                                                                        .join(","),
                                                                );
                                                            }
                                                            if let Some(kind) = implicit {
                                                                pending_queue.push_back(PendingKind::ImplicitCommit {
                                                                    kind,
                                                                    tx_was_active: session.transaction_active,
                                                                    statement_digest: config.audit_salt().digest(&buf[..consumed]),
                                                                });
                                                            } else if decision.category == crate::classifier::MysqlCategory::Write {
                                                                pending_queue.push_back(PendingKind::EngineTrack { tables });
                                                            }
                                                        } // end: breaker-open deny else (E.2 O9)
                                                    }
                                                }
                                            }
                                            if let Some(reason) = approval_reason
                                                .filter(|_| synthesized_err.is_none())
                                            {
                                                let err_seq = packet.sequence_id.wrapping_add(1);
                                                if let (Some(lks), Some(policy_id)) =
                                                    (links, decision.effective_policy_id.clone())
                                                {
                                                    let approval = ApprovalPayload::new(
                                                        &buf[..consumed],
                                                        &decision.statements,
                                                        decision.statement_decisions.iter().map(
                                                            |item| {
                                                                (
                                                                    item.statement_index,
                                                                    item.effects.clone(),
                                                                )
                                                            },
                                                        ),
                                                        policy_id,
                                                        ApprovalScope::QueryPacket,
                                                        lks.config.approval_timeout,
                                                    )
                                                    .with_digest_salt(
                                                        &buf[..consumed],
                                                        config.audit_salt(),
                                                    );
                                                    let hold = run_approval_hold(
                                                        lks,
                                                        config.approval_review_tx.as_ref(),
                                                        HeldCommand {
                                                            session_id: &gate_session_id,
                                                            payload: approval,
                                                            sql_evidence: &decision.statements,
                                                            reason_code: &reason,
                                                            err_seq,
                                                        },
                                                        session,
                                                    )
                                                    .await;
                                                    approved_receipt =
                                                        hold.receipt.map(|receipt| {
                                                            PendingApproval::new(receipt, links)
                                                        });
                                                    synthesized_err = hold.err;
                                                    *close_requested = hold.close;
                                                } else {
                                                    synthesized_err = Some(synthesize_approval_required(
                                                        err_seq, &format!("REQUIRE_APPROVAL by AXIS policy: {reason}"),
                                                    ));
                                                }
                                            }
                                            should_forward = synthesized_err.is_none();
                                            if should_forward
                                                && decision
                                                    .statement_decisions
                                                    .iter()
                                                    .any(|item| may_shadow_relations(&item.effects))
                                            {
                                                *catalog_scope_tainted = true;
                                            }
                                            if !should_forward {
                                                pending_queue.truncate(pending_count);
                                            }
                                        }
                                        Decision::Block => {
                                            should_forward = false;
                                            let err_seq = packet.sequence_id.wrapping_add(1);
                                            let prefix = if decision.matched_rule
                                                == "engine_safety.hard_deny"
                                            {
                                                "BLOCKED by AXIS engine safety"
                                            } else {
                                                "BLOCKED by AXIS policy"
                                            };
                                            let msg = format!(
                                                "{}: {} ({})",
                                                prefix, decision.reason_code, decision.matched_rule
                                            );
                                            let err_pkt = synthesize_policy_block(err_seq, &msg);
                                            synthesized_err = Some(err_pkt);
                                            // FAZ F audit: FileIo / LOCAL INFILE
                                            // upstream denies are security-relevant.
                                            if decision.category
                                                == crate::classifier::MysqlCategory::FileIo
                                            {
                                                let is_local = crate::security::is_load_data_local(
                                                    &decision.sql,
                                                );
                                                if let Some(lks) = links {
                                                    emit_audit(
                                                        lks,
                                                        AuditEvent::SecurityBlocked {
                                                            kind: if is_local {
                                                                "local_infile_upstream".to_string()
                                                            } else {
                                                                "file_io".to_string()
                                                            },
                                                            detail: decision.reason_code.clone(),
                                                            statement_digest: Some(
                                                                config
                                                                    .audit_salt()
                                                                    .digest(&buf[..consumed]),
                                                            ),
                                                            active_database: session
                                                                .active_database
                                                                .clone(),
                                                        },
                                                    );
                                                }
                                                info!(
                                                    decision = "BLOCK",
                                                    category = "FILE_IO",
                                                    is_local = is_local,

                                                    "FAZ F: blocked FileIo/LOCAL INFILE upstream (COM_QUERY)"
                                                );
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    should_forward = false;
                                    let err_seq = packet.sequence_id.wrapping_add(1);
                                    let msg = format!("BLOCKED by AXIS: classified error {:?}", e);
                                    let err_pkt = synthesize_policy_block(err_seq, &msg);
                                    synthesized_err = Some(err_pkt);
                                }
                            }
                        }
                        Some(CommandCode::StmtPrepare) => {
                            // Faz 6.3B: PREPARE executes no SQL. It is admitted as
                            // PrepareOnly unless a policy-independent invariant
                            // denies it; write/DDL/approval policy runs at EXECUTE.
                            match admit_prepare(&packet.payload, session, "") {
                                Ok(mut dec) => {
                                    // Faz E.1: Engine Safety Contract for prepared
                                    // statements (Unsupported is crate-owned deny).
                                    if let Some(deny_reason) =
                                        crate::engine_safety::engine_safety_hard_deny(
                                            config.engine_safety.enabled,
                                            1,
                                            dec.category,
                                        )
                                    {
                                        info!(reason = %deny_reason, "PHASE E.1: engine safety hard-deny at PREPARE");
                                        if let Some(lks) = links {
                                            emit_audit(
                                                lks,
                                                AuditEvent::EngineSafetyHardDeny {
                                                    kind: "unsupported_statement".to_string(),
                                                    statement_count: Some(1),
                                                    statement_digest: config
                                                        .audit_salt()
                                                        .digest(&buf[..consumed]),
                                                    active_database: session
                                                        .active_database
                                                        .clone(),
                                                },
                                            );
                                        }
                                        dec.decision = Decision::Block;
                                        dec.reason_code = deny_reason.to_string();
                                    }
                                    statement_reason = Some(dec.reason_code.clone());
                                    if dec.decision == Decision::Allow {
                                        prepare_admission =
                                            Some(crate::prepare_only::PrepareAdmission::admit(
                                                &dec,
                                                &buf[..consumed],
                                            )?);
                                        should_forward = true;
                                        pending_queue.push_back(PendingKind::Prepare(dec.sql));
                                    } else {
                                        should_forward = false;
                                        let err_seq = packet.sequence_id.wrapping_add(1);
                                        let msg = format!(
                                            "BLOCKED by AXIS policy: {} ({})",
                                            dec.reason_code,
                                            dec.category.as_str()
                                        );
                                        synthesized_err = Some(crate::error::encode_err_packet(
                                            1142, "42000", &msg, err_seq,
                                        ));
                                        // FAZ F (F1/F2): prepared FileIo never
                                        // reaches upstream (stronger than hold).
                                        if dec.category == crate::classifier::MysqlCategory::FileIo
                                        {
                                            if let Some(lks) = links {
                                                emit_audit(
                                                    lks,
                                                    AuditEvent::SecurityBlocked {
                                                        kind: "local_infile_upstream".to_string(),
                                                        detail: format!(
                                                            "prepare denied: {}",
                                                            dec.reason_code
                                                        ),
                                                        statement_digest: Some(
                                                            config
                                                                .audit_salt()
                                                                .digest(&buf[..consumed]),
                                                        ),
                                                        active_database: session
                                                            .active_database
                                                            .clone(),
                                                    },
                                                );
                                            }
                                            info!(
                                                decision = "BLOCK",
                                                category = "FILE_IO",

                                                "FAZ F: blocked FileIo/LOCAL INFILE at PREPARE (COM_QUERY dışı yol)"
                                            );
                                        }
                                    }
                                }
                                Err(e) => {
                                    should_forward = false;
                                    let err_seq = packet.sequence_id.wrapping_add(1);
                                    let err_pkt = synthesize_policy_block(
                                        err_seq,
                                        &format!("BLOCKED prepare: {}", e),
                                    );
                                    synthesized_err = Some(err_pkt);
                                }
                            }
                        }
                        Some(CommandCode::StmtExecute) => {
                            let policy_options = mysql_policy_options(config);
                            match decide_execute_with_policy(
                                &packet.payload,
                                registry,
                                session,
                                "",
                                &config.mysql_policy,
                                &policy_options,
                            ) {
                                Ok(mut dec) => {
                                    if let Some(lks) = links.filter(|_| {
                                        !*catalog_scope_tainted
                                            && catalog_charset_known(session, &dec.sql)
                                    }) {
                                        if let Some(result) = evaluate_prepared_catalog(
                                            &lks.resolver,
                                            &config.mysql_policy,
                                            &policy_options,
                                            MysqlDecisionPhase::Execute,
                                            &dec.sql,
                                            &dec.effects,
                                        )
                                        .await
                                        {
                                            dec.decision = result.decision;
                                            dec.reason_code = result.reason_code;
                                            dec.matched_rule = result.matched_rule;
                                            dec.effective_policy_id = result.effective_policy_id;
                                            dec.effects = result.effects;
                                        }
                                    }
                                    // Faz E.1: Engine Safety Contract at EXECUTE
                                    // (canonical_sql is re-classified here).
                                    if let Some(deny_reason) =
                                        crate::engine_safety::engine_safety_hard_deny(
                                            config.engine_safety.enabled,
                                            1,
                                            dec.category,
                                        )
                                    {
                                        info!(reason = %deny_reason, "PHASE E.1: engine safety hard-deny at EXECUTE");
                                        if let Some(lks) = links {
                                            emit_audit(
                                                lks,
                                                AuditEvent::EngineSafetyHardDeny {
                                                    kind: "unsupported_statement".to_string(),
                                                    statement_count: Some(1),
                                                    statement_digest: config
                                                        .audit_salt()
                                                        .digest(&buf[..consumed]),
                                                    active_database: session
                                                        .active_database
                                                        .clone(),
                                                },
                                            );
                                        }
                                        dec.decision = Decision::Block;
                                        dec.reason_code = deny_reason.to_string();
                                    }
                                    if dec.decision != Decision::Block {
                                        gate_decision = Some(crate::execution_gate::seal_sql(
                                            &dec.sql,
                                            dec.effects.clone(),
                                            if recognized == Some(CommandCode::StmtPrepare) {
                                                MysqlDecisionPhase::Prepare
                                            } else {
                                                MysqlDecisionPhase::Execute
                                            },
                                            config,
                                            gate_epochs,
                                            session.active_database.as_deref().unwrap_or(""),
                                        )?);
                                        if dec.decision == Decision::RequireApproval {
                                            gate_decision = gate_decision.map(|d| {
                                                d.tighten_to_approval(
                                                    "prepared effect floor requires approval",
                                                )
                                            });
                                        }
                                    }
                                    statement_reason =
                                        Some(if dec.decision == Decision::RequireApproval {
                                            "mysql.approval_not_granted".to_owned()
                                        } else {
                                            dec.reason_code.clone()
                                        });
                                    statement_masked = Some(
                                        crate::masking::MYSQL_SQL_MASKER
                                            .mask(&dec.sql, &MaskContext::default())
                                            .as_str()
                                            .to_owned(),
                                    );
                                    match dec.decision {
                                        Decision::Allow => {
                                            should_forward = true;
                                        }
                                        Decision::Block => {
                                            should_forward = false;
                                            let err_seq = packet.sequence_id.wrapping_add(1);
                                            let err_pkt = crate::error::encode_err_packet(
                                                1142,
                                                "42000",
                                                &format!(
                                                    "BLOCKED by AXIS policy: {} (drift={})",
                                                    dec.reason_code, dec.drift_detected
                                                ),
                                                err_seq,
                                            );
                                            synthesized_err = Some(err_pkt);
                                            if dec.category
                                                == crate::classifier::MysqlCategory::FileIo
                                            {
                                                if let Some(lks) = links {
                                                    emit_audit(
                                                        lks,
                                                        AuditEvent::SecurityBlocked {
                                                            kind: "local_infile_upstream"
                                                                .to_string(),
                                                            detail: format!(
                                                                "execute denied: {}",
                                                                dec.reason_code
                                                            ),
                                                            statement_digest: Some(
                                                                config
                                                                    .audit_salt()
                                                                    .digest(&buf[..consumed]),
                                                            ),
                                                            active_database: session
                                                                .active_database
                                                                .clone(),
                                                        },
                                                    );
                                                }
                                                info!(
                                                    decision = "BLOCK",
                                                    category = "FILE_IO",
                                                    "FAZ F: blocked FileIo at EXECUTE"
                                                );
                                            }
                                        }
                                        Decision::RequireApproval => {
                                            if let Some(lks) = links {
                                                // Phase E4: pre-execution hold for
                                                // prepared statements too.
                                                let approval = ApprovalPayload::new(
                                                    &buf[..consumed],
                                                    std::slice::from_ref(&dec.sql),
                                                    [(0, dec.effects.clone())],
                                                    dec.effective_policy_id.clone().ok_or_else(
                                                        || {
                                                            crate::execution_gate::denied(
                                                                "missing approval policy",
                                                            )
                                                        },
                                                    )?,
                                                    ApprovalScope::Execute,
                                                    lks.config.approval_timeout,
                                                )
                                                .with_digest_salt(
                                                    &buf[..consumed],
                                                    config.audit_salt(),
                                                );
                                                let hold = run_approval_hold(
                                                    lks,
                                                    config.approval_review_tx.as_ref(),
                                                    HeldCommand {
                                                        session_id: &gate_session_id,
                                                        payload: approval,
                                                        sql_evidence: std::slice::from_ref(
                                                            &dec.sql,
                                                        ),
                                                        reason_code: &dec.reason_code,
                                                        err_seq: packet.sequence_id.wrapping_add(1),
                                                    },
                                                    session,
                                                )
                                                .await;
                                                approved_receipt = hold.receipt.map(|receipt| {
                                                    PendingApproval::new(receipt, links)
                                                });
                                                if hold.forward {
                                                    should_forward = true;
                                                } else {
                                                    should_forward = false;
                                                    synthesized_err = hold.err;
                                                    *close_requested = hold.close;
                                                }
                                            } else {
                                                should_forward = false;
                                                let err_seq = packet.sequence_id.wrapping_add(1);
                                                let err_pkt = crate::error::encode_err_packet(
                                                    1142,
                                                    "HY000",
                                                    &format!(
                                                        "AXIS approval required: {}",
                                                        dec.reason_code
                                                    ),
                                                    err_seq,
                                                );
                                                synthesized_err = Some(err_pkt);
                                            }
                                        }
                                    }
                                    if should_forward && may_shadow_relations(&dec.effects) {
                                        *catalog_scope_tainted = true;
                                    }
                                }
                                Err(e) => {
                                    should_forward = false;
                                    let err_seq = packet.sequence_id.wrapping_add(1);
                                    let (code, state_code) = if e.contains("unknown_statement") {
                                        (1243, "HY000")
                                    } else {
                                        (1142, "42000")
                                    };
                                    let err_pkt = crate::error::encode_err_packet(
                                        code,
                                        state_code,
                                        &format!("BLOCKED by AXIS: {}", e),
                                        err_seq,
                                    );
                                    synthesized_err = Some(err_pkt);
                                }
                            }
                        }
                        Some(CommandCode::StmtClose) => {
                            if packet.payload.len() >= 5 {
                                let sid = u32::from_le_bytes([
                                    packet.payload[1],
                                    packet.payload[2],
                                    packet.payload[3],
                                    packet.payload[4],
                                ]);
                                registry.remove(sid);
                            }
                            should_forward = packet.payload.len() == 5;
                        }
                        Some(CommandCode::StmtReset) => {
                            if packet.payload.len() >= 5 {
                                let sid = u32::from_le_bytes([
                                    packet.payload[1],
                                    packet.payload[2],
                                    packet.payload[3],
                                    packet.payload[4],
                                ]);
                                if let Some(entry) = registry.get_mut(sid) {
                                    entry.long_data.clear();
                                }
                            }
                            should_forward = packet.payload.len() == 5;
                        }
                        Some(CommandCode::StmtSendLongData) => {
                            // F-M02 (Faz 6.3B, accepted risk): long data for an
                            // admitted PrepareOnly statement reaches upstream
                            // before any EXECUTE decision. It is not buffered;
                            // exposure is bounded by `long_data_max` per
                            // statement, the server executes nothing for it, and
                            // any EXECUTE of a statement with long data is denied
                            // (PreparedParameterDependent/Block).
                            if packet.payload.len() < 7 {
                                should_forward = false;
                                let err_seq = packet.sequence_id.wrapping_add(1);
                                let err_pkt = synthesize_policy_block(
                                    err_seq,
                                    "BLOCKED: malformed COM_STMT_SEND_LONG_DATA",
                                );
                                synthesized_err = Some(err_pkt);
                            } else {
                                let sid = u32::from_le_bytes([
                                    packet.payload[1],
                                    packet.payload[2],
                                    packet.payload[3],
                                    packet.payload[4],
                                ]);
                                let param_id =
                                    u16::from_le_bytes([packet.payload[5], packet.payload[6]]);
                                let data = &packet.payload[7..];
                                let permitted = registry.prepare_was_permitted(sid);
                                let entry = registry.get_mut(sid).filter(|_| permitted);
                                if let Some(ent) = entry {
                                    let existing_len: usize =
                                        ent.long_data.values().map(|v| v.len()).sum();
                                    if existing_len + data.len() > long_data_max {
                                        should_forward = false;
                                        let err_seq = packet.sequence_id.wrapping_add(1);
                                        let err_pkt = synthesize_policy_block(
                                            err_seq,
                                            "BLOCKED: long data exceeds limit",
                                        );
                                        synthesized_err = Some(err_pkt);
                                    } else {
                                        ent.long_data
                                            .entry(param_id)
                                            .or_default()
                                            .extend_from_slice(data);
                                        should_forward = true;
                                    }
                                } else {
                                    should_forward = false;
                                    synthesized_err = Some(synthesize_policy_block(
                                        packet.sequence_id.wrapping_add(1),
                                        "unknown statement for long data",
                                    ));
                                }
                            }
                        }
                        Some(CommandCode::StmtFetch) => {
                            should_forward = false;
                            let err_seq = packet.sequence_id.wrapping_add(1);
                            let err_pkt = crate::error::encode_err_packet(
                                1295,
                                "HY000",
                                "BLOCKED by AXIS: COM_STMT_FETCH denied in v1",
                                err_seq,
                            );
                            synthesized_err = Some(err_pkt);
                        }
                        Some(CommandCode::ResetConnection) => {
                            // Queue for after upstream OK (Part 04 §22)
                            pending_queue.push_back(PendingKind::ResetConnection);
                            should_forward = packet.payload.len() == 1;
                            info!("COM_RESET_CONNECTION queued pending reset");
                        }
                        Some(
                            code @ (CommandCode::BinlogDump
                            | CommandCode::TableDump
                            | CommandCode::ConnectOut
                            | CommandCode::RegisterSlave
                            | CommandCode::BinlogDumpGtid),
                        ) => {
                            // FAZ F (F3): replication data-plane denied in v1
                            // (Part 06 §24, Part 03 §8). Reject-path: deny ERR,
                            // 0 bytes upstream, connection stays alive, no
                            // pending slot consumed.
                            should_forward = false;
                            let err_seq = packet.sequence_id.wrapping_add(1);
                            let msg = format!(
                                "BLOCKED by AXIS: replication command {} denied in v1 (unsupported_protocol_mode=replication)",
                                code.as_str()
                            );
                            let err_pkt =
                                crate::error::encode_err_packet(1142, "42000", &msg, err_seq);
                            synthesized_err = Some(err_pkt);
                            if let Some(lks) = links {
                                emit_audit(
                                    lks,
                                    AuditEvent::SecurityBlocked {
                                        kind: "replication".to_string(),
                                        detail: code.as_str().to_string(),
                                        statement_digest: None,
                                        active_database: session.active_database.clone(),
                                    },
                                );
                            }
                            info!(
                                decision = "BLOCK",
                                command = %code.as_str(),
                                "FAZ F: denied replication command"
                            );
                        }
                        Some(CommandCode::ProcessKill) => {
                            // Same ERR/reason as baseline SQL KILL; no policy input.
                            should_forward = false;
                            control_reason =
                                crate::policy_bridge::mysql_command_security_hard_deny(
                                    CommandCode::ProcessKill,
                                )
                                .map(str::to_owned);
                            synthesized_err = Some(synthesize_policy_block(
                                packet.sequence_id.wrapping_add(1),
                                "BLOCKED by AXIS policy: admin_blocked (default.block_admin)",
                            ));
                        }
                        Some(CommandCode::Debug) => {
                            should_forward = false;
                            control_reason = Some("mysql.debug_hard_deny".to_owned());
                            synthesized_err = Some(synthesize_policy_block(
                                packet.sequence_id.wrapping_add(1),
                                "BLOCKED by AXIS invariant: mysql.debug_hard_deny",
                            ));
                        }
                        Some(CommandCode::SetOption) => {
                            let effects = crate::effects::wire_effect(
                                axis_contract::Target::new(
                                    axis_contract::TargetKind::Session,
                                    "multi_statements",
                                ),
                                axis_contract::Effect::SessionState,
                            );
                            let d = crate::execution_gate::seal_sql(
                                "USE db",
                                effects,
                                MysqlDecisionPhase::ComQuery,
                                config,
                                gate_epochs,
                                "",
                            )?;
                            should_forward = matches!(packet.payload.as_slice(), [0x1b, 0 | 1, 0])
                                && d.result().decision == Decision::Allow;
                            gate_decision = Some(d);
                            control_reason = Some("mysql.set_option".to_owned());
                            if !should_forward {
                                synthesized_err = Some(synthesize_policy_block(
                                    packet.sequence_id.wrapping_add(1),
                                    "BLOCKED by AXIS: COM_SET_OPTION denied or malformed",
                                ));
                            }
                        }
                        Some(CommandCode::FieldList) => {
                            let result =
                                field_list_effects(&packet.payload, session).map(|effects| {
                                    let mut cls =
                                        crate::classifier::classify_mysql_sql("SELECT 1", "")
                                            .expect("constant valid metadata query");
                                    cls.sql_normalized = "COM_FIELD_LIST".to_owned();
                                    config.mysql_policy.evaluate_effects(
                                        &cls,
                                        "COM_FIELD_LIST",
                                        MysqlDecisionPhase::ComQuery,
                                        &MysqlPolicyOptions::default(),
                                        effects,
                                    )
                                });
                            if let Ok(result) = &result {
                                if result.decision == Decision::Allow {
                                    gate_decision = Some(crate::execution_gate::seal_sql(
                                        "SELECT 1",
                                        result.effects.clone(),
                                        MysqlDecisionPhase::ComQuery,
                                        config,
                                        gate_epochs,
                                        "",
                                    )?);
                                }
                            }
                            should_forward =
                                matches!(&result, Ok(r) if r.decision == Decision::Allow);
                            let reason = match result {
                                Ok(r) => r.reason_code,
                                Err(reason) => reason.to_owned(),
                            };
                            if !should_forward {
                                synthesized_err = Some(synthesize_policy_block(
                                    packet.sequence_id.wrapping_add(1),
                                    &format!("BLOCKED by AXIS: COM_FIELD_LIST {reason}"),
                                ));
                            }
                            control_reason = Some(reason);
                        }
                        Some(CommandCode::Statistics) => {
                            let effects = crate::effects::wire_effect(
                                axis_contract::Target::new(
                                    axis_contract::TargetKind::Server,
                                    "statistics",
                                ),
                                axis_contract::Effect::Metadata,
                            );
                            let d = crate::execution_gate::seal_sql(
                                "SELECT 1",
                                effects,
                                MysqlDecisionPhase::ComQuery,
                                config,
                                gate_epochs,
                                "",
                            )?;
                            should_forward =
                                packet.payload.len() == 1 && d.result().decision == Decision::Allow;
                            gate_decision = Some(d);
                            control_reason = Some("mysql.statistics".to_owned());
                            if !should_forward {
                                synthesized_err = Some(synthesize_policy_block(
                                    packet.sequence_id.wrapping_add(1),
                                    "BLOCKED by AXIS: malformed COM_STATISTICS",
                                ));
                            }
                        }
                        Some(CommandCode::Quit) => {
                            should_forward = packet.payload.len() == 1;
                            control_reason = Some("mysql.quit".to_owned());
                            if !should_forward {
                                synthesized_err = Some(synthesize_policy_block(
                                    packet.sequence_id.wrapping_add(1),
                                    "BLOCKED by AXIS: malformed COM_QUIT",
                                ));
                                // A rejected teardown must not move the parser out
                                // of CommandReady and expose the phase relay path.
                                event_override =
                                    Some(crate::connection_state::ConnectionEvent::ClientCommand {
                                        raw_byte: Some(CommandCode::Quit.to_byte()),
                                    });
                            }
                        }
                        None => {
                            should_forward = false;
                            event_override =
                                Some(crate::connection_state::ConnectionEvent::ClientCommand {
                                    raw_byte: packet.payload.first().copied(),
                                });
                            let msg = if unknown {
                                format!("unknown command 0x{:02X}", packet.payload[0])
                            } else {
                                "empty command payload".to_owned()
                            };
                            control_reason = Some(msg.clone());
                            synthesized_err = Some(synthesize_policy_block(
                                packet.sequence_id.wrapping_add(1),
                                &format!("BLOCKED by AXIS: {msg}"),
                            ));
                        }
                    }
                } else if let Some(err_pkt) = tls_enforced_deny.or(charset_deny) {
                    // FAZ G.1.2: strict-mode handshake-leg deny, and the
                    // parse-state charset refusal (ERR+close, 0 bytes upstream;
                    // `close_requested` already set above).
                    should_forward = false;
                    synthesized_err = Some(err_pkt);
                } else {
                    should_forward = true;
                }

                // This observation uses the bounded fail-open path. Its failure must
                // never affect the ERR, forwarding decision or connection lifecycle.
                if is_command_phase
                    && !should_forward
                    && matches!(
                        recognized,
                        Some(
                            CommandCode::Query
                                | CommandCode::StmtPrepare
                                | CommandCode::StmtExecute
                        )
                    )
                {
                    let sql_masked = statement_masked.unwrap_or_else(|| {
                        let sql = if matches!(
                            recognized,
                            Some(CommandCode::Query | CommandCode::StmtPrepare)
                        ) {
                            crate::charset::decode_sql_bytes(
                                &packet.payload[1..],
                                session.charset_client,
                            )
                            .ok()
                        } else {
                            None
                        };
                        crate::masking::MYSQL_SQL_MASKER
                            .mask(sql.as_deref().unwrap_or(""), &MaskContext::default())
                            .as_str()
                            .to_owned()
                    });
                    emit_permit_decision(
                        config,
                        links,
                        AuditEvent::StatementBlocked {
                            session_id: gate_session_id.clone(),
                            command: recognized.map_or("UNKNOWN", CommandCode::as_str).to_owned(),
                            decision: "BLOCK".to_owned(),
                            reason_code: statement_reason
                                .unwrap_or_else(|| "mysql.command_denied".to_owned()),
                            wire_hash: config.audit_salt().digest(&buf[..consumed]),
                            sql_masked,
                            active_database: session.active_database.clone(),
                        },
                    );
                }

                let mut control_event =
                    control_reason.map(|reason_code| AuditEvent::ControlCommandDecision {
                        session_id: Some(gate_session_id.clone()),
                        permit_seq: None,
                        permit_class: None,
                        wire_hash: None,
                        decision_digest: None,
                        command: recognized
                            .map_or("EMPTY_OR_UNKNOWN", CommandCode::as_str)
                            .to_owned(),
                        decision: if should_forward { "ALLOW" } else { "BLOCK" }.to_owned(),
                        reason_code,
                        active_database: session.active_database.clone(),
                    });
                if !should_forward {
                    if let Some(event) = control_event.take() {
                        emit_permit_decision(config, links, event);
                    }
                }

                // Mint while the state still expects this client turn. The
                // state owns the constructor and rechecks framing and shape.
                let mut handshake_authorization = if should_forward && !is_command_phase {
                    let bytes = rewritten_forward
                        .take()
                        .unwrap_or_else(|| buf[..consumed].to_vec());
                    let permit = state.mint_handshake(
                        bytes,
                        expected,
                        upstream_writer.permits()?,
                        config.max_logical_message_size,
                    )?;
                    // No await or closure check may separate mint from its
                    // sequence observation, even if the permit is later dropped.
                    emit_permit_decision(
                        config,
                        links,
                        AuditEvent::PermitDecision {
                            session_id: gate_session_id.clone(),
                            permit_seq: permit.seq(),
                            permit_class: "Handshake".into(),
                            command: "AUTH".into(),
                            wire_hash: permit.wire_hash(config.audit_salt()),
                            decision_digest: None,
                        },
                    );
                    Some(permit)
                } else {
                    None
                };

                // Determine event to observe (override for ChangeUser deny)
                let event = if let Some(ov) = event_override {
                    ov
                } else {
                    event
                };

                let was_continuation = packet.is_continuation;
                let phase_violation_raw =
                    state.observe_with_payload(event.clone(), &packet.payload);
                let phase_violation = phase_violation_raw || seq_mismatch;
                if phase_violation {
                    if let Some(receipt) = approved_receipt.take() {
                        unused_approval(
                            links,
                            &receipt,
                            "phase or sequence mismatch; execution not attempted",
                        );
                    }
                    *close_requested = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "client protocol state mismatch",
                    ));
                }

                let (factor_count, auth_plugins) = if state.phase()
                    == crate::connection_state::ConnectionPhase::AuthInProgress
                    || phase_before == crate::connection_state::ConnectionPhase::AuthInProgress
                    || phase_before
                        == crate::connection_state::ConnectionPhase::HandshakeResponseReceived
                {
                    let plugins = state.auth_plugin_per_factor();
                    let fc = if plugins.is_empty() {
                        None
                    } else {
                        Some(plugins.len() as u32)
                    };
                    let opt = if plugins.is_empty() {
                        None
                    } else {
                        Some(plugins)
                    };
                    (fc, opt)
                } else if state.phase() == crate::connection_state::ConnectionPhase::CommandReady
                    && !state.auth_plugin_per_factor().is_empty()
                {
                    let plugins = state.auth_plugin_per_factor();
                    (Some(plugins.len() as u32), Some(plugins))
                } else {
                    (None, None)
                };

                let observed = build_observed_event_with_plugins(
                    crate::observed_event::BuildObservedEventArgs {
                        direction: Direction::ClientToServer,
                        phase: phase_before,
                        packet_seq: packet.sequence_id,
                        payload: &packet.payload,
                        phase_violation,
                        factor_attempt_count: factor_count,
                        auth_plugin_per_factor: auth_plugins,
                        is_continuation: was_continuation,
                    },
                );
                let mut observed = observed;
                if is_command_phase && unknown {
                    observed.unknown_command = true;
                    observed.recognized_command = None;
                    if observed.raw_command_byte.is_none() {
                        observed.raw_command_byte = Some(packet.payload[0]);
                    }
                }

                *global_next = packet.sequence_id.wrapping_add(1);
                decoder.set_expected_sequence(*global_next);

                if config.log_events {
                    info!(event = %observed.to_json(), "observed client_to_server");
                }
                observe_packet(config, &observed);
                if let Err(error) = tx.try_send(observed) {
                    debug!(%error, "mysql packet observer unavailable; signed transport is independent");
                }

                // All command writes consume a typed capability owning the exact frame.
                if should_forward && is_command_phase {
                    use crate::execution_gate::{classify, CommandClass};
                    if classify(recognized) == CommandClass::Deny {
                        should_forward = false;
                        synthesized_err = Some(synthesize_policy_block(
                            packet.sequence_id.wrapping_add(1),
                            "command has no execution decision path",
                        ));
                    }
                }
                if should_forward
                    && (client_closed.load(Ordering::Acquire)
                        || upstream_closed.load(Ordering::Acquire))
                {
                    *close_requested = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "client closed before dispatch",
                    ));
                }
                #[cfg(any(test, feature = "test-support"))]
                if should_forward && is_command_phase {
                    execution_fault(config, ExecutionFaultStage::BeforeMint);
                }
                if should_forward {
                    let byte_count;
                    let result = if !is_command_phase {
                        let permit = handshake_authorization.take().ok_or_else(|| {
                            crate::execution_gate::denied("missing handshake authorization")
                        })?;
                        byte_count = permit.byte_len() as u64;
                        upstream_writer.send_handshake(permit).await
                    } else {
                        let bytes = buf[..consumed].to_vec();
                        byte_count = bytes.len() as u64;
                        let wire_hash = config.audit_salt().digest(&bytes);
                        use crate::execution_gate::{classify, CommandClass};
                        let permit = match classify(recognized) {
                            CommandClass::Execution => {
                                let command = recognized.ok_or_else(|| {
                                    crate::execution_gate::denied("missing command")
                                })?;
                                let epochs = upstream_writer.permits()?.epochs();
                                let evaluation = if approved_receipt.is_some() {
                                    crate::execution_gate::evaluate(
                                        command,
                                        &packet.payload,
                                        session,
                                        registry,
                                        config,
                                        links,
                                        scope_was_tainted,
                                        epochs,
                                        tracker,
                                    )
                                    .await
                                } else {
                                    gate_decision.take().ok_or_else(|| {
                                        crate::execution_gate::denied(
                                            "missing sealed command decision",
                                        )
                                    })
                                };
                                let decision = match evaluation {
                                    Ok(d) => d,
                                    Err(error) => {
                                        if let Some(receipt) = approved_receipt.take() {
                                            unused_approval(
                                                links,
                                                &receipt,
                                                &format!("fresh evaluation denied; {error}"),
                                            );
                                        }
                                        *close_requested = true;
                                        return Err(error);
                                    }
                                };
                                let permit = if let Some(approval) = approved_receipt.as_mut() {
                                    let wire_hash = approval.wire_hash.clone();
                                    if decision.result().decision == Decision::Block {
                                        unused_approval(
                                            links,
                                            approval,
                                            "fresh evaluation tightened to Block",
                                        );
                                        *close_requested = true;
                                        return Err(crate::execution_gate::denied(
                                            "approval stale",
                                        ));
                                    }
                                    // Engine uncertainty may have escalated an evaluator Allow.
                                    let d = decision
                                        .tighten_to_approval("approved engine or policy hold");
                                    let receipt = approval.receipt.take().ok_or_else(|| {
                                        crate::execution_gate::denied(
                                            "approval receipt already consumed",
                                        )
                                    })?;
                                    let minted = axis_policy::gate::mint_approved_with_salt(
                                        d,
                                        receipt,
                                        bytes,
                                        upstream_writer.permits()?,
                                        Some(config.audit_salt().bytes()),
                                    );
                                    if minted.is_ok() {
                                        approval.phase = "permit minted; execution not attempted";
                                    }
                                    if minted.is_err() {
                                        emit_execution_failure(
                                            links,
                                            &gate_session_id,
                                            &wire_hash,
                                            "approved permit mint failed; execution not attempted",
                                        );
                                    }
                                    minted
                                } else {
                                    mint(decision, bytes, upstream_writer.permits()?)
                                };
                                CommandPermit::Execution(
                                    permit.map_err(crate::execution_gate::denied)?,
                                )
                            }
                            CommandClass::PrepareOnly => {
                                let admission = prepare_admission.take().ok_or_else(|| {
                                    crate::execution_gate::denied("missing prepare admission")
                                })?;
                                CommandPermit::PrepareOnly(crate::prepare_only::mint_prepare_only(
                                    admission,
                                    bytes,
                                    upstream_writer.permits()?,
                                )?)
                            }
                            CommandClass::Lifecycle(kind) => CommandPermit::Lifecycle(
                                mint_lifecycle(kind, bytes, upstream_writer.permits()?)
                                    .map_err(crate::execution_gate::denied)?,
                            ),
                            CommandClass::LongData => CommandPermit::LongData(
                                registry
                                    .mint_long_data(bytes, upstream_writer.permits()?)
                                    .map_err(crate::execution_gate::denied)?,
                            ),
                            CommandClass::Deny => {
                                return Err(crate::execution_gate::denied("denied command"))
                            }
                        };
                        let class = match &permit {
                            CommandPermit::Execution(_) => "Execution",
                            CommandPermit::PrepareOnly(_) => "PrepareOnly",
                            CommandPermit::Lifecycle(_) => "Lifecycle",
                            CommandPermit::LongData(_) => "LongData",
                        };
                        let decision_digest = match &permit {
                            CommandPermit::Execution(p) => Some(
                                p.decision_digest()
                                    .iter()
                                    .map(|byte| format!("{byte:02x}"))
                                    .collect(),
                            ),
                            CommandPermit::PrepareOnly(p) => Some(
                                p.admission_digest()
                                    .iter()
                                    .map(|byte| format!("{byte:02x}"))
                                    .collect(),
                            ),
                            CommandPermit::Lifecycle(_) | CommandPermit::LongData(_) => None,
                        };
                        let event = if let Some(mut event) = control_event.take() {
                            if let AuditEvent::ControlCommandDecision {
                                permit_seq,
                                permit_class,
                                wire_hash: hash,
                                decision_digest: digest,
                                ..
                            } = &mut event
                            {
                                *permit_seq = Some(permit.seq());
                                *permit_class = Some(class.to_owned());
                                *hash = Some(wire_hash.clone());
                                *digest = decision_digest;
                            }
                            event
                        } else {
                            AuditEvent::PermitDecision {
                                session_id: gate_session_id.clone(),
                                permit_seq: permit.seq(),
                                permit_class: class.into(),
                                command: recognized.map_or("UNKNOWN", CommandCode::as_str).into(),
                                wire_hash: wire_hash.clone(),
                                decision_digest,
                            }
                        };
                        emit_permit_decision(config, links, event);
                        if client_closed.load(Ordering::Acquire)
                            || upstream_closed.load(Ordering::Acquire)
                        {
                            *close_requested = true;
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::ConnectionAborted,
                                "client closed during fresh evaluation",
                            ));
                        }
                        let seq = permit.seq();
                        if let Some(approval) = approved_receipt.as_mut() {
                            approval.phase = "upstream dispatch started; execution outcome unknown";
                        }
                        #[cfg(any(test, feature = "test-support"))]
                        execution_fault(config, ExecutionFaultStage::MintToSend);
                        let result = upstream_writer.send_permitted(permit).await;
                        #[cfg(any(test, feature = "test-support"))]
                        execution_fault(config, ExecutionFaultStage::SendToOutcome);
                        if let Some(links) = links {
                            emit_audit(
                                links,
                                AuditEvent::PermitConsumed {
                                    session_id: gate_session_id.clone(),
                                    permit_seq: seq,
                                    command: recognized
                                        .map_or("UNKNOWN", CommandCode::as_str)
                                        .to_owned(),
                                    forwarded: result.is_ok(),
                                },
                            );
                        }
                        result
                    };
                    if let Err(error) = result {
                        // write_all can have written a prefix; never claim execution succeeded.
                        *close_requested = true;
                        return Err(error);
                    }
                    if let Some(approval) = approved_receipt.as_mut() {
                        approval.armed = false;
                    }
                    if let Some(links) = links {
                        links
                            .upstream_forward_bytes
                            .fetch_add(byte_count, Ordering::Relaxed);
                    }
                } else if let Some(err_pkt) = synthesized_err {
                    let err_seq = err_pkt[3];
                    *global_next = err_seq.wrapping_add(1);
                    if let Err(e) = client_writer.write_all(&err_pkt).await {
                        warn!(error=%e, "client write ERR failed");
                    }
                    if let Err(e) = client_writer.flush().await {
                        warn!(error=%e, "client flush ERR failed");
                    }
                    info!(decision="BLOCK", raw_byte=?recognized.map(|c| c as u8), "blocked command synthesized ERR");
                }

                buf.drain(..consumed);
                if *close_requested {
                    return Ok(());
                }
                if *tls_upgrade_requested {
                    // FAZ H: stop draining so the relay loop can run the dual
                    // TLS upgrade before any further (TLS handshake) bytes.
                    // Anything already in buf is pipelined TLS record data and
                    // gets pre-fed into the rustls ServerConnection.
                    return Ok(());
                }
            }
            Ok(None) => break,
            Err(e) => {
                warn!(error=%e, "client frame decode error");
                if buf.len() >= 4 {
                    let len =
                        (buf[0] as usize) | ((buf[1] as usize) << 8) | ((buf[2] as usize) << 16);
                    let seq = buf[3];
                    let factor = if state.phase()
                        == crate::connection_state::ConnectionPhase::AuthInProgress
                    {
                        Some(state.factor_attempt_count)
                    } else {
                        None
                    };
                    let ev = ObservedEvent::new(crate::observed_event::ObservedEventArgs {
                        direction: Direction::ClientToServer,
                        phase: state.phase(),
                        sequence_id: seq,
                        raw_command_byte: None,
                        recognized: None,
                        payload_len: len,
                        phase_violation: true,
                        unknown_command: false,
                        factor_attempt_count: factor,
                        auth_plugin_per_factor: None,
                        is_continuation: len == MAX_PAYLOAD_PER_PACKET,
                    });
                    observe_packet(config, &ev);
                    if let Err(error) = tx.try_send(ev) {
                        debug!(%error, "mysql packet observer unavailable; signed transport is independent");
                    }
                }
                *close_requested = true;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    e.to_string(),
                ));
            }
        }
    }
    Ok(())
}

pub struct DrainServerCtx<'a> {
    pub upstream_writer: &'a mut RelayChannel,
    pub buf: &'a mut Vec<u8>,
    pub decoder: &'a mut FrameDecoder,
    pub state: &'a mut ConnectionState,
    pub session: &'a mut MySqlSessionState,
    pub registry: &'a mut PreparedRegistry,
    pub pending_queue: &'a mut VecDeque<PendingKind>,
    pub global_next: &'a mut u8,
    pub client_writer: &'a mut crate::tls_stream::ClientWriteHalf,
    pub tx: &'a mpsc::Sender<ObservedEvent>,
    pub config: &'a TapConfig,
    /// Phase E links (None when engine-safety disabled).
    pub links: Option<&'a TapSessionLinks>,
    pub tracker: &'a mut TransactionEngineTracker,
    /// Faz E.3 (O8-FRESH): cleared at every transaction boundary.
    pub fresh_memo: &'a mut HashSet<(String, String)>,
}

async fn drain_server_buffer_active(ctx: DrainServerCtx<'_>) -> std::io::Result<()> {
    let DrainServerCtx {
        upstream_writer,
        buf,
        decoder,
        state,
        session,
        registry,
        pending_queue,
        global_next,
        client_writer,
        tx,
        config,
        links,
        tracker,
        fresh_memo,
    } = ctx;
    loop {
        if buf.len() < 4 {
            if let Ok(None) = decoder.decode(buf) {
                break;
            }
            break;
        }
        let actual = buf[3];
        let expected = *global_next;
        let seq_mismatch = actual != expected;
        decoder.set_expected_sequence(actual);
        match decoder.decode(buf) {
            Ok(Some((packet, consumed))) => {
                let phase_before = state.phase();
                // FAZ F (F1 downstream leg): block server LOCAL INFILE
                // requests (0xFB) before they reach the client. The client
                // must never see a file-request packet, so its file content
                // can never be exfiltrated upstream. Reject-path: ERR to
                // client with the SAME seq, 0 bytes of file content upstream,
                // connection stays alive.
                if phase_before == crate::connection_state::ConnectionPhase::CommandReady
                    && crate::security::is_local_infile_request(&packet.payload)
                {
                    let err_seq = packet.sequence_id;
                    let err_pkt = crate::error::encode_err_packet(
                        1142,
                        "42000",
                        "BLOCKED by AXIS: LOCAL INFILE request from upstream denied (client file read blocked)",
                        err_seq,
                    );
                    if let Some(lks) = links {
                        emit_audit(
                            lks,
                            AuditEvent::SecurityBlocked {
                                kind: "local_infile_downstream".to_string(),
                                detail: "LOCAL INFILE Request (0xFB) from upstream blocked"
                                    .to_string(),
                                statement_digest: None,
                                active_database: session.active_database.clone(),
                            },
                        );
                    }
                    info!(
                        decision = "BLOCK",
                        seq = err_seq,
                        "FAZ F: blocked downstream LOCAL INFILE Request (0xFB)"
                    );
                    // Still observe the blocked packet for forensics.
                    let event =
                        state.classify_packet(Direction::ServerToClient, &packet.payload, None);
                    let was_continuation = packet.is_continuation;
                    let phase_violation_raw =
                        state.observe_with_payload(event.clone(), &packet.payload);
                    let phase_violation = phase_violation_raw || seq_mismatch;
                    let observed = build_observed_event_with_plugins(
                        crate::observed_event::BuildObservedEventArgs {
                            direction: Direction::ServerToClient,
                            phase: phase_before,
                            packet_seq: packet.sequence_id,
                            payload: &packet.payload,
                            phase_violation,
                            factor_attempt_count: None,
                            auth_plugin_per_factor: None,
                            is_continuation: was_continuation,
                        },
                    );
                    let mut observed = observed;
                    observed.recognized_command = None;
                    observed.raw_command_byte = None;
                    observed.unknown_command = false;
                    *global_next = packet.sequence_id.wrapping_add(1);
                    decoder.set_expected_sequence(*global_next);
                    if config.log_events {
                        info!(event = %observed.to_json(), "observed server_to_client (blocked 0xFB)");
                    }
                    observe_packet(config, &observed);
                    if let Err(error) = tx.try_send(observed) {
                        debug!(%error, "mysql packet observer unavailable; signed transport is independent");
                    }
                    if let Err(e) = client_writer.write_all(&err_pkt).await {
                        warn!(error=%e, "client write failed for blocked 0xFB");
                        buf.drain(..consumed);
                        break;
                    }
                    if let Err(e) = client_writer.flush().await {
                        warn!(error=%e, "client flush failed for blocked 0xFB");
                    }
                    buf.drain(..consumed);
                    continue;
                }
                // Downstream greeting rewrite (server -> client leg ONLY):
                // strip capability bits the tap cannot honestly advertise —
                // CLIENT_LOCAL_FILES always (FAZ F downstream SHOULD), and
                // CLIENT_SSL only when TLS termination is NOT configured.
                // With Faz H TLS termination the bit stays advertised so a
                // spec-following client sends SSLRequest and gets a real TLS
                // upgrade. The upstream leg is never modified.
                let mut rewritten_server_forward: Option<Vec<u8>> = None;
                if phase_before == crate::connection_state::ConnectionPhase::TcpAccepted {
                    if let Some((stripped, cleared)) =
                        crate::security::rewrite_server_handshake_downstream_strip(
                            &packet.payload,
                            config.tls.is_some(),
                        )
                    {
                        let cleared_joined = cleared.join("+");
                        info!(cleared = %cleared_joined, "downstream greeting capability strip (upstream untouched)");
                        if let Some(lks) = links {
                            emit_audit(
                                lks,
                                AuditEvent::SecurityBlocked {
                                    kind: "capability_stripped".to_string(),
                                    detail: format!(
                                        "downstream greeting cleared: {cleared_joined}"
                                    ),
                                    statement_digest: None,
                                    active_database: session.active_database.clone(),
                                },
                            );
                        }
                        let seq = packet.sequence_id;
                        let len = stripped.len();
                        let mut raw = Vec::with_capacity(4 + len);
                        raw.push((len & 0xFF) as u8);
                        raw.push(((len >> 8) & 0xFF) as u8);
                        raw.push(((len >> 16) & 0xFF) as u8);
                        raw.push(seq);
                        raw.extend_from_slice(&stripped);
                        rewritten_server_forward = Some(raw);
                    }
                }
                let event = state.classify_packet(Direction::ServerToClient, &packet.payload, None);
                let was_continuation = packet.is_continuation;
                let auth_ok = matches!(
                    event,
                    crate::connection_state::ConnectionEvent::ServerAuthSuccess
                );
                let phase_violation_raw = state.observe_with_payload(event, &packet.payload);
                let phase_violation = phase_violation_raw || seq_mismatch;
                if phase_violation {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "server protocol state mismatch",
                    ));
                }
                if auth_ok {
                    upstream_writer.authentication_complete()?;
                }
                let (factor_count, auth_plugins) = if state.phase()
                    == crate::connection_state::ConnectionPhase::AuthInProgress
                    || phase_before == crate::connection_state::ConnectionPhase::AuthInProgress
                    || phase_before
                        == crate::connection_state::ConnectionPhase::HandshakeResponseReceived
                {
                    let plugins = state.auth_plugin_per_factor();
                    let fc = if plugins.is_empty() {
                        None
                    } else {
                        Some(plugins.len() as u32)
                    };
                    let opt = if plugins.is_empty() {
                        None
                    } else {
                        Some(plugins)
                    };
                    (fc, opt)
                } else {
                    (None, None)
                };
                let mut observed = build_observed_event_with_plugins(
                    crate::observed_event::BuildObservedEventArgs {
                        direction: Direction::ServerToClient,
                        phase: phase_before,
                        packet_seq: packet.sequence_id,
                        payload: &packet.payload,
                        phase_violation,
                        factor_attempt_count: factor_count,
                        auth_plugin_per_factor: auth_plugins,
                        is_continuation: was_continuation,
                    },
                );
                observed.recognized_command = None;
                observed.raw_command_byte = None;
                observed.unknown_command = false;

                // ---- Phase D: apply pending session changes only after upstream success ----
                let is_ok = packet.payload.first() == Some(&0x00);
                let is_err = packet.payload.first() == Some(&0xFF);
                if !pending_queue.is_empty() && (is_ok || is_err) {
                    let front = pending_queue.front().cloned();
                    if front.is_some() {
                        // For Prepare, we need to ensure this packet looks like PREPARE_OK before consuming?
                        // But FIFO ensures order; we just pop and handle.
                        // If pending is Prepare and packet is generic OK for earlier session change, order would be wrong only if pipelined.
                        // Assume no pipelining misorder; pop and handle.
                        let popped = pending_queue.pop_front().unwrap();
                        match popped {
                            PendingKind::Prepare(sql) => {
                                if is_ok && packet.payload.len() >= 12 {
                                    let stmt_id = u32::from_le_bytes([
                                        packet.payload[1],
                                        packet.payload[2],
                                        packet.payload[3],
                                        packet.payload[4],
                                    ]);
                                    let num_columns =
                                        u16::from_le_bytes([packet.payload[5], packet.payload[6]]);
                                    let num_params =
                                        u16::from_le_bytes([packet.payload[7], packet.payload[8]]);
                                    let mut entry =
                                        crate::prepared_enforce::create_entry_from_prepare(
                                            stmt_id,
                                            sql.clone(),
                                            num_params,
                                            session,
                                        );
                                    entry.column_count = num_columns;
                                    entry.parameter_count = num_params;
                                    let _ = registry.insert_authorized(entry);
                                    info!(stmt_id=%stmt_id, "PREPARE registry inserted after upstream OK");
                                } else if is_err {
                                    info!("PREPARE failed upstream, not inserted");
                                } else {
                                    // Unexpected packet type for Prepare - shouldn't happen
                                    warn!(
                                        "PREPARE pending but server packet not OK/ERR as expected"
                                    );
                                }
                            }
                            _ => {
                                if is_ok {
                                    match popped {
                                        PendingKind::Database(db) | PendingKind::InitDb(db) => {
                                            let old = session.active_database.clone();
                                            session.apply_scope_transition(db.clone());
                                            info!(old_db=?old, new_db=%db, "scope transition applied after upstream OK (unified)");
                                        }
                                        PendingKind::Charset(id, name) => {
                                            session.apply_charset_update(id, name.clone());
                                            info!(charset=%name, id=%id, "charset applied after upstream OK");
                                        }
                                        PendingKind::SqlMode(mode) => {
                                            session.apply_sql_mode_update(mode.clone());
                                            info!("sql_mode applied after upstream OK");
                                        }
                                        PendingKind::Autocommit(ac) => {
                                            session.apply_autocommit_update(ac);
                                            info!(autocommit=%ac, txn_active=%session.transaction_active, "autocommit applied after upstream OK");
                                        }
                                        PendingKind::TransactionBegin => {
                                            session.apply_transaction_begin();
                                            // O8-FRESH: a new transaction starts with an
                                            // empty authoritative-resolution memo.
                                            fresh_memo.clear();
                                            info!(txn_active=%session.transaction_active, "transaction BEGIN applied after upstream OK (fresh-resolve memo cleared)");
                                        }
                                        PendingKind::TransactionCommit => {
                                            session.apply_transaction_commit();
                                            // Phase E2: transaction ended - tracker reset.
                                            tracker.clear();
                                            // O8-FRESH: the tx's authoritative memo dies with it.
                                            fresh_memo.clear();
                                            info!(txn_active=%session.transaction_active, "transaction COMMIT applied after upstream OK");
                                        }
                                        PendingKind::TransactionRollback => {
                                            session.apply_transaction_rollback();
                                            // Phase E2: transaction ended - tracker reset.
                                            tracker.clear();
                                            // O8-FRESH: the tx's authoritative memo dies with it.
                                            fresh_memo.clear();
                                            info!(txn_active=%session.transaction_active, "transaction ROLLBACK applied after upstream OK");
                                        }
                                        PendingKind::ResetConnection => {
                                            session.reset_for_com_reset_connection();
                                            registry.clear();
                                            tracker.clear();
                                            // O8-FRESH: session reset clears the memo.
                                            fresh_memo.clear();
                                            // Also clear any remaining pending (should be none, but handle)
                                            // Note: pending_queue already popped Reset, but there could be leftover items that were queued before Reset and not yet popped? They would have been popped earlier by earlier OKs.
                                            // However to be safe per spec, ensure long data cleared via registry.clear and pending queue cleared if any stray
                                            pending_queue.clear();
                                            info!("COM_RESET_CONNECTION applied: session reset to defaults, registry cleared");
                                        }
                                        PendingKind::Prepare(_) => unreachable!(),
                                        // ---- Phase E pending handlers ----
                                        PendingKind::EngineTrack { tables } => {
                                            if is_ok {
                                                for t in &tables {
                                                    tracker.record(
                                                        t.schema.as_deref(),
                                                        &t.table,
                                                        t.category,
                                                    );
                                                }
                                                if let Some(lks) = links {
                                                    emit_audit(
                                                        lks,
                                                        AuditEvent::EngineTransactionState {
                                                            categories: tracker
                                                                .categories()
                                                                .iter()
                                                                .map(|c| c.as_str().to_string())
                                                                .collect(),
                                                            mixed_detected: tracker
                                                                .mixed_detected(),
                                                            touched_tables: tracker.len(),
                                                        },
                                                    );
                                                }
                                                info!(
                                                    mixed = tracker.mixed_detected(),
                                                    touched = tracker.len(),
                                                    "PHASE E2: engine track applied after upstream OK"
                                                );
                                            } else if is_err {
                                                info!("PHASE E2: engine track discarded (upstream ERR, no state advance)");
                                            }
                                        }
                                        PendingKind::ImplicitCommit {
                                            kind,
                                            tx_was_active,
                                            statement_digest,
                                        } => {
                                            if is_ok {
                                                // E3: separate event type - MUST NOT be
                                                // merged into transaction state events.
                                                if let Some(lks) = links {
                                                    emit_audit(
                                                        lks,
                                                        AuditEvent::ImplicitCommitBoundary {
                                                            statement_class: kind
                                                                .as_str()
                                                                .to_string(),
                                                            statement_digest: statement_digest
                                                                .clone(),
                                                            transaction_was_active: tx_was_active,
                                                            new_transaction_started: kind
                                                                .starts_new_transaction(),
                                                            active_database: session
                                                                .active_database
                                                                .clone(),
                                                        },
                                                    );
                                                }
                                                tracker.clear();
                                                // O8-FRESH: the implicit commit ends the tx
                                                // (or starts a new one) - the previous tx's
                                                // authoritative memo must not leak into it.
                                                fresh_memo.clear();
                                                match kind {
                                                    ImplicitCommitKind::TransactionStart => {
                                                        session.apply_transaction_begin();
                                                    }
                                                    ImplicitCommitKind::AutocommitEnable => {
                                                        session.apply_autocommit_update(true);
                                                    }
                                                    _ => {
                                                        session.apply_transaction_commit();
                                                    }
                                                }
                                                info!(
                                                    class = kind.as_str(),
                                                    new_tx = kind.starts_new_transaction(),
                                                    txn_active = session.transaction_active,
                                                    "PHASE E3: implicit commit boundary applied after upstream OK"
                                                );
                                            } else if is_err {
                                                // Crate invariant: no state advance on
                                                // upstream ERR. Note (documented in the
                                                // Faz E report): MySQL commits the active
                                                // transaction BEFORE executing the
                                                // statement, so a mid-execution failure
                                                // may still have committed it; we stay
                                                // conservative and keep the session
                                                // state unchanged.
                                                // Faz E.4 (O11): the upstream-ERR path
                                                // for this marker is handled in the
                                                // OUTER generic ERR branch below — the
                                                // only reachable one (this inner match
                                                // runs only when is_ok).
                                            }
                                        }
                                    }
                                } else if is_err {
                                    // Faz E.4 (O11): implicit-commit-class statement
                                    // failed upstream. This OUTER branch is the only
                                    // reachable ERR path for non-Prepare markers (the
                                    // inner per-kind match above is guarded by
                                    // `if is_ok`). Crate invariant: state unchanged
                                    // (O11-AMBIG) — but the ambiguity is now DISCLOSED:
                                    // MySQL commits BEFORE executing the statement, so
                                    // a mid-execution failure may still have committed
                                    // it while a pre-execution rejection may not have;
                                    // the wire ERR cannot distinguish.
                                    if let PendingKind::ImplicitCommit {
                                        tx_was_active,
                                        statement_digest,
                                        ..
                                    } = popped
                                    {
                                        if tx_was_active {
                                            if let Some(lks) = links {
                                                emit_audit(
                                                    lks,
                                                    AuditEvent::ImplicitCommitAmbiguous {
                                                        statement_digest,
                                                        assumed_transaction_active: session
                                                            .transaction_active,
                                                        reason: "commit_pre_statement_uncertain"
                                                            .to_string(),
                                                    },
                                                );
                                            }
                                            info!(
                                                assumed_txn_active = session.transaction_active,
                                                "PHASE E4 (O11): implicit-commit AMBIGUITY marker emitted (upstream ERR, state unchanged, commit pre-statement uncertain)"
                                            );
                                        } else {
                                            info!("PHASE E3: implicit commit marker discarded (upstream ERR, no active tx -> boundary was a no-op, nothing ambiguous)");
                                        }
                                    } else {
                                        info!("pending session change discarded due to upstream ERR (no state advance)");
                                        // For ResetConnection, ERR means no reset
                                        // For InitDb/Database, no scope change
                                    }
                                }
                            }
                        }
                    }
                } else if !pending_queue.is_empty() && !is_ok && !is_err {
                    // Server sent result set / column metadata while pending queue not empty - leave queue for next OK
                    // This can happen for SELECT after SET etc, but since we only queue for SET/BEGIN etc which return OK, not result set, this is okay.
                    // If we get non-OK while pending, keep pending for next packet.
                }

                // Phase E3: implicit-commit handling is now explicit - the client
                // drain queues PendingKind::ImplicitCommit markers when an E3
                // statement is forwarded inside an active transaction, and the
                // handler above applies the boundary + emits the dedicated
                // implicit_commit_boundary audit event after upstream OK.

                *global_next = packet.sequence_id.wrapping_add(1);
                decoder.set_expected_sequence(*global_next);
                if config.log_events {
                    info!(event = %observed.to_json(), "observed server_to_client");
                }
                observe_packet(config, &observed);
                if let Err(error) = tx.try_send(observed) {
                    debug!(%error, "mysql packet observer unavailable; signed transport is independent");
                }

                if let Some(rewritten) = rewritten_server_forward {
                    if let Err(e) = client_writer.write_all(&rewritten).await {
                        warn!(error=%e, "client write failed for rewritten server packet");
                        buf.drain(..consumed);
                        break;
                    }
                    if let Err(e) = client_writer.flush().await {
                        warn!(error=%e, "client flush failed");
                    }
                } else {
                    let raw_packet = &buf[..consumed];
                    if let Err(e) = client_writer.write_all(raw_packet).await {
                        warn!(error=%e, "client write failed for server packet");
                        buf.drain(..consumed);
                        break;
                    }
                    if let Err(e) = client_writer.flush().await {
                        warn!(error=%e, "client flush failed");
                    }
                }
                buf.drain(..consumed);
            }
            Ok(None) => break,
            Err(e) => {
                warn!(error=%e, "server frame decode error");
                if buf.len() >= 4 {
                    let len =
                        (buf[0] as usize) | ((buf[1] as usize) << 8) | ((buf[2] as usize) << 16);
                    let seq = buf[3];
                    let factor = if state.phase()
                        == crate::connection_state::ConnectionPhase::AuthInProgress
                    {
                        Some(state.factor_attempt_count)
                    } else {
                        None
                    };
                    let ev = ObservedEvent::new(crate::observed_event::ObservedEventArgs {
                        direction: Direction::ServerToClient,
                        phase: state.phase(),
                        sequence_id: seq,
                        raw_command_byte: None,
                        recognized: None,
                        payload_len: len,
                        phase_violation: true,
                        unknown_command: false,
                        factor_attempt_count: factor,
                        auth_plugin_per_factor: None,
                        is_continuation: len == MAX_PAYLOAD_PER_PACKET,
                    });
                    observe_packet(config, &ev);
                    if let Err(error) = tx.try_send(ev) {
                        debug!(%error, "mysql packet observer unavailable; signed transport is independent");
                    }
                }
                if buf.len() >= 4 {
                    let len =
                        (buf[0] as usize) | ((buf[1] as usize) << 8) | ((buf[2] as usize) << 16);
                    let total = len.checked_add(4).unwrap_or(4);
                    if buf.len() >= total && total <= buf.len() && len <= 0xFFFFFF {
                        let raw = buf[..total.min(buf.len())].to_vec();
                        let _ = client_writer.write_all(&raw).await;
                        let _ = client_writer.flush().await;
                        buf.drain(..total.min(buf.len()));
                    } else {
                        buf.drain(..4.min(buf.len()));
                    }
                }
                break;
            }
        }
    }
    Ok(())
}

pub struct MySqlTapListener {
    pub listen_addr: String,
    pub upstream_addr: String,
    pub config: TapConfig,
}

impl MySqlTapListener {
    pub fn new(listen_addr: String, upstream_addr: String, config: TapConfig) -> Self {
        Self {
            listen_addr,
            upstream_addr,
            config,
        }
    }
    pub async fn run(self, event_tx: mpsc::Sender<ObservedEvent>) -> std::io::Result<()> {
        self.run_until(event_tx, std::future::pending()).await
    }
    pub async fn run_until<F>(
        self,
        event_tx: mpsc::Sender<ObservedEvent>,
        shutdown: F,
    ) -> std::io::Result<()>
    where
        F: std::future::Future<Output = std::io::Result<()>>,
    {
        tokio::pin!(shutdown);
        let mut sessions = tokio::task::JoinSet::new();
        let listener = TcpListener::bind(&self.listen_addr).await?;
        info!(listen_addr = %self.listen_addr, upstream_addr = %self.upstream_addr, "MySQL tap listener started");
        let config = Arc::new(self.config);
        let upstream_addr = self.upstream_addr;
        loop {
            let (client, peer) = tokio::select! {
                result = &mut shutdown => { result?; break; },
                accepted = listener.accept() => accepted?,
            };
            info!(peer=%peer, "accepted client");
            let upstream_addr = upstream_addr.clone();
            let config = config.clone();
            let tx = event_tx.clone();
            sessions.spawn(async move {
                match TcpStream::connect(&upstream_addr).await {
                    Ok(upstream) => {
                        if let Err(e) = relay_session(client, upstream, (*config).clone(), tx).await
                        {
                            warn!(error=%e, peer=%peer, "relay session ended with error");
                        } else {
                            debug!(peer=%peer, "relay session closed cleanly");
                        }
                    }
                    Err(e) => {
                        warn!(error=%e, upstream=%upstream_addr, "upstream connect failed");
                    }
                }
            });
            while sessions.try_join_next().is_some() {}
        }
        sessions.abort_all();
        while sessions.join_next().await.is_some() {}
        Ok(())
    }
    pub async fn relay_once(
        client: TcpStream,
        upstream: TcpStream,
        config: TapConfig,
    ) -> (
        mpsc::Receiver<ObservedEvent>,
        tokio::task::JoinHandle<std::io::Result<()>>,
    ) {
        let (tx, rx) = mpsc::channel(config.event_channel_capacity);
        let handle = tokio::spawn(async move { relay_session(client, upstream, config, tx).await });
        (rx, handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::encode_packet;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    async fn control_command_case(payload: &[u8], forward: bool, config: TapConfig) -> Vec<u8> {
        use crate::connection_state::ConnectionEvent;
        let (mut client, tap_client) = tcp_pair().await;
        let (tap_upstream, mut upstream) = tcp_pair().await;
        let (_, mut client_writer) = tokio::io::split(ClientStream::Plain(tap_client));
        let (channel, _upstream_reader) =
            UpstreamChannel::<Handshake>::new(tap_upstream, "control-test");
        let mut upstream_writer = RelayChannel::Command(channel.authentication_complete());
        let mut state = ConnectionState::new();
        for event in [
            ConnectionEvent::ServerHandshake,
            ConnectionEvent::ClientHandshakeResponse,
            ConnectionEvent::ServerAuthSuccess,
        ] {
            state.observe(event);
        }
        assert_eq!(
            state.phase(),
            crate::connection_state::ConnectionPhase::CommandReady
        );
        let mut session = MySqlSessionState {
            active_database: Some("testdb".to_owned()),
            ..Default::default()
        };
        let (audit_tx, mut audit_rx) = mpsc::channel(16);
        let links = TapSessionLinks {
            resolver: EngineMetadataResolver::new("127.0.0.1".to_owned(), 1, &config.engine_safety),
            gate: Arc::new(ApprovalGate::new(8)),
            upstream_forward_bytes: Arc::new(AtomicU64::new(0)),
            audit_tx: Some(audit_tx),
            audit_sink: config.audit_sink.clone(),
            approval_writer: config.approval_writer.clone(),
            config: config.engine_safety.clone(),
        };
        let raw = encode_packet(payload, 0);
        let mut buf = raw.clone();
        let mut decoder = FrameDecoder::new(16 * 1024 * 1024);
        let mut registry = PreparedRegistry::new(16);
        let mut tainted = false;
        let mut pending = VecDeque::new();
        let mut seq = 0;
        let (tx, _rx) = mpsc::channel(16);
        let mut tracker = TransactionEngineTracker::default();
        let mut memo = HashSet::new();
        let mut close = false;
        let mut tls = false;
        drain_client_buffer_active(DrainClientCtx {
            client_closed: &AtomicBool::new(false),
            upstream_closed: &AtomicBool::new(false),
            buf: &mut buf,
            decoder: &mut decoder,
            state: &mut state,
            session: &mut session,
            registry: &mut registry,
            catalog_scope_tainted: &mut tainted,
            pending_queue: &mut pending,
            long_data_max: 1024,
            global_next: &mut seq,
            upstream_writer: &mut upstream_writer,
            client_writer: &mut client_writer,
            tx: &tx,
            config: &config,
            links: Some(&links),
            tracker: &mut tracker,
            fresh_memo: &mut memo,
            close_requested: &mut close,
            tls_upgrade_requested: &mut tls,
        })
        .await
        .unwrap();
        assert!(buf.is_empty());
        if !forward {
            assert_eq!(
                state.phase(),
                crate::connection_state::ConnectionPhase::CommandReady
            );
        }
        assert_eq!(
            links.upstream_forward_bytes.load(Ordering::Relaxed),
            if forward { raw.len() as u64 } else { 0 }
        );
        let mut response = vec![0; 4096];
        if forward {
            let mut actual = vec![0; raw.len()];
            upstream.read_exact(&mut actual).await.unwrap();
            assert_eq!(actual, raw);
            response.clear();
        } else {
            let n = client.read(&mut response).await.unwrap();
            response.truncate(n);
            assert_eq!(response[4], 0xff);
            assert_eq!(u16::from_le_bytes([response[5], response[6]]), 1142);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(20), upstream.read_u8())
                    .await
                    .is_err()
            );
        }
        let event = audit_rx.try_recv().expect("control command audit required");
        match event {
            AuditEvent::ControlCommandDecision {
                command,
                decision,
                reason_code,
                active_database,
                ..
            } => {
                assert_eq!(
                    command,
                    payload
                        .first()
                        .and_then(|b| CommandCode::from_byte(*b))
                        .map_or("EMPTY_OR_UNKNOWN", CommandCode::as_str)
                );
                assert_eq!(decision, if forward { "ALLOW" } else { "BLOCK" });
                assert!(!reason_code.is_empty());
                assert_eq!(active_database.as_deref(), Some("testdb"));
                println!(
                    "CONTROL_AUDIT command={command} decision={decision} reason={reason_code}"
                );
            }
            AuditEvent::PermitDecision {
                permit_seq,
                permit_class,
                ..
            } if config.execution_fault.is_some() => {
                assert_eq!(permit_seq, 1);
                assert_eq!(permit_class, "Execution");
            }
            other => panic!("unexpected audit {other:?}"),
        }
        response
    }

    #[tokio::test]
    async fn cancelled_session_discloses_acknowledged_unused_receipt() {
        let dir = std::env::temp_dir().join(format!("axis-c3-unused-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let logger = Arc::new(axis_audit::AuditLogger::new(&dir.join("audit.wal")).unwrap());
        let template = serde_json::from_str(
            include_str!("../../../tests/fixtures/audit-historical-v0/audit.log")
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        let writer = crate::mysql_signed_audit::MysqlSignedAudit::new(
            logger,
            template,
            None,
            64,
            std::time::Duration::from_secs(2),
        );
        writer.start_run().await.unwrap();
        let receipt = writer
            .commit_approved(
                AuditEvent::ApprovalGranted {
                    approval_id: 7,
                    hold_ms: 0,
                    upstream_bytes_before_forward: 0,
                    evidence: Some(crate::audit::ApprovalAuditEvidence {
                        approval_outcome: ApprovalAuditOutcome::Approved,
                        effect_set_hash: "e".repeat(64),
                        unknown_set_hash: "a".repeat(64),
                        operator_identity: Some("test.operator".into()),
                        jti: Some("unused-receipt".into()),
                        wire_hash: "b".repeat(64),
                    }),
                },
                "closed-session",
            )
            .await
            .unwrap();
        let config = EngineSafetyConfig::default();
        let links = TapSessionLinks {
            resolver: EngineMetadataResolver::new("127.0.0.1".into(), 1, &config),
            gate: Arc::new(ApprovalGate::new(1)),
            upstream_forward_bytes: Arc::new(AtomicU64::new(0)),
            audit_tx: None,
            audit_sink: Some(writer.clone()),
            approval_writer: Some(writer.clone()),
            config,
        };
        let guard = PendingApproval::new(receipt, Some(&links));
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _guard = guard;
            let _ = ready_tx.send(());
            std::future::pending::<()>().await;
        });
        ready_rx.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        writer.flush().await.unwrap();
        writer.close_run().await.unwrap();
        let events: Vec<serde_json::Value> = std::fs::read_to_string(dir.join("audit.wal"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(events
            .iter()
            .any(|event| event["event_type"] == "approval_execution_failed"
                && event["payload"]["session_id"] == "closed-session"
                && event["payload"]["reason"]
                    .as_str()
                    .unwrap()
                    .contains("not attempted")));
        assert!(!events
            .iter()
            .any(|event| event["payload"]["permit_seq"].is_u64()));
        println!("UNUSED_APPROVAL task_cancelled=true genuine_receipt=true execution_not_attempted=true wal={}", dir.display());
    }

    #[tokio::test]
    async fn writer_fault_windows_preserve_forward_and_sequence_coverage() {
        use crate::mysql_signed_audit::MysqlSignedAudit;
        use axis_audit::AuditLogger;
        for stage in [
            ExecutionFaultStage::BeforeMint,
            ExecutionFaultStage::MintToSend,
            ExecutionFaultStage::SendToOutcome,
        ] {
            let dir = std::env::temp_dir().join(format!("axis-c3-fault-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let logger = Arc::new(AuditLogger::new(&dir.join("audit.wal")).unwrap());
            let template = serde_json::from_str(
                include_str!("../../../tests/fixtures/audit-historical-v0/audit.log")
                    .lines()
                    .next()
                    .unwrap(),
            )
            .unwrap();
            let writer = MysqlSignedAudit::new(
                logger.clone(),
                template,
                None,
                64,
                std::time::Duration::from_secs(2),
            );
            writer.start_run().await.unwrap();
            let mut config = TapConfig {
                audit_sink: Some(writer.clone()),
                approval_writer: Some(writer.clone()),
                execution_fault: Some(ExecutionFault {
                    stage,
                    logger: logger.clone(),
                }),
                ..Default::default()
            };
            config.engine_safety.enabled = false;
            control_command_case(b"\x03SELECT 1", true, config).await;
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while writer.snapshot().writer_failures == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            logger.set_fail_commits(false);
            writer.flush().await.unwrap();
            writer.close_run().await.unwrap();
            let rows: Vec<serde_json::Value> = std::fs::read_to_string(dir.join("audit.wal"))
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let mut covered = std::collections::BTreeSet::new();
            for row in &rows {
                if row["payload"]["event_type"] == "PermitDecision" {
                    covered.insert(row["payload"]["permit_seq"].as_u64().unwrap());
                }
                if let Some(ranges) = row["payload"]["permit_sequence_ranges"].as_array() {
                    for range in ranges {
                        for seq in range["start_seq"].as_u64().unwrap()
                            ..=range["end_seq"].as_u64().unwrap()
                        {
                            covered.insert(seq);
                        }
                    }
                }
            }
            assert_eq!(covered, [1].into());
            assert!(rows
                .iter()
                .any(|row| row["event_type"] == "mysql_audit_gap"));
            println!("FAULT_WINDOW stage={stage:?} forwarded_frames=1 execution_permits=1 exceptions=0 consumed_seq=1 covered={covered:?} wal={}", dir.display());
        }
    }

    #[tokio::test]
    async fn control_process_kill_matches_sql_kill() {
        let sql = crate::com_query::decide_com_query(
            b"\x03KILL 42",
            &MySqlSessionState::default(),
            "testdb",
        )
        .unwrap();
        assert_eq!(sql.decision, Decision::Block);
        assert_eq!(sql.reason_code, "admin_blocked");
        let permissive = crate::com_query::decide_com_query_with_policy(
            b"\x03KILL 42",
            &MySqlSessionState::default(),
            "testdb",
            &permissive_control_policy(),
            &MysqlPolicyOptions::default(),
        )
        .unwrap();
        println!(
            "SQL_KILL baseline={:?}/{} permissive={:?}/{}; wire kill always hard-denied",
            sql.decision, sql.reason_code, permissive.decision, permissive.reason_code
        );
        let response = control_command_case(b"\x0c\x2a\0\0\0", false, TapConfig::default()).await;
        assert!(String::from_utf8_lossy(&response)
            .contains(&format!("{} ({})", sql.reason_code, sql.matched_rule)));
    }

    fn permissive_control_policy() -> MysqlPolicyRuntime {
        MysqlPolicyRuntime::from_engine(crate::policy_bridge::MysqlPolicyEngine::from_bytes(
            br#"{"schema_version":"1.0","policy_version":"control-permissive","defaults":{"read":"ALLOW","write":"ALLOW","ddl":"ALLOW"},"write_rules":[]}"#,
        ).unwrap())
    }

    #[tokio::test]
    async fn control_hard_denies_ignore_policy_and_engine_config() {
        for enabled in [false, true] {
            for payload in [b"\x0c\x2a\0\0\0".as_slice(), b"\x0d"] {
                let mut config = TapConfig {
                    mysql_policy: permissive_control_policy(),
                    ..Default::default()
                };
                config.engine_safety.enabled = enabled;
                control_command_case(payload, false, config).await;
            }
        }
    }

    #[tokio::test]
    async fn control_malformed_forwardable_commands_rejected() {
        for payload in [
            b"\x09x".as_slice(),
            b"\x01x",
            b"\x1b",
            b"\x1b\x02\0",
            b"\x1b\0\x01",
        ] {
            control_command_case(payload, false, TapConfig::default()).await;
        }
        control_command_case(b"\x1b\x01\0", true, TapConfig::default()).await;
    }

    #[tokio::test]
    async fn control_debug_hard_deny() {
        control_command_case(b"\x0d", false, TapConfig::default()).await;
    }
    #[tokio::test]
    async fn control_set_option_forward_audit() {
        control_command_case(b"\x1b\0\0", true, TapConfig::default()).await;
    }
    #[tokio::test]
    async fn control_empty_rejected() {
        control_command_case(b"", false, TapConfig::default()).await;
    }
    #[tokio::test]
    async fn control_unknown_rejected() {
        control_command_case(b"\xff", false, TapConfig::default()).await;
    }
    #[tokio::test]
    async fn control_statistics_forward_audit() {
        control_command_case(b"\x09", true, TapConfig::default()).await;
    }
    #[tokio::test]
    async fn control_quit_forward_audit() {
        control_command_case(b"\x01", true, TapConfig::default()).await;
    }
    #[tokio::test]
    async fn control_field_list_read_policy() {
        let session = MySqlSessionState {
            active_database: Some("testdb".to_owned()),
            ..Default::default()
        };
        let effects = field_list_effects(b"\x04accounts\0%", &session).unwrap();
        let pair = effects.effects().iter().next().unwrap();
        assert_eq!(pair.effect, axis_contract::Effect::Read);
        assert_eq!(pair.target.kind, axis_contract::TargetKind::Table);
        assert_eq!(pair.target.name.as_deref(), Some("accounts"));
        assert_eq!(pair.target.db.as_deref(), Some("testdb"));
        control_command_case(b"\x04accounts\0%", true, TapConfig::default()).await;
        let config = TapConfig {
            mysql_policy: MysqlPolicyRuntime::Failed(Arc::from("fixture policy unavailable")),
            ..Default::default()
        };
        control_command_case(b"\x04accounts\0%", false, config).await;
        let engine = crate::policy_bridge::MysqlPolicyEngine::from_bytes(
            br#"{"schema_version":"1.0","policy_version":"control-read-deny","defaults":{"read":"BLOCK","write":"BLOCK","ddl":"BLOCK"},"write_rules":[]}"#,
        ).unwrap();
        control_command_case(
            b"\x04accounts\0%",
            false,
            TapConfig {
                mysql_policy: MysqlPolicyRuntime::from_engine(engine),
                ..Default::default()
            },
        )
        .await;
        for bad in [
            b"\x04".as_slice(),
            b"\x04\0",
            b"\x04accounts",
            b"\x04accounts\0%\0",
        ] {
            control_command_case(bad, false, TapConfig::default()).await;
        }
    }

    #[test]
    fn control_set_option_batch_rejection_independent_of_server_option() {
        let mut session = MySqlSessionState::default();
        let policy = permissive_control_policy();
        let options = MysqlPolicyOptions::default();
        for capabilities in [0, crate::session::CLIENT_MULTI_STATEMENTS] {
            session.effective_capabilities = capabilities;
            let result = crate::com_query::decide_com_query_with_policy(
                b"\x03SELECT 1; SELECT 2",
                &session,
                "testdb",
                &policy,
                &options,
            )
            .unwrap();
            let hard_deny = crate::engine_safety::engine_safety_hard_deny(
                true,
                result.statements.len(),
                result.category,
            );
            println!("SET_OPTION_RISK caps={capabilities} count={} decision={:?} hard_deny={hard_deny:?}", result.statements.len(), result.decision);
            if capabilities == 0 {
                assert_eq!(hard_deny, None);
                assert_eq!(result.decision, Decision::Block);
                assert!(result.statement_decisions[0]
                    .effects
                    .unknown()
                    .iter()
                    .any(
                        |u| u.reason == axis_contract::UnknownReason::MultiStatementAmbiguity
                            && u.severity == axis_contract::UnknownSeverity::Block
                    ));
            } else {
                assert_eq!(hard_deny, Some("engine.multi_statement_hard_deny"));
            }
        }
    }

    #[tokio::test]
    async fn relay_transparent_bytes_unchanged() {
        // C1: a command before the greeting is no longer transparent.
        // It closes both legs without forwarding a byte.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = upstream_listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            bytes
        });
        let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tap_addr = tap_listener.local_addr().unwrap();
        let (tx, _rx) = mpsc::channel(100);
        let relay = tokio::spawn(async move {
            let (client, _) = tap_listener.accept().await.unwrap();
            let upstream = TcpStream::connect(upstream_addr).await.unwrap();
            relay_session(client, upstream, TapConfig::default(), tx).await
        });
        let mut client = TcpStream::connect(tap_addr).await.unwrap();
        client
            .write_all(&encode_packet(b"\x03SELECT 1", 0))
            .await
            .unwrap();
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut [0; 4]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
        relay.await.unwrap().unwrap();
        assert!(upstream.await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn decoder_error_closes_without_raw_relay() {
        // C1 M03: an oversized decoded frame must never take a raw write path.
        // It closes both legs without forwarding a byte.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = upstream_listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            bytes
        });
        let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tap_addr = tap_listener.local_addr().unwrap();
        let (tx, _rx) = mpsc::channel(100);
        let relay = tokio::spawn(async move {
            let (client, _) = tap_listener.accept().await.unwrap();
            let upstream = TcpStream::connect(upstream_addr).await.unwrap();
            relay_session(
                client,
                upstream,
                TapConfig {
                    max_logical_message_size: 1,
                    ..Default::default()
                },
                tx,
            )
            .await
        });
        let mut client = TcpStream::connect(tap_addr).await.unwrap();
        client
            .write_all(&encode_packet(b"\x03SELECT 1", 0))
            .await
            .unwrap();
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut [0; 4]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
        relay.await.unwrap().unwrap();
        assert!(upstream.await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn unknown_command_flags_in_tap() {
        assert!(crate::command::CommandCode::from_byte(0x99).is_none());
        assert!(crate::command::CommandCode::from_byte(0x03).is_some());
    }

    #[tokio::test]
    async fn database_allowed_block() {
        const LEGACY_TEST_FIXTURE_DATABASES: &[&str] = &["blocked_db", "forbidden_db"];
        assert!(is_database_allowed("testdb"));
        assert!(is_database_allowed("otherdb"));
        for fixture in LEGACY_TEST_FIXTURE_DATABASES {
            assert!(is_database_allowed(fixture));
        }
        assert!(!is_database_allowed("mysql"));
        assert!(!is_database_allowed("information_schema"));
        assert!(!is_database_allowed("performance_schema"));
        assert!(!is_database_allowed("sys"));
        assert!(!is_database_allowed(""));
    }

    #[tokio::test]
    async fn session_apply_and_reset() {
        let mut s = MySqlSessionState {
            active_database: Some("testdb".to_string()),
            charset_client: 8,
            character_set_client_str: "latin1".to_string(),
            sql_mode: "STRICT".to_string(),
            autocommit: false,
            transaction_active: true,
            ..Default::default()
        };
        // apply unified scope transition
        s.apply_scope_transition("otherdb".to_string());
        assert_eq!(s.active_database, Some("otherdb".to_string()));
        s.reset_for_com_reset_connection();
        assert_eq!(s.active_database, None);
        assert_eq!(s.charset_client, 45);
        assert_eq!(s.character_set_client_str, "utf8mb4");
        assert!(s.sql_mode.is_empty());
        assert!(s.autocommit);
        assert!(!s.transaction_active);
    }
}
