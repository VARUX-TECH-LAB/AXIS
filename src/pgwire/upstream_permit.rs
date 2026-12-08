//! PostgreSQL upstream write capability.
//!
//! Bytes reach the PostgreSQL backend socket only by consuming one of these
//! permits. There is no bypass category and no exempt list: every variant is
//! checked against the exact frame it carries, and the decision-bearing
//! variants (`Bind`, `Execute`, `Query`) can only be minted from a
//! [`SealedPgDecision`], which itself is only obtainable by running the real
//! policy bridge on a real request context.
//!
//! The typestate of the owning channel rejects a permit whose kind does not
//! match the connection phase, and the session id plus monotonic sequence bind
//! a permit to the connection that minted it, mirroring
//! `crates/protocol-mysql/src/upstream_channel.rs`.

use axis_contract::Decision;
use axis_policy::gate::PermitSession;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::gate::classifier::analyze_sql_statement_batch;
use crate::gate::pg_policy_bridge::SealedPgDecision;
use crate::pgwire::extended::abort::is_reserved_policy_portal;
use crate::pgwire::extended::messages::build_execute_frame;
use crate::pgwire::interceptor::build_simple_query_frame;

/// Backend connection phase a channel is allowed to be in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChannelPhase {
    /// A freshly connected backend starts unauthenticated.
    #[default]
    Handshake,
    Command,
}

/// What a permit authorises. `Parse` mirrors MySQL's `PrepareOnlyPermit`:
/// it registers a statement upstream and never authorises an execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermitKind {
    Startup,
    Auth,
    Cancel,
    Terminate,
    EmptyQuery,
    Parse,
    Bind,
    Execute,
    Describe,
    Close,
    Flush,
    Sync,
    Query,
    SyntheticAbort,
    SafetyRollback,
    SearchPathProbe,
}

impl PermitKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Auth => "auth",
            Self::Cancel => "cancel",
            Self::Terminate => "terminate",
            Self::EmptyQuery => "empty_query",
            Self::Parse => "parse",
            Self::Bind => "bind",
            Self::Execute => "execute",
            Self::Describe => "describe",
            Self::Close => "close",
            Self::Flush => "flush",
            Self::Sync => "sync",
            Self::Query => "query",
            Self::SyntheticAbort => "synthetic_abort",
            Self::SafetyRollback => "safety_rollback",
            Self::SearchPathProbe => "search_path_probe",
        }
    }

    /// Startup and auth traffic stops being permitted the moment the channel
    /// is promoted; query traffic never starts before that.
    pub(crate) fn allowed_in(self, phase: ChannelPhase) -> bool {
        match self {
            Self::Startup | Self::Auth | Self::Cancel => phase == ChannelPhase::Handshake,
            Self::Terminate | Self::SearchPathProbe => true,
            Self::EmptyQuery
            | Self::Parse
            | Self::Bind
            | Self::Execute
            | Self::Describe
            | Self::Close
            | Self::Flush
            | Self::Sync
            | Self::Query
            | Self::SyntheticAbort
            | Self::SafetyRollback => phase == ChannelPhase::Command,
        }
    }
}

#[derive(Debug, Error)]
pub enum PermitError {
    #[error("upstream permit requires an Allow decision, got {0:?}")]
    NotAllowed(Decision),
    #[error("upstream permit frame was rejected: {0}")]
    FrameShape(&'static str),
    #[error("upstream permit bytes do not match the sealed request")]
    ByteMismatch,
    #[error("session permit sequence exhausted")]
    Sequence,
}

/// The only authority that puts bytes on the backend socket. Move-only by
/// construction: `into_grant` consumes it, so a permit cannot be replayed and a
/// partially written frame cannot be re-authorised.
#[must_use]
pub struct UpstreamPermit {
    kind: PermitKind,
    bytes: Vec<u8>,
    session_id: String,
    seq: u64,
    decision_digest: Option<[u8; 32]>,
}

impl std::fmt::Debug for UpstreamPermit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Deliberately omits the payload: permits carry client SQL.
        formatter
            .debug_struct("UpstreamPermit")
            .field("kind", &self.kind.label())
            .field("session_id", &self.session_id)
            .field("seq", &self.seq)
            .field("len", &self.bytes.len())
            .field("decision_digest", &self.decision_digest.map(hex_digest))
            .finish()
    }
}

fn hex_digest(digest: [u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl UpstreamPermit {
    pub(in crate::pgwire) fn kind(&self) -> PermitKind {
        self.kind
    }

    pub(in crate::pgwire) fn seq(&self) -> u64 {
        self.seq
    }

    pub(in crate::pgwire) fn session_id(&self) -> &str {
        &self.session_id
    }

    pub(in crate::pgwire) fn decision_digest(&self) -> Option<[u8; 32]> {
        self.decision_digest
    }

    pub(in crate::pgwire) fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Converts the capability into the transport grant. The grant is the only
    /// way to obtain the bytes, and this is visible to the channel alone.
    pub(in crate::pgwire) fn into_grant(self) -> PermitGrant {
        PermitGrant { bytes: self.bytes }
    }
}

/// Burned-in transport argument. Its fields are private to this module, so a
/// grant can only be produced by `UpstreamPermit::into_grant`, and reading
/// `bytes` without one is impossible: there is no other constructor.
pub struct PermitGrant {
    bytes: Vec<u8>,
}

impl PermitGrant {
    pub(in crate::pgwire) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn reserve(
    kind: PermitKind,
    bytes: Vec<u8>,
    session: &mut PermitSession,
    decision_digest: Option<[u8; 32]>,
) -> Result<UpstreamPermit, PermitError> {
    let seq = session
        .reserve_sequence()
        .map_err(|_| PermitError::Sequence)?;
    Ok(UpstreamPermit {
        kind,
        bytes,
        session_id: session.session_id().to_string(),
        seq,
        decision_digest,
    })
}

/// `tag + int32(length) + body`, where length counts itself.
fn frame_body(bytes: &[u8], tag: u8) -> Result<&[u8], PermitError> {
    if bytes.first() != Some(&tag) {
        return Err(PermitError::FrameShape("frontend message tag mismatch"));
    }
    let raw = bytes
        .get(1..5)
        .ok_or(PermitError::FrameShape("short length field"))?;
    let length = i32::from_be_bytes(raw.try_into().expect("five byte slice")) as isize;
    if length < 4 {
        return Err(PermitError::FrameShape("frame length below header"));
    }
    let expected = 1usize + length as usize;
    if bytes.len() != expected {
        return Err(PermitError::FrameShape(
            "frame length does not cover payload",
        ));
    }
    Ok(&bytes[5..])
}

/// First NUL-terminated string in a frame body.
fn cstring(body: &[u8]) -> Result<(&[u8], usize), PermitError> {
    let end = body
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(PermitError::FrameShape("missing terminator"))?;
    Ok((&body[..end], end + 1))
}

fn ascii(value: &[u8]) -> Option<&str> {
    std::str::from_utf8(value).ok()
}

/// StartupMessage: no tag byte, length covers itself, protocol version pinned.
pub(in crate::pgwire) fn mint_startup(
    bytes: &[u8],
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    let raw = bytes
        .get(0..4)
        .ok_or(PermitError::FrameShape("short startup header"))?;
    let length = i32::from_be_bytes(raw.try_into().expect("four byte slice")) as isize;
    if length < 8 || bytes.len() != length as usize {
        return Err(PermitError::FrameShape("startup length mismatch"));
    }
    let version = i32::from_be_bytes(
        bytes[4..8]
            .try_into()
            .map_err(|_| PermitError::FrameShape("short startup version"))?,
    );
    // 196608 == protocol 3.0. CancelRequest (80877122) and GSSENCRequest
    // (80877124) deliberately fail here and never reach a backend socket.
    if version != 196_608 {
        return Err(PermitError::FrameShape(
            "unsupported startup protocol version",
        ));
    }
    reserve(PermitKind::Startup, bytes.to_vec(), session, None)
}

/// AuthenticationCleartextPassword ('p'), SASL exchange ('p') and
/// SASLInitialResponse/SASLResponse ('p'); 'd' is the non-SASL
/// AuthenticationSASLOut-of-band continuation PostgreSQL never sends, kept
/// because the pass-through loop forwards both tags.
pub(in crate::pgwire) fn mint_auth(
    bytes: &[u8],
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    if !matches!(bytes.first(), Some(b'p') | Some(b'd')) {
        return Err(PermitError::FrameShape("not an authentication message"));
    }
    let tag = bytes[0];
    let body = frame_body(bytes, tag)?;
    // An empty authentication response is legal (client-hello / final response);
    // anything framed must stay a single frame.
    let _ = body;
    reserve(PermitKind::Auth, bytes.to_vec(), session, None)
}

pub(in crate::pgwire) fn mint_terminate(
    bytes: &[u8],
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    frame_body(bytes, b'X')?;
    reserve(PermitKind::Terminate, bytes.to_vec(), session, None)
}

/// `Q` frames whose SQL AXIS itself proved to contain no statement. The bytes
/// are bound to the string that was analysed, and the emptiness is re-derived
/// with the same classifier the decision path used.
pub(in crate::pgwire) fn mint_empty_query(
    sql: &str,
    env: &str,
    default_db: &str,
    bytes: &[u8],
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    let body = frame_body(bytes, b'Q')?;
    let (query, _) = cstring(body)?;
    if query != sql.as_bytes() {
        return Err(PermitError::ByteMismatch);
    }
    let batch = analyze_sql_statement_batch(sql, env, default_db)
        .map_err(|_| PermitError::FrameShape("empty-query proof failed"))?;
    if !batch.statements.is_empty() {
        return Err(PermitError::FrameShape("query is not statement-free"));
    }
    reserve(PermitKind::EmptyQuery, bytes.to_vec(), session, None)
}

/// `P` carries the statement text but is lifecycle only: PostgreSQL does not
/// plan or execute until Execute, and the authoritative decision for the portal
/// is taken at Execute time.
pub(in crate::pgwire) fn mint_parse(
    statement_name: &str,
    bytes: &[u8],
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    let body = frame_body(bytes, b'P')?;
    let (name, _) = cstring(body)?;
    if ascii(name) != Some(statement_name) {
        return Err(PermitError::ByteMismatch);
    }
    reserve(PermitKind::Parse, bytes.to_vec(), session, None)
}

pub(in crate::pgwire) fn mint_describe(
    bytes: &[u8],
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    frame_body(bytes, b'D')?;
    reserve(PermitKind::Describe, bytes.to_vec(), session, None)
}

pub(in crate::pgwire) fn mint_close(
    bytes: &[u8],
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    frame_body(bytes, b'C')?;
    reserve(PermitKind::Close, bytes.to_vec(), session, None)
}

pub(in crate::pgwire) fn mint_flush(
    bytes: &[u8],
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    frame_body(bytes, b'H')?;
    reserve(PermitKind::Flush, bytes.to_vec(), session, None)
}

pub(in crate::pgwire) fn mint_sync(
    bytes: &[u8],
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    frame_body(bytes, b'S')?;
    reserve(PermitKind::Sync, bytes.to_vec(), session, None)
}

/// Portal creation. The bridge decision must be `Allow` and the frame must be
/// the Bind that was actually evaluated (portal and statement names are
/// re-read from the bytes).
pub(in crate::pgwire) fn mint_bind(
    sealed: &SealedPgDecision,
    portal_name: &str,
    statement_name: &str,
    bytes: &[u8],
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    require_allow(sealed)?;
    let body = frame_body(bytes, b'B')?;
    let (portal, consumed) = cstring(body)?;
    let (statement, _) = cstring(&body[consumed..])?;
    if ascii(portal) != Some(portal_name) || ascii(statement) != Some(statement_name) {
        return Err(PermitError::ByteMismatch);
    }
    reserve(
        PermitKind::Bind,
        bytes.to_vec(),
        session,
        Some(*sealed.digest()),
    )
}

/// The authoritative execution capability. Two independent proofs are needed:
/// the Execute-time sealed decision is `Allow`, and the decision the portal was
/// admitted with is not stricter (stricter-of-the-two, never relaxed). The
/// frame must target exactly the portal that was re-evaluated.
pub(in crate::pgwire) fn mint_execute(
    revalidated: &SealedPgDecision,
    admitted: Decision,
    portal_name: &str,
    bytes: &[u8],
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    require_allow(revalidated)?;
    if admitted != Decision::Allow {
        return Err(PermitError::NotAllowed(admitted));
    }
    let body = frame_body(bytes, b'E')?;
    let (portal, _) = cstring(body)?;
    if ascii(portal) != Some(portal_name) {
        return Err(PermitError::ByteMismatch);
    }
    reserve(
        PermitKind::Execute,
        bytes.to_vec(),
        session,
        Some(*revalidated.digest()),
    )
}

/// Proof behind a forwarded Simple Query. `frame_sql` is the exact text the
/// frame must carry; `sealed` are the bridge decisions that covered it. For a
/// multi-statement batch every statement's decision is listed, and for SQL
/// `EXECUTE` the decision is the one taken on the stored inner template.
pub struct QueryProof<'a> {
    pub frame_sql: &'a str,
    pub sealed: &'a [SealedPgDecision],
}

/// Simple Query. The forwarded frame must contain exactly the SQL the caller
/// declares, and every decision behind it must be an `Allow` that came out of
/// the bridge.
pub(in crate::pgwire) fn mint_query(
    proof: QueryProof<'_>,
    bytes: &[u8],
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    if proof.sealed.is_empty() {
        return Err(PermitError::NotAllowed(Decision::Block));
    }
    let mut digest = Sha256::new();
    digest.update(b"axis-pg-query-permit-v1\0");
    for sealed in proof.sealed {
        require_allow(sealed)?;
        digest.update(sealed.digest());
    }
    let body = frame_body(bytes, b'Q')?;
    let (query, consumed) = cstring(body)?;
    if query != proof.frame_sql.as_bytes() || consumed != body.len() {
        return Err(PermitError::ByteMismatch);
    }
    reserve(
        PermitKind::Query,
        bytes.to_vec(),
        session,
        Some(digest.finalize().into()),
    )
}

/// AXIS-originated Execute against the reserved deny portal. The bytes are
/// built here, so no caller can route arbitrary payload through this kind.
pub(in crate::pgwire) fn mint_synthetic_abort(
    fake_portal_name: &str,
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    if !is_reserved_policy_portal(fake_portal_name) {
        return Err(PermitError::FrameShape("abort portal is not AXIS-reserved"));
    }
    let bytes = build_execute_frame(fake_portal_name, 0);
    reserve(PermitKind::SyntheticAbort, bytes, session, None)
}

pub(in crate::pgwire) fn mint_safety_rollback(
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    let bytes = build_simple_query_frame("ROLLBACK");
    reserve(PermitKind::SafetyRollback, bytes, session, None)
}

pub(in crate::pgwire) fn mint_search_path_probe(
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    let bytes = build_simple_query_frame("SHOW search_path");
    reserve(PermitKind::SearchPathProbe, bytes, session, None)
}

fn require_allow(sealed: &SealedPgDecision) -> Result<(), PermitError> {
    if sealed.decision() != Decision::Allow {
        return Err(PermitError::NotAllowed(sealed.decision()));
    }
    Ok(())
}

/// CancelRequest. The 16-byte packet is built here from the registry's backend
/// key, so the cancel path cannot be handed arbitrary payload either. Only a
/// freshly opened, not-yet-authenticated transport may carry it.
pub(in crate::pgwire) fn mint_cancel(
    key: crate::pgwire::cancel::CancelKey,
    session: &mut PermitSession,
) -> Result<UpstreamPermit, PermitError> {
    let mut bytes = Vec::with_capacity(16);
    bytes.extend_from_slice(&16i32.to_be_bytes());
    bytes.extend_from_slice(&crate::pgwire::interceptor::CANCEL_REQUEST_CODE.to_be_bytes());
    bytes.extend_from_slice(&key.process_id.to_be_bytes());
    bytes.extend_from_slice(&key.secret_key.to_be_bytes());
    reserve(PermitKind::Cancel, bytes, session, None)
}
