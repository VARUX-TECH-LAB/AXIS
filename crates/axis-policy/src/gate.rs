//! Sealed, move-only execution and lifecycle capabilities. Protocol-specific
//! handshake and long-data capabilities are issued by their protocol owners.
//! Minting is not proof of forwarding or SQL execution.

use axis_audit::ApprovalReceipt;
use axis_contract::{Decision, LegacyRequestContext, OperatingMode};
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::evaluator::{EvaluationResult, PolicyEvaluator};

/// Epoch snapshot supplied by the owner of the active policy and session state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PermitEpochs {
    pub policy: u64,
    pub session_state: u64,
}

/// An evaluator result that callers can inspect and tighten, but cannot forge.
/// Deliberately has no Clone, Copy, Default, Deserialize, or mutable result API.
#[derive(Debug)]
#[must_use]
pub struct EvaluatedDecision {
    result: EvaluationResult,
    epochs: PermitEpochs,
}

impl EvaluatedDecision {
    // Private to this module; the only caller is PolicyEvaluator::evaluate_for_gate.
    fn new(result: EvaluationResult, epochs: PermitEpochs) -> Self {
        Self { result, epochs }
    }

    pub fn result(&self) -> &EvaluationResult {
        &self.result
    }

    pub fn epochs(&self) -> PermitEpochs {
        self.epochs
    }

    /// Consumes the previous capability. There is no corresponding relax API.
    /// Retains the evaluator's policy decision as evidence of the original result.
    pub fn tighten_to_deny(mut self, reason: impl Into<String>) -> Self {
        self.result.decision = Decision::Block;
        self.result.reason_code = reason.into();
        self.result.approval = None;
        self
    }

    /// Monotonic adapter escalation for protocol uncertainty or engine risk.
    pub fn tighten_to_approval(mut self, reason: impl Into<String>) -> Self {
        if self.result.decision == Decision::Allow {
            self.result.decision = Decision::RequireApproval;
            self.result.reason_code = reason.into();
        }
        self
    }

    /// SHA-256 of the complete evaluation result and epoch snapshot, with a
    /// domain separator. No adapter-supplied digest is accepted by mint.
    /// EvaluationResult ağacında hash tabanlı koleksiyon yasak. Digest süreç-yereldir, farklı sürümler arasında karşılaştırılmaz.
    pub fn content_digest(&self) -> Result<[u8; 32], serde_json::Error> {
        let content = serde_json::to_vec(&(&self.result, self.epochs))?;
        let mut hash = Sha256::new();
        hash.update(b"axis-gate-evaluated-decision-v1\0");
        hash.update(content);
        Ok(hash.finalize().into())
    }
}

impl PolicyEvaluator<'_> {
    /// Runs the existing evaluator, then seals its output. Kept here so the
    /// sealed constructor need not be visible even to other core modules.
    pub fn evaluate_for_gate(
        &self,
        context: &LegacyRequestContext,
        mode: OperatingMode,
        epochs: PermitEpochs,
    ) -> EvaluatedDecision {
        EvaluatedDecision::new(self.evaluate(context, mode), epochs)
    }
}

/// In-memory sequence owner for one session and epoch snapshot. The caller is
/// responsible for using one owner per real session; this is not a session
/// registry or an epoch freshness check against live adapter state.
#[derive(Debug)]
pub struct PermitSession {
    session_id: String,
    last_seq: u64,
    epochs: PermitEpochs,
}

impl PermitSession {
    pub fn new(session_id: impl Into<String>, epochs: PermitEpochs) -> Self {
        Self {
            session_id: session_id.into(),
            last_seq: 0,
            epochs,
        }
    }
}

impl PermitSession {
    pub fn session_id(&self) -> &str {
        &self.session_id
    }
    pub fn epochs(&self) -> PermitEpochs {
        self.epochs
    }
    pub fn reserve_sequence(&mut self) -> Result<u64, MintError> {
        self.last_seq = self
            .last_seq
            .checked_add(1)
            .ok_or(MintError::SequenceExhausted)?;
        Ok(self.last_seq)
    }
}

/// Protocol capability envelope. Its category remains part of its type.
#[derive(Debug)]
#[must_use]
pub struct ProtocolPermit<T> {
    category: T,
    bytes: Vec<u8>,
    session_id: String,
    seq: u64,
}
impl<T> ProtocolPermit<T> {
    pub fn session_id(&self) -> &str {
        &self.session_id
    }
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn category(&self) -> &T {
        &self.category
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}
fn protocol_permit<T>(
    category: T,
    bytes: Vec<u8>,
    session: &mut PermitSession,
) -> Result<ProtocolPermit<T>, MintError> {
    let seq = session.reserve_sequence()?;
    Ok(ProtocolPermit {
        category,
        bytes,
        session_id: session.session_id.clone(),
        seq,
    })
}
pub fn mint_lifecycle(
    kind: LifecycleKind,
    bytes: Vec<u8>,
    session: &mut PermitSession,
) -> Result<ProtocolPermit<LifecyclePermit>, MintError> {
    let payload = single_frame_payload(&bytes)?;
    let (command, length) = match kind {
        LifecycleKind::Quit => (0x01, 1),
        LifecycleKind::StatementClose => (0x19, 5),
        LifecycleKind::StatementReset => (0x1a, 5),
        LifecycleKind::ResetConnection => (0x1f, 1),
    };
    if payload.len() != length || payload.first() != Some(&command) {
        return Err(MintError::InvalidProtocolBytes);
    }
    protocol_permit(LifecyclePermit { kind }, bytes, session)
}
fn single_frame_payload(bytes: &[u8]) -> Result<&[u8], MintError> {
    if bytes.len() < 4 {
        return Err(MintError::InvalidProtocolBytes);
    }
    let length = bytes[0] as usize | ((bytes[1] as usize) << 8) | ((bytes[2] as usize) << 16);
    if bytes.len() != length + 4 {
        return Err(MintError::InvalidProtocolBytes);
    }
    Ok(&bytes[4..])
}

/// A single-use capability owning the exact bytes supplied to mint.
/// No Clone, Copy, Default, Deserialize, or public constructor is provided.
#[derive(Debug)]
#[must_use]
pub struct ExecutionPermit {
    bytes: Vec<u8>,
    session_id: String,
    seq: u64,
    decision_digest: [u8; 32],
    epochs: PermitEpochs,
}

impl ExecutionPermit {
    fn new(
        bytes: Vec<u8>,
        session_id: String,
        seq: u64,
        decision_digest: [u8; 32],
        epochs: PermitEpochs,
    ) -> Self {
        Self {
            bytes,
            session_id,
            seq,
            decision_digest,
            epochs,
        }
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn decision_digest(&self) -> &[u8; 32] {
        &self.decision_digest
    }

    pub fn epochs(&self) -> PermitEpochs {
        self.epochs
    }

    /// The payload can only be extracted by moving (consuming) the permit.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

#[derive(Debug, Error)]
pub enum MintError {
    #[error("invalid protocol capability frame")]
    InvalidProtocolBytes,
    #[error("execution permit requires Allow, got {0:?}")]
    NotAllowed(Decision),
    #[error("approved execution requires RequireApproval, got {0:?}")]
    NotApproval(Decision),
    #[error("approval receipt wire hash differs from permit bytes")]
    WireHashMismatch,
    #[error("approval receipt session differs from permit session")]
    SessionMismatch,
    #[error("evaluation and session epoch snapshots differ")]
    EpochMismatch,
    #[error("session permit sequence exhausted")]
    SequenceExhausted,
    #[error("cannot digest evaluated decision: {0}")]
    Digest(#[from] serde_json::Error),
}

/// Consumes the sealed decision. Block and RequireApproval never yield a
/// permit; failed minting does not advance the session's sequence.
pub fn mint(
    decision: EvaluatedDecision,
    bytes: Vec<u8>,
    session: &mut PermitSession,
) -> Result<ExecutionPermit, MintError> {
    if decision.result.decision != Decision::Allow {
        return Err(MintError::NotAllowed(decision.result.decision));
    }
    mint_evaluated(decision, bytes, session)
}

/// Consumes a receipt issued by the concrete signed WAL writer. The MySQL
/// adapter uses this path only for a re-evaluated, approved hold.
pub fn mint_approved(
    decision: EvaluatedDecision,
    receipt: ApprovalReceipt,
    bytes: Vec<u8>,
    session: &mut PermitSession,
) -> Result<ExecutionPermit, MintError> {
    mint_approved_with_salt(decision, receipt, bytes, session, None)
}

/// Salted audit receipts retain the exact-byte approval binding.
pub fn mint_approved_with_salt(
    decision: EvaluatedDecision,
    receipt: ApprovalReceipt,
    bytes: Vec<u8>,
    session: &mut PermitSession,
    salt: Option<&[u8]>,
) -> Result<ExecutionPermit, MintError> {
    if decision.result.decision != Decision::RequireApproval {
        return Err(MintError::NotApproval(decision.result.decision));
    }
    if receipt.session_id() != session.session_id {
        return Err(MintError::SessionMismatch);
    }
    let mut hash = Sha256::new();
    if let Some(salt) = salt {
        hash.update(salt);
    }
    hash.update(&bytes);
    if receipt.wire_hash() != format!("{:x}", hash.finalize()) {
        return Err(MintError::WireHashMismatch);
    }
    mint_evaluated(decision, bytes, session)
}

fn mint_evaluated(
    decision: EvaluatedDecision,
    bytes: Vec<u8>,
    session: &mut PermitSession,
) -> Result<ExecutionPermit, MintError> {
    if decision.epochs != session.epochs {
        return Err(MintError::EpochMismatch);
    }
    let seq = session
        .last_seq
        .checked_add(1)
        .ok_or(MintError::SequenceExhausted)?;
    let digest = decision.content_digest()?;
    let permit = ExecutionPermit::new(
        bytes,
        session.session_id.clone(),
        seq,
        digest,
        decision.epochs,
    );
    session.last_seq = seq;
    Ok(permit)
}

/// Lifecycle categories accepted by the checked frame mint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleKind {
    Quit,
    StatementClose,
    StatementReset,
    ResetConnection,
}

#[derive(Debug)]
#[must_use]
pub struct LifecyclePermit {
    kind: LifecycleKind,
}

impl LifecyclePermit {
    pub fn kind(&self) -> LifecycleKind {
        self.kind
    }
}

/// Unmintable Stage A compatibility placeholder. The active protocol-owned
/// capability is issued beside the connection state or prepared registry.
#[derive(Debug)]
#[must_use]
pub struct LongDataPermit {
    _sealed: (),
}

/// Unmintable Stage A compatibility placeholder. The active protocol-owned
/// capability is issued beside the connection state or prepared registry.
#[derive(Debug)]
#[must_use]
pub struct HandshakePermit {
    _sealed: (),
}

#[cfg(test)]
mod digest_tests {
    use super::*;
    use crate::loader::ApprovalPolicy;
    use axis_contract::{
        ActorType, DecisionClassification, Operation, QueryType, RiskLevel, ScopeEstimate,
        SqlTarget,
    };

    #[test]
    fn content_digest_fixed_complete_evaluation_fixture() {
        let result = EvaluationResult {
            decision: Decision::RequireApproval,
            policy_decision: Decision::RequireApproval,
            reason_code: "fixture-reason".into(),
            policy_version: "fixture-v1".into(),
            policy_id: Some("fixture-policy".into()),
            policy_sha256: Some("a".repeat(64)),
            effective_policy_id: Some("b".repeat(64)),
            matched_rule: "fixture-rule".into(),
            risk_level: RiskLevel::High,
            explanation: "fixture explanation".into(),
            classification: DecisionClassification {
                operation: Operation::Update,
                query_type: QueryType::Write,
                scope: ScopeEstimate::Batch,
                env: "prod".into(),
                actor_type: Some(ActorType::Human),
                target: SqlTarget {
                    db: Some("db".into()),
                    schema: Some("schema".into()),
                    table: Some("table".into()),
                },
                risk_signals: vec!["signal-a".into(), "signal-b".into()],
            },
            risk_tags: vec!["tag-a".into(), "tag-b".into()],
            matched_rule_id: Some("rule-id".into()),
            approval: Some(ApprovalPolicy {
                approver_group: "dba".into(),
                timeout_sec: 900,
                quorum: 2,
            }),
            operating_mode: OperatingMode::Enforce,
        };
        let decision = EvaluatedDecision::new(
            result,
            PermitEpochs {
                policy: 7,
                session_state: 11,
            },
        );
        let actual: String = decision
            .content_digest()
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            actual,
            "42989dbdc0c051731c0799e9d2a3583b1416dfcf45fe039316205d48cc5035c4"
        );
    }
}
