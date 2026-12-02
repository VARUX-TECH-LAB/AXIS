//! Sealed, move-only gate capabilities. Stage A defines types only: no adapter
//! uses these types yet, and minting is not proof of durable audit or forwarding.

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

    /// SHA-256 of the complete evaluation result and epoch snapshot, with a
    /// domain separator. No adapter-supplied digest is accepted by mint.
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
    #[error("execution permit requires Allow, got {0:?}")]
    NotAllowed(Decision),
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

/// Lifecycle categories only; no lifecycle permit can be minted in stage A.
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

/// Reserved capability; deliberately has no constructor or mint path yet.
#[derive(Debug)]
#[must_use]
pub struct LongDataPermit {
    _sealed: (),
}

/// Reserved capability; deliberately has no constructor or mint path yet.
#[derive(Debug)]
#[must_use]
pub struct HandshakePermit {
    _sealed: (),
}
