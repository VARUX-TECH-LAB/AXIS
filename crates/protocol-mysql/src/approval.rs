//! Phase E4 - Pre-execution approval gate for MySQL (Part 07 §20)
//!
//! MySQL-safe approval model (spec AXIS-MYSQL-ARCH-001 Part 07 §20):
//!
//! ```text
//! Client statement -> decode/classify -> policy decision
//!   ALLOW    -> execute
//!   BLOCK    -> return deny
//!   REQUIRE_APPROVAL (incl. engine-safety escalation)
//!            -> HOLD STATEMENT (nothing forwarded upstream)
//!            -> approval result: approve => execute, reject => deny
//!            -> timeout => DENIAL (never implicit allow)
//! ```
//!
//! SPEC DECISION E4 (user skipped the prompt; decided by best judgment per the
//! recommendation presented): on approval timeout for a held statement the client
//! receives a denial ERR and the client connection is CLOSED, and an
//! `approval_timeout_denied` audit event is emitted. Rationale: there is no
//! rollback safety net for nontransactional targets, so a live session with an
//! ambiguous pending state must not be allowed to retry into it; deterministic
//! fail-closed. The gate is the integration point where the axis-core approval
//! queue will later plug in (same temporary-interface stance as the Phase B
//! policy evaluator).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axis_contract::masking::{MaskContext, SqlMasker};
use axis_identity::VerifiedOperatorIdentity;

use axis_contract::{
    Effect, EffectSet, EffectSource, Target, UnknownReason, UnknownSeverity, IR_VERSION,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use tokio::sync::oneshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalOutcome {
    Approved,
    Rejected,
}

#[derive(Debug)]
pub enum ApprovalWaitResult {
    Resolved(ApprovalResolution),
    /// No resolution before the timeout — caller MUST deny and close.
    TimedOut,
}

/// Metadata from the existing identity verifier; never serialized into audit here.
#[derive(Debug)]
pub struct ApprovalResolution {
    pub outcome: ApprovalOutcome,
    pub operator_identity: Option<VerifiedOperatorIdentity>,
    confirmation: Option<oneshot::Sender<bool>>,
}

impl ApprovalResolution {
    pub(crate) fn confirm(&mut self, committed: bool) {
        if let Some(confirmation) = self.confirmation.take() {
            let _ = confirmation.send(committed);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalScope {
    QueryPacket,
    Prepare,
    Execute,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalEffect {
    pub statement_index: usize,
    pub target: Target,
    pub effect: Effect,
    pub source: EffectSource,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalUnknown {
    pub statement_index: usize,
    pub reason: UnknownReason,
    pub severity: UnknownSeverity,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalPayload {
    pub wire_hash: String,
    pub statement_digest: String,
    pub ir_version: &'static str,
    pub protocol: &'static str,
    pub statement_count: usize,
    pub effective_policy_id: String,
    pub effect_set: Vec<ApprovalEffect>,
    pub unknown_set: Vec<ApprovalUnknown>,
    pub approval_scope: ApprovalScope,
    pub nonce: uuid::Uuid,
    /// Unix timestamp in milliseconds.
    pub expires_at: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ApprovalToken(String);

impl ApprovalPayload {
    pub(crate) fn new(
        wire: &[u8],
        statements: &[String],
        effects: impl IntoIterator<Item = (usize, EffectSet)>,
        effective_policy_id: String,
        approval_scope: ApprovalScope,
        timeout: Duration,
    ) -> Self {
        let mut effect_set = Vec::new();
        let mut unknown_set = Vec::new();
        for (statement_index, effects) in effects {
            effect_set.extend(effects.effects().iter().map(|pair| ApprovalEffect {
                statement_index,
                target: pair.target.clone(),
                effect: pair.effect,
                source: effects.source,
            }));
            unknown_set.extend(effects.unknown().iter().map(|item| ApprovalUnknown {
                statement_index,
                reason: item.reason,
                severity: item.severity,
            }));
        }
        Self {
            wire_hash: hash(wire),
            statement_digest: hash_json(&statements),
            ir_version: IR_VERSION,
            protocol: "mysql",
            statement_count: statements.len(),
            effective_policy_id,
            effect_set,
            unknown_set,
            approval_scope,
            nonce: uuid::Uuid::new_v4(),
            expires_at: unix_millis() + timeout.as_millis(),
        }
    }

    pub(crate) fn with_digest_salt(
        mut self,
        wire: &[u8],
        salt: &crate::digest::AuditDigestSalt,
    ) -> Self {
        self.wire_hash = salt.digest(wire);
        // Bind every byte, including all statements and frame boundaries.
        self.statement_digest = salt.digest(wire);
        self
    }

    pub fn effect_set_hash(&self) -> String {
        hash_json(&self.effect_set)
    }

    pub fn unknown_set_hash(&self) -> String {
        hash_json(&self.unknown_set)
    }

    /// The reviewer submits this binding through the trusted gate handle.
    pub fn token(&self) -> ApprovalToken {
        ApprovalToken(hash_json(&(
            "axis-mysql-approval/1",
            &self.wire_hash,
            &self.statement_digest,
            self.effect_set_hash(),
            self.unknown_set_hash(),
            self.ir_version,
            self.approval_scope,
            self.protocol,
            self.statement_count,
            &self.effective_policy_id,
            self.nonce,
            self.expires_at,
        )))
    }
}

/// An in-process approval request for a trusted operator client.
#[derive(Clone)]
pub struct ApprovalReview {
    pub payload: ApprovalPayload,
    /// Masked DTO; raw SQL is accessible only through the durably audited reveal.
    pub sql_evidence: Vec<String>,
    raw_sql: Vec<String>,
    session_id: String,
    audit_writer: Option<Arc<crate::mysql_signed_audit::MysqlSignedAudit>>,
    pub(crate) id: u64,
    pub(crate) gate: Arc<ApprovalGate>,
}

impl ApprovalReview {
    pub(crate) fn new(
        payload: ApprovalPayload,
        raw_sql: Vec<String>,
        id: u64,
        gate: Arc<ApprovalGate>,
        audit_writer: Option<Arc<crate::mysql_signed_audit::MysqlSignedAudit>>,
        session_id: String,
    ) -> Self {
        let sql_evidence = raw_sql
            .iter()
            .map(|sql| {
                crate::masking::MYSQL_SQL_MASKER
                    .mask(sql, &MaskContext::default())
                    .as_str()
                    .to_owned()
            })
            .collect();
        Self {
            payload,
            sql_evidence,
            raw_sql,
            session_id,
            audit_writer,
            id,
            gate,
        }
    }

    /// Identity must be verified for this approval nonce. Raw SQL is returned
    /// only after the concrete writer acknowledges the signed reveal commit.
    pub async fn reveal_sql(
        &self,
        token: &ApprovalToken,
        identity: &str,
        proof: VerifiedOperatorIdentity,
    ) -> Result<Vec<String>, String> {
        let authorized = || {
            self.gate.pending_payload(self.id).is_some_and(|pending| {
                unix_millis() < pending.expires_at
                    && pending.token() == *token
                    && proof.matches(
                        identity,
                        &pending.nonce.to_string(),
                        (unix_millis() / 1000) as i64,
                    )
            })
        };
        let writer = self
            .audit_writer
            .as_ref()
            .ok_or("mysql_reveal_audit_unavailable")?;
        if !authorized() {
            writer
                .commit(crate::audit::AuditEvent::ApprovalSqlRevealDenied {
                    approval_id: self.id,
                    session_id: self.session_id.clone(),
                    operator_identity: proof.identity().to_owned(),
                    jti: proof.jti().to_owned(),
                    reason_code: "mysql.approval_reveal_denied".into(),
                })
                .await?;
            return Err("mysql_approval_reveal_denied".into());
        }
        writer
            .commit(crate::audit::AuditEvent::ApprovalSqlRevealed {
                approval_id: self.id,
                session_id: self.session_id.clone(),
                operator_identity: proof.identity().to_owned(),
                jti: proof.jti().to_owned(),
                wire_hash: self
                    .gate
                    .pending_payload(self.id)
                    .ok_or("mysql_approval_expired")?
                    .wire_hash,
            })
            .await?;
        // A resolution/expiry while the writer was syncing must not release SQL.
        if !authorized() {
            return Err("mysql_approval_expired".into());
        }
        Ok(self.raw_sql.clone())
    }

    /// Audience is the existing per-approval nonce, never the identity proof jti.
    pub fn identity_audience(&self) -> String {
        self.payload.nonce.to_string()
    }

    /// The proof must be the result of the existing operator_identity verifier.
    /// Success is returned only after the tap acknowledges the durable audit write.
    pub async fn resolve(
        &self,
        token: &ApprovalToken,
        decision: ApprovalOutcome,
        identity: &str,
        proof: VerifiedOperatorIdentity,
    ) -> bool {
        self.gate
            .resolve_bound(self.id, token, decision, identity, proof)
            .await
    }
}

impl std::fmt::Display for ApprovalReview {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let effects =
            serde_json::to_string_pretty(&self.payload.effect_set).map_err(|_| std::fmt::Error)?;
        let unknowns =
            serde_json::to_string_pretty(&self.payload.unknown_set).map_err(|_| std::fmt::Error)?;
        let statements =
            serde_json::to_string_pretty(&self.sql_evidence).map_err(|_| std::fmt::Error)?;
        write!(
            formatter,
            "Effects\n{effects}\nUnknown effects\n{unknowns}\nSQL evidence\n{statements}"
        )
    }
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn hash_json(value: &impl Serialize) -> String {
    hash(&serde_json::to_vec(value).expect("approval fields serialize"))
}

fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

#[derive(Debug)]
struct PendingEntry {
    sql_digest: String,
    reason_code: String,
    payload: Option<ApprovalPayload>,
    created_at: Instant,
    tx: oneshot::Sender<ApprovalResolution>,
}

/// One gate per relay session. `resolve` is the axis-core integration point.
pub struct ApprovalGate {
    next_id: AtomicU64,
    max_pending: usize,
    pending: Mutex<HashMap<u64, PendingEntry>>,
}

impl Default for ApprovalGate {
    fn default() -> Self {
        Self::new(8)
    }
}

impl ApprovalGate {
    pub fn new(max_pending: usize) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            max_pending: max_pending.max(1),
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// Register a held statement. Fails (None) when the per-connection bound is
    /// reached (Part 07 §20 bounded resources) — caller then denies immediately.
    #[cfg(any(test, feature = "test-support"))]
    pub fn create(
        &self,
        sql_digest: String,
        reason_code: String,
    ) -> Option<(u64, oneshot::Receiver<ApprovalResolution>)> {
        self.register(sql_digest, reason_code, None)
    }

    pub(crate) fn create_bound(
        &self,
        payload: ApprovalPayload,
        reason_code: String,
    ) -> Option<(u64, oneshot::Receiver<ApprovalResolution>)> {
        self.register(payload.statement_digest.clone(), reason_code, Some(payload))
    }

    fn register(
        &self,
        sql_digest: String,
        reason_code: String,
        payload: Option<ApprovalPayload>,
    ) -> Option<(u64, oneshot::Receiver<ApprovalResolution>)> {
        let mut pending = self.pending.lock().ok()?;
        if pending.len() >= self.max_pending {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        pending.insert(
            id,
            PendingEntry {
                sql_digest,
                reason_code,
                payload,
                created_at: Instant::now(),
                tx,
            },
        );
        Some((id, rx))
    }

    /// Detached legacy entries can be resolved by their identifier.
    /// Wire requests always carry a payload and require the bound token.
    #[cfg(any(test, feature = "test-support"))]
    pub fn resolve(&self, id: u64, decision: ApprovalOutcome) -> bool {
        self.resolve_matching(
            id,
            ApprovalResolution {
                outcome: decision,
                operator_identity: None,
                confirmation: None,
            },
            |entry| entry.payload.is_none(),
        )
    }

    pub fn pending_payload(&self, id: u64) -> Option<ApprovalPayload> {
        self.pending.lock().ok()?.get(&id)?.payload.clone()
    }

    pub async fn resolve_bound(
        &self,
        id: u64,
        token: &ApprovalToken,
        decision: ApprovalOutcome,
        identity: &str,
        proof: VerifiedOperatorIdentity,
    ) -> bool {
        let (confirmation, committed) = oneshot::channel();
        let resolution = ApprovalResolution {
            outcome: decision,
            operator_identity: Some(proof.clone()),
            confirmation: Some(confirmation),
        };
        let sent = self.resolve_matching(id, resolution, |entry| {
            entry.payload.as_ref().is_some_and(|payload| {
                unix_millis() < payload.expires_at
                    && payload.token() == *token
                    && proof.matches(
                        identity,
                        &payload.nonce.to_string(),
                        (unix_millis() / 1000) as i64,
                    )
            })
        });
        sent && committed.await.unwrap_or(false)
    }

    fn resolve_matching(
        &self,
        id: u64,
        resolution: ApprovalResolution,
        matches: impl FnOnce(&PendingEntry) -> bool,
    ) -> bool {
        let Ok(mut pending) = self.pending.lock() else {
            return false;
        };
        if !pending.get(&id).is_some_and(matches) {
            return false;
        }
        pending
            .remove(&id)
            .is_some_and(|entry| entry.tx.send(resolution).is_ok())
    }

    /// Wait for resolution of a held statement with the configured timeout.
    /// The timeout is applied here (elapsed since hold start) so the caller does
    /// not need a separate timer.
    pub async fn wait(
        rx: oneshot::Receiver<ApprovalResolution>,
        created_at: Instant,
        timeout: Duration,
    ) -> ApprovalWaitResult {
        let elapsed = created_at.elapsed();
        if elapsed >= timeout {
            return ApprovalWaitResult::TimedOut;
        }
        match tokio::time::timeout(timeout - elapsed, rx).await {
            Ok(Ok(outcome)) => ApprovalWaitResult::Resolved(outcome),
            _ => ApprovalWaitResult::TimedOut,
        }
    }

    /// Metadata of a still-pending approval (sql_digest, reason_code, hold start) —
    /// used to enrich timeout audit events before the entry is dropped.
    pub fn pending_metadata(&self, id: u64) -> Option<(String, String, Instant)> {
        self.pending
            .lock()
            .ok()?
            .get(&id)
            .map(|e| (e.sql_digest.clone(), e.reason_code.clone(), e.created_at))
    }

    /// Drop a pending entry without resolving (e.g., connection teardown). The
    /// waiter observes a closed channel and treats it as timeout/denial.
    pub fn cancel(&self, id: u64) -> bool {
        self.pending
            .lock()
            .ok()
            .map(|mut p| p.remove(&id).is_some())
            .unwrap_or(false)
    }

    pub fn pending_count(&self) -> usize {
        self.pending.lock().map(|p| p.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verified(payload: &ApprovalPayload) -> VerifiedOperatorIdentity {
        let now = (unix_millis() / 1000) as i64;
        let audience = payload.nonce.to_string();
        let token = axis_identity::mint_operator_identity_proof_for_test(
            "test.operator",
            &audience,
            now + 60,
            "test-identity-secret",
        );
        axis_identity::verify_operator_identity_proof(
            Some(&token),
            Some("test-identity-secret"),
            &audience,
            now,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn phase5a_approval_token_binds_each_field_and_is_single_use() {
        let gate = Arc::new(ApprovalGate::new(2));
        let payload = ApprovalPayload::new(
            b"framed-query",
            &["CALL p()".to_string()],
            [(0, crate::effects::extract_effects("CALL p()", "testdb"))],
            "policy-id".into(),
            ApprovalScope::QueryPacket,
            Duration::from_secs(10),
        );
        let (id, receiver) = gate.create_bound(payload.clone(), "test".into()).unwrap();
        type Mutation = (&'static str, fn(&mut ApprovalPayload));
        let changes: &[Mutation] = &[
            ("wire_hash", |p| p.wire_hash.push('0')),
            ("statement_digest", |p| p.statement_digest.push('0')),
            ("effect_set_hash", |p| {
                p.effect_set[0].target.name = Some("other".into())
            }),
            ("unknown_set_hash", |p| {
                p.unknown_set[0].severity = UnknownSeverity::Block
            }),
            ("ir_version", |p| p.ir_version = "next"),
            ("approval_scope", |p| {
                p.approval_scope = ApprovalScope::Execute
            }),
            ("nonce", |p| p.nonce = uuid::Uuid::new_v4()),
            ("expires_at", |p| p.expires_at += 1),
            ("effective_policy_id", |p| p.effective_policy_id.push('0')),
        ];
        assert!(!gate.resolve(id, ApprovalOutcome::Approved));
        for (name, change) in changes {
            let mut updated = payload.clone();
            change(&mut updated);
            assert!(
                !gate
                    .resolve_bound(
                        id,
                        &updated.token(),
                        ApprovalOutcome::Approved,
                        "test.operator",
                        verified(&payload)
                    )
                    .await,
                "{name}"
            );
            println!("binding_rejected={name}");
        }
        let token = payload.token();
        let resolver_gate = gate.clone();
        let submitted_token = token.clone();
        let identity = verified(&payload);
        let expected_jti = identity.jti().to_owned();
        assert!(
            !gate
                .resolve_bound(
                    id,
                    &token,
                    ApprovalOutcome::Approved,
                    "wrong.operator",
                    identity.clone()
                )
                .await
        );
        let resolution = tokio::spawn(async move {
            resolver_gate
                .resolve_bound(
                    id,
                    &submitted_token,
                    ApprovalOutcome::Approved,
                    "test.operator",
                    identity,
                )
                .await
        });
        let mut received = receiver.await.unwrap();
        assert_eq!(received.outcome, ApprovalOutcome::Approved);
        let received_identity = received.operator_identity.as_ref().unwrap();
        assert_eq!(received_identity.identity(), "test.operator");
        assert_eq!(received_identity.jti(), expected_jti);
        println!(
            "resolver_received_verified_identity={} original_jti={}",
            received_identity.identity(),
            received_identity.jti()
        );
        received.confirm(true);
        assert!(resolution.await.unwrap());
        assert!(
            !gate
                .resolve_bound(
                    id,
                    &token,
                    ApprovalOutcome::Approved,
                    "test.operator",
                    verified(&payload)
                )
                .await
        );
        println!("valid_binding_consumed_once=true");

        let mut expired = payload;
        expired.expires_at = 0;
        let (id, _receiver) = gate
            .create_bound(expired.clone(), "expired".into())
            .unwrap();
        assert!(
            !gate
                .resolve_bound(
                    id,
                    &expired.token(),
                    ApprovalOutcome::Approved,
                    "test.operator",
                    verified(&expired)
                )
                .await
        );
        println!("expired_binding_rejected=true");
    }

    #[tokio::test]
    async fn hold_then_approve_forwards() {
        let gate = std::sync::Arc::new(ApprovalGate::new(2));
        let (id, rx) = gate
            .create("digest".into(), "engine.nontransactional_write".into())
            .unwrap();
        assert_eq!(gate.pending_count(), 1);
        let resolver_gate = std::sync::Arc::clone(&gate);
        let resolver = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            resolver_gate.resolve(id, ApprovalOutcome::Approved)
        });
        let waited = ApprovalGate::wait(rx, Instant::now(), Duration::from_secs(2)).await;
        assert!(matches!(
            waited,
            ApprovalWaitResult::Resolved(ApprovalResolution {
                outcome: ApprovalOutcome::Approved,
                ..
            })
        ));
        assert!(resolver.await.unwrap());
        assert_eq!(gate.pending_count(), 0);
    }

    #[tokio::test]
    async fn reject_path() {
        let gate = ApprovalGate::new(2);
        let (id, rx) = gate.create("d".into(), "r".into()).unwrap();
        assert!(gate.resolve(id, ApprovalOutcome::Rejected));
        let waited = ApprovalGate::wait(rx, Instant::now(), Duration::from_secs(2)).await;
        assert!(matches!(
            waited,
            ApprovalWaitResult::Resolved(ApprovalResolution {
                outcome: ApprovalOutcome::Rejected,
                ..
            })
        ));
        // Double resolve fails.
        assert!(!gate.resolve(id, ApprovalOutcome::Approved));
    }

    #[tokio::test]
    async fn timeout_is_denial_not_allow() {
        let gate = ApprovalGate::new(2);
        let (_id, rx) = gate.create("d".into(), "r".into()).unwrap();
        let started = Instant::now();
        let waited = ApprovalGate::wait(rx, started, Duration::from_millis(40)).await;
        assert!(matches!(waited, ApprovalWaitResult::TimedOut));
    }

    #[tokio::test]
    async fn bounded_pending_per_connection() {
        let gate = ApprovalGate::new(1);
        let first = gate.create("d1".into(), "r".into());
        let second = gate.create("d2".into(), "r".into());
        assert!(first.is_some());
        assert!(second.is_none(), "second pending must be refused");
    }

    #[tokio::test]
    async fn cancel_makes_waiter_time_out() {
        let gate = ApprovalGate::new(2);
        let (id, rx) = gate.create("d".into(), "r".into()).unwrap();
        assert!(gate.cancel(id));
        let waited = ApprovalGate::wait(rx, Instant::now(), Duration::from_millis(100)).await;
        assert!(matches!(waited, ApprovalWaitResult::TimedOut));
    }
}
