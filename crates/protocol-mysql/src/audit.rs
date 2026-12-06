//! MySQL Audit Event (Part 08 §26.2)
//! Extends observed_event with policy decision fields.
//!
//! Phase E adds structured, separately-typed audit events (MUST NOT be silently
//! merged into transaction-state events — directive E3). These events are emitted
//! through the session audit channel (`TapSessionLinks.audit_tx`) and via tracing;
//! they are the raw event log consumed by the Faz E evidence report.

use serde::{Deserialize, Serialize};

use crate::approval::{ApprovalOutcome, ApprovalPayload};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalAuditOutcome {
    Approved,
    Rejected,
    Timeout,
}

impl From<ApprovalOutcome> for ApprovalAuditOutcome {
    fn from(outcome: ApprovalOutcome) -> Self {
        match outcome {
            ApprovalOutcome::Approved => Self::Approved,
            ApprovalOutcome::Rejected => Self::Rejected,
        }
    }
}

/// Additive evidence fields. None identities serialize explicitly as JSON null.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalAuditEvidence {
    pub approval_outcome: ApprovalAuditOutcome,
    pub effect_set_hash: String,
    pub unknown_set_hash: String,
    pub operator_identity: Option<String>,
    pub jti: Option<String>,
    pub wire_hash: String,
}

/// Snapshot the submitted payload before the gate consumes it or timeout cancels it.
pub(crate) struct ApprovalAuditBinding {
    effect_set_hash: String,
    unknown_set_hash: String,
    wire_hash: String,
}

impl ApprovalAuditBinding {
    pub(crate) fn wire_hash(&self) -> &str {
        &self.wire_hash
    }
    pub(crate) fn new(payload: &ApprovalPayload) -> Self {
        Self {
            effect_set_hash: payload.effect_set_hash(),
            unknown_set_hash: payload.unknown_set_hash(),
            wire_hash: payload.wire_hash.clone(),
        }
    }

    pub(crate) fn evidence(
        &self,
        approval_outcome: ApprovalAuditOutcome,
        identity: Option<&axis_identity::VerifiedOperatorIdentity>,
    ) -> ApprovalAuditEvidence {
        ApprovalAuditEvidence {
            approval_outcome,
            effect_set_hash: self.effect_set_hash.clone(),
            unknown_set_hash: self.unknown_set_hash.clone(),
            operator_identity: identity.map(|proof| proof.identity().to_owned()),
            jti: identity.map(|proof| proof.jti().to_owned()),
            wire_hash: self.wire_hash.clone(),
        }
    }
}

/// Missing fields mean a historical record, never a fallback approval outcome.
/// Decode a present evidence group strictly so flattened Option cannot swallow
/// an unknown outcome or an incomplete group as if it were a legacy record.
fn deserialize_approval_evidence<'de, D>(
    deserializer: D,
) -> Result<Option<ApprovalAuditEvidence>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let fields = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
    let present = [
        "approval_outcome",
        "effect_set_hash",
        "unknown_set_hash",
        "operator_identity",
        "jti",
        "wire_hash",
    ]
    .iter()
    .any(|name| fields.contains_key(*name));
    if present {
        serde_json::from_value(serde_json::Value::Object(fields))
            .map(Some)
            .map_err(serde::de::Error::custom)
    } else {
        Ok(None)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MysqlAuditEvent {
    pub event_id: String,
    pub timestamp: String,
    pub protocol: String, // "mysql"
    pub session_id: String,
    pub identity_segment: String,
    pub decision: String, // ALLOW, BLOCK, REQUIRE_APPROVAL
    pub policy_version: String,
    pub server_version: Option<String>,
    pub mysql_connection_id: Option<u32>,
    pub command: String,
    pub active_database: Option<String>,
    pub auth_plugin: Option<String>,
    pub auth_plugin_per_factor: Option<Vec<String>>,
    pub tls: bool,
    pub effective_capabilities: Vec<String>,
    pub character_set_client: String,
    pub sql_mode: Option<String>,
    /// Faz E: resolved engine per referenced table, e.g. ["testdb.t:INNODB"].
    pub target_engines: Option<Vec<String>>,
    pub statement_digest: Option<String>,
    pub reason_code: String,
    pub matched_rule: Option<String>,
}

impl MysqlAuditEvent {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap()
    }
}

/// One resolved table engine, serialized as "schema.table:ENGINE" or
/// "schema.table:UNKNOWN" when the engine could not be resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineTag(pub String, pub String, pub Option<String>);

impl std::fmt::Display for EngineTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let engine = self.2.as_deref().unwrap_or("UNKNOWN");
        write!(f, "{}.{}:{}", self.0, self.1, engine)
    }
}

/// Phase E structured audit events. `event_type` discriminates the JSON tag so
/// consumers can filter exact types (e.g. implicit_commit_boundary) without
/// parsing free-form logs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event_type")]
pub enum AuditEvent {
    ApprovalSqlRevealed {
        approval_id: u64,
        session_id: String,
        operator_identity: String,
        jti: String,
        wire_hash: String,
    },
    ApprovalSqlRevealDenied {
        approval_id: u64,
        session_id: String,
        operator_identity: String,
        jti: String,
        reason_code: String,
    },
    /// Fail-open statement observation, never an execution authorization.
    StatementBlocked {
        session_id: String,
        command: String,
        decision: String,
        reason_code: String,
        wire_hash: String,
        sql_masked: String,
        active_database: Option<String>,
    },
    PermitDecision {
        session_id: String,
        permit_seq: u64,
        permit_class: String,
        command: String,
        wire_hash: String,
        decision_digest: Option<String>,
    },
    ApprovalExecutionFailed {
        session_id: String,
        wire_hash: String,
        reason: String,
    },
    PermitConsumed {
        session_id: String,
        permit_seq: u64,
        command: String,
        forwarded: bool,
    },
    /// Explicit binary startup opt-out, durably committed before listening.
    EngineSafetyDisabled { reason: String },
    /// Explicit command-phase control decision, emitted before forwarding/ERR.
    ControlCommandDecision {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        permit_seq: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        permit_class: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wire_hash: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decision_digest: Option<String>,
        command: String,
        decision: String,
        reason_code: String,
        active_database: Option<String>,
    },
    /// E3: an implicit-commit boundary was crossed (statement executed upstream OK
    /// while a transaction was active). Separate from transaction state events.
    ImplicitCommitBoundary {
        statement_class: String,
        statement_digest: String,
        transaction_was_active: bool,
        /// true when the statement itself starts the new tx (BEGIN/START TRANSACTION).
        new_transaction_started: bool,
        active_database: Option<String>,
    },
    /// E4: a statement was HELD before upstream execution (0 bytes forwarded).
    ApprovalRequested {
        approval_id: u64,
        reason_code: String,
        statement_digest: String,
        active_database: Option<String>,
        transaction_active: bool,
    },
    ApprovalGranted {
        approval_id: u64,
        hold_ms: u128,
        /// Upstream bytes forwarded while this approval was pending (must be 0).
        upstream_bytes_before_forward: u64,
        #[serde(flatten, deserialize_with = "deserialize_approval_evidence")]
        evidence: Option<ApprovalAuditEvidence>,
    },
    ApprovalRejected {
        approval_id: u64,
        hold_ms: u128,
        #[serde(flatten, deserialize_with = "deserialize_approval_evidence")]
        evidence: Option<ApprovalAuditEvidence>,
    },
    /// E4 SPEC DECISION: timeout => deny + close connection (never implicit allow).
    ApprovalTimeoutDenied {
        approval_id: u64,
        timeout_ms: u128,
        connection_closed: bool,
        statement_digest: Option<String>,
        #[serde(flatten, deserialize_with = "deserialize_approval_evidence")]
        evidence: Option<ApprovalAuditEvidence>,
    },
    /// E2: engine categories observed in one transaction (evidence helper).
    EngineTransactionState {
        categories: Vec<String>,
        mixed_detected: bool,
        touched_tables: usize,
    },
    /// Bounded-resources enforcement (Part 07 §20): hold refused.
    ApprovalBoundExceeded {
        max_pending: usize,
        statement_digest: String,
    },
    /// E1: engine resolution result (cache/introspection/error).
    EngineResolved {
        schema: String,
        table: String,
        engine: Option<String>,
        category: String,
        source: String,
        elapsed_ms: u128,
    },
    /// E1(c): cache entry evicted by DDL seen in traffic (before forward).
    EngineCacheInvalidated { schema: String, table: String },
    /// Faz E.1 Engine Safety Contract: the crate denied a statement regardless
    /// of policy (multi-statement packet / Unsupported classification).
    EngineSafetyHardDeny {
        kind: String, // "multi_statement" | "unsupported_statement"
        statement_count: Option<usize>,
        statement_digest: String,
        active_database: Option<String>,
    },
    /// E.2 (O9): introspection circuit breaker state transition. Emitted on
    /// EVERY transition: Closed→Open (threshold), Open→HalfOpen (cooldown,
    /// probe starts), HalfOpen→Closed (probe success), HalfOpen→Open (probe
    /// failed). `consecutive_failures` is the counter value after the
    /// transition (0 on recovery).
    IntrospectionHealth {
        previous_state: String, // closed | open | half_open
        new_state: String,
        consecutive_failures: u32,
        reason: String, // failure_threshold_reached | cooldown_elapsed_probe_allowed
                        // | probe_success_recovered | probe_failed_reopened
    },
    /// E.2 (O9): a write was denied IMMEDIATELY (reject-path semantics: clean,
    /// final, connection stays alive) because the introspection breaker was
    /// open and a referenced engine category could not be resolved. Never an
    /// approval hold; no pending slot consumed; 0 bytes reach upstream.
    IntrospectionFailClosedDeny {
        statement_digest: String,
        active_database: Option<String>,
    },
    /// E.4 (O11): an implicit-commit-class statement (§15.3.3) failed upstream
    /// WHILE a transaction was active. MySQL commits the active transaction
    /// BEFORE executing the statement, so a mid-execution failure may still
    /// have committed it — but a pre-execution rejection (parse error) may not
    /// have. The wire-level ERR packet cannot distinguish the two. The crate
    /// keeps the session state UNCHANGED (SPEC DECISION O11-AMBIG: the state
    /// that is assumed going forward is `assumed_transaction_active`); this
    /// marker discloses the ambiguity so forensic review cannot mistake the
    /// log's "rollback applied" for proof that data was rolled back.
    /// Emitted ONLY when a transaction was active at send time — otherwise the
    /// boundary is a no-op and nothing is ambiguous.
    ImplicitCommitAmbiguous {
        statement_digest: String,
        assumed_transaction_active: bool,
        reason: String, // commit_pre_statement_uncertain
    },
    /// FAZ H (O-G1-TLS): a TLS leg was successfully established. `leg` is
    /// "downstream" (client -> tap) or "upstream" (tap -> MySQL). The
    /// negotiated protocol version and cipher suite come from the rustls
    /// connection itself, so the audit record is the structural stand-in for
    /// a packet capture of the handshake (ClientHello -> ... -> Finished).
    TlsEstablished {
        leg: String,
        negotiated_version: String,
        cipher_suite: String,
        /// downstream: whether the client presented a certificate (mTLS).
        client_cert_present: bool,
        /// SNI name the client sent (downstream) or the name verified
        /// against the upstream certificate (upstream).
        server_name: Option<String>,
    },
    /// FAZ F — Security hardening deny (F1/F2/F3). Emitted when the crate
    /// denies a statement/command regardless of policy while the session
    /// audit channel is attached (engine-safety enabled). `kind` is one of:
    /// `local_infile_upstream` (COM_QUERY/PREPARE LOAD DATA LOCAL blocked),
    /// `local_infile_downstream` (0xFB request from upstream blocked),
    /// `capability_stripped` (CLIENT_LOCAL_FILES cleared on a handshake;
    /// downstream greeting additionally clears CLIENT_SSL when TLS
    /// termination is NOT configured — the Faz H conditional),
    /// `file_io` (INTO OUTFILE/DUMPFILE blocked),
    /// `replication` (COM_BINLOG_DUMP* / REGISTER_SLAVE / TABLE_DUMP /
    /// CONNECT_OUT denied),
    /// `ssl_request_denied` (client SSLRequest rejected — plaintext profile,
    /// TLS termination not configured),
    /// `tls_required` (plaintext handshake denied under strict mode),
    /// FAZ H additions: `tls_handshake_failed` (downstream rustls handshake
    /// failed — no plaintext fallback), `upstream_tls_failed` (tap -> MySQL
    /// TLS connect failed — connection denied, no plaintext fallback),
    /// `tls_upgrade_residual_bytes` (bytes pipelined behind SSLRequest —
    /// fail-closed protocol violation).
    SecurityBlocked {
        kind: String,
        detail: String,
        statement_digest: Option<String>,
        active_database: Option<String>,
    },
}

impl AuditEvent {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn implicit_commit_boundary_event_is_separately_typed() {
        let ev = AuditEvent::ImplicitCommitBoundary {
            statement_class: "ddl".into(),
            statement_digest: "abc".into(),
            transaction_was_active: true,
            new_transaction_started: false,
            active_database: Some("testdb".into()),
        };
        let json = ev.to_json();
        assert!(json.contains("\"event_type\":\"ImplicitCommitBoundary\""));
        assert!(json.contains("\"statement_class\":\"ddl\""));
        assert!(json.contains("\"transaction_was_active\":true"));
        // Round-trip.
        let parsed: AuditEvent = serde_json::from_str(&json).unwrap();
        match parsed {
            AuditEvent::ImplicitCommitBoundary {
                statement_class, ..
            } => assert_eq!(statement_class, "ddl"),
            _ => panic!("wrong event type"),
        }
    }

    #[test]
    fn approval_timeout_event_marks_connection_closed() {
        let ev = AuditEvent::ApprovalTimeoutDenied {
            approval_id: 7,
            timeout_ms: 30000,
            connection_closed: true,
            statement_digest: Some("abc".into()),
            evidence: None,
        };
        let json = ev.to_json();
        assert!(json.contains("\"event_type\":\"ApprovalTimeoutDenied\""));
        assert!(json.contains("\"connection_closed\":true"));
        assert!(serde_json::from_str::<ApprovalAuditOutcome>("\"implicit_allow\"").is_err());
    }

    #[test]
    fn engine_tag_display() {
        assert_eq!(
            EngineTag("testdb".into(), "t".into(), Some("InnoDB".into())).to_string(),
            "testdb.t:InnoDB"
        );
        assert_eq!(
            EngineTag("testdb".into(), "t".into(), None).to_string(),
            "testdb.t:UNKNOWN"
        );
    }

    #[test]
    fn e2_breaker_events_are_separately_typed() {
        let health = AuditEvent::IntrospectionHealth {
            previous_state: "closed".into(),
            new_state: "open".into(),
            consecutive_failures: 3,
            reason: "failure_threshold_reached".into(),
        };
        let json = health.to_json();
        assert!(json.contains("\"event_type\":\"IntrospectionHealth\""));
        assert!(json.contains("\"previous_state\":\"closed\""));
        assert!(json.contains("\"new_state\":\"open\""));
        assert!(json.contains("\"consecutive_failures\":3"));
        assert!(json.contains("\"reason\":\"failure_threshold_reached\""));
        let parsed: AuditEvent = serde_json::from_str(&json).unwrap();
        match parsed {
            AuditEvent::IntrospectionHealth {
                consecutive_failures,
                ..
            } => assert_eq!(consecutive_failures, 3),
            _ => panic!("wrong event type"),
        }

        let deny = AuditEvent::IntrospectionFailClosedDeny {
            statement_digest: "abc".into(),
            active_database: Some("testdb".into()),
        };
        let json = deny.to_json();
        assert!(json.contains("\"event_type\":\"IntrospectionFailClosedDeny\""));
        assert!(json.contains("\"active_database\":\"testdb\""));

        let amb = AuditEvent::ImplicitCommitAmbiguous {
            statement_digest: "abc".into(),
            assumed_transaction_active: true,
            reason: "commit_pre_statement_uncertain".into(),
        };
        let json = amb.to_json();
        assert!(json.contains("\"event_type\":\"ImplicitCommitAmbiguous\""));
        assert!(json.contains("\"assumed_transaction_active\":true"));
        assert!(json.contains("\"reason\":\"commit_pre_statement_uncertain\""));
        let parsed: AuditEvent = serde_json::from_str(&json).unwrap();
        match parsed {
            AuditEvent::ImplicitCommitAmbiguous {
                assumed_transaction_active,
                ..
            } => assert!(assumed_transaction_active),
            _ => panic!("wrong event type"),
        }
    }
}
