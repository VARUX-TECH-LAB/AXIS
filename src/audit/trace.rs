use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use uuid::Uuid;

use crate::audit::reader::{parse_audit_event_line, AuditEventView, AuditEvidenceReadError};
use crate::audit::verifier::verify_audit_evidence_explorer_log;
use crate::errors::{bounded_string, redact_sensitive_fields, AxisErrorCode};

pub const DEFAULT_TRACE_LIMIT: usize = 25;
pub const MAX_TRACE_LIMIT: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionTraceLookup {
    EventHash(String),
    EventId(String),
    RequestId(String),
    ApprovalId(String),
}

impl DecisionTraceLookup {
    pub fn lookup_type(&self) -> &'static str {
        match self {
            Self::EventHash(_) => "event_hash",
            Self::EventId(_) => "event_id",
            Self::RequestId(_) => "request_id",
            Self::ApprovalId(_) => "approval_id",
        }
    }

    pub fn value(&self) -> &str {
        match self {
            Self::EventHash(value)
            | Self::EventId(value)
            | Self::RequestId(value)
            | Self::ApprovalId(value) => value,
        }
    }

    pub fn is_approval_lookup(&self) -> bool {
        matches!(self, Self::ApprovalId(_))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecisionTraceResponse {
    pub ok: bool,
    pub trace: DecisionTrace,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecisionTrace {
    pub trace_id: String,
    pub source: DecisionTraceSource,
    pub decision: DecisionTraceDecision,
    pub classification: DecisionTraceClassification,
    pub policy: DecisionTracePolicy,
    pub approval: DecisionTraceApproval,
    pub execution: DecisionTraceExecution,
    pub evidence: DecisionTraceEvidence,
    pub related_events: Vec<DecisionTraceRelatedEvent>,
    pub limitations: DecisionTraceLimitations,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecisionTraceSource {
    pub lookup_type: String,
    pub lookup_value: String,
    pub source_event_hash: Option<String>,
    pub source_event_id: Option<String>,
    pub source_event_type: Option<String>,
    pub source_timestamp: Option<String>,
    pub request_id: Option<String>,
    pub actor: Option<String>,
    pub app: Option<String>,
    pub tenant: Option<String>,
    pub role: Option<String>,
    pub host: Option<String>,
    pub env: Option<String>,
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecisionTraceDecision {
    pub decision: String,
    pub policy_decision: Option<String>,
    pub final_decision: String,
    pub reason_code: Option<String>,
    pub error_code: Option<String>,
    pub risk: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecisionTraceClassification {
    pub operation: Option<String>,
    pub query_type: Option<String>,
    pub target: Option<Value>,
    pub scope: Option<String>,
    pub risk_signals: Vec<String>,
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecisionTracePolicy {
    pub policy_id: Option<String>,
    pub policy_version: Option<String>,
    pub policy_sha256: Option<String>,
    pub matched_rule: Option<String>,
    pub integrity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecisionTraceApproval {
    pub approval_id: Option<String>,
    pub state: Option<String>,
    pub resolved_by: Option<String>,
    pub resolved_at: Option<String>,
    pub decision: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecisionTraceExecution {
    pub executed: Option<bool>,
    pub execution_state: String,
    pub db_error_code: Option<String>,
    pub error_metadata: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecisionTraceEvidence {
    pub event_hash: Option<String>,
    pub previous_hash: Option<String>,
    pub chain_position_known: bool,
    pub chain_position: Option<usize>,
    pub verification_status: String,
    pub verification_scope: String,
    pub verified_at: String,
    pub related_event_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecisionTraceRelatedEvent {
    pub event_hash: Option<String>,
    pub event_id: Option<String>,
    pub event_type: Option<String>,
    pub timestamp: Option<String>,
    pub request_id: Option<String>,
    pub approval_id: Option<String>,
    pub decision: Option<String>,
    pub reason_code: Option<String>,
}

pub type DecisionTraceLimitations = Vec<String>;

#[derive(Debug, Error)]
pub enum DecisionTraceError {
    #[error("Audit evidence could not be read for decision trace.")]
    Read(#[from] AuditEvidenceReadError),
    #[error("Audit verification failed for decision trace.")]
    VerificationFailed {
        status: String,
        reason: Option<String>,
        broken_at: Option<String>,
    },
}

impl DecisionTraceError {
    pub fn code(&self) -> AxisErrorCode {
        match self {
            Self::Read(AuditEvidenceReadError::Read { .. }) => AxisErrorCode::AuditUnavailable,
            Self::Read(AuditEvidenceReadError::Parse { .. }) => AxisErrorCode::AuditWalCorrupt,
            Self::VerificationFailed { .. } => AxisErrorCode::AuditVerifyFailed,
        }
    }

    pub fn details(&self) -> Value {
        match self {
            Self::Read(error) => error.details(),
            Self::VerificationFailed {
                status,
                reason,
                broken_at,
            } => json!({
                "status": status,
                "reason": reason,
                "event_id": broken_at,
            }),
        }
    }
}

#[derive(Debug, Clone)]
struct IndexedAuditEvent {
    event: AuditEventView,
    event_position: usize,
}

pub fn build_decision_trace(
    path: impl AsRef<Path>,
    lookup: &DecisionTraceLookup,
    limit: usize,
) -> Result<Option<DecisionTraceResponse>, DecisionTraceError> {
    let path = path.as_ref();
    let events = scan_indexed_events(path)?;
    let verification = verify_audit_evidence_explorer_log(path);
    if verification.status != "verified" {
        return Err(DecisionTraceError::VerificationFailed {
            status: verification.status,
            reason: verification.reason,
            broken_at: verification.broken_at,
        });
    }

    let Some(source_index) = select_source_index(&events, lookup) else {
        return Ok(None);
    };
    let source = &events[source_index];
    let related_indices = collect_related_event_indices(&events, source_index, limit);
    let related: Vec<&IndexedAuditEvent> = related_indices
        .iter()
        .map(|index| &events[*index])
        .collect();

    let decision_event = select_decision_event(&related).unwrap_or(source);
    let classification_event = select_classification_event(&related).unwrap_or(decision_event);
    let policy_event = select_policy_event(&related).unwrap_or(decision_event);
    let approval_event = select_approval_event(&related);
    let execution_event = select_execution_event(&related);

    let trace = DecisionTrace {
        trace_id: format!("trace_{}", Uuid::new_v4()),
        source: build_source(lookup, &source.event),
        decision: build_decision(decision_event, &related),
        classification: build_classification(classification_event),
        policy: build_policy(policy_event),
        approval: build_approval(approval_event, &related),
        execution: build_execution(execution_event, &related),
        evidence: DecisionTraceEvidence {
            event_hash: safe_opt(source.event.event_hash.as_deref()),
            previous_hash: safe_opt(source.event.previous_hash.as_deref()),
            chain_position_known: true,
            chain_position: Some(source.event_position),
            verification_status: verification.status,
            verification_scope: verification.verification_scope,
            verified_at: verification.verified_at,
            related_event_count: related.len(),
        },
        related_events: related
            .iter()
            .map(|event| build_related_event(&event.event))
            .collect(),
        limitations: build_limitations(related_indices.len(), limit),
    };

    Ok(Some(DecisionTraceResponse { ok: true, trace }))
}

fn scan_indexed_events(path: &Path) -> Result<Vec<IndexedAuditEvent>, AuditEvidenceReadError> {
    if !path.exists() {
        return Ok(vec![]);
    }

    let file = File::open(path).map_err(|source| AuditEvidenceReadError::Read { source })?;
    let reader = BufReader::new(file);
    let mut events = Vec::new();
    let mut event_position = 0usize;

    for (line_index, line) in reader.lines().enumerate() {
        let line_number = line_index + 1;
        let line = line.map_err(|source| AuditEvidenceReadError::Read { source })?;
        if line.trim().is_empty() {
            continue;
        }

        event_position += 1;
        let event =
            parse_audit_event_line(&line).map_err(|error| AuditEvidenceReadError::Parse {
                line: line_number,
                message: error.to_string(),
            })?;
        events.push(IndexedAuditEvent {
            event,
            event_position,
        });
    }

    Ok(events)
}

fn select_source_index(
    events: &[IndexedAuditEvent],
    lookup: &DecisionTraceLookup,
) -> Option<usize> {
    let matches: Vec<usize> = events
        .iter()
        .enumerate()
        .filter_map(|(index, event)| lookup_matches(&event.event, lookup).then_some(index))
        .collect();

    match lookup {
        DecisionTraceLookup::EventHash(_) | DecisionTraceLookup::EventId(_) => {
            matches.into_iter().next()
        }
        DecisionTraceLookup::RequestId(_) | DecisionTraceLookup::ApprovalId(_) => {
            matches.into_iter().max_by_key(|index| {
                (
                    source_rank(events[*index].event.event_type.as_deref()),
                    *index,
                )
            })
        }
    }
}

fn lookup_matches(event: &AuditEventView, lookup: &DecisionTraceLookup) -> bool {
    let value = lookup.value();
    match lookup {
        DecisionTraceLookup::EventHash(_) => event.event_hash.as_deref() == Some(value),
        DecisionTraceLookup::EventId(_) => event.event_id.as_deref() == Some(value),
        DecisionTraceLookup::RequestId(_) => event.request_id.as_deref() == Some(value),
        DecisionTraceLookup::ApprovalId(_) => event.approval_id.as_deref() == Some(value),
    }
}

fn source_rank(event_type: Option<&str>) -> usize {
    match event_type {
        Some("response_sent") => 100,
        Some("execution_unknown") => 95,
        Some("execution_failed")
        | Some("execution_succeeded")
        | Some("approval_execution_failed")
        | Some("approval_execution_succeeded") => 90,
        Some("query_blocked") => 85,
        Some("approval_resolved")
        | Some("approval_resolved_approved")
        | Some("approval_resolved_rejected") => 80,
        Some("approval_requested") | Some("approval_created") => 70,
        Some("decision_made") => 60,
        Some("request_received") => 10,
        _ => 0,
    }
}

fn collect_related_event_indices(
    events: &[IndexedAuditEvent],
    source_index: usize,
    limit: usize,
) -> Vec<usize> {
    let source = &events[source_index].event;
    let mut selected = BTreeSet::new();
    selected.insert(source_index);

    add_related_by(&mut selected, events, limit, |event| {
        same_optional(event.request_id.as_deref(), source.request_id.as_deref())
    });
    add_related_by(&mut selected, events, limit, |event| {
        same_optional(event.approval_id.as_deref(), source.approval_id.as_deref())
    });
    add_related_by(&mut selected, events, limit, |event| {
        hash_neighbor(event, source)
    });
    if selected.len() < limit {
        add_related_by(&mut selected, events, limit, |event| {
            same_optional(
                event.sql_fingerprint.as_deref(),
                source.sql_fingerprint.as_deref(),
            )
        });
    }

    selected.into_iter().take(limit).collect()
}

fn add_related_by<F>(
    selected: &mut BTreeSet<usize>,
    events: &[IndexedAuditEvent],
    limit: usize,
    predicate: F,
) where
    F: Fn(&AuditEventView) -> bool,
{
    if selected.len() >= limit {
        return;
    }
    for (index, event) in events.iter().enumerate() {
        if selected.len() >= limit {
            return;
        }
        if predicate(&event.event) {
            selected.insert(index);
        }
    }
}

fn same_optional(left: Option<&str>, right: Option<&str>) -> bool {
    left.zip(right)
        .is_some_and(|(left, right)| !left.is_empty() && left == right)
}

fn hash_neighbor(event: &AuditEventView, source: &AuditEventView) -> bool {
    same_optional(event.previous_hash.as_deref(), source.event_hash.as_deref())
        || same_optional(event.event_hash.as_deref(), source.previous_hash.as_deref())
}

fn select_decision_event<'a>(
    related: &'a [&'a IndexedAuditEvent],
) -> Option<&'a IndexedAuditEvent> {
    related
        .iter()
        .copied()
        .filter(|event| event.event.decision.is_some() || event.event.policy_decision.is_some())
        .max_by_key(|event| {
            (
                source_rank(event.event.event_type.as_deref()),
                event.event_position,
            )
        })
}

fn select_classification_event<'a>(
    related: &'a [&'a IndexedAuditEvent],
) -> Option<&'a IndexedAuditEvent> {
    related
        .iter()
        .copied()
        .filter(|event| {
            event.event.classification.is_some()
                || event.event.operation.is_some()
                || event.event.sql_fingerprint.is_some()
        })
        .max_by_key(|event| {
            (
                usize::from(event.event.classification.is_some()),
                source_rank(event.event.event_type.as_deref()),
                event.event_position,
            )
        })
}

fn select_policy_event<'a>(related: &'a [&'a IndexedAuditEvent]) -> Option<&'a IndexedAuditEvent> {
    related
        .iter()
        .copied()
        .filter(|event| {
            event.event.policy_id.is_some()
                || event.event.policy_version.is_some()
                || event.event.policy_sha256.is_some()
                || event.event.matched_rule.is_some()
        })
        .max_by_key(|event| {
            (
                source_rank(event.event.event_type.as_deref()),
                event.event_position,
            )
        })
}

fn select_approval_event<'a>(
    related: &'a [&'a IndexedAuditEvent],
) -> Option<&'a IndexedAuditEvent> {
    related
        .iter()
        .copied()
        .filter(|event| event.event.approval_id.is_some())
        .max_by_key(|event| {
            (
                approval_rank(event.event.event_type.as_deref()),
                event.event_position,
            )
        })
}

fn approval_rank(event_type: Option<&str>) -> usize {
    match event_type {
        Some("approval_resolved")
        | Some("approval_resolved_approved")
        | Some("approval_resolved_rejected") => 100,
        Some("response_sent") => 80,
        Some("approval_requested") | Some("approval_created") => 70,
        _ => 1,
    }
}

fn select_execution_event<'a>(
    related: &'a [&'a IndexedAuditEvent],
) -> Option<&'a IndexedAuditEvent> {
    related
        .iter()
        .copied()
        .filter(|event| {
            matches!(
                event.event.event_type.as_deref(),
                Some(
                    "execution_succeeded"
                        | "approval_execution_succeeded"
                        | "execution_failed"
                        | "approval_execution_failed"
                        | "execution_unknown"
                        | "query_blocked"
                        | "approval_requested"
                        | "approval_created"
                        | "approval_resolved"
                        | "approval_resolved_approved"
                        | "approval_resolved_rejected"
                )
            )
        })
        .max_by_key(|event| {
            (
                execution_rank(event.event.event_type.as_deref()),
                event.event_position,
            )
        })
}

fn execution_rank(event_type: Option<&str>) -> usize {
    match event_type {
        Some("execution_unknown") => 100,
        Some("execution_failed") | Some("approval_execution_failed") => 95,
        Some("execution_succeeded") | Some("approval_execution_succeeded") => 90,
        Some("query_blocked") => 80,
        Some("approval_resolved")
        | Some("approval_resolved_approved")
        | Some("approval_resolved_rejected") => 70,
        Some("approval_requested") | Some("approval_created") => 60,
        _ => 0,
    }
}

fn build_source(lookup: &DecisionTraceLookup, event: &AuditEventView) -> DecisionTraceSource {
    DecisionTraceSource {
        lookup_type: lookup.lookup_type().to_string(),
        lookup_value: safe_string(lookup.value()),
        source_event_hash: safe_opt(event.event_hash.as_deref()),
        source_event_id: safe_opt(event.event_id.as_deref()),
        source_event_type: safe_opt(event.event_type.as_deref()),
        source_timestamp: safe_opt(event.timestamp.as_deref()),
        request_id: safe_opt(event.request_id.as_deref()),
        actor: safe_opt(event.actor.as_deref()),
        app: safe_opt(event.app.as_deref()),
        tenant: safe_opt(event.tenant.as_deref()),
        role: safe_opt(event.role.as_deref()),
        host: safe_opt(event.host.as_deref()),
        env: safe_opt(event.env.as_deref()),
        session_id: safe_opt(event.session_id.as_deref()),
    }
}

fn build_decision(
    event: &IndexedAuditEvent,
    related: &[&IndexedAuditEvent],
) -> DecisionTraceDecision {
    let final_event = related
        .iter()
        .copied()
        .max_by_key(|event| {
            (
                final_decision_rank(event.event.event_type.as_deref()),
                event.event_position,
            )
        })
        .unwrap_or(event);
    let reason_code = event
        .event
        .reason_code
        .as_deref()
        .or(event.event.reason.as_deref())
        .map(safe_string);
    let final_decision = final_decision_for_event(&final_event.event)
        .or_else(|| decision_for_event(&event.event))
        .unwrap_or_else(|| "unknown".to_string());

    DecisionTraceDecision {
        decision: decision_for_event(&event.event).unwrap_or_else(|| "unknown".to_string()),
        policy_decision: safe_opt(event.event.policy_decision.as_deref()),
        final_decision,
        reason_code: reason_code.clone(),
        error_code: error_code_for_event(&event.event, reason_code.as_deref()),
        risk: safe_opt(event.event.risk_level.as_deref()),
    }
}

fn final_decision_rank(event_type: Option<&str>) -> usize {
    match event_type {
        Some("response_sent") => 100,
        Some("execution_unknown") => 95,
        Some("execution_failed")
        | Some("execution_succeeded")
        | Some("approval_execution_failed")
        | Some("approval_execution_succeeded") => 90,
        Some("query_blocked") => 85,
        Some("approval_resolved")
        | Some("approval_resolved_approved")
        | Some("approval_resolved_rejected") => 80,
        Some("approval_requested") | Some("approval_created") => 70,
        Some("decision_made") => 60,
        _ => 0,
    }
}

fn final_decision_for_event(event: &AuditEventView) -> Option<String> {
    match event.event_type.as_deref() {
        Some("execution_unknown") => Some("EXECUTION_UNKNOWN".to_string()),
        Some("execution_failed") | Some("approval_execution_failed") => Some("BLOCK".to_string()),
        Some("execution_succeeded") | Some("approval_execution_succeeded") => {
            Some("ALLOW".to_string())
        }
        Some("approval_resolved")
        | Some("approval_resolved_approved")
        | Some("approval_resolved_rejected") => approval_resolution_decision(event),
        _ => decision_for_event(event),
    }
}

fn decision_for_event(event: &AuditEventView) -> Option<String> {
    if matches!(
        event.event_type.as_deref(),
        Some("approval_resolved" | "approval_resolved_approved" | "approval_resolved_rejected")
    ) {
        return approval_resolution_decision(event);
    }
    event
        .decision
        .as_deref()
        .or(event.policy_decision.as_deref())
        .map(normalize_decision_token)
}

fn approval_resolution_decision(event: &AuditEventView) -> Option<String> {
    match event
        .payload
        .as_ref()
        .and_then(|payload| payload.get("approved"))
        .and_then(Value::as_bool)
    {
        Some(true) => Some("APPROVED".to_string()),
        Some(false) => Some("REJECTED".to_string()),
        None => event.decision.as_deref().map(normalize_decision_token),
    }
}

fn normalize_decision_token(value: &str) -> String {
    let value = value.trim();
    if value.eq_ignore_ascii_case("requireapproval")
        || value.eq_ignore_ascii_case("require_approval")
        || value.eq_ignore_ascii_case("approval_required")
        || value.eq_ignore_ascii_case("approval")
    {
        return "REQUIRE_APPROVAL".to_string();
    }
    value.to_ascii_uppercase()
}

fn error_code_for_event(event: &AuditEventView, reason_code: Option<&str>) -> Option<String> {
    if let Some(reason_code) = reason_code {
        let code = AxisErrorCode::from_public_code(reason_code);
        if code != AxisErrorCode::InternalError {
            return Some(code.as_str().to_string());
        }
    }

    match (
        event.event_type.as_deref(),
        event.decision.as_deref().map(normalize_decision_token),
    ) {
        (Some("query_blocked"), Some(decision)) if decision == "BLOCK" => {
            Some(AxisErrorCode::PolicyBlock.as_str().to_string())
        }
        (Some("execution_unknown"), _) => {
            Some(AxisErrorCode::ExecutionStateUnknown.as_str().to_string())
        }
        (Some("execution_failed"), _) => {
            Some(AxisErrorCode::DbExecutionFailed.as_str().to_string())
        }
        _ => None,
    }
}

fn build_classification(event: &IndexedAuditEvent) -> DecisionTraceClassification {
    let classification = event.event.classification.as_ref();
    DecisionTraceClassification {
        operation: safe_opt(
            event
                .event
                .operation
                .as_deref()
                .or_else(|| string_from_value(classification, "operation")),
        ),
        query_type: safe_opt(string_from_value(classification, "query_type")),
        target: target_from_event(&event.event),
        scope: safe_opt(
            event
                .event
                .scope
                .as_deref()
                .or_else(|| string_from_value(classification, "scope")),
        ),
        risk_signals: if event.event.risk_signals.is_empty() {
            string_array_from_value(classification, "risk_signals")
        } else {
            event.event.risk_signals.iter().map(safe_string).collect()
        },
        fingerprint: safe_opt(event.event.sql_fingerprint.as_deref()),
    }
}

fn target_from_event(event: &AuditEventView) -> Option<Value> {
    event
        .target
        .clone()
        .map(redact_sensitive_fields)
        .or_else(|| {
            event.classification.as_ref().and_then(|classification| {
                classification
                    .get("target")
                    .cloned()
                    .map(redact_sensitive_fields)
            })
        })
}

fn string_from_value<'a>(value: Option<&'a Value>, key: &str) -> Option<&'a str> {
    value
        .and_then(|value| value.get(key))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

fn string_array_from_value(value: Option<&Value>, key: &str) -> Vec<String> {
    value
        .and_then(|value| value.get(key))
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(safe_string)
                .collect()
        })
        .unwrap_or_default()
}

fn build_policy(event: &IndexedAuditEvent) -> DecisionTracePolicy {
    let policy_sha256 = safe_opt(event.event.policy_sha256.as_deref());
    DecisionTracePolicy {
        policy_id: safe_opt(event.event.policy_id.as_deref()),
        policy_version: safe_opt(event.event.policy_version.as_deref()),
        policy_sha256: policy_sha256.clone(),
        matched_rule: safe_opt(event.event.matched_rule.as_deref()),
        integrity: if policy_sha256.is_some() {
            "recorded".to_string()
        } else {
            "unknown".to_string()
        },
    }
}

fn build_approval(
    approval_event: Option<&IndexedAuditEvent>,
    related: &[&IndexedAuditEvent],
) -> DecisionTraceApproval {
    let approval_id = approval_event
        .and_then(|event| event.event.approval_id.as_deref())
        .or_else(|| {
            related
                .iter()
                .find_map(|event| event.event.approval_id.as_deref())
        });
    let resolved = related
        .iter()
        .copied()
        .filter(|event| {
            matches!(
                event.event.event_type.as_deref(),
                Some(
                    "approval_resolved"
                        | "approval_resolved_approved"
                        | "approval_resolved_rejected"
                )
            )
        })
        .max_by_key(|event| event.event_position);
    let requested = related.iter().copied().any(|event| {
        matches!(
            event.event.event_type.as_deref(),
            Some("approval_requested" | "approval_created")
        )
    });

    let (state, decision, resolved_by, resolved_at) = if let Some(event) = resolved {
        let approved = event
            .event
            .payload
            .as_ref()
            .and_then(|payload| payload.get("approved"))
            .and_then(Value::as_bool);
        (
            approved.map(|approved| {
                if approved {
                    "approved".to_string()
                } else {
                    "rejected".to_string()
                }
            }),
            approved.map(|approved| {
                if approved {
                    "approve".to_string()
                } else {
                    "reject".to_string()
                }
            }),
            event.event.payload.as_ref().and_then(|payload| {
                payload
                    .get("resolved_by")
                    .and_then(Value::as_str)
                    .map(safe_string)
            }),
            safe_opt(event.event.timestamp.as_deref()),
        )
    } else if requested {
        (Some("pending".to_string()), None, None, None)
    } else {
        (None, None, None, None)
    };

    DecisionTraceApproval {
        approval_id: approval_id.map(safe_string),
        state,
        resolved_by,
        resolved_at,
        decision,
    }
}

fn build_execution(
    execution_event: Option<&IndexedAuditEvent>,
    related: &[&IndexedAuditEvent],
) -> DecisionTraceExecution {
    if related
        .iter()
        .any(|event| event.event.event_type.as_deref() == Some("execution_unknown"))
    {
        return DecisionTraceExecution {
            executed: None,
            execution_state: "unknown".to_string(),
            db_error_code: Some("execution_state_unknown".to_string()),
            error_metadata: execution_error_metadata(
                related
                    .iter()
                    .rev()
                    .find(|event| event.event.event_type.as_deref() == Some("execution_unknown"))
                    .map(|event| &event.event),
            ),
        };
    }

    let Some(event) = execution_event else {
        return DecisionTraceExecution {
            executed: None,
            execution_state: "unknown".to_string(),
            db_error_code: None,
            error_metadata: None,
        };
    };

    match event.event.event_type.as_deref() {
        Some("execution_succeeded" | "approval_execution_succeeded") => DecisionTraceExecution {
            executed: Some(true),
            execution_state: "succeeded".to_string(),
            db_error_code: None,
            error_metadata: execution_error_metadata(Some(&event.event)),
        },
        Some("execution_failed" | "approval_execution_failed") => DecisionTraceExecution {
            executed: Some(false),
            execution_state: "failed_before_forwarding_or_confirmation".to_string(),
            db_error_code: event
                .event
                .reason_code
                .as_deref()
                .map(safe_string)
                .or_else(|| Some("db_execution_failed".to_string())),
            error_metadata: execution_error_metadata(Some(&event.event)),
        },
        Some(
            "query_blocked"
            | "approval_resolved"
            | "approval_resolved_approved"
            | "approval_resolved_rejected"
            | "approval_retry_blocked",
        ) => DecisionTraceExecution {
            executed: Some(false),
            execution_state: "not_executed".to_string(),
            db_error_code: None,
            error_metadata: execution_error_metadata(Some(&event.event)),
        },
        Some("approval_requested" | "approval_created") => DecisionTraceExecution {
            executed: Some(false),
            execution_state: "approval_pending".to_string(),
            db_error_code: None,
            error_metadata: execution_error_metadata(Some(&event.event)),
        },
        _ => DecisionTraceExecution {
            executed: None,
            execution_state: "unknown".to_string(),
            db_error_code: None,
            error_metadata: execution_error_metadata(Some(&event.event)),
        },
    }
}

fn execution_error_metadata(event: Option<&AuditEventView>) -> Option<Value> {
    let event = event?;
    let mut object = serde_json::Map::new();
    if let Some(reason) = event.reason_code.as_deref().or(event.reason.as_deref()) {
        object.insert("reason".to_string(), Value::String(safe_string(reason)));
    }
    if let Some(status) = event
        .payload
        .as_ref()
        .and_then(|payload| payload.get("response_status"))
        .and_then(Value::as_u64)
    {
        object.insert("response_status".to_string(), json!(status));
    }
    if let Some(row_count) = event
        .payload
        .as_ref()
        .and_then(|payload| payload.get("row_count"))
        .and_then(Value::as_u64)
    {
        object.insert("row_count".to_string(), json!(row_count));
    }
    if event
        .payload
        .as_ref()
        .and_then(|payload| payload.get("error"))
        .is_some()
    {
        object.insert("error_present".to_string(), json!(true));
    }

    (!object.is_empty()).then_some(Value::Object(object))
}

fn build_related_event(event: &AuditEventView) -> DecisionTraceRelatedEvent {
    DecisionTraceRelatedEvent {
        event_hash: safe_opt(event.event_hash.as_deref()),
        event_id: safe_opt(event.event_id.as_deref()),
        event_type: safe_opt(event.event_type.as_deref()),
        timestamp: safe_opt(event.timestamp.as_deref()),
        request_id: safe_opt(event.request_id.as_deref()),
        approval_id: safe_opt(event.approval_id.as_deref()),
        decision: decision_for_event(event),
        reason_code: event
            .reason_code
            .as_deref()
            .or(event.reason.as_deref())
            .map(safe_string),
    }
}

fn build_limitations(related_count: usize, limit: usize) -> DecisionTraceLimitations {
    let mut limitations = vec![
        "Trace is reconstructed from WAL-backed audit evidence and safe summaries.".to_string(),
        "Trace does not re-execute SQL.".to_string(),
        "Trace does not mutate approvals, policy, or audit evidence.".to_string(),
        "Runtime logs and the derived audit index are not treated as proof.".to_string(),
        "Unknown fields were not present in the available audit evidence.".to_string(),
        "Trace does not prove external business truth.".to_string(),
    ];
    if related_count >= limit {
        limitations.push("Related events are bounded by the requested limit.".to_string());
    }
    limitations
}

fn safe_opt(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(safe_string)
}

fn safe_string(value: impl AsRef<str>) -> String {
    bounded_string(value.as_ref())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{build_decision_trace, DecisionTraceLookup};
    use crate::audit::logger::{
        approval_requested_event, approval_resolved_event, decision_made_event,
        query_blocked_event, response_sent_event, AuditLogger,
    };
    use crate::audit::verifier::test_support::{
        read_events, request_context, temp_audit_log, write_events,
    };
    use crate::policy::evaluator::{Decision, EvaluationResult};
    use crate::policy::loader::ApprovalPolicy;
    use crate::policy::types::{DecisionClassification, DecisionExplain, RiskLevel};

    #[test]
    fn trace_by_event_hash_returns_source_event_trace_without_raw_sql() {
        let audit_log = temp_audit_log();
        let logger = AuditLogger::new(&audit_log.path).expect("audit logger");
        let context = request_context(1);
        let explain = block_explain();
        logger
            .log(query_blocked_event(
                &context,
                Decision::Block,
                Decision::Block,
                "policy_default_deny",
                "test-policy-v1",
                &explain,
                403,
            ))
            .expect("write event");
        drop(logger);
        let events = read_events(&audit_log.path);
        let event_hash = events[0]["event_hash"].as_str().unwrap();

        let trace = build_decision_trace(
            &audit_log.path,
            &DecisionTraceLookup::EventHash(event_hash.to_string()),
            25,
        )
        .expect("trace")
        .expect("found");

        assert_eq!(
            trace.trace.source.source_event_hash.as_deref(),
            Some(event_hash)
        );
        assert_eq!(trace.trace.decision.final_decision, "BLOCK");
        assert_eq!(
            trace.trace.policy.policy_version.as_deref(),
            Some("test-policy-v1")
        );
        let serialized = serde_json::to_string(&trace).expect("serialize trace");
        assert!(!serialized.contains("INSERT INTO accounts"));
        assert!(!serialized.contains("\"raw\""));
        assert!(!serialized.contains("\"params\""));
    }

    #[test]
    fn trace_by_request_id_returns_related_timeline() {
        let audit_log = temp_audit_log();
        let logger = AuditLogger::new(&audit_log.path).expect("audit logger");
        let context = request_context(2);
        let evaluation = approval_evaluation();
        let explain = evaluation.explain();
        logger
            .log(decision_made_event(&context, &evaluation))
            .expect("decision");
        logger
            .log(approval_requested_event(
                &context,
                "apr-unit-1",
                &evaluation,
            ))
            .expect("approval");
        logger
            .log(response_sent_event(
                &context,
                Decision::RequireApproval,
                Decision::RequireApproval,
                "write_requires_approval",
                "test-policy-v1",
                &explain,
                202,
                Some("apr-unit-1"),
            ))
            .expect("response");
        drop(logger);

        let trace = build_decision_trace(
            &audit_log.path,
            &DecisionTraceLookup::RequestId(context.request_id.to_string()),
            25,
        )
        .expect("trace")
        .expect("found");

        assert_eq!(
            trace.trace.source.request_id.as_deref(),
            Some(context.request_id.to_string().as_str())
        );
        assert!(trace.trace.related_events.len() >= 3);
        assert_eq!(
            trace.trace.approval.approval_id.as_deref(),
            Some("apr-unit-1")
        );
        assert_eq!(trace.trace.approval.state.as_deref(), Some("pending"));
        assert_eq!(trace.trace.execution.execution_state, "approval_pending");
    }

    #[test]
    fn trace_by_approval_id_returns_resolved_approval_state() {
        let audit_log = temp_audit_log();
        let logger = AuditLogger::new(&audit_log.path).expect("audit logger");
        let context = request_context(3);
        let original = approval_explain();
        let resolution = original.with_decision_reason(
            Decision::Block,
            "approval_rejected",
            "approval.resolution",
            RiskLevel::High,
            "Approval was rejected.",
        );
        logger
            .log(approval_requested_event(
                &context,
                "apr-unit-2",
                &approval_evaluation(),
            ))
            .expect("approval requested");
        logger
            .log(approval_resolved_event(
                &context,
                "apr-unit-2",
                false,
                "operator",
                &resolution,
                &original,
            ))
            .expect("approval resolved");
        drop(logger);

        let trace = build_decision_trace(
            &audit_log.path,
            &DecisionTraceLookup::ApprovalId("apr-unit-2".to_string()),
            25,
        )
        .expect("trace")
        .expect("found");

        assert_eq!(
            trace.trace.approval.approval_id.as_deref(),
            Some("apr-unit-2")
        );
        assert_eq!(trace.trace.approval.state.as_deref(), Some("rejected"));
        assert_eq!(trace.trace.approval.decision.as_deref(), Some("reject"));
        assert_eq!(trace.trace.decision.final_decision, "REJECTED");
    }

    #[test]
    fn trace_returns_verification_error_for_tampered_wal() {
        let audit_log = temp_audit_log();
        let logger = AuditLogger::new(&audit_log.path).expect("audit logger");
        logger
            .log(query_blocked_event(
                &request_context(4),
                Decision::Block,
                Decision::Block,
                "policy_default_deny",
                "test-policy-v1",
                &block_explain(),
                403,
            ))
            .expect("first");
        logger
            .log(query_blocked_event(
                &request_context(5),
                Decision::Block,
                Decision::Block,
                "policy_default_deny",
                "test-policy-v1",
                &block_explain(),
                403,
            ))
            .expect("second");
        drop(logger);
        let mut events = read_events(&audit_log.path);
        let event_hash = events[0]["event_hash"].as_str().unwrap().to_string();
        events[1]["previous_hash"] = json!("0".repeat(64));
        write_events(&audit_log.path, &events);

        let error = build_decision_trace(
            &audit_log.path,
            &DecisionTraceLookup::EventHash(event_hash),
            25,
        )
        .expect_err("tamper should fail verification");

        assert_eq!(error.code().as_str(), "audit_verify_failed");
    }

    fn block_explain() -> DecisionExplain {
        let mut explain = DecisionExplain::new(
            Decision::Block,
            "policy_default_deny",
            "default.fail_closed",
            "test-policy-v1",
            RiskLevel::Critical,
            "Unit test block.",
            DecisionClassification::default(),
        );
        explain.policy_id = Some("test-policy".to_string());
        explain.policy_sha256 = Some("test-sha256".to_string());
        explain
    }

    fn approval_explain() -> DecisionExplain {
        let mut explain = DecisionExplain::new(
            Decision::RequireApproval,
            "write_requires_approval",
            "unit.approval",
            "test-policy-v1",
            RiskLevel::High,
            "Unit test approval.",
            DecisionClassification::default(),
        );
        explain.policy_id = Some("test-policy".to_string());
        explain.policy_sha256 = Some("test-sha256".to_string());
        explain
    }

    fn approval_evaluation() -> EvaluationResult {
        EvaluationResult {
            decision: Decision::RequireApproval,
            policy_decision: Decision::RequireApproval,
            reason_code: "write_requires_approval".to_string(),
            policy_version: "test-policy-v1".to_string(),
            policy_id: Some("test-policy".to_string()),
            policy_sha256: Some("test-sha256".to_string()),
            effective_policy_id: None,
            matched_rule: "unit.approval".to_string(),
            risk_level: RiskLevel::High,
            explanation: "Unit test approval.".to_string(),
            classification: DecisionClassification::default(),
            risk_tags: vec!["requires_approval".to_string()],
            matched_rule_id: Some("unit.approval".to_string()),
            approval: Some(ApprovalPolicy::default()),
            operating_mode: crate::config::OperatingMode::Enforce,
        }
    }
}
