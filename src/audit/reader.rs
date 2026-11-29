use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

use crate::audit::index::AuditIndexStatusSummary;
use crate::security::redaction::{self, REDACTED};

pub const DEFAULT_AUDIT_LIMIT: usize = 100;
pub const MAX_AUDIT_LIMIT: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DecisionCounts {
    pub allow: usize,
    pub block: usize,
    pub approval_required: usize,
    pub approved: usize,
    pub rejected: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditEventView {
    pub event_id: Option<String>,
    pub request_id: Option<String>,
    pub event_type: Option<String>,
    pub timestamp: Option<String>,
    pub occurred_at: Option<String>,
    pub recorded_at: Option<String>,
    pub actor: Option<String>,
    pub app: Option<String>,
    pub tenant: Option<String>,
    pub role: Option<String>,
    pub host: Option<String>,
    pub env: Option<String>,
    pub session_id: Option<String>,
    pub prepared_statement: Option<Value>,
    pub operation: Option<String>,
    pub target: Option<Value>,
    pub scope: Option<String>,
    pub risk_signals: Vec<String>,
    pub decision: Option<String>,
    pub policy_decision: Option<String>,
    pub reason: Option<String>,
    pub reason_code: Option<String>,
    pub matched_rule: Option<String>,
    pub policy_version: Option<String>,
    pub policy_id: Option<String>,
    pub policy_sha256: Option<String>,
    pub risk_level: Option<String>,
    pub explanation: Option<String>,
    pub classification: Option<Value>,
    pub approval_id: Option<String>,
    pub sql_fingerprint: Option<String>,
    pub sql_normalized: Option<String>,
    pub previous_hash: Option<String>,
    pub event_hash: Option<String>,
    pub payload: Option<Value>,
    pub raw: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditReadResult {
    pub events: Vec<AuditEventView>,
    pub count: usize,
    pub limit: usize,
    pub malformed_count: usize,
    pub event_count: usize,
    pub last_event_hash: Option<String>,
    pub decisions: DecisionCounts,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditLogSummary {
    pub path: String,
    pub exists: bool,
    pub event_count: usize,
    pub malformed_count: usize,
    pub last_event_hash: Option<String>,
    pub decisions: DecisionCounts,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AuditEvidenceFilters {
    pub actor: Option<String>,
    pub tenant: Option<String>,
    pub env: Option<String>,
    pub decision: Option<String>,
    pub risk: Option<String>,
    pub policy_id: Option<String>,
    pub approval_id: Option<String>,
    pub event_type: Option<String>,
    pub event_id: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
}

impl AuditEvidenceFilters {
    pub fn as_response_value(&self) -> Value {
        let mut filters = serde_json::Map::new();
        insert_filter(&mut filters, "actor", self.actor.as_deref());
        insert_filter(&mut filters, "tenant", self.tenant.as_deref());
        insert_filter(&mut filters, "env", self.env.as_deref());
        insert_filter(&mut filters, "decision", self.decision.as_deref());
        insert_filter(&mut filters, "risk", self.risk.as_deref());
        insert_filter(&mut filters, "policy_id", self.policy_id.as_deref());
        insert_filter(&mut filters, "approval_id", self.approval_id.as_deref());
        insert_filter(&mut filters, "event_type", self.event_type.as_deref());
        insert_filter(&mut filters, "event_id", self.event_id.as_deref());
        if let Some(from) = self.from {
            filters.insert("from".to_string(), Value::String(from.to_rfc3339()));
        }
        if let Some(to) = self.to {
            filters.insert("to".to_string(), Value::String(to.to_rfc3339()));
        }
        Value::Object(filters)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditPolicyEvidence {
    pub policy_id: Option<String>,
    pub policy_version: Option<String>,
    pub policy_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditEventSummary {
    pub event_id: String,
    pub timestamp: String,
    pub event_type: String,
    pub decision: String,
    pub risk: Option<String>,
    pub reason: Option<String>,
    pub matched_rule: Option<String>,
    pub actor: Option<String>,
    pub app: Option<String>,
    pub tenant: Option<String>,
    pub role: Option<String>,
    pub host: Option<String>,
    pub env: Option<String>,
    pub sql_fingerprint: Option<String>,
    pub approval_id: Option<String>,
    pub policy: AuditPolicyEvidence,
    pub event_hash: Option<String>,
    pub previous_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditEventDetail {
    pub event_id: String,
    pub timestamp: String,
    pub event_type: String,
    pub decision: String,
    pub risk: Option<String>,
    pub reason: Option<String>,
    pub matched_rule: Option<String>,
    pub actor: Option<String>,
    pub app: Option<String>,
    pub tenant: Option<String>,
    pub role: Option<String>,
    pub host: Option<String>,
    pub env: Option<String>,
    pub sql: Option<String>,
    pub sql_fingerprint: Option<String>,
    pub approval_id: Option<String>,
    pub policy: AuditPolicyEvidence,
    pub event_hash: Option<String>,
    pub previous_hash: Option<String>,
    pub raw: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditPagination {
    pub limit: usize,
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditEventsPage {
    pub events: Vec<AuditEventSummary>,
    pub pagination: AuditPagination,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<AuditIndexStatusSummary>,
}

#[derive(Debug, Error)]
pub enum AuditEvidenceReadError {
    #[error("Audit evidence could not be read.")]
    Read {
        #[source]
        source: std::io::Error,
    },
    #[error("Audit evidence could not be parsed.")]
    Parse { line: usize, message: String },
}

impl AuditEvidenceReadError {
    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Read { .. } => "audit_read_failed",
            Self::Parse { .. } => "audit_parse_failed",
        }
    }

    pub fn safe_message(&self) -> &'static str {
        match self {
            Self::Read { .. } => "Audit evidence could not be read.",
            Self::Parse { .. } => "Audit evidence could not be parsed.",
        }
    }

    pub fn details(&self) -> Value {
        match self {
            Self::Read { .. } => json!({}),
            Self::Parse { line, message } => json!({
                "line": line,
                "reason": message,
            }),
        }
    }
}

pub fn normalize_limit(limit: Option<usize>) -> usize {
    limit.unwrap_or(DEFAULT_AUDIT_LIMIT).min(MAX_AUDIT_LIMIT)
}

pub fn read_audit_event_page(
    path: impl AsRef<Path>,
    filters: &AuditEvidenceFilters,
    limit: usize,
    cursor_offset: usize,
) -> Result<AuditEventsPage, AuditEvidenceReadError> {
    let limit = limit.clamp(1, MAX_AUDIT_LIMIT);
    let keep = cursor_offset.saturating_add(limit).saturating_add(1);
    let mut recent = VecDeque::with_capacity(keep.min(4096));

    scan_strict(path.as_ref(), |event| {
        if matches_evidence_filters(&event, filters)? {
            if recent.len() == keep {
                recent.pop_front();
            }
            recent.push_back(event.to_summary());
        }
        Ok(())
    })?;

    let mut newest_first: Vec<_> = recent.into_iter().collect();
    newest_first.reverse();
    let mut page: Vec<_> = newest_first.into_iter().skip(cursor_offset).collect();
    let has_more = page.len() > limit;
    if has_more {
        page.truncate(limit);
    }

    Ok(AuditEventsPage {
        events: page,
        pagination: AuditPagination {
            limit,
            next_cursor: has_more.then(|| encode_audit_cursor(cursor_offset + limit)),
            has_more,
        },
        index: None,
    })
}

pub fn find_audit_event_detail(
    path: impl AsRef<Path>,
    event_id: &str,
) -> Result<Option<AuditEventDetail>, AuditEvidenceReadError> {
    let mut found = None;
    scan_strict(path.as_ref(), |event| {
        let id_matches = event.identity() == event_id
            || event.event_hash.as_deref() == Some(event_id)
            || event.request_id.as_deref() == Some(event_id);
        if id_matches {
            found = Some(event.to_detail());
        }
        Ok(())
    })?;
    Ok(found)
}

#[allow(
    dead_code,
    reason = "offline evidence export uses the same fail-closed parser through the library API and cannot modify the WAL"
)]
pub fn export_audit_event_details(
    path: impl AsRef<Path>,
    filters: &AuditEvidenceFilters,
) -> Result<Vec<AuditEventDetail>, AuditEvidenceReadError> {
    export_audit_event_details_limited(path, filters, MAX_AUDIT_LIMIT)
}

pub fn export_audit_event_details_limited(
    path: impl AsRef<Path>,
    filters: &AuditEvidenceFilters,
    limit: usize,
) -> Result<Vec<AuditEventDetail>, AuditEvidenceReadError> {
    let limit = limit.clamp(1, MAX_AUDIT_LIMIT);
    let mut recent = VecDeque::with_capacity(limit);
    scan_strict(path.as_ref(), |event| {
        if matches_evidence_filters(&event, filters)? {
            if recent.len() == limit {
                recent.pop_front();
            }
            recent.push_back(event.to_detail());
        }
        Ok(())
    })?;

    let mut events: Vec<_> = recent.into_iter().collect();
    events.reverse();
    Ok(events)
}

pub fn encode_audit_cursor(offset: usize) -> String {
    format!("v1:{offset}")
}

pub fn decode_audit_cursor(cursor: &str) -> Option<usize> {
    cursor
        .strip_prefix("v1:")
        .and_then(|value| value.parse::<usize>().ok())
}

pub fn read_recent_audit_events(
    path: impl AsRef<Path>,
    limit: usize,
) -> std::io::Result<AuditReadResult> {
    let scan = scan_audit_log(path.as_ref(), Some(limit))?;
    Ok(AuditReadResult {
        count: scan.events.len(),
        events: scan.events,
        limit,
        malformed_count: scan.malformed_count,
        event_count: scan.event_count,
        last_event_hash: scan.last_event_hash,
        decisions: scan.decisions,
    })
}

pub fn read_recent_audit_events_tail(
    path: impl AsRef<Path>,
    limit: usize,
    summary: Option<AuditLogSummary>,
) -> std::io::Result<AuditReadResult> {
    let path = path.as_ref();
    let limit = limit.min(MAX_AUDIT_LIMIT);
    if limit == 0 {
        return Ok(AuditReadResult {
            events: vec![],
            count: 0,
            limit,
            malformed_count: summary
                .as_ref()
                .map(|summary| summary.malformed_count)
                .unwrap_or(0),
            event_count: summary
                .as_ref()
                .map(|summary| summary.event_count)
                .unwrap_or(0),
            last_event_hash: summary.and_then(|summary| summary.last_event_hash),
            decisions: DecisionCounts::default(),
        });
    }
    if !path.exists() {
        return Ok(AuditReadResult {
            events: vec![],
            count: 0,
            limit,
            malformed_count: 0,
            event_count: 0,
            last_event_hash: None,
            decisions: DecisionCounts::default(),
        });
    }

    let mut file = File::open(path)?;
    let mut position = file.metadata()?.len();
    let mut bytes = Vec::new();
    let target_newlines = limit.saturating_add(16).max(32);
    const CHUNK_SIZE: u64 = 64 * 1024;
    const MAX_TAIL_SCAN_BYTES: usize = 8 * 1024 * 1024;

    while position > 0 && newline_count(&bytes) < target_newlines {
        let read_len = position.min(CHUNK_SIZE);
        position -= read_len;
        file.seek(SeekFrom::Start(position))?;
        let mut chunk = vec![0; read_len as usize];
        file.read_exact(&mut chunk)?;
        chunk.extend_from_slice(&bytes);
        bytes = chunk;
        if bytes.len() >= MAX_TAIL_SCAN_BYTES {
            break;
        }
    }

    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    if position > 0 {
        if let Some(index) = text.find('\n') {
            text = text[index + 1..].to_string();
        } else {
            text.clear();
        }
    }

    let mut events = Vec::with_capacity(limit);
    let mut malformed_count = 0usize;
    let mut decisions = DecisionCounts::default();
    for line in text.lines().rev() {
        if line.trim().is_empty() {
            continue;
        }
        match parse_audit_event_line(line) {
            Ok(event) => {
                update_decision_counts(&mut decisions, &event);
                events.push(event);
                if events.len() == limit {
                    break;
                }
            }
            Err(_) => malformed_count += 1,
        }
    }

    let last_event_hash = events
        .first()
        .and_then(|event| event.event_hash.clone())
        .or_else(|| {
            summary
                .as_ref()
                .and_then(|summary| summary.last_event_hash.clone())
        });
    let event_count = summary
        .as_ref()
        .map(|summary| summary.event_count)
        .unwrap_or(events.len());
    let total_malformed_count = summary
        .as_ref()
        .map(|summary| summary.malformed_count)
        .unwrap_or(malformed_count);
    let total_decisions = summary
        .map(|summary| summary.decisions)
        .unwrap_or(decisions);

    Ok(AuditReadResult {
        count: events.len(),
        events,
        limit,
        malformed_count: total_malformed_count,
        event_count,
        last_event_hash,
        decisions: total_decisions,
    })
}

pub fn summarize_audit_log(path: impl AsRef<Path>) -> std::io::Result<AuditLogSummary> {
    let path = path.as_ref();
    let scan = scan_audit_log(path, None)?;
    Ok(AuditLogSummary {
        path: REDACTED.to_string(),
        exists: path.exists(),
        event_count: scan.event_count,
        malformed_count: scan.malformed_count,
        last_event_hash: scan.last_event_hash,
        decisions: scan.decisions,
    })
}

pub fn find_audit_event(
    path: impl AsRef<Path>,
    event_hash: &str,
) -> std::io::Result<Option<AuditEventView>> {
    let path = path.as_ref();
    if !path.exists() {
        return Ok(None);
    }

    let file = File::open(path)?;
    let reader = BufReader::new(file);
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }

        let Ok(event) = parse_audit_event_line(&line) else {
            continue;
        };

        if event.event_hash.as_deref() == Some(event_hash) {
            return Ok(Some(event));
        }
    }

    Ok(None)
}

struct AuditScan {
    events: Vec<AuditEventView>,
    event_count: usize,
    malformed_count: usize,
    last_event_hash: Option<String>,
    decisions: DecisionCounts,
}

fn newline_count(bytes: &[u8]) -> usize {
    bytes.iter().filter(|byte| **byte == b'\n').count()
}

fn scan_audit_log(path: &Path, recent_limit: Option<usize>) -> std::io::Result<AuditScan> {
    if !path.exists() {
        return Ok(AuditScan {
            events: vec![],
            event_count: 0,
            malformed_count: 0,
            last_event_hash: None,
            decisions: DecisionCounts::default(),
        });
    }

    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut recent = VecDeque::new();
    let mut event_count = 0;
    let mut malformed_count = 0;
    let mut last_event_hash = None;
    let mut decisions = DecisionCounts::default();

    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }

        match parse_audit_event_line(&line) {
            Ok(event) => {
                event_count += 1;
                update_decision_counts(&mut decisions, &event);
                if event
                    .event_hash
                    .as_ref()
                    .is_some_and(|hash| !hash.is_empty())
                {
                    last_event_hash = event.event_hash.clone();
                }

                if let Some(limit) = recent_limit {
                    if limit > 0 {
                        if recent.len() == limit {
                            recent.pop_front();
                        }
                        recent.push_back(event);
                    }
                }
            }
            Err(_) => malformed_count += 1,
        }
    }

    let mut events: Vec<_> = recent.into_iter().collect();
    events.reverse();

    Ok(AuditScan {
        events,
        event_count,
        malformed_count,
        last_event_hash,
        decisions,
    })
}

pub(crate) fn parse_audit_event_line(line: &str) -> Result<AuditEventView, serde_json::Error> {
    let raw: Value = serde_json::from_str(line)?;
    if !raw.is_object() {
        return Err(serde_json::Error::io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "audit line is not a JSON object",
        )));
    }

    let sql = raw.get("sql").and_then(Value::as_object);
    let payload = raw.get("payload");

    let sanitized_raw = redact_sensitive_fields(&raw);

    Ok(AuditEventView {
        event_id: string_at(&raw, &["event_id"]),
        request_id: string_at(&raw, &["request_id"]),
        event_type: string_at(&raw, &["event_type"]),
        timestamp: string_at(&raw, &["timestamp"])
            .or_else(|| string_at(&raw, &["occurred_at"]))
            .or_else(|| string_at(&raw, &["recorded_at"])),
        occurred_at: string_at(&raw, &["occurred_at"]),
        recorded_at: string_at(&raw, &["recorded_at"]),
        actor: string_at(&raw, &["actor"]),
        app: string_at(&raw, &["app"]),
        tenant: string_at(&raw, &["tenant"]),
        role: string_at(&raw, &["role"]),
        host: string_at(&raw, &["host"]),
        env: string_at(&raw, &["env"]),
        session_id: string_at(&raw, &["session_id"]),
        prepared_statement: raw.get("prepared_statement").cloned(),
        operation: sql
            .and_then(|sql| sql.get("operation"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| string_at(&raw, &["operation"]))
            .or_else(|| string_at(&raw, &["classifier"])),
        target: raw.get("target").cloned(),
        scope: string_at(&raw, &["scope"]),
        risk_signals: string_array_at(&raw, &["risk_signals"]),
        decision: string_at(&raw, &["decision"]),
        policy_decision: string_at(&raw, &["policy_decision"]),
        reason: string_at(&raw, &["reason"]).or_else(|| string_at(&raw, &["reason_code"])),
        reason_code: string_at(&raw, &["reason_code"]),
        matched_rule: string_at(&raw, &["matched_rule"])
            .or_else(|| payload.and_then(|payload| string_at(payload, &["matched_rule"])))
            .or_else(|| payload.and_then(|payload| string_at(payload, &["matched_rule_id"]))),
        policy_version: string_at(&raw, &["policy_version"]),
        policy_id: string_at(&raw, &["policy_id"])
            .or_else(|| payload.and_then(|payload| string_at(payload, &["policy_id"]))),
        policy_sha256: string_at(&raw, &["policy_sha256"])
            .or_else(|| payload.and_then(|payload| string_at(payload, &["policy_sha256"]))),
        risk_level: string_at(&raw, &["risk_level"]),
        explanation: string_at(&raw, &["explanation"]),
        classification: raw.get("classification").cloned(),
        approval_id: string_at(&raw, &["approval_id"])
            .or_else(|| payload.and_then(|payload| string_at(payload, &["approval_id"]))),
        sql_fingerprint: sql
            .and_then(|sql| sql.get("fingerprint"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| string_at(&raw, &["sql_fingerprint"])),
        sql_normalized: sql
            .and_then(|sql| sql.get("normalized"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| string_at(&raw, &["sql_normalized"])),
        previous_hash: string_at(&raw, &["previous_hash"]),
        event_hash: string_at(&raw, &["event_hash"]),
        payload: payload.cloned(),
        raw: sanitized_raw,
    })
}

fn redact_sensitive_fields(raw: &Value) -> Value {
    redact_value(raw, None)
}

fn update_decision_counts(counts: &mut DecisionCounts, event: &AuditEventView) {
    match normalized_token(event.decision.as_deref()) {
        Some(token) if token == "allow" => counts.allow += 1,
        Some(token) if token == "block" => counts.block += 1,
        Some(token) if token == "requireapproval" => counts.approval_required += 1,
        _ => {}
    }

    if matches!(
        event.event_type.as_deref(),
        Some("approval_resolved" | "approval_resolved_approved" | "approval_resolved_rejected")
    ) {
        match event
            .payload
            .as_ref()
            .and_then(|payload| payload.get("approved"))
            .and_then(Value::as_bool)
        {
            Some(true) => counts.approved += 1,
            Some(false) => counts.rejected += 1,
            None => {}
        }
    }
}

fn string_at(value: &Value, path: &[&str]) -> Option<String> {
    let mut current = value;
    for segment in path {
        current = current.get(*segment)?;
    }

    match current {
        Value::String(value) if !value.is_empty() => Some(redact_string_if_path(value)),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

fn string_array_at(value: &Value, path: &[&str]) -> Vec<String> {
    let mut current = value;
    for segment in path {
        let Some(next) = current.get(*segment) else {
            return vec![];
        };
        current = next;
    }

    match current {
        Value::Array(values) => values
            .iter()
            .filter_map(|value| value.as_str().map(ToString::to_string))
            .collect(),
        _ => vec![],
    }
}

fn normalized_token(value: Option<&str>) -> Option<String> {
    value.map(|value| {
        value
            .chars()
            .filter(|ch| *ch != '_' && *ch != '-' && !ch.is_whitespace())
            .flat_map(char::to_lowercase)
            .collect()
    })
}

fn scan_strict<F>(path: &Path, mut handle_event: F) -> Result<(), AuditEvidenceReadError>
where
    F: FnMut(AuditEventView) -> Result<(), AuditEvidenceReadError>,
{
    if !path.exists() {
        return Ok(());
    }

    let file = File::open(path).map_err(|source| AuditEvidenceReadError::Read { source })?;
    let reader = BufReader::new(file);

    for (line_index, line) in reader.lines().enumerate() {
        let line_number = line_index + 1;
        let line = line.map_err(|source| AuditEvidenceReadError::Read { source })?;
        if line.trim().is_empty() {
            continue;
        }

        let event =
            parse_audit_event_line(&line).map_err(|error| AuditEvidenceReadError::Parse {
                line: line_number,
                message: error.to_string(),
            })?;
        handle_event(event)?;
    }

    Ok(())
}

pub(crate) fn matches_evidence_filters(
    event: &AuditEventView,
    filters: &AuditEvidenceFilters,
) -> Result<bool, AuditEvidenceReadError> {
    if !matches_optional_exact(event.actor.as_deref(), filters.actor.as_deref()) {
        return Ok(false);
    }
    if !matches_optional_exact(event.tenant.as_deref(), filters.tenant.as_deref()) {
        return Ok(false);
    }
    if !matches_optional_exact(event.env.as_deref(), filters.env.as_deref()) {
        return Ok(false);
    }
    if !matches_optional_exact(event.policy_id.as_deref(), filters.policy_id.as_deref()) {
        return Ok(false);
    }
    if !matches_optional_exact(event.approval_id.as_deref(), filters.approval_id.as_deref()) {
        return Ok(false);
    }
    if !matches_optional_exact(event.event_type.as_deref(), filters.event_type.as_deref()) {
        return Ok(false);
    }
    if !matches_optional_exact(Some(event.identity().as_str()), filters.event_id.as_deref())
        && filters.event_id.is_some()
        && event.event_hash.as_deref() != filters.event_id.as_deref()
        && event.request_id.as_deref() != filters.event_id.as_deref()
    {
        return Ok(false);
    }
    if !matches_optional_token(&event.display_decision(), filters.decision.as_deref()) {
        return Ok(false);
    }
    if !matches_optional_token(
        event.risk_level.as_deref().unwrap_or(""),
        filters.risk.as_deref(),
    ) {
        return Ok(false);
    }
    if filters.from.is_some() || filters.to.is_some() {
        let timestamp = parse_event_timestamp(event)?;
        let Some(timestamp) = timestamp else {
            return Ok(false);
        };
        if filters.from.as_ref().is_some_and(|from| timestamp < *from) {
            return Ok(false);
        }
        if filters.to.as_ref().is_some_and(|to| timestamp > *to) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn parse_event_timestamp(
    event: &AuditEventView,
) -> Result<Option<DateTime<Utc>>, AuditEvidenceReadError> {
    let Some(timestamp) = event.timestamp.as_deref() else {
        return Ok(None);
    };
    DateTime::parse_from_rfc3339(timestamp)
        .map(|value| Some(value.with_timezone(&Utc)))
        .map_err(|error| AuditEvidenceReadError::Parse {
            line: 0,
            message: format!("invalid event timestamp: {error}"),
        })
}

fn matches_optional_exact(value: Option<&str>, filter: Option<&str>) -> bool {
    match filter {
        Some(filter) => value == Some(filter),
        None => true,
    }
}

fn matches_optional_token(value: &str, filter: Option<&str>) -> bool {
    match filter {
        Some(filter) => normalized_compare(value) == normalized_compare(filter),
        None => true,
    }
}

fn normalized_compare(value: &str) -> String {
    value
        .chars()
        .filter(|ch| *ch != '_' && *ch != '-' && !ch.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

fn insert_filter(filters: &mut serde_json::Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(value) = value {
        filters.insert(key.to_string(), Value::String(value.to_string()));
    }
}

impl AuditEventView {
    pub(crate) fn identity(&self) -> String {
        self.event_id
            .clone()
            .or_else(|| self.event_hash.clone())
            .or_else(|| self.request_id.clone())
            .unwrap_or_else(|| "unknown".to_string())
    }

    fn display_decision(&self) -> String {
        if matches!(
            self.event_type.as_deref(),
            Some("approval_resolved" | "approval_resolved_approved" | "approval_resolved_rejected")
        ) {
            match self
                .payload
                .as_ref()
                .and_then(|payload| payload.get("approved"))
                .and_then(Value::as_bool)
            {
                Some(true) => return "APPROVED".to_string(),
                Some(false) => return "REJECTED".to_string(),
                None => {}
            }
        }

        match normalized_token(self.decision.as_deref()).as_deref() {
            Some("requireapproval") => "APPROVAL".to_string(),
            Some("allow") => "ALLOW".to_string(),
            Some("block") => "BLOCK".to_string(),
            _ => self
                .decision
                .clone()
                .or_else(|| self.policy_decision.clone())
                .unwrap_or_else(|| "UNKNOWN".to_string()),
        }
    }

    fn to_policy_evidence(&self) -> AuditPolicyEvidence {
        AuditPolicyEvidence {
            policy_id: self.policy_id.clone(),
            policy_version: self.policy_version.clone(),
            policy_sha256: self.policy_sha256.clone(),
        }
    }

    pub(crate) fn to_summary(&self) -> AuditEventSummary {
        AuditEventSummary {
            event_id: self.identity(),
            timestamp: self.timestamp.clone().unwrap_or_default(),
            event_type: self
                .event_type
                .clone()
                .unwrap_or_else(|| "audit_event".to_string()),
            decision: self.display_decision(),
            risk: self.risk_level.clone(),
            reason: self.reason.clone().or_else(|| self.reason_code.clone()),
            matched_rule: self.matched_rule.clone(),
            actor: self.actor.clone(),
            app: self.app.clone(),
            tenant: self.tenant.clone(),
            role: self.role.clone(),
            host: self.host.clone(),
            env: self.env.clone(),
            sql_fingerprint: self.sql_fingerprint.clone(),
            approval_id: self.approval_id.clone(),
            policy: self.to_policy_evidence(),
            event_hash: self.event_hash.clone(),
            previous_hash: self.previous_hash.clone(),
        }
    }

    pub(crate) fn to_detail(&self) -> AuditEventDetail {
        AuditEventDetail {
            event_id: self.identity(),
            timestamp: self.timestamp.clone().unwrap_or_default(),
            event_type: self
                .event_type
                .clone()
                .unwrap_or_else(|| "audit_event".to_string()),
            decision: self.display_decision(),
            risk: self.risk_level.clone(),
            reason: self.reason.clone().or_else(|| self.reason_code.clone()),
            matched_rule: self.matched_rule.clone(),
            actor: self.actor.clone(),
            app: self.app.clone(),
            tenant: self.tenant.clone(),
            role: self.role.clone(),
            host: self.host.clone(),
            env: self.env.clone(),
            sql: self.sql_normalized.clone(),
            sql_fingerprint: self.sql_fingerprint.clone(),
            approval_id: self.approval_id.clone(),
            policy: self.to_policy_evidence(),
            event_hash: self.event_hash.clone(),
            previous_hash: self.previous_hash.clone(),
            raw: self.raw.clone(),
        }
    }
}

fn redact_value(value: &Value, key: Option<&str>) -> Value {
    if key.is_some_and(is_sensitive_key) {
        return Value::String(REDACTED.to_string());
    }

    match value {
        Value::Object(object) => {
            let redacted = object
                .iter()
                .map(|(key, value)| (key.clone(), redact_value(value, Some(key))))
                .collect();
            Value::Object(redacted)
        }
        Value::Array(values) => Value::Array(
            values
                .iter()
                .map(|value| redact_value(value, None))
                .collect(),
        ),
        Value::String(value) if contains_filesystem_path(value) => {
            Value::String(REDACTED.to_string())
        }
        Value::String(value) => Value::String(redaction::redact_string(value)),
        _ => value.clone(),
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key == "raw"
        || key == "sql"
        || key == "params"
        || key.ends_with("_path")
        || key.contains("token")
        || key.contains("secret")
        || key.contains("password")
        || key.contains("authorization")
        || key.contains("credential")
}

fn contains_filesystem_path(value: &str) -> bool {
    let normalized = value.replace('\\', "/");
    normalized.contains("/app/")
        || normalized.contains("/var/lib/")
        || normalized.contains("/tmp/")
        || normalized.contains("C:/")
        || normalized.contains("c:/")
}

fn redact_string_if_path(value: &str) -> String {
    if contains_filesystem_path(value) {
        REDACTED.to_string()
    } else {
        redaction::redact_string(value)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::json;

    use super::{
        decode_audit_cursor, export_audit_event_details, find_audit_event, find_audit_event_detail,
        normalize_limit, read_audit_event_page, read_recent_audit_events, summarize_audit_log,
        AuditEvidenceFilters,
    };
    use crate::audit::verifier::test_support::{
        read_events, temp_audit_log, valid_audit_log, write_events,
    };

    #[test]
    fn missing_audit_log_reads_as_empty() {
        let audit_log = temp_audit_log();

        let result = read_recent_audit_events(&audit_log.path, normalize_limit(None))
            .expect("read missing log");

        assert!(result.events.is_empty());
        assert_eq!(result.count, 0);
        assert_eq!(result.malformed_count, 0);
        assert_eq!(result.event_count, 0);
    }

    #[test]
    fn reads_recent_events_newest_first() {
        let audit_log = valid_audit_log(3);

        let result = read_recent_audit_events(&audit_log.path, 2).expect("read audit events");

        assert_eq!(result.count, 2);
        assert_eq!(result.event_count, 3);
        assert_eq!(result.events[0].actor.as_deref(), Some("actor-2"));
        assert_eq!(result.events[1].actor.as_deref(), Some("actor-1"));
        assert!(result.last_event_hash.is_some());
    }

    #[test]
    fn reports_malformed_json_lines_without_dropping_valid_events() {
        let audit_log = valid_audit_log(1);
        let mut contents = fs::read_to_string(&audit_log.path).expect("read audit log");
        contents.push_str("{not json\n");
        fs::write(&audit_log.path, contents).expect("append malformed line");

        let result = read_recent_audit_events(&audit_log.path, 100).expect("read audit events");

        assert_eq!(result.count, 1);
        assert_eq!(result.event_count, 1);
        assert_eq!(result.malformed_count, 1);
    }

    #[test]
    fn supports_legacy_object_fields() {
        let audit_log = temp_audit_log();
        fs::write(
            &audit_log.path,
            serde_json::to_string(&json!({
                "timestamp": "2026-05-13T00:00:00Z",
                "actor": "legacy-user",
                "app": "legacy-app",
                "sql": "SELECT secret FROM accounts",
                "sql_fingerprint": "abc",
                "decision": "Block",
                "reason_code": "legacy_reason"
            }))
            .unwrap(),
        )
        .expect("write legacy event");

        let result = read_recent_audit_events(&audit_log.path, 100).expect("read audit events");

        assert_eq!(result.count, 1);
        assert_eq!(result.events[0].actor.as_deref(), Some("legacy-user"));
        assert_eq!(result.events[0].sql_fingerprint.as_deref(), Some("abc"));
        assert_eq!(result.decisions.block, 1);
        assert_eq!(result.events[0].raw["sql"], "<REDACTED>");
    }

    #[test]
    fn finds_audit_event_by_event_hash() {
        let audit_log = valid_audit_log(2);
        let events = read_events(&audit_log.path);
        let event_hash = events[1]["event_hash"].as_str().unwrap();

        let found = find_audit_event(&audit_log.path, event_hash)
            .expect("find event")
            .expect("event exists");

        assert_eq!(found.event_hash.as_deref(), Some(event_hash));
        assert_eq!(found.actor.as_deref(), Some("actor-1"));
    }

    #[test]
    fn missing_audit_event_returns_none() {
        let audit_log = valid_audit_log(1);

        let found = find_audit_event(&audit_log.path, "missing").expect("find event");

        assert!(found.is_none());
    }

    #[test]
    fn summary_includes_counts_and_last_hash() {
        let audit_log = valid_audit_log(2);
        let mut events = read_events(&audit_log.path);
        events[1]["decision"] = json!("BLOCK");
        write_events(&audit_log.path, &events);

        let summary = summarize_audit_log(&audit_log.path).expect("summarize audit log");

        assert!(summary.exists);
        assert_eq!(summary.event_count, 2);
        assert_eq!(summary.decisions.allow, 0);
        assert_eq!(summary.decisions.block, 1);
        assert!(summary.last_event_hash.is_some());
    }

    #[test]
    fn strict_event_page_filters_and_limits_newest_first() {
        let audit_log = valid_audit_log(3);
        let page = read_audit_event_page(
            &audit_log.path,
            &AuditEvidenceFilters {
                actor: Some("actor-2".to_string()),
                env: Some("prod".to_string()),
                ..AuditEvidenceFilters::default()
            },
            1,
            0,
        )
        .expect("read event page");

        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].actor.as_deref(), Some("actor-2"));
        assert_eq!(page.pagination.limit, 1);
        assert!(!page.pagination.has_more);
    }

    #[test]
    fn strict_event_page_returns_parse_error_on_malformed_line() {
        let audit_log = valid_audit_log(1);
        let mut contents = fs::read_to_string(&audit_log.path).expect("read audit log");
        contents.push_str("{not json\n");
        fs::write(&audit_log.path, contents).expect("append malformed line");

        let error =
            read_audit_event_page(&audit_log.path, &AuditEvidenceFilters::default(), 100, 0)
                .expect_err("strict reader must reject malformed audit data");

        assert_eq!(error.code(), "audit_parse_failed");
    }

    #[test]
    fn strict_event_detail_finds_by_event_id_and_hash() {
        let audit_log = valid_audit_log(2);
        let events = read_events(&audit_log.path);
        let event_id = events[1]["event_id"].as_str().unwrap();
        let event_hash = events[1]["event_hash"].as_str().unwrap();

        let by_id = find_audit_event_detail(&audit_log.path, event_id)
            .expect("find by id")
            .expect("event exists");
        let by_hash = find_audit_event_detail(&audit_log.path, event_hash)
            .expect("find by hash")
            .expect("event exists");

        assert_eq!(by_id.event_id, event_id);
        assert_eq!(by_hash.event_hash.as_deref(), Some(event_hash));
    }

    #[test]
    fn strict_export_returns_matching_events() {
        let audit_log = valid_audit_log(2);

        let exported = export_audit_event_details(
            &audit_log.path,
            &AuditEvidenceFilters {
                tenant: Some("tenant-a".to_string()),
                ..AuditEvidenceFilters::default()
            },
        )
        .expect("export events");

        assert_eq!(exported.len(), 2);
        assert!(exported
            .iter()
            .all(|event| event.tenant.as_deref() == Some("tenant-a")));
    }

    #[test]
    fn audit_cursor_round_trips() {
        assert_eq!(decode_audit_cursor("v1:42"), Some(42));
        assert_eq!(decode_audit_cursor("42"), None);
        assert_eq!(decode_audit_cursor("v1:not-a-number"), None);
    }
}
