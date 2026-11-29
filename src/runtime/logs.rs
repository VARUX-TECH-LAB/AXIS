use std::collections::{BTreeMap, VecDeque};
use std::str::FromStr;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::security::redaction;

pub const DEFAULT_RUNTIME_LOG_CAPACITY: usize = 1_000;
pub const DEFAULT_RUNTIME_LOG_LIMIT: usize = 100;
pub const MAX_RUNTIME_LOG_LIMIT: usize = 500;
const MAX_METADATA_FIELDS: usize = 16;
const MAX_METADATA_KEY_BYTES: usize = 64;
const MAX_METADATA_VALUE_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeLogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl FromStr for RuntimeLogLevel {
    type Err = RuntimeLogQueryError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "warn" | "warning" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            _ => Err(RuntimeLogQueryError::InvalidLevel),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeLogCategory {
    Runtime,
    System,
    Query,
    Policy,
    Approval,
    Audit,
    Health,
}

impl FromStr for RuntimeLogCategory {
    type Err = RuntimeLogQueryError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "runtime" => Ok(Self::Runtime),
            "system" => Ok(Self::System),
            "query" => Ok(Self::Query),
            "policy" => Ok(Self::Policy),
            "approval" => Ok(Self::Approval),
            "audit" => Ok(Self::Audit),
            "health" => Ok(Self::Health),
            _ => Err(RuntimeLogQueryError::InvalidCategory),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeLogEntry {
    pub id: String,
    pub timestamp: String,
    pub level: RuntimeLogLevel,
    pub category: RuntimeLogCategory,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classification: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sql_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Default, Clone)]
pub struct RuntimeLogDraft {
    pub level: Option<RuntimeLogLevel>,
    pub category: Option<RuntimeLogCategory>,
    pub message: String,
    pub severity: Option<String>,
    pub error_code: Option<String>,
    pub operator_action: Option<String>,
    pub request_id: Option<String>,
    pub actor: Option<String>,
    pub app: Option<String>,
    pub tenant: Option<String>,
    pub role: Option<String>,
    pub host: Option<String>,
    pub env: Option<String>,
    pub decision: Option<String>,
    pub risk: Option<String>,
    pub classification: Option<String>,
    pub reason: Option<String>,
    pub matched_rule: Option<String>,
    pub sql_fingerprint: Option<String>,
    pub policy_id: Option<String>,
    pub policy_version: Option<String>,
    pub policy_sha256: Option<String>,
    pub approval_id: Option<String>,
    pub metadata: BTreeMap<String, String>,
}

impl RuntimeLogDraft {
    pub fn new(
        level: RuntimeLogLevel,
        category: RuntimeLogCategory,
        message: impl Into<String>,
    ) -> Self {
        Self {
            level: Some(level),
            category: Some(category),
            message: message.into(),
            ..Self::default()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct RuntimeLogListQuery {
    pub limit: Option<String>,
    pub level: Option<String>,
    pub category: Option<String>,
    pub since: Option<String>,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RuntimeLogFilter {
    pub limit: usize,
    pub level: Option<RuntimeLogLevel>,
    pub category: Option<RuntimeLogCategory>,
    pub since: Option<DateTime<Utc>>,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeLogsResponse {
    pub logs: Vec<RuntimeLogEntry>,
    pub next_cursor: Option<String>,
    pub source: &'static str,
    pub generated_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    clippy::enum_variant_names,
    reason = "names preserve externally matched error semantics during Round 6"
)]
pub enum RuntimeLogQueryError {
    InvalidLimit,
    InvalidLevel,
    InvalidCategory,
    InvalidSince,
}

impl RuntimeLogQueryError {
    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidLimit => "INVALID_LOG_LIMIT",
            Self::InvalidLevel => "INVALID_LOG_LEVEL",
            Self::InvalidCategory => "INVALID_LOG_CATEGORY",
            Self::InvalidSince => "INVALID_LOG_SINCE",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidLimit => "limit must be a positive integer",
            Self::InvalidLevel => "level must be one of debug, info, warn, error",
            Self::InvalidCategory => {
                "category must be one of runtime, system, query, policy, approval, audit, health"
            }
            Self::InvalidSince => "since must be an RFC3339 timestamp",
        }
    }
}

struct RuntimeLogState {
    sequence: u64,
    entries: VecDeque<RuntimeLogEntry>,
}

pub struct RuntimeLogStore {
    capacity: usize,
    state: Mutex<RuntimeLogState>,
}

impl RuntimeLogStore {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            state: Mutex::new(RuntimeLogState {
                sequence: 0,
                entries: VecDeque::new(),
            }),
        }
    }

    pub fn append(&self, draft: RuntimeLogDraft) -> RuntimeLogEntry {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.sequence = state.sequence.saturating_add(1);
        let timestamp = Utc::now();
        let entry = RuntimeLogEntry {
            id: format!("rt-{:020}", state.sequence),
            timestamp: timestamp.to_rfc3339(),
            level: draft.level.unwrap_or(RuntimeLogLevel::Info),
            category: draft.category.unwrap_or(RuntimeLogCategory::Runtime),
            message: sanitize_text(&draft.message, MAX_METADATA_VALUE_BYTES),
            severity: draft.severity.map(sanitize_identity),
            error_code: draft.error_code.map(sanitize_identity),
            operator_action: draft.operator_action.map(sanitize_identity),
            request_id: draft.request_id.map(sanitize_identity),
            actor: draft.actor.map(sanitize_identity),
            app: draft.app.map(sanitize_identity),
            tenant: draft.tenant.map(sanitize_identity),
            role: draft.role.map(sanitize_identity),
            host: draft.host.map(sanitize_identity),
            env: draft.env.map(sanitize_identity),
            decision: draft.decision.map(sanitize_identity),
            risk: draft.risk.map(sanitize_identity),
            classification: draft.classification.map(sanitize_identity),
            reason: draft.reason.map(sanitize_identity),
            matched_rule: draft.matched_rule.map(sanitize_identity),
            sql_fingerprint: draft.sql_fingerprint.map(sanitize_identity),
            policy_id: draft.policy_id.map(sanitize_identity),
            policy_version: draft.policy_version.map(sanitize_identity),
            policy_sha256: draft.policy_sha256.map(sanitize_identity),
            approval_id: draft.approval_id.map(sanitize_identity),
            metadata: sanitize_metadata(draft.metadata),
        };

        state.entries.push_back(entry.clone());
        while state.entries.len() > self.capacity {
            let _ = state.entries.pop_front();
        }
        entry
    }

    pub fn list_from_query(
        &self,
        query: &RuntimeLogListQuery,
    ) -> Result<RuntimeLogsResponse, RuntimeLogQueryError> {
        self.list(parse_filter(query)?)
    }

    pub fn list(
        &self,
        filter: RuntimeLogFilter,
    ) -> Result<RuntimeLogsResponse, RuntimeLogQueryError> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let mut after_cursor = filter.cursor.is_none();
        let mut matching = Vec::new();

        for entry in state.entries.iter() {
            if !after_cursor {
                if filter.cursor.as_deref() == Some(entry.id.as_str()) {
                    after_cursor = true;
                }
                continue;
            }
            if filter.level.is_some_and(|level| entry.level != level) {
                continue;
            }
            if filter
                .category
                .is_some_and(|category| entry.category != category)
            {
                continue;
            }
            if let Some(since) = filter.since.as_ref() {
                let Ok(timestamp) = DateTime::parse_from_rfc3339(&entry.timestamp) else {
                    continue;
                };
                if timestamp.with_timezone(&Utc) < *since {
                    continue;
                }
            }
            matching.push(entry.clone());
        }

        let start = matching.len().saturating_sub(filter.limit);
        let logs = matching.split_off(start);
        let next_cursor = logs.last().map(|entry| entry.id.clone());
        Ok(RuntimeLogsResponse {
            logs,
            next_cursor,
            source: "runtime",
            generated_at: Utc::now().to_rfc3339(),
        })
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entries
            .len()
    }

    #[cfg(test)]
    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for RuntimeLogStore {
    fn default() -> Self {
        Self::new(DEFAULT_RUNTIME_LOG_CAPACITY)
    }
}

pub fn parse_filter(query: &RuntimeLogListQuery) -> Result<RuntimeLogFilter, RuntimeLogQueryError> {
    let limit = match query
        .limit
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(raw) => raw
            .parse::<usize>()
            .ok()
            .filter(|limit| *limit > 0)
            .ok_or(RuntimeLogQueryError::InvalidLimit)?
            .min(MAX_RUNTIME_LOG_LIMIT),
        None => DEFAULT_RUNTIME_LOG_LIMIT,
    };

    let level = match query
        .level
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(raw) => Some(RuntimeLogLevel::from_str(raw)?),
        None => None,
    };

    let category = match query
        .category
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(raw) => Some(RuntimeLogCategory::from_str(raw)?),
        None => None,
    };

    let since = match query
        .since
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(raw) => Some(
            DateTime::parse_from_rfc3339(raw)
                .map_err(|_| RuntimeLogQueryError::InvalidSince)?
                .with_timezone(&Utc),
        ),
        None => None,
    };

    Ok(RuntimeLogFilter {
        limit,
        level,
        category,
        since,
        cursor: query
            .cursor
            .clone()
            .filter(|value| !value.trim().is_empty()),
    })
}

fn sanitize_metadata(metadata: BTreeMap<String, String>) -> BTreeMap<String, String> {
    metadata
        .into_iter()
        .take(MAX_METADATA_FIELDS)
        .filter_map(|(key, value)| {
            let key = sanitize_text(&key, MAX_METADATA_KEY_BYTES);
            if redaction::is_sensitive_key(&key) {
                return None;
            }
            let value = sanitize_text(&value, MAX_METADATA_VALUE_BYTES);
            Some((key, value))
        })
        .collect()
}

fn sanitize_identity(value: String) -> String {
    sanitize_text(&value, MAX_METADATA_VALUE_BYTES)
}

fn sanitize_text(value: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        let next_len = out.len() + ch.len_utf8();
        if next_len > max_bytes {
            break;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    redaction::redact_string(out.trim())
}

#[cfg(test)]
mod tests {
    use super::{
        parse_filter, RuntimeLogCategory, RuntimeLogDraft, RuntimeLogLevel, RuntimeLogListQuery,
        RuntimeLogStore, DEFAULT_RUNTIME_LOG_LIMIT, MAX_RUNTIME_LOG_LIMIT,
    };

    #[test]
    fn empty_store_returns_logs_array() {
        let store = RuntimeLogStore::new(4);
        let response = store
            .list_from_query(&RuntimeLogListQuery {
                limit: None,
                level: None,
                category: None,
                since: None,
                cursor: None,
            })
            .expect("list logs");

        assert!(response.logs.is_empty());
        assert_eq!(response.source, "runtime");
    }

    #[test]
    fn limit_defaults_and_clamps_to_max() {
        let default_filter = parse_filter(&RuntimeLogListQuery {
            limit: None,
            level: None,
            category: None,
            since: None,
            cursor: None,
        })
        .expect("default filter");
        assert_eq!(default_filter.limit, DEFAULT_RUNTIME_LOG_LIMIT);

        let clamped = parse_filter(&RuntimeLogListQuery {
            limit: Some("9999".to_string()),
            level: None,
            category: None,
            since: None,
            cursor: None,
        })
        .expect("clamped filter");
        assert_eq!(clamped.limit, MAX_RUNTIME_LOG_LIMIT);
    }

    #[test]
    fn invalid_limit_fails_without_panic() {
        assert!(parse_filter(&RuntimeLogListQuery {
            limit: Some("not-a-number".to_string()),
            level: None,
            category: None,
            since: None,
            cursor: None,
        })
        .is_err());
    }

    #[test]
    fn bounded_store_drops_oldest_entries() {
        let store = RuntimeLogStore::new(2);
        store.append(RuntimeLogDraft::new(
            RuntimeLogLevel::Info,
            RuntimeLogCategory::Runtime,
            "one",
        ));
        store.append(RuntimeLogDraft::new(
            RuntimeLogLevel::Info,
            RuntimeLogCategory::Runtime,
            "two",
        ));
        store.append(RuntimeLogDraft::new(
            RuntimeLogLevel::Info,
            RuntimeLogCategory::Runtime,
            "three",
        ));

        let response = store
            .list_from_query(&RuntimeLogListQuery {
                limit: Some("10".to_string()),
                level: None,
                category: None,
                since: None,
                cursor: None,
            })
            .expect("list logs");

        assert_eq!(store.len(), 2);
        assert_eq!(response.logs[0].message, "two");
        assert_eq!(response.logs[1].message, "three");
    }

    #[test]
    fn secret_like_metadata_is_redacted_or_removed() {
        let store = RuntimeLogStore::new(4);
        let mut draft = RuntimeLogDraft::new(
            RuntimeLogLevel::Info,
            RuntimeLogCategory::Runtime,
            "AXIS_OPERATOR_TOKEN should not leak",
        );
        draft.metadata.insert(
            "authorization".to_string(),
            "Bearer very-secret-value".to_string(),
        );
        draft.metadata.insert("safe".to_string(), "ok".to_string());
        store.append(draft);

        let response = store
            .list_from_query(&RuntimeLogListQuery {
                limit: None,
                level: None,
                category: None,
                since: None,
                cursor: None,
            })
            .expect("list logs");

        assert_eq!(response.logs[0].message, "<REDACTED> should not leak");
        assert_eq!(
            response.logs[0].metadata.get("safe"),
            Some(&"ok".to_string())
        );
        assert!(!response.logs[0].metadata.contains_key("authorization"));
    }
}
