use std::collections::HashMap;
use std::sync::RwLock;

use crate::session::parser::is_supported_prepared_name;
use crate::session::types::PreparedStatementRecord;

pub const MAX_SESSIONS: usize = 10_000;
pub const MAX_PREPARED_PER_SESSION: usize = 128;
pub const MAX_PREPARED_NAME_LEN: usize = 128;
pub const MAX_SESSION_ID_LEN: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStoreError {
    DuplicatePreparedStatement,
    PreparedStatementLimitExceeded,
    SessionStoreLimitExceeded,
}

#[derive(Default)]
struct SessionState {
    prepared: HashMap<String, PreparedStatementRecord>,
}

#[derive(Default)]
struct SessionStoreInner {
    sessions: HashMap<String, SessionState>,
}

pub struct SessionStore {
    inner: RwLock<SessionStoreInner>,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(SessionStoreInner::default()),
        }
    }

    pub fn register(
        &self,
        session_id: &str,
        record: PreparedStatementRecord,
    ) -> Result<(), SessionStoreError> {
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let session_exists = inner.sessions.contains_key(session_id);

        if !session_exists && inner.sessions.len() >= MAX_SESSIONS {
            return Err(SessionStoreError::SessionStoreLimitExceeded);
        }

        let session = inner.sessions.entry(session_id.to_string()).or_default();
        if session.prepared.contains_key(&record.name) {
            return Err(SessionStoreError::DuplicatePreparedStatement);
        }
        if session.prepared.len() >= MAX_PREPARED_PER_SESSION {
            return Err(SessionStoreError::PreparedStatementLimitExceeded);
        }

        session.prepared.insert(record.name.clone(), record);
        Ok(())
    }

    pub fn resolve(&self, session_id: &str, name: &str) -> Option<PreparedStatementRecord> {
        let inner = self.inner.read().unwrap_or_else(|error| error.into_inner());
        inner
            .sessions
            .get(session_id)
            .and_then(|session| session.prepared.get(name).cloned())
    }

    pub fn contains(&self, session_id: &str, name: &str) -> bool {
        self.resolve(session_id, name).is_some()
    }

    pub fn deallocate(&self, session_id: &str, name: &str) -> bool {
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let Some(session) = inner.sessions.get_mut(session_id) else {
            return false;
        };
        let removed = session.prepared.remove(name).is_some();
        if session.prepared.is_empty() {
            inner.sessions.remove(session_id);
        }
        removed
    }

    pub fn deallocate_all(&self, session_id: &str) -> usize {
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(|error| error.into_inner());
        inner
            .sessions
            .remove(session_id)
            .map(|session| session.prepared.len())
            .unwrap_or(0)
    }
}

pub fn validate_session_id(session_id: &str) -> bool {
    !session_id.trim().is_empty()
        && session_id.len() <= MAX_SESSION_ID_LEN
        && !session_id.chars().any(char::is_control)
        && session_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':'))
}

pub fn validate_prepared_statement_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_PREPARED_NAME_LEN && is_supported_prepared_name(name)
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::{validate_session_id, SessionStore, SessionStoreError};
    use crate::gate::classifier::{Operation, QueryType, ScopeEstimate, SqlTarget};
    use crate::policy::types::{DecisionClassification, RiskLevel};
    use crate::session::types::PreparedStatementRecord;

    #[test]
    fn register_resolve_and_deallocate_are_session_scoped() {
        let store = SessionStore::new();
        store
            .register("s1", record("danger", "DELETE FROM users"))
            .expect("register");

        assert!(store.resolve("s1", "danger").is_some());
        assert!(store.resolve("s2", "danger").is_none());
        assert!(store.deallocate("s1", "danger"));
        assert!(store.resolve("s1", "danger").is_none());
    }

    #[test]
    fn duplicate_prepare_blocks_until_deallocate() {
        let store = SessionStore::new();
        store
            .register("s1", record("danger", "SELECT 1"))
            .expect("first register");

        assert_eq!(
            store.register("s1", record("danger", "DELETE FROM users")),
            Err(SessionStoreError::DuplicatePreparedStatement)
        );

        assert!(store.deallocate("s1", "danger"));
        store
            .register("s1", record("danger", "DELETE FROM users"))
            .expect("register after deallocate");
    }

    #[test]
    fn deallocate_all_clears_only_target_session() {
        let store = SessionStore::new();
        store.register("s1", record("a", "SELECT 1")).unwrap();
        store.register("s1", record("b", "SELECT 2")).unwrap();
        store.register("s2", record("a", "SELECT 3")).unwrap();

        assert_eq!(store.deallocate_all("s1"), 2);
        assert!(store.resolve("s1", "a").is_none());
        assert!(store.resolve("s2", "a").is_some());
    }

    #[test]
    fn session_id_validation_is_bounded_and_printable() {
        assert!(validate_session_id("tenant-1.app:session_2"));
        assert!(!validate_session_id(""));
        assert!(!validate_session_id("   "));
        assert!(!validate_session_id("bad/session"));
        assert!(!validate_session_id("bad\nsession"));
        assert!(!validate_session_id(&"a".repeat(129)));
    }

    fn record(name: &str, sql: &str) -> PreparedStatementRecord {
        PreparedStatementRecord {
            name: name.to_string(),
            original_sql: sql.to_string(),
            normalized_sql: sql.to_ascii_lowercase(),
            sql_fingerprint: format!("fingerprint-{name}"),
            classification: DecisionClassification {
                operation: Operation::Read,
                query_type: QueryType::Read,
                scope: ScopeEstimate::Unknown,
                env: "prod".to_string(),
                actor_type: Some(crate::gate::types::ActorType::Human),
                target: SqlTarget::default(),
                risk_signals: Vec::new(),
            },
            registered_at: Utc::now().to_rfc3339(),
            registered_by_actor: Some("alice".to_string()),
            registered_app: Some("unit-test".to_string()),
            env: Some("prod".to_string()),
            risk_level: RiskLevel::Low,
            reason_code: "read_allowed".to_string(),
            matched_rule: "default.allow_read".to_string(),
            policy_version: "test-policy-v1".to_string(),
        }
    }
}
