use serde::{Deserialize, Serialize};

use crate::gate::ast_normalizer::normalize_and_parse;
use crate::gate::classifier::{exact_session_control_sql, ExactSessionControl};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum PgSessionState {
    Idle,
    InTransaction,
    FailedTransaction,
    PoisonedByAXIS,
    ResetAttempted,
    ResetConfirmed,
    ExecutionUnknown,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavepointFrame {
    pub name: String,
    pub created_order: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SavepointStack {
    frames: Vec<SavepointFrame>,
    next_order: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingTransactionAction {
    Begin,
    Commit,
    Rollback,
    Savepoint { name: String },
    ReleaseSavepoint { name: String },
    RollbackToSavepoint { name: String },
}

impl SavepointStack {
    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn names(&self) -> Vec<String> {
        self.frames.iter().map(|frame| frame.name.clone()).collect()
    }

    pub fn clear(&mut self) {
        self.frames.clear();
    }

    pub fn apply(&mut self, action: &PendingTransactionAction) {
        match action {
            PendingTransactionAction::Begin
            | PendingTransactionAction::Commit
            | PendingTransactionAction::Rollback => self.clear(),
            PendingTransactionAction::Savepoint { name } => self.push(name),
            PendingTransactionAction::ReleaseSavepoint { name } => self.release(name),
            PendingTransactionAction::RollbackToSavepoint { name } => self.rollback_to(name),
        }
    }

    pub fn push(&mut self, name: &str) {
        let created_order = self.next_order;
        self.next_order = self.next_order.saturating_add(1);
        self.frames.push(SavepointFrame {
            name: normalize_savepoint_name(name),
            created_order,
        });
    }

    pub fn release(&mut self, name: &str) {
        if let Some(index) = self.rposition(name) {
            self.frames.truncate(index);
        }
    }

    pub fn rollback_to(&mut self, name: &str) {
        if let Some(index) = self.rposition(name) {
            self.frames.truncate(index + 1);
        }
    }

    fn rposition(&self, name: &str) -> Option<usize> {
        let normalized = normalize_savepoint_name(name);
        self.frames
            .iter()
            .rposition(|frame| frame.name == normalized)
    }
}

pub fn parse_transaction_action(sql: &str) -> Option<PendingTransactionAction> {
    match exact_session_control_sql(sql) {
        Some(ExactSessionControl::Begin) => return Some(PendingTransactionAction::Begin),
        Some(ExactSessionControl::Commit) => return Some(PendingTransactionAction::Commit),
        Some(ExactSessionControl::Rollback) => return Some(PendingTransactionAction::Rollback),
        Some(ExactSessionControl::DeallocateAll) | None => {}
    }

    let body = canonical_single_statement_body(sql)?;
    let parsed = normalize_and_parse(body).ok()?;
    if parsed.parse.stmts.len() != 1 {
        return None;
    }

    let node = parsed
        .parse
        .stmts
        .first()
        .and_then(|raw| raw.stmt.as_ref())
        .and_then(|stmt| stmt.node.as_ref())?;
    let pg_query::NodeEnum::TransactionStmt(statement) = node else {
        return None;
    };
    let name = normalize_savepoint_name(&statement.savepoint_name);
    if name.is_empty() {
        return None;
    }
    let kind = pg_query::protobuf::TransactionStmtKind::try_from(statement.kind).ok()?;
    let action = match kind {
        pg_query::protobuf::TransactionStmtKind::TransStmtSavepoint => {
            PendingTransactionAction::Savepoint { name }
        }
        pg_query::protobuf::TransactionStmtKind::TransStmtRelease => {
            PendingTransactionAction::ReleaseSavepoint { name }
        }
        pg_query::protobuf::TransactionStmtKind::TransStmtRollbackTo => {
            PendingTransactionAction::RollbackToSavepoint { name }
        }
        _ => return None,
    };

    transaction_action_text_is_structural(body, &action).then_some(action)
}

fn transaction_action_text_is_structural(body: &str, action: &PendingTransactionAction) -> bool {
    let canonical = canonical_words(body);
    match action {
        PendingTransactionAction::Savepoint { name } => {
            canonical == format!("savepoint {}", normalize_savepoint_name(name))
        }
        PendingTransactionAction::ReleaseSavepoint { name } => {
            let name = normalize_savepoint_name(name);
            canonical == format!("release savepoint {name}")
                || canonical == format!("release {name}")
        }
        PendingTransactionAction::RollbackToSavepoint { name } => {
            let name = normalize_savepoint_name(name);
            canonical == format!("rollback to savepoint {name}")
                || canonical == format!("rollback to {name}")
        }
        PendingTransactionAction::Begin
        | PendingTransactionAction::Commit
        | PendingTransactionAction::Rollback => true,
    }
}

fn canonical_single_statement_body(sql: &str) -> Option<&str> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return None;
    }
    let body = if let Some(without_semicolon) = trimmed.strip_suffix(';') {
        without_semicolon.trim_end()
    } else {
        trimmed
    };
    if body.is_empty() || body.contains(';') {
        return None;
    }
    Some(body)
}

fn canonical_words(sql: &str) -> String {
    sql.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn normalize_savepoint_name(name: &str) -> String {
    name.to_ascii_lowercase()
}

impl PgSessionState {
    pub fn from_ready_for_query(status: u8) -> Option<Self> {
        match status {
            b'I' => Some(Self::Idle),
            b'T' => Some(Self::InTransaction),
            b'E' => Some(Self::FailedTransaction),
            _ => None,
        }
    }

    pub fn ready_for_query_byte(self) -> Option<u8> {
        match self {
            Self::Idle | Self::ResetConfirmed => Some(b'I'),
            Self::InTransaction => Some(b'T'),
            Self::FailedTransaction => Some(b'E'),
            Self::PoisonedByAXIS | Self::ResetAttempted | Self::ExecutionUnknown | Self::Closed => {
                None
            }
        }
    }

    pub fn safe_to_continue_after_local_reject(self) -> bool {
        matches!(self, Self::Idle | Self::ResetConfirmed)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::InTransaction => "InTransaction",
            Self::FailedTransaction => "FailedTransaction",
            Self::PoisonedByAXIS => "PoisonedByAXIS",
            Self::ResetAttempted => "ResetAttempted",
            Self::ResetConfirmed => "ResetConfirmed",
            Self::ExecutionUnknown => "ExecutionUnknown",
            Self::Closed => "Closed",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_transaction_action, PendingTransactionAction, SavepointStack};

    #[test]
    fn test_savepoint_pushes_stack() {
        let mut stack = SavepointStack::default();
        stack.apply(&PendingTransactionAction::Savepoint {
            name: "sp1".to_string(),
        });
        assert_eq!(stack.names(), vec!["sp1"]);
    }

    #[test]
    fn test_release_savepoint_removes_named_and_newer() {
        let mut stack = stack(&["a", "b", "c"]);
        stack.apply(&PendingTransactionAction::ReleaseSavepoint {
            name: "b".to_string(),
        });
        assert_eq!(stack.names(), vec!["a"]);
    }

    #[test]
    fn test_rollback_to_savepoint_keeps_named_and_removes_newer() {
        let mut stack = stack(&["a", "b", "c"]);
        stack.apply(&PendingTransactionAction::RollbackToSavepoint {
            name: "b".to_string(),
        });
        assert_eq!(stack.names(), vec!["a", "b"]);
    }

    #[test]
    fn test_duplicate_savepoint_names_follow_postgres_semantics() {
        let mut stack = stack(&["sp", "inner", "sp", "after"]);
        stack.apply(&PendingTransactionAction::RollbackToSavepoint {
            name: "sp".to_string(),
        });
        assert_eq!(stack.names(), vec!["sp", "inner", "sp"]);
        stack.apply(&PendingTransactionAction::ReleaseSavepoint {
            name: "sp".to_string(),
        });
        assert_eq!(stack.names(), vec!["sp", "inner"]);
    }

    #[test]
    fn test_commit_clears_savepoint_stack() {
        let mut stack = stack(&["a", "b"]);
        stack.apply(&PendingTransactionAction::Commit);
        assert!(stack.is_empty());
    }

    #[test]
    fn test_rollback_clears_savepoint_stack() {
        let mut stack = stack(&["a", "b"]);
        stack.apply(&PendingTransactionAction::Rollback);
        assert!(stack.is_empty());
    }

    #[test]
    fn test_savepoint_commands_are_not_prefix_passthrough() {
        assert!(parse_transaction_action("SAVEPOINT sp DROP TABLE users").is_none());
        assert!(parse_transaction_action("RELEASE SAVEPOINT sp; DROP TABLE users").is_none());
        assert!(parse_transaction_action("ROLLBACK TO sp; SELECT 1").is_none());
    }

    #[test]
    fn test_savepoint_multistatement_does_not_bypass_policy() {
        assert!(parse_transaction_action("SAVEPOINT sp; DELETE FROM users").is_none());
    }

    #[test]
    fn parses_savepoint_forms() {
        assert_eq!(
            parse_transaction_action("SAVEPOINT axis_sp"),
            Some(PendingTransactionAction::Savepoint {
                name: "axis_sp".to_string()
            })
        );
        assert_eq!(
            parse_transaction_action("ROLLBACK TO SAVEPOINT axis_sp"),
            Some(PendingTransactionAction::RollbackToSavepoint {
                name: "axis_sp".to_string()
            })
        );
        assert_eq!(
            parse_transaction_action("ROLLBACK TO axis_sp"),
            Some(PendingTransactionAction::RollbackToSavepoint {
                name: "axis_sp".to_string()
            })
        );
        assert_eq!(
            parse_transaction_action("RELEASE axis_sp"),
            Some(PendingTransactionAction::ReleaseSavepoint {
                name: "axis_sp".to_string()
            })
        );
    }

    fn stack(names: &[&str]) -> SavepointStack {
        let mut stack = SavepointStack::default();
        for name in names {
            stack.push(name);
        }
        stack
    }
}
