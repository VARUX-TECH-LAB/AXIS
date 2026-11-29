//! Phase E2 - Mixed Engine Detection + engine-safety assessment
//!
//! Directive E2: extract referenced table names (statement-type independent),
//! track the engine category of every table touched during the current
//! transaction as a set, and flag `mixed_detected=true` when more than one
//! category (transactional / non-transactional) is observed.
//!
//! Part 07 §18 security consequence: "EXECUTE -> hold -> rollback on rejection"
//! is unsafe for nontransactional tables; a statement/transaction touching both
//! engine classes has no atomic rollback and MUST NOT be treated as rollback-safe.

use std::collections::HashMap;

use crate::engine_metadata::EngineCategory;
use crate::implicit_commit::ImplicitCommitKind;

/// Faz E.1 — Engine Safety Contract: policy-independent hard denies.
///
/// Blocks the two bypass vectors that would otherwise silently reopen if a
/// deployment ever loosens its policy (review blockers, 2026-09-01):
/// - O4: a multi-statement COM_QUERY packet reaches engine-safety with only the
///   first non-read statement visible -> packet is hard-denied;
/// - O7: statements the classifier cannot recognize (e.g. `WITH ... UPDATE`)
///   have no reliable table extraction -> statement is hard-denied.
///
/// The signature deliberately takes NO policy input: the crate itself owns
/// these denies while `engine_safety.enabled == true`, so no policy change can
/// reopen the bypasses. Returns `Some(reason_code)` to deny, `None` to proceed.
pub fn engine_safety_hard_deny(
    enabled: bool,
    statement_count: usize,
    category: crate::classifier::MysqlCategory,
) -> Option<&'static str> {
    if !enabled {
        return None;
    }
    if statement_count > 1 {
        return Some("engine.multi_statement_hard_deny");
    }
    if category == crate::classifier::MysqlCategory::Unsupported {
        return Some("engine.unsupported_hard_deny");
    }
    None
}

/// A referenced table extracted from SQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableRef {
    /// None when the statement does not qualify the schema (caller resolves
    /// against active_database / default_db).
    pub schema: Option<String>,
    pub table: String,
}

/// A referenced table together with its resolved engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableEngine {
    pub schema: Option<String>,
    pub table: String,
    pub engine: Option<String>,
    pub category: EngineCategory,
}

/// Per-connection tracker of engine categories touched during the CURRENT
/// transaction. Cleared on BEGIN (new tx), COMMIT, ROLLBACK, COM_RESET_CONNECTION.
#[derive(Debug, Default)]
pub struct TransactionEngineTracker {
    touched: HashMap<(String, String), EngineCategory>,
}

impl TransactionEngineTracker {
    /// Record a table touched by a statement that has been executed upstream OK
    /// (crate invariant: state advances only after upstream success).
    pub fn record(&mut self, schema: Option<&str>, table: &str, category: EngineCategory) {
        let key = (
            schema.unwrap_or_default().to_ascii_lowercase(),
            table.to_ascii_lowercase(),
        );
        self.touched.insert(key, category);
    }

    /// Distinct engine categories observed in the current transaction.
    pub fn categories(&self) -> Vec<EngineCategory> {
        let mut v: Vec<EngineCategory> = self.touched.values().copied().collect();
        v.sort_by_key(|c| match c {
            EngineCategory::Transactional => 0,
            EngineCategory::NonTransactional => 1,
            EngineCategory::Unknown => 2,
        });
        v.dedup();
        v
    }

    /// E2: more than one distinct engine category in the current transaction.
    pub fn mixed_detected(&self) -> bool {
        self.categories().len() > 1
    }

    pub fn len(&self) -> usize {
        self.touched.len()
    }

    pub fn is_empty(&self) -> bool {
        self.touched.is_empty()
    }

    pub fn clear(&mut self) {
        self.touched.clear();
    }
}

/// Result of engine-safety assessment for one write/DDL statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineRiskAssessment {
    pub tables: Vec<TableEngine>,
    /// Referenced tables whose engine is NOT rollback-safe (incl. Unknown).
    pub unsafe_writes: Vec<TableEngine>,
    /// Referenced tables whose engine could not be resolved.
    pub unknown_writes: Vec<TableEngine>,
    /// >1 distinct category across the current transaction (incl. this statement).
    pub mixed_detected: bool,
    /// Set when the statement itself is a §15.3.3 implicit-commit statement and a
    /// transaction is active.
    pub implicit_commit: Option<ImplicitCommitKind>,
    /// Human-readable list of risk reason codes.
    pub reason_codes: Vec<&'static str>,
    /// E4 pre-execution hold required.
    pub escalate: bool,
}

fn reason_for(risk: &EngineRiskAssessment) -> Vec<&'static str> {
    let mut codes = Vec::new();
    if !risk.unknown_writes.is_empty() {
        codes.push("engine.unknown_engine_write");
    }
    if risk
        .unsafe_writes
        .iter()
        .any(|t| t.category == EngineCategory::NonTransactional)
    {
        codes.push("engine.nontransactional_write");
    }
    if risk.mixed_detected {
        codes.push("engine.mixed_transaction");
    }
    if risk.implicit_commit.is_some() {
        codes.push("engine.implicit_commit_in_tx");
    }
    codes
}

/// Assess one write/DDL statement before execution.
///
/// `tracker` carries the categories already executed (upstream OK) in this
/// transaction; `statement_tables` are this statement's referenced tables with
/// their resolved categories; `implicit_commit` is Some when the statement is a
/// §15.3.3 boundary and a transaction is active.
pub fn assess_write(
    tracker: &TransactionEngineTracker,
    statement_tables: &[TableEngine],
    implicit_commit: Option<ImplicitCommitKind>,
) -> EngineRiskAssessment {
    let unsafe_writes: Vec<TableEngine> = statement_tables
        .iter()
        .filter(|t| !t.category.is_rollback_safe())
        .cloned()
        .collect();
    let unknown_writes: Vec<TableEngine> = statement_tables
        .iter()
        .filter(|t| t.category == EngineCategory::Unknown)
        .cloned()
        .collect();

    let mut combined: Vec<EngineCategory> = tracker.categories();
    for t in statement_tables {
        if !combined.contains(&t.category) {
            combined.push(t.category);
        }
    }
    let mixed_detected = combined.len() > 1;

    let mut risk = EngineRiskAssessment {
        tables: statement_tables.to_vec(),
        unsafe_writes,
        unknown_writes,
        mixed_detected,
        implicit_commit,
        reason_codes: Vec::new(),
        escalate: false,
    };
    risk.reason_codes = reason_for(&risk);
    risk.escalate = !risk.reason_codes.is_empty();
    risk
}

/// Extract referenced tables from a single SQL statement (any statement type).
///
/// Heuristic identifier scanner over a backtick-aware token stream. Captures
/// identifiers after INTO/UPDATE/FROM/JOIN/TABLE and after commas inside FROM or
/// RENAME TABLE lists. LIMITATIONS (documented, Faz E scope): derived-table
/// aliases are not resolved, `WITH` CTEs are not parsed, and positional
/// parameters are out of scope. Mutation tests pin the supported shapes.
pub fn extract_referenced_tables(sql: &str) -> Vec<TableRef> {
    let tokens = tokenize(sql);
    let first_verb = tokens
        .iter()
        .find(|t| !t.is_keyword_only_punct())
        .map(|t| t.lower_text())
        .unwrap_or_default();

    let mut out: Vec<TableRef> = Vec::new();
    let push = |t: TableRef, out: &mut Vec<TableRef>| {
        if !out.contains(&t) {
            out.push(t);
        }
    };

    // Contexts
    let mut capture_next = false;
    let mut in_from_list = false; // comma-separated FROM list active
    let mut in_rename_list = false; // RENAME TABLE a TO b, c TO d
    let mut in_comma_table_list = false; // DROP TABLE t1, t2
    let mut rename_expect_target = false;
    let into_is_table_intro = matches!(first_verb.as_str(), "insert" | "replace" | "load");

    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok.text == "," {
            // Comma continuation only inside FROM / RENAME TABLE / DROP TABLE lists.
            if in_from_list || in_rename_list || in_comma_table_list {
                capture_next = true;
            }
            i += 1;
            continue;
        }
        if tok.is_keyword_only_punct() {
            i += 1;
            continue;
        }
        let w = tok.lower_text();
        match w.as_str() {
            "into" if into_is_table_intro => {
                capture_next = true;
                in_from_list = false;
            }
            "update" if first_verb == "update" => {
                capture_next = true;
                in_from_list = false;
            }
            "from" => {
                capture_next = true;
                in_from_list = true;
            }
            "join" => {
                capture_next = true;
                in_from_list = false;
            }
            "table" => {
                // CREATE/ALTER/DROP/TRUNCATE TABLE t, LOAD ... INTO TABLE t,
                // RENAME TABLE a TO b
                capture_next = true;
                in_from_list = false;
                in_rename_list = first_verb == "rename";
                in_comma_table_list = first_verb == "drop";
            }
            "to" if in_rename_list => {
                rename_expect_target = true;
                capture_next = false;
            }
            "where" | "set" | "values" | "value" | "on" | "using" | "group" | "order" | "limit"
            | "offset" | "union" | "having" | "window" | "for" | "as" | "select" | "left"
            | "right" | "inner" | "outer" | "cross" | "natural" | "straight_join" | "locking"
            | "duplicate" | "key" | "add" | "column" | "drop" | "modify" | "change" | "engine"
            | "default" | "constraint" | "primary" | "unique" | "index" => {
                // Only stop capture when these appear where a table was expected.
                if !matches!(
                    w.as_str(),
                    "left" | "right" | "inner" | "outer" | "cross" | "natural" | "straight_join"
                ) {
                    capture_next = false;
                    rename_expect_target = false;
                    if matches!(
                        w.as_str(),
                        "where"
                            | "set"
                            | "values"
                            | "value"
                            | "on"
                            | "group"
                            | "order"
                            | "limit"
                            | "offset"
                            | "union"
                            | "having"
                            | "window"
                            | "for"
                    ) {
                        in_from_list = false;
                        in_comma_table_list = false;
                    }
                }
            }
            "outfile" | "dumpfile" => {
                capture_next = false;
                in_from_list = false;
                in_comma_table_list = false;
            }
            _ => {
                if tok.is_identifier() && (capture_next || rename_expect_target) {
                    let mut table = tok.text.clone();
                    // Dotted qualification: db.table or `db`.`table`
                    if i + 2 < tokens.len() && tokens[i + 1].text == "." {
                        let schema = Some(table);
                        table = tokens[i + 2].text.clone();
                        push(
                            TableRef {
                                schema,
                                table: unquote(&table),
                            },
                            &mut out,
                        );
                        i += 2;
                    } else {
                        push(
                            TableRef {
                                schema: None,
                                table: unquote(&table),
                            },
                            &mut out,
                        );
                    }
                    capture_next = false;
                    rename_expect_target = false;
                } else if capture_next {
                    // Non-identifier where a table was expected (paren, number,
                    // @var): abort capture.
                    capture_next = false;
                }
            }
        }
        i += 1;
    }
    out
}

fn unquote(s: &str) -> String {
    s.trim_matches('`').to_string()
}

#[derive(Debug, Clone)]
struct SqlToken {
    text: String,
    backtick: bool,
}

impl SqlToken {
    fn is_keyword_only_punct(&self) -> bool {
        !self.backtick
            && !self
                .text
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '`')
    }

    fn is_identifier(&self) -> bool {
        if self.backtick {
            return true;
        }
        self.text
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
    }

    fn lower_text(&self) -> String {
        self.text.to_ascii_lowercase()
    }
}

/// Backtick-aware, string-literal-ignoring tokenizer. String literals ('...', "..."),
/// comments and numbers are skipped entirely so they cannot introduce tables.
fn tokenize(sql: &str) -> Vec<SqlToken> {
    #[derive(PartialEq)]
    enum St {
        Normal,
        Single,
        Double,
        Backtick,
        LineDash,
        LineHash,
        Block,
    }
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut cur_backtick = false;
    let mut st = St::Normal;
    let bytes = sql.as_bytes();
    let mut i = 0;
    macro_rules! flush {
        () => {
            if !cur.is_empty() {
                tokens.push(SqlToken {
                    text: std::mem::take(&mut cur),
                    backtick: std::mem::replace(&mut cur_backtick, false),
                });
            }
        };
    }
    while i < bytes.len() {
        let c = bytes[i] as char;
        match st {
            St::Normal => match c {
                '\'' => {
                    flush!();
                    st = St::Single;
                    i += 1;
                }
                '"' => {
                    flush!();
                    st = St::Double;
                    i += 1;
                }
                '`' => {
                    flush!();
                    cur_backtick = true;
                    st = St::Backtick;
                    i += 1;
                }
                '-' if i + 1 < bytes.len()
                    && bytes[i + 1] == b'-'
                    && (i + 2 >= bytes.len() || (bytes[i + 2] as char).is_whitespace()) =>
                {
                    flush!();
                    st = St::LineDash;
                    i += 2;
                }
                '#' => {
                    flush!();
                    st = St::LineHash;
                    i += 1;
                }
                '/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                    flush!();
                    st = St::Block;
                    i += 2;
                }
                c if c.is_ascii_alphanumeric() || c == '_' || c == '$' => {
                    cur.push(c);
                    i += 1;
                }
                other => {
                    flush!();
                    tokens.push(SqlToken {
                        text: other.to_string(),
                        backtick: false,
                    });
                    i += 1;
                }
            },
            St::Single => {
                if c == '\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if c == '\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                    } else {
                        st = St::Normal;
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            St::Double => {
                if c == '\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if c == '"' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                        i += 2;
                    } else {
                        st = St::Normal;
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            St::Backtick => {
                if c == '`' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'`' {
                        cur.push('`');
                        i += 2;
                    } else {
                        flush!();
                        st = St::Normal;
                        i += 1;
                    }
                } else {
                    cur.push(c);
                    i += 1;
                }
            }
            St::LineDash | St::LineHash => {
                if c == '\n' || c == '\r' {
                    st = St::Normal;
                }
                i += 1;
            }
            St::Block => {
                if c == '*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    st = St::Normal;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        }
    }
    flush!();
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refs(sql: &str) -> Vec<(Option<String>, String)> {
        extract_referenced_tables(sql)
            .into_iter()
            .map(|t| (t.schema, t.table))
            .collect()
    }

    #[test]
    fn tracker_mixed_detection() {
        let mut tr = TransactionEngineTracker::default();
        assert!(!tr.mixed_detected());
        tr.record(Some("testdb"), "a", EngineCategory::Transactional);
        assert!(!tr.mixed_detected());
        tr.record(Some("testdb"), "b", EngineCategory::Transactional);
        assert!(!tr.mixed_detected(), "same category twice is NOT mixed");
        tr.record(Some("testdb"), "c", EngineCategory::NonTransactional);
        assert!(
            tr.mixed_detected(),
            "transactional + non_transactional is mixed"
        );
        tr.record(None, "d", EngineCategory::Unknown);
        assert!(tr.mixed_detected());
        assert_eq!(
            tr.categories(),
            vec![
                EngineCategory::Transactional,
                EngineCategory::NonTransactional,
                EngineCategory::Unknown
            ]
        );
        tr.clear();
        assert!(tr.is_empty());
        assert!(!tr.mixed_detected());
    }

    #[test]
    fn assess_escalates_on_nontransactional() {
        let tracker = TransactionEngineTracker::default();
        let tables = vec![TableEngine {
            schema: Some("testdb".into()),
            table: "m".into(),
            engine: Some("MYISAM".into()),
            category: EngineCategory::NonTransactional,
        }];
        let a = assess_write(&tracker, &tables, None);
        assert!(a.escalate);
        assert!(a.reason_codes.contains(&"engine.nontransactional_write"));
        assert!(!a.mixed_detected);
    }

    #[test]
    fn assess_mixed_with_tracker() {
        let mut tracker = TransactionEngineTracker::default();
        tracker.record(Some("testdb"), "innodb_t", EngineCategory::Transactional);
        let tables = vec![TableEngine {
            schema: Some("testdb".into()),
            table: "myisam_t".into(),
            engine: Some("MYISAM".into()),
            category: EngineCategory::NonTransactional,
        }];
        let a = assess_write(&tracker, &tables, None);
        assert!(a.mixed_detected);
        assert!(a.reason_codes.contains(&"engine.mixed_transaction"));
        assert!(a.reason_codes.contains(&"engine.nontransactional_write"));
        assert!(a.escalate);
    }

    #[test]
    fn assess_unknown_engine_fails_closed() {
        let tracker = TransactionEngineTracker::default();
        let tables = vec![TableEngine {
            schema: None,
            table: "ghost".into(),
            engine: None,
            category: EngineCategory::Unknown,
        }];
        let a = assess_write(&tracker, &tables, None);
        assert!(a.escalate);
        assert!(a.reason_codes.contains(&"engine.unknown_engine_write"));
    }

    #[test]
    fn assess_innodb_alone_does_not_escalate() {
        let tracker = TransactionEngineTracker::default();
        let tables = vec![TableEngine {
            schema: Some("testdb".into()),
            table: "t".into(),
            engine: Some("InnoDB".into()),
            category: EngineCategory::Transactional,
        }];
        let a = assess_write(&tracker, &tables, None);
        assert!(!a.escalate);
        assert!(a.reason_codes.is_empty());
    }

    #[test]
    fn extract_dml_tables() {
        assert_eq!(
            refs("INSERT INTO t VALUES (1)"),
            vec![(None, "t".to_string())]
        );
        assert_eq!(
            refs("INSERT INTO db.tbl (a, b) VALUES (1, 2)"),
            vec![(Some("db".to_string()), "tbl".to_string())]
        );
        assert_eq!(
            refs("INSERT INTO `my db`.`tbl` VALUES (1)"),
            vec![(Some("my db".to_string()), "tbl".to_string())]
        );
        assert_eq!(
            refs("UPDATE t SET a=1 WHERE id=1"),
            vec![(None, "t".to_string())]
        );
        assert_eq!(
            refs("DELETE FROM t WHERE id=1"),
            vec![(None, "t".to_string())]
        );
        // INSERT ... SELECT ... FROM other table
        assert_eq!(
            refs("INSERT INTO t SELECT * FROM u"),
            vec![(None, "t".to_string()), (None, "u".to_string())]
        );
    }

    #[test]
    fn extract_select_joins_and_lists() {
        assert_eq!(
            refs("SELECT * FROM a, b WHERE 1=1"),
            vec![(None, "a".to_string()), (None, "b".to_string())]
        );
        assert_eq!(
            refs("SELECT * FROM a JOIN b ON a.id = b.id LEFT JOIN c ON c.id = a.id"),
            vec![
                (None, "a".to_string()),
                (None, "b".to_string()),
                (None, "c".to_string())
            ]
        );
        assert_eq!(
            refs("SELECT 'FROM not a table' FROM t"),
            vec![(None, "t".to_string())]
        );
    }

    #[test]
    fn extract_ddl_tables() {
        assert_eq!(
            refs("CREATE TABLE t (id INT)"),
            vec![(None, "t".to_string())]
        );
        assert_eq!(
            refs("ALTER TABLE db.t ENGINE=MyISAM"),
            vec![(Some("db".to_string()), "t".to_string())]
        );
        assert_eq!(
            refs("DROP TABLE t1, t2"),
            vec![(None, "t1".to_string()), (None, "t2".to_string())]
        );
        assert_eq!(refs("TRUNCATE TABLE t"), vec![(None, "t".to_string())]);
        assert_eq!(
            refs("RENAME TABLE a TO b"),
            vec![(None, "a".to_string()), (None, "b".to_string())]
        );
    }

    #[test]
    fn extract_ignores_select_into_outfile_target() {
        // INTO must not be treated as a table intro for SELECT statements.
        assert_eq!(
            refs("SELECT * FROM t INTO OUTFILE '/tmp/x'"),
            vec![(None, "t".to_string())]
        );
    }
}
