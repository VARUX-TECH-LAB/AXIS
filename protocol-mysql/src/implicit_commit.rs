//! Phase E3 - Statements That Cause an Implicit Commit (MySQL 8.4 §15.3.3)
//!
//! Source of truth: MySQL 8.4 Reference Manual, "15.3.3 Statements That Cause an
//! Implicit Commit", https://dev.mysql.com/doc/refman/8.4/en/implicit-commit.html
//! (verified against the live page on 2026-09-01). The statement classes below are
//! transcribed from that page, NOT inferred from behavior.
//!
//! Semantics per the manual: the listed statements "implicitly end any transaction
//! active in the current session, as if you had done a COMMIT before executing the
//! statement". Most also cause an implicit commit after execution.
//!
//! Documented exceptions honored here:
//! - CREATE TEMPORARY TABLE / DROP TEMPORARY TABLE do NOT cause an implicit commit.
//! - BEGIN / START TRANSACTION / SET autocommit = 1: if a transaction is active they
//!   commit it first; a new transaction is then started (BEGIN / START TRANSACTION)
//!   or autocommit resumes (SET autocommit = 1).
//! - LOCK TABLES commits an active transaction before acquiring locks; UNLOCK TABLES
//!   is treated conservatively as a boundary when a transaction is active.
//! - RESET PERSIST does NOT commit; other RESET forms do.

/// Class of an implicit-commit statement, used for audit (`implicit_commit_boundary`
/// event) and for escalation policy (Phase E4 holds DDL-class boundaries).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImplicitCommitKind {
    /// DDL: ALTER/CREATE/DROP of (EVENT, FUNCTION, PROCEDURE, SERVER, TABLE,
    /// TABLESPACE, TRIGGER, VIEW, DATABASE, INDEX, ROLE, SPATIAL REFERENCE SYSTEM),
    /// INSTALL/UNINSTALL PLUGIN, RENAME TABLE, TRUNCATE TABLE.
    Ddl,
    /// mysql-system-table related: ALTER USER, CREATE USER, DROP USER, RENAME USER,
    /// GRANT, REVOKE, SET PASSWORD.
    MysqlSystemTable,
    /// BEGIN / START TRANSACTION while a transaction is active: commits the current
    /// transaction, then starts a new one.
    TransactionStart,
    /// SET autocommit = 1 while a transaction is active.
    AutocommitEnable,
    /// LOCK TABLES / UNLOCK TABLES.
    TableLocking,
    /// LOAD DATA (implicit commit applies to NDB tables; conservative boundary).
    LoadData,
    /// ANALYZE TABLE, CACHE INDEX, CHECK TABLE, FLUSH, LOAD INDEX INTO CACHE,
    /// OPTIMIZE TABLE, REPAIR TABLE, RESET (except RESET PERSIST).
    Administrative,
    /// Replication control: START REPLICA, STOP REPLICA, RESET REPLICA,
    /// CHANGE REPLICATION SOURCE TO.
    ReplicationControl,
}

impl ImplicitCommitKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ddl => "ddl",
            Self::MysqlSystemTable => "mysql_system_table",
            Self::TransactionStart => "transaction_start",
            Self::AutocommitEnable => "autocommit_enable",
            Self::TableLocking => "table_locking",
            Self::LoadData => "load_data",
            Self::Administrative => "administrative",
            Self::ReplicationControl => "replication_control",
        }
    }

    /// true when, after the implicit commit, a NEW transaction is started by this
    /// statement itself (BEGIN / START TRANSACTION).
    pub fn starts_new_transaction(&self) -> bool {
        matches!(self, Self::TransactionStart)
    }
}

/// Strip leading whitespace and comments so keyword checks see the first real token.
fn strip_leading_ws_and_comments(s: &str) -> &str {
    let mut rest = s.trim_start();
    loop {
        if rest.starts_with("/*") {
            match rest.find("*/") {
                Some(end) => {
                    rest = rest[end + 2..].trim_start();
                    continue;
                }
                None => break,
            }
        }
        if rest.starts_with("--") && rest[2..].chars().next().is_none_or(|c| c.is_whitespace()) {
            match rest.find('\n') {
                Some(nl) => {
                    rest = rest[nl + 1..].trim_start();
                    continue;
                }
                None => {
                    rest = "";
                    break;
                }
            }
        }
        if rest.starts_with('#') {
            match rest.find('\n') {
                Some(nl) => {
                    rest = rest[nl + 1..].trim_start();
                    continue;
                }
                None => {
                    rest = "";
                    break;
                }
            }
        }
        break;
    }
    rest
}

/// First ascii-identifier token of a comment-stripped statement (already lowercased).
fn first_word(lower_stripped: &str) -> &str {
    match lower_stripped.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        Some(i) => &lower_stripped[..i],
        None => lower_stripped,
    }
}

/// The keyword following the leading verb ("table" in "create table t"), lowercased.
fn second_keyword(lower: &str) -> &str {
    let first = first_word(lower);
    let rest = lower[first.len()..].trim_start();
    match rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        Some(i) => &rest[..i],
        None => rest,
    }
}

const DDL_SECOND_WORDS: [&str; 12] = [
    "database",
    "event",
    "function",
    "index",
    "procedure",
    "role",
    "server",
    "table",
    "tablespace",
    "trigger",
    "view",
    "spatial",
];

/// Returns Some(kind) when the statement belongs to a §15.3.3 implicit-commit
/// class, honoring the documented exceptions. Matching is case-insensitive.
pub fn is_implicit_commit_statement(sql: &str) -> Option<ImplicitCommitKind> {
    let stripped = strip_leading_ws_and_comments(sql);
    if stripped.is_empty() {
        return None;
    }
    let lower = stripped.to_ascii_lowercase();
    let verb = first_word(&lower);
    let second = second_keyword(&lower);

    match verb {
        "alter" => match second {
            "user" => Some(ImplicitCommitKind::MysqlSystemTable),
            // ALTER TABLE on a TEMPORARY table still commits per the manual.
            _ if DDL_SECOND_WORDS.contains(&second) => Some(ImplicitCommitKind::Ddl),
            _ => None,
        },
        "create" => {
            // Documented exception: CREATE TEMPORARY TABLE does NOT commit.
            if second == "temporary" {
                return None;
            }
            if DDL_SECOND_WORDS.contains(&second) {
                Some(ImplicitCommitKind::Ddl)
            } else if second == "user" {
                Some(ImplicitCommitKind::MysqlSystemTable)
            } else {
                None
            }
        }
        "drop" => {
            // DROP TEMPORARY TABLE does NOT commit; DROP PREPARE (alias of
            // DEALLOCATE PREPARE) is not in the §15.3.3 list.
            if second == "temporary" {
                return None;
            }
            if DDL_SECOND_WORDS.contains(&second) {
                Some(ImplicitCommitKind::Ddl)
            } else if second == "user" {
                Some(ImplicitCommitKind::MysqlSystemTable)
            } else {
                None
            }
        }
        "install" | "uninstall" => {
            if second == "plugin" {
                Some(ImplicitCommitKind::Ddl)
            } else {
                None
            }
        }
        "rename" => match second {
            "table" => Some(ImplicitCommitKind::Ddl),
            "user" => Some(ImplicitCommitKind::MysqlSystemTable),
            _ => None,
        },
        "truncate" => {
            if second == "table" {
                Some(ImplicitCommitKind::Ddl)
            } else {
                None
            }
        }
        "grant" | "revoke" => Some(ImplicitCommitKind::MysqlSystemTable),
        "begin" => Some(ImplicitCommitKind::TransactionStart),
        "start" => match second {
            "transaction" => Some(ImplicitCommitKind::TransactionStart),
            "replica" | "replication" | "group_replication" => {
                Some(ImplicitCommitKind::ReplicationControl)
            }
            _ => None,
        },
        "stop" => {
            if matches!(second, "replica" | "replication") {
                Some(ImplicitCommitKind::ReplicationControl)
            } else {
                None
            }
        }
        "change" => {
            if matches!(second, "replication" | "master") {
                Some(ImplicitCommitKind::ReplicationControl)
            } else {
                None
            }
        }
        "set" => {
            if second == "password" {
                return Some(ImplicitCommitKind::MysqlSystemTable);
            }
            // SET autocommit = 1 (if not already 1) — the manual lists it only for
            // the value 1; SET autocommit = 0 starts a transaction, no commit.
            if second == "autocommit" {
                let rest = lower[verb.len()..].trim_start();
                if let Some(after) = rest.strip_prefix("autocommit") {
                    let after = after.trim_start().trim_start_matches('=').trim_start();
                    let value = after
                        .split(|c: char| c.is_whitespace() || c == ';')
                        .next()
                        .unwrap_or("");
                    if matches!(value, "1" | "on" | "true") {
                        return Some(ImplicitCommitKind::AutocommitEnable);
                    }
                }
            }
            None
        }
        "lock" | "unlock" => {
            if second == "tables" {
                Some(ImplicitCommitKind::TableLocking)
            } else {
                None
            }
        }
        "load" => match second {
            "data" => Some(ImplicitCommitKind::LoadData),
            "index" => Some(ImplicitCommitKind::Administrative),
            _ => None,
        },
        "analyze" | "cache" | "check" | "flush" | "optimize" | "repair" => {
            Some(ImplicitCommitKind::Administrative)
        }
        "reset" => {
            // RESET PERSIST is the documented exception.
            if second == "persist" {
                None
            } else {
                Some(ImplicitCommitKind::Administrative)
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ddl_statements_are_implicit_commit() {
        for sql in [
            "CREATE TABLE t (id INT)",
            "ALTER TABLE t ADD COLUMN c INT",
            "DROP TABLE t",
            "TRUNCATE TABLE t",
            "RENAME TABLE a TO b",
            "CREATE INDEX idx ON t (c)",
            "DROP INDEX idx ON t",
            "CREATE DATABASE d",
            "DROP DATABASE d",
            "CREATE VIEW v AS SELECT 1",
            "ALTER VIEW v AS SELECT 2",
            "DROP VIEW v",
            "CREATE PROCEDURE p() BEGIN END",
            "DROP PROCEDURE p",
            "CREATE FUNCTION f() RETURNS INT DETERMINISTIC RETURN 1",
            "CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW SET @x=1",
            "CREATE EVENT e ON SCHEDULE EVERY 1 DAY DO SELECT 1",
            "CREATE SERVER s FOREIGN DATA WRAPPER mysql",
            "CREATE SPATIAL REFERENCE SYSTEM 4326 NAME 'x'",
            "CREATE ROLE r1",
            "DROP ROLE r1",
            "INSTALL PLUGIN x SONAME 'x.so'",
            "UNINSTALL PLUGIN x",
            "/* c */ CREATE TABLE t (id INT)",
            "  ALTER TABLE t ENGINE=MyISAM",
        ] {
            assert_eq!(
                is_implicit_commit_statement(sql),
                Some(ImplicitCommitKind::Ddl),
                "expected DDL implicit commit for: {}",
                sql
            );
        }
    }

    #[test]
    fn temporary_table_exception() {
        assert_eq!(
            is_implicit_commit_statement("CREATE TEMPORARY TABLE t (id INT)"),
            None
        );
        assert_eq!(is_implicit_commit_statement("DROP TEMPORARY TABLE t"), None);
        // Non-temporary CREATE TABLE still commits.
        assert_eq!(
            is_implicit_commit_statement("CREATE TABLE t (id INT)"),
            Some(ImplicitCommitKind::Ddl)
        );
    }

    #[test]
    fn system_table_group() {
        for (sql, expect_none) in [
            ("ALTER USER 'u'@'%' IDENTIFIED BY 'x'", false),
            ("CREATE USER 'u'@'%'", false),
            ("DROP USER 'u'@'%'", false),
            ("RENAME USER a TO b", false),
            ("GRANT SELECT ON db.* TO 'u'@'%'", false),
            ("REVOKE SELECT ON db.* FROM 'u'@'%'", false),
            ("SET PASSWORD = 'x'", false),
            ("SET PASSWORD FOR 'u'@'%' = 'x'", false),
            ("SET autocommit = 'password'", true),
        ] {
            let got = is_implicit_commit_statement(sql);
            if expect_none {
                assert_eq!(got, None, "expected None for: {}", sql);
            } else {
                assert_eq!(
                    got,
                    Some(ImplicitCommitKind::MysqlSystemTable),
                    "expected system-table class for: {}",
                    sql
                );
            }
        }
    }

    #[test]
    fn transaction_control_group() {
        assert_eq!(
            is_implicit_commit_statement("BEGIN"),
            Some(ImplicitCommitKind::TransactionStart)
        );
        assert_eq!(
            is_implicit_commit_statement("BEGIN WORK"),
            Some(ImplicitCommitKind::TransactionStart)
        );
        assert_eq!(
            is_implicit_commit_statement("START TRANSACTION"),
            Some(ImplicitCommitKind::TransactionStart)
        );
        assert_eq!(
            is_implicit_commit_statement("SET autocommit = 1"),
            Some(ImplicitCommitKind::AutocommitEnable)
        );
        assert_eq!(
            is_implicit_commit_statement("SET autocommit=ON"),
            Some(ImplicitCommitKind::AutocommitEnable)
        );
        // SET autocommit = 0 does NOT commit (it starts a transaction).
        assert_eq!(is_implicit_commit_statement("SET autocommit = 0"), None);
        assert_eq!(is_implicit_commit_statement("SET NAMES utf8mb4"), None);
        assert_eq!(is_implicit_commit_statement("SET sql_mode='STRICT'"), None);
    }

    #[test]
    fn locking_group() {
        assert_eq!(
            is_implicit_commit_statement("LOCK TABLES t WRITE"),
            Some(ImplicitCommitKind::TableLocking)
        );
        assert_eq!(
            is_implicit_commit_statement("UNLOCK TABLES"),
            Some(ImplicitCommitKind::TableLocking)
        );
    }

    #[test]
    fn admin_and_replication_groups() {
        assert_eq!(
            is_implicit_commit_statement("ANALYZE TABLE t"),
            Some(ImplicitCommitKind::Administrative)
        );
        assert_eq!(
            is_implicit_commit_statement("FLUSH TABLES"),
            Some(ImplicitCommitKind::Administrative)
        );
        assert_eq!(
            is_implicit_commit_statement("CHECK TABLE t"),
            Some(ImplicitCommitKind::Administrative)
        );
        assert_eq!(
            is_implicit_commit_statement("OPTIMIZE TABLE t"),
            Some(ImplicitCommitKind::Administrative)
        );
        assert_eq!(
            is_implicit_commit_statement("REPAIR TABLE t"),
            Some(ImplicitCommitKind::Administrative)
        );
        assert_eq!(
            is_implicit_commit_statement("CACHE INDEX t"),
            Some(ImplicitCommitKind::Administrative)
        );
        assert_eq!(
            is_implicit_commit_statement("LOAD INDEX INTO CACHE t"),
            Some(ImplicitCommitKind::Administrative)
        );
        assert_eq!(
            is_implicit_commit_statement("RESET REPLICA"),
            Some(ImplicitCommitKind::Administrative)
        );
        // RESET PERSIST is the documented exception.
        assert_eq!(is_implicit_commit_statement("RESET PERSIST 'x'"), None);
        assert_eq!(
            is_implicit_commit_statement("START REPLICA"),
            Some(ImplicitCommitKind::ReplicationControl)
        );
        assert_eq!(
            is_implicit_commit_statement("STOP REPLICA"),
            Some(ImplicitCommitKind::ReplicationControl)
        );
        assert_eq!(
            is_implicit_commit_statement("CHANGE REPLICATION SOURCE TO SOURCE_HOST='h'"),
            Some(ImplicitCommitKind::ReplicationControl)
        );
        assert_eq!(
            is_implicit_commit_statement("LOAD DATA INFILE '/x' INTO TABLE t"),
            Some(ImplicitCommitKind::LoadData)
        );
    }

    #[test]
    fn non_implicit_statements() {
        for sql in [
            "SELECT 1",
            "SELECT * FROM t WHERE id = 1",
            "INSERT INTO t VALUES (1)",
            "UPDATE t SET a = 1 WHERE id = 1",
            "DELETE FROM t WHERE id = 1",
            "COMMIT",
            "ROLLBACK",
            "SAVEPOINT s1",
            "USE testdb",
            "SHOW TABLES",
            "SET autocommit = 0",
            "SET NAMES utf8mb4",
            "",
            "  ",
            "-- only a comment\n",
            "DEALLOCATE PREPARE stmt1",
            "DROP PREPARE stmt1",
        ] {
            assert_eq!(
                is_implicit_commit_statement(sql),
                None,
                "expected NO implicit commit for: {}",
                sql
            );
        }
    }
}
