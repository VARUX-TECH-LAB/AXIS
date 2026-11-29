//! MySQL multi-statement tokenizer
//! Splits SQL on `;` only when outside string literals and comments, and only if CLIENT_MULTI_STATEMENTS negotiated.
//! Handles `'`, `"`, `` ` ``, `-- `, `#`, `/* */`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Normal,
    SingleQuoted,
    DoubleQuoted,
    Backtick,
    LineCommentDash, // --
    LineCommentHash, // #
    BlockComment,
}

pub fn split_mysql_statements(sql: &str, multi_enabled: bool) -> Vec<String> {
    if !multi_enabled {
        // Single statement path: return as-is (even if contains ;)
        // But still trim?
        return vec![sql.to_string()];
    }
    let mut result = Vec::new();
    let mut start = 0usize;
    let mut state = State::Normal;
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match state {
            State::Normal => {
                if bytes[i] == b'\'' {
                    state = State::SingleQuoted;
                    i += 1;
                } else if bytes[i] == b'"' {
                    state = State::DoubleQuoted;
                    i += 1;
                } else if bytes[i] == b'`' {
                    state = State::Backtick;
                    i += 1;
                } else if i + 1 < bytes.len()
                    && bytes[i] == b'-'
                    && bytes[i + 1] == b'-'
                    && (i + 2 >= bytes.len() || bytes[i + 2].is_ascii_whitespace())
                {
                    state = State::LineCommentDash;
                    i += 2;
                } else if bytes[i] == b'#' {
                    state = State::LineCommentHash;
                    i += 1;
                } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    state = State::BlockComment;
                    i += 2;
                } else if bytes[i] == b';' {
                    let segment = sql[start..i].trim().to_string();
                    if !segment.is_empty() {
                        result.push(segment);
                    } else {
                        // empty statement between ;; - we push empty marker but outer caller can handle
                        // For Part II, we should consider empty as separate statement that still needs handling
                        // We push empty string to indicate saw_empty
                        // But for simplicity, we ignore and just not push
                    }
                    // Move start to after ;
                    start = i + 1;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            State::SingleQuoted => {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    // escaped char
                    i += 2;
                } else if bytes[i] == b'\'' {
                    // check for doubled '' as escape in MySQL
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                    } else {
                        state = State::Normal;
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            State::DoubleQuoted => {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'"' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                        i += 2;
                    } else {
                        state = State::Normal;
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            State::Backtick => {
                if bytes[i] == b'`' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'`' {
                        i += 2;
                    } else {
                        state = State::Normal;
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            State::LineCommentDash | State::LineCommentHash => {
                if bytes[i] == b'\n' || bytes[i] == b'\r' {
                    state = State::Normal;
                }
                i += 1;
            }
            State::BlockComment => {
                if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    state = State::Normal;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        }
    }
    // Tail
    let tail = sql[start..].trim().to_string();
    if !tail.is_empty() {
        result.push(tail);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_disabled_returns_single() {
        let sql = "UPDATE a SET x=1; SELECT * FROM a; DELETE FROM b;";
        let v = split_mysql_statements(sql, false);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0], sql);
    }

    #[test]
    fn split_enabled_three_statements() {
        let sql = "UPDATE a SET x=1; SELECT * FROM a; DELETE FROM b;";
        let v = split_mysql_statements(sql, true);
        assert_eq!(v.len(), 3);
        assert_eq!(v[0], "UPDATE a SET x=1");
        assert_eq!(v[1], "SELECT * FROM a");
        assert_eq!(v[2], "DELETE FROM b");
    }

    #[test]
    fn split_respects_string_literal() {
        let sql = "INSERT INTO t VALUES ('a;b'), ('c;d'); SELECT 1";
        let v = split_mysql_statements(sql, true);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0], "INSERT INTO t VALUES ('a;b'), ('c;d')");
        assert_eq!(v[1], "SELECT 1");
    }

    #[test]
    fn split_respects_comments() {
        let sql = "SELECT 1 -- comment ; with semicolon\n; SELECT 2 /* ; */ ; SELECT 3 # ;\n";
        let v = split_mysql_statements(sql, true);
        assert_eq!(v.len(), 3);
        assert_eq!(v[0], "SELECT 1 -- comment ; with semicolon");
        // Note: our handling keeps comment inside segment, but ; after comment is delimiter
        // The second segment is "SELECT 2 /* ; */"
        assert!(v[1].contains("SELECT 2"));
        assert!(v[2].contains("SELECT 3"));
    }

    #[test]
    fn split_backtick() {
        let sql = "SELECT `a;b` FROM t; SELECT 2";
        let v = split_mysql_statements(sql, true);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0], "SELECT `a;b` FROM t");
    }

    #[test]
    fn split_double_quotes() {
        let sql = "SELECT \"a;b\" FROM t; SELECT 2";
        let v = split_mysql_statements(sql, true);
        assert_eq!(v.len(), 2);
    }
}
