//! Phase 7B: MySQL adapter implementation of the shared masking contract.
//!
//! A dedicated MySQL lexer (no PostgreSQL parser): string, hex, bit, national
//! and numeric literals become `?`; `#`, `-- ` and `/* */` comments are removed;
//! identifiers and keywords are kept (lowercased) so the output stays useful for
//! grouping. Anything whose lexical meaning is uncertain fails closed with the
//! exact `"<unparseable>"` placeholder:
//!
//! * backslash inside a quoted string while `sql_mode` is unknown (the meaning
//!   depends on `NO_BACKSLASH_ESCAPES`);
//! * executable / optimizer comments (`/*! */`, `/*+ */`, `/*M! */`);
//! * multi-statement input, unterminated tokens, NUL bytes, bidi controls,
//!   oversized input and empty input.
//!
//! `"..."` is treated as a string literal (masked) unless `sql_mode` is known to
//! contain `ANSI_QUOTES`/`ANSI`; masking an identifier by mistake is safe,
//! keeping a literal by mistake is not.

use axis_contract::masking::{MaskContext, MaskFailure, MaskedSql, SqlDialect, SqlMasker};

/// Same bound as the PostgreSQL evidence normalizer.
pub const MAX_MASK_INPUT_BYTES: usize = 262_144;

#[derive(Debug, Clone, Copy, Default)]
pub struct MysqlSqlMasker;

/// Shared instance for evidence sinks.
pub static MYSQL_SQL_MASKER: MysqlSqlMasker = MysqlSqlMasker;

impl SqlMasker for MysqlSqlMasker {
    fn dialect(&self) -> SqlDialect {
        SqlDialect::Mysql
    }

    fn mask(&self, sql: &str, ctx: &MaskContext) -> MaskedSql {
        match mask_mysql(sql, LexMode::from_context(ctx)) {
            Ok(text) => MaskedSql::masked(text),
            Err(failure) => MaskedSql::fail_closed(failure),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Backslash {
    Escape,
    Literal,
    Unknown,
}

#[derive(Debug, Clone, Copy)]
struct LexMode {
    double_quote_is_identifier: bool,
    backslash: Backslash,
}

impl LexMode {
    fn from_context(ctx: &MaskContext) -> Self {
        let Some(sql_mode) = ctx.sql_mode.as_deref() else {
            return Self {
                double_quote_is_identifier: false,
                backslash: Backslash::Unknown,
            };
        };
        let flags: Vec<String> = sql_mode
            .split(',')
            .map(|flag| flag.trim().to_ascii_uppercase())
            .collect();
        let has = |name: &str| flags.iter().any(|flag| flag == name);
        Self {
            double_quote_is_identifier: has("ANSI_QUOTES") || has("ANSI"),
            backslash: if has("NO_BACKSLASH_ESCAPES") {
                Backslash::Literal
            } else {
                Backslash::Escape
            },
        }
    }
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' || (!ch.is_ascii() && ch.is_alphanumeric())
}

struct Lexer {
    chars: Vec<char>,
    pos: usize,
    out: String,
    statement_ended: bool,
    mode: LexMode,
}

impl Lexer {
    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    fn space(&mut self) {
        if !self.out.is_empty() && !self.out.ends_with(' ') {
            self.out.push(' ');
        }
    }

    /// Any real token after a top-level `;` means a second statement.
    fn token(&mut self) -> Result<(), MaskFailure> {
        if self.statement_ended {
            Err(MaskFailure::MultiStatement)
        } else {
            Ok(())
        }
    }

    fn previous_is_ident(&self) -> bool {
        self.pos > 0 && is_ident_char(self.chars[self.pos - 1])
    }

    /// Consumes a quoted literal starting at the opening quote.
    fn skip_string(&mut self, quote: char) -> Result<(), MaskFailure> {
        self.pos += 1;
        loop {
            let Some(ch) = self.peek(0) else {
                return Err(MaskFailure::ParserRejected);
            };
            if ch == '\\' {
                match self.mode.backslash {
                    Backslash::Escape => {
                        if self.peek(1).is_none() {
                            return Err(MaskFailure::ParserRejected);
                        }
                        self.pos += 2;
                        continue;
                    }
                    Backslash::Literal => {}
                    Backslash::Unknown => return Err(MaskFailure::AmbiguousLexing),
                }
            }
            if ch == quote {
                if self.peek(1) == Some(quote) {
                    self.pos += 2;
                    continue;
                }
                self.pos += 1;
                return Ok(());
            }
            self.pos += 1;
        }
    }

    /// Copies a quoted identifier (backtick, or `"` under ANSI_QUOTES).
    fn copy_quoted_identifier(&mut self, quote: char) -> Result<(), MaskFailure> {
        let start = self.pos;
        self.pos += 1;
        loop {
            let Some(ch) = self.peek(0) else {
                return Err(MaskFailure::ParserRejected);
            };
            if ch == quote {
                if self.peek(1) == Some(quote) {
                    self.pos += 2;
                    continue;
                }
                self.pos += 1;
                break;
            }
            self.pos += 1;
        }
        let text: String = self.chars[start..self.pos].iter().collect();
        self.out.push_str(&text.to_lowercase());
        Ok(())
    }

    fn skip_number(&mut self) {
        let start = self.pos;
        while let Some(ch) = self.peek(0) {
            if is_ident_char(ch) || ch == '.' {
                self.pos += 1;
                continue;
            }
            let previous = self.chars[self.pos - 1];
            let numeric_start = self.chars[start].is_ascii_digit() || self.chars[start] == '.';
            if numeric_start
                && matches!(previous, 'e' | 'E')
                && matches!(ch, '+' | '-')
                && self.peek(1).is_some_and(|next| next.is_ascii_digit())
            {
                self.pos += 1;
                continue;
            }
            break;
        }
    }

    fn run(mut self) -> Result<String, MaskFailure> {
        while let Some(ch) = self.peek(0) {
            if ch.is_whitespace() {
                self.space();
                self.pos += 1;
            } else if ch == '#'
                || (ch == '-'
                    && self.peek(1) == Some('-')
                    && self
                        .peek(2)
                        .is_none_or(|next| next.is_whitespace() || next.is_control()))
            {
                while let Some(next) = self.peek(0) {
                    if next == '\n' {
                        break;
                    }
                    self.pos += 1;
                }
                self.space();
            } else if ch == '/' && self.peek(1) == Some('*') {
                if matches!(self.peek(2), Some('!' | '+'))
                    || (self.peek(2) == Some('M') && self.peek(3) == Some('!'))
                {
                    return Err(MaskFailure::UnsupportedForm);
                }
                self.pos += 2;
                loop {
                    match (self.peek(0), self.peek(1)) {
                        (Some('*'), Some('/')) => {
                            self.pos += 2;
                            break;
                        }
                        (Some(_), _) => self.pos += 1,
                        (None, _) => return Err(MaskFailure::ParserRejected),
                    }
                }
                self.space();
            } else if ch == ';' {
                self.statement_ended = true;
                self.pos += 1;
            } else if ch == '\'' || (ch == '"' && !self.mode.double_quote_is_identifier) {
                self.token()?;
                self.skip_string(ch)?;
                self.out.push('?');
            } else if ch == '"' || ch == '`' {
                self.token()?;
                self.copy_quoted_identifier(ch)?;
            } else if matches!(ch, 'x' | 'X' | 'b' | 'B' | 'n' | 'N')
                && self.peek(1) == Some('\'')
                && !self.previous_is_ident()
            {
                self.token()?;
                self.pos += 1;
                self.skip_string('\'')?;
                self.out.push('?');
            } else if !self.previous_is_ident()
                && (ch.is_ascii_digit()
                    || (ch == '.' && self.peek(1).is_some_and(|next| next.is_ascii_digit())))
            {
                self.token()?;
                self.skip_number();
                self.out.push('?');
            } else if is_ident_char(ch) {
                self.token()?;
                while let Some(next) = self.peek(0) {
                    if !is_ident_char(next) {
                        break;
                    }
                    self.out.extend(next.to_lowercase());
                    self.pos += 1;
                }
            } else {
                self.token()?;
                self.out.extend(ch.to_lowercase());
                self.pos += 1;
            }
        }
        let text = self.out.trim().to_string();
        if text.is_empty() {
            return Err(MaskFailure::Empty);
        }
        Ok(text)
    }
}

fn mask_mysql(sql: &str, mode: LexMode) -> Result<String, MaskFailure> {
    if sql.len() > MAX_MASK_INPUT_BYTES {
        return Err(MaskFailure::TooLarge);
    }
    if sql.contains('\0') {
        return Err(MaskFailure::ParserRejected);
    }
    if sql.chars().any(is_bidi_control) {
        return Err(MaskFailure::Unicode);
    }
    Lexer {
        chars: sql.chars().collect(),
        pos: 0,
        out: String::with_capacity(sql.len()),
        statement_ended: false,
        mode,
    }
    .run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axis_contract::masking::UNPARSEABLE_SQL_PLACEHOLDER;

    fn mask(sql: &str) -> MaskedSql {
        MYSQL_SQL_MASKER.mask(sql, &MaskContext::default())
    }

    #[test]
    fn masks_literals_and_drops_mysql_comments() {
        assert_eq!(
            mask("INSERT INTO `t7a` (`id`, `secret`) VALUES (102, 'x') # c").as_str(),
            "insert into `t7a` (`id`, `secret`) values (?, ?)"
        );
        assert_eq!(mask("SELECT 10--1").as_str(), "select ?--?");
        assert_eq!(
            mask("SELECT 1.5e-3, 0x4C, b'1', N'z'").as_str(),
            "select ?, ?, ?, ?"
        );
    }

    #[test]
    fn empty_input_matches_historical_transport_placeholder() {
        assert_eq!(mask("").as_str(), UNPARSEABLE_SQL_PLACEHOLDER);
        assert_eq!(mask("").failure(), Some(MaskFailure::Empty));
    }

    #[test]
    fn backslash_requires_known_sql_mode() {
        assert_eq!(
            mask("SELECT 'a\\'b'").failure(),
            Some(MaskFailure::AmbiguousLexing)
        );
        let known = MYSQL_SQL_MASKER.mask(
            "SELECT 'a\\'b'",
            &MaskContext::with_sql_mode("STRICT_TRANS_TABLES"),
        );
        assert_eq!(known.as_str(), "select ?");
    }
}
