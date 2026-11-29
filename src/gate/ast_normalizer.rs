use std::panic::{catch_unwind, AssertUnwindSafe};

use pg_query::protobuf::ParseResult;
use unicode_normalization::UnicodeNormalization;
use unicode_security::{
    is_potential_mixed_script_confusable_char, GeneralSecurityProfile, MixedScript,
};

#[derive(Debug, Clone)]
pub struct NormalizedStatement {
    pub sql: String,
    pub parse: ParseResult,
    pub pg_normalized: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NormalizationError {
    InvalidUtf8,
    UnicodeRejected(&'static str),
    ParserRejected,
    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    UnsupportedAstForm(&'static str),
    ParserPanicked,
}

impl NormalizationError {
    pub fn reason_code(&self) -> &'static str {
        "PARSE_REJECTED_UNTRUSTED_INPUT"
    }

    pub fn safe_label(&self) -> &'static str {
        match self {
            Self::InvalidUtf8 => "invalid_utf8",
            Self::UnicodeRejected(reason) => reason,
            Self::ParserRejected => "parser_rejected",
            Self::UnsupportedAstForm(reason) => reason,
            Self::ParserPanicked => "parser_panicked",
        }
    }
}

impl std::fmt::Display for NormalizationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.safe_label())
    }
}

impl std::error::Error for NormalizationError {}

pub fn strict_utf8_to_string(bytes: &[u8]) -> Result<String, NormalizationError> {
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|_| NormalizationError::InvalidUtf8)
}

pub fn normalize_and_parse(sql: &str) -> Result<NormalizedStatement, NormalizationError> {
    reject_bidi_controls(sql)?;
    let normalized = sql.nfc().collect::<String>();
    reject_identifier_confusables(&normalized)?;

    let parse = catch_unwind(AssertUnwindSafe(|| pg_query::parse(&normalized)))
        .map_err(|_| NormalizationError::ParserPanicked)?
        .map_err(|_| NormalizationError::ParserRejected)?;
    let pg_normalized = catch_unwind(AssertUnwindSafe(|| pg_query::normalize(&normalized)))
        .map_err(|_| NormalizationError::ParserPanicked)?
        .map_err(|_| NormalizationError::ParserRejected)?;

    Ok(NormalizedStatement {
        sql: normalized,
        parse: parse.protobuf,
        pg_normalized,
    })
}

fn reject_bidi_controls(sql: &str) -> Result<(), NormalizationError> {
    if sql.chars().any(is_bidi_control) {
        return Err(NormalizationError::UnicodeRejected("bidi_control"));
    }
    Ok(())
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn reject_identifier_confusables(sql: &str) -> Result<(), NormalizationError> {
    let identifiers = identifier_like_tokens(sql);
    for identifier in identifiers {
        if identifier.is_ascii() {
            continue;
        }
        if identifier
            .chars()
            .any(|ch| !GeneralSecurityProfile::identifier_allowed(ch))
        {
            return Err(NormalizationError::UnicodeRejected(
                "identifier_security_profile",
            ));
        }
        if !identifier.as_str().is_single_script()
            && identifier
                .chars()
                .any(is_potential_mixed_script_confusable_char)
        {
            return Err(NormalizationError::UnicodeRejected(
                "identifier_mixed_script_confusable",
            ));
        }
    }
    Ok(())
}

fn identifier_like_tokens(sql: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = sql.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_line_comment = false;
    let mut block_depth = 0usize;

    while let Some(ch) = chars.next() {
        if in_line_comment {
            if matches!(ch, '\n' | '\r') {
                in_line_comment = false;
            }
            continue;
        }
        if block_depth > 0 {
            if ch == '/' && chars.peek() == Some(&'*') {
                let _ = chars.next();
                block_depth += 1;
            } else if ch == '*' && chars.peek() == Some(&'/') {
                let _ = chars.next();
                block_depth = block_depth.saturating_sub(1);
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    let _ = chars.next();
                } else {
                    in_single = false;
                }
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    current.push('"');
                } else {
                    push_identifier_token(&mut current, &mut tokens);
                    in_double = false;
                }
            } else {
                current.push(ch);
            }
            continue;
        }

        if ch == '-' && chars.peek() == Some(&'-') {
            push_identifier_token(&mut current, &mut tokens);
            let _ = chars.next();
            in_line_comment = true;
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'*') {
            push_identifier_token(&mut current, &mut tokens);
            let _ = chars.next();
            block_depth = 1;
            continue;
        }
        if ch == '\'' {
            push_identifier_token(&mut current, &mut tokens);
            in_single = true;
            continue;
        }
        if ch == '"' {
            push_identifier_token(&mut current, &mut tokens);
            in_double = true;
            continue;
        }

        if ch == '_' || ch.is_alphanumeric() || (!ch.is_ascii() && !ch.is_whitespace()) {
            current.push(ch);
        } else {
            push_identifier_token(&mut current, &mut tokens);
        }
    }
    push_identifier_token(&mut current, &mut tokens);
    tokens
}

fn push_identifier_token(current: &mut String, tokens: &mut Vec<String>) {
    if current.chars().any(|ch| ch == '_' || ch.is_alphabetic()) {
        tokens.push(std::mem::take(current));
    } else {
        current.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::{normalize_and_parse, strict_utf8_to_string, NormalizationError};

    #[test]
    fn normalizer_rejects_bidi_controls_without_sql_leak() {
        let err = normalize_and_parse("SELECT 1 /* \u{202e} */").expect_err("bidi reject");
        assert_eq!(err.reason_code(), "PARSE_REJECTED_UNTRUSTED_INPUT");
        assert_eq!(err.safe_label(), "bidi_control");
        assert!(!err.to_string().contains("SELECT"));
    }

    #[test]
    fn normalizer_rejects_mixed_script_identifier_confusable() {
        let err = normalize_and_parse("SELECT * FROM \u{0440}\u{0430}yments")
            .expect_err("confusable reject");
        assert_eq!(err.reason_code(), "PARSE_REJECTED_UNTRUSTED_INPUT");
    }

    #[test]
    fn normalizer_nfc_normalizes_before_parse() {
        let stmt = normalize_and_parse("SELECT * FROM cafe\u{301}").expect("parse");
        assert!(stmt.sql.contains("caf\u{00e9}"));
    }

    #[test]
    fn strict_utf8_rejects_invalid_overlong_and_truncated_bytes() {
        assert_eq!(
            strict_utf8_to_string(&[0xc0, 0xaf]).expect_err("overlong"),
            NormalizationError::InvalidUtf8
        );
        assert_eq!(
            strict_utf8_to_string(&[0xe2, 0x82]).expect_err("truncated"),
            NormalizationError::InvalidUtf8
        );
        assert_eq!(
            strict_utf8_to_string(&[0xed, 0xa0, 0x80]).expect_err("surrogate"),
            NormalizationError::InvalidUtf8
        );
    }
}
