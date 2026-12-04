//! Phase 7B: protocol-neutral SQL masking contract.
//!
//! Every protocol adapter must provide a [`SqlMasker`] for its own dialect. The
//! audit and approval layers consume only [`MaskedSql`]; they never call a
//! dialect parser directly. A masker is a total function: it never panics on
//! purpose, does no I/O, is deterministic, and on any doubt returns the exact
//! fail-closed placeholder instead of partially masked text.
//!
//! The placeholder and the fingerprint input are byte-identical to the values
//! already present in signed audit history (`"<unparseable>"`), so routing the
//! evidence boundary through this trait does not change any serialized shape.

use serde::Deserialize;

/// Fail-closed placeholder. Must stay byte-identical to the historical value.
pub const UNPARSEABLE_SQL_PLACEHOLDER: &str = "<unparseable>";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SqlDialect {
    #[serde(rename = "pg")]
    Postgres,
    Mysql,
}

impl SqlDialect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "pg",
            Self::Mysql => "mysql",
        }
    }
}

/// Why a masker refused to produce masked text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskFailure {
    Empty,
    TooLarge,
    Unicode,
    ParserRejected,
    MultiStatement,
    UnsupportedForm,
    /// The lexical meaning depends on session state that is not known
    /// (for example MySQL `sql_mode` and backslash escapes).
    AmbiguousLexing,
}

impl MaskFailure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::TooLarge => "too_large",
            Self::Unicode => "unicode_rejected",
            Self::ParserRejected => "parser_rejected",
            Self::MultiStatement => "multi_statement",
            Self::UnsupportedForm => "unsupported_form",
            Self::AmbiguousLexing => "ambiguous_lexing",
        }
    }
}

/// Masked SQL text. On failure the text is always exactly
/// [`UNPARSEABLE_SQL_PLACEHOLDER`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskedSql {
    text: String,
    failure: Option<MaskFailure>,
}

impl MaskedSql {
    pub fn fail_closed(failure: MaskFailure) -> Self {
        Self {
            text: UNPARSEABLE_SQL_PLACEHOLDER.to_string(),
            failure: Some(failure),
        }
    }

    /// Successful masking. Empty text is not a valid mask and fails closed.
    pub fn masked(text: String) -> Self {
        if text.trim().is_empty() {
            return Self::fail_closed(MaskFailure::Empty);
        }
        Self {
            text,
            failure: None,
        }
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn into_string(self) -> String {
        self.text
    }

    pub fn failed(&self) -> bool {
        self.failure.is_some()
    }

    pub fn failure(&self) -> Option<MaskFailure> {
        self.failure
    }
}

/// Session facts a masker may use. Unknown facts must be treated as the most
/// dangerous interpretation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MaskContext {
    /// MySQL `@@sql_mode` as reported by the server, if known.
    pub sql_mode: Option<String>,
}

impl MaskContext {
    pub fn with_sql_mode(sql_mode: impl Into<String>) -> Self {
        Self {
            sql_mode: Some(sql_mode.into()),
        }
    }
}

/// Mandatory per-adapter masking. Raw SQL is seen only by the adapter.
pub trait SqlMasker: Send + Sync {
    fn dialect(&self) -> SqlDialect;
    fn mask(&self, sql: &str, ctx: &MaskContext) -> MaskedSql;
}

/// Shared conformance suite. Every adapter runs the same corpus
/// (`tests/fixtures/masking-conformance/corpus.jsonl`) plus the built-in cases
/// below through [`conformance::run`].
pub mod conformance {
    use super::{MaskContext, MaskedSql, SqlDialect, SqlMasker, UNPARSEABLE_SQL_PLACEHOLDER};
    use serde::Deserialize;
    use std::collections::BTreeMap;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum Expect {
        Masked,
        FailClosed,
        Either,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct Case {
        pub id: String,
        pub dialects: Vec<SqlDialect>,
        pub sql: String,
        #[serde(default)]
        pub secrets: Vec<String>,
        pub expect: Expect,
        #[serde(default)]
        pub sql_mode: Option<String>,
        /// Literal-independence: output must equal the output of this case id.
        #[serde(default)]
        pub same_as: Option<String>,
        #[serde(default)]
        pub note: Option<String>,
    }

    #[derive(Debug, Default)]
    pub struct Report {
        pub lines: Vec<String>,
        pub failures: Vec<String>,
        pub cases_run: usize,
    }

    pub fn parse_corpus(jsonl: &str) -> Result<Vec<Case>, String> {
        jsonl
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.trim().is_empty() && !line.trim_start().starts_with("//"))
            .map(|(index, line)| {
                serde_json::from_str::<Case>(line)
                    .map_err(|error| format!("corpus line {}: {error}", index + 1))
            })
            .collect()
    }

    /// Cases every masker must pass regardless of dialect.
    pub fn builtin_cases(dialect: SqlDialect) -> Vec<Case> {
        let case = |id: &str, sql: String, secrets: &[&str]| Case {
            id: id.to_string(),
            dialects: vec![dialect],
            sql,
            secrets: secrets.iter().map(|s| s.to_string()).collect(),
            expect: Expect::FailClosed,
            sql_mode: None,
            same_as: None,
            note: None,
        };
        vec![
            case("builtin_empty", String::new(), &[]),
            case("builtin_whitespace", " \n\t ".to_string(), &[]),
            case(
                "builtin_comment_only",
                "/* builtin-secret */".to_string(),
                &["builtin-secret"],
            ),
            case(
                "builtin_nul_byte",
                "SELECT 'nul-secret'\0 FROM t".to_string(),
                &["nul-secret"],
            ),
            case(
                "builtin_bidi_control",
                "SELECT 'bidi-secret' /* \u{202e} */".to_string(),
                &["bidi-secret"],
            ),
            case(
                "builtin_oversized",
                format!("SELECT '{}'", "oversized-secret".repeat(70_000)),
                &["oversized-secret"],
            ),
            case(
                "builtin_unterminated_string",
                "SELECT 'unterminated-secret".to_string(),
                &["unterminated-secret"],
            ),
        ]
    }

    fn call(masker: &dyn SqlMasker, case: &Case) -> Result<MaskedSql, String> {
        let ctx = MaskContext {
            sql_mode: case.sql_mode.clone(),
        };
        catch_unwind(AssertUnwindSafe(|| masker.mask(&case.sql, &ctx)))
            .map_err(|_| "I8 masker panicked".to_string())
    }

    /// Runs corpus cases for this masker's dialect plus built-in cases.
    /// Invariants:
    /// I1 no secret substring (case-insensitive) in output;
    /// I2 failed() <=> output == placeholder;
    /// I3 deterministic;
    /// I4 `same_as` outputs are equal (literal independence);
    /// I5/I6/I7 limits, multi-statement and empty input via corpus/builtins;
    /// I8 no panic; plus the case's own `expect`.
    pub fn run(masker: &dyn SqlMasker, corpus: &[Case]) -> Report {
        let dialect = masker.dialect();
        let mut cases: Vec<Case> = corpus
            .iter()
            .filter(|case| case.dialects.contains(&dialect))
            .cloned()
            .collect();
        cases.extend(builtin_cases(dialect));
        let mut report = Report::default();
        let mut outputs: BTreeMap<String, String> = BTreeMap::new();
        for case in &cases {
            report.cases_run += 1;
            let mut problems = Vec::new();
            let first = match call(masker, case) {
                Ok(out) => out,
                Err(problem) => {
                    report
                        .failures
                        .push(format!("{} [{}]: {problem}", case.id, dialect.as_str()));
                    continue;
                }
            };
            match call(masker, case) {
                Ok(second) if second == first => {}
                Ok(second) => problems.push(format!(
                    "I3 nondeterministic: {:?} vs {:?}",
                    first.as_str(),
                    second.as_str()
                )),
                Err(problem) => problems.push(problem),
            }
            let lower = first.as_str().to_lowercase();
            for secret in &case.secrets {
                if lower.contains(&secret.to_lowercase()) {
                    problems.push(format!("I1 leaked {secret:?}"));
                }
            }
            if first.failed() != (first.as_str() == UNPARSEABLE_SQL_PLACEHOLDER) {
                problems.push("I2 failure/placeholder mismatch".to_string());
            }
            match (case.expect, first.failed()) {
                (Expect::Masked, true) => problems.push(format!(
                    "expected masked, got fail-closed ({})",
                    first.failure().map(|f| f.as_str()).unwrap_or("?")
                )),
                (Expect::FailClosed, false) => {
                    problems.push(format!("expected fail-closed, got {:?}", first.as_str()))
                }
                _ => {}
            }
            if let Some(other) = &case.same_as {
                match outputs.get(other) {
                    Some(expected) if expected == first.as_str() => {}
                    Some(expected) => problems.push(format!(
                        "I4 differs from {other}: {:?} vs {:?}",
                        first.as_str(),
                        expected
                    )),
                    None => problems.push(format!("I4 reference {other} not run before")),
                }
            }
            outputs.insert(case.id.clone(), first.as_str().to_string());
            let shown: String = first.as_str().chars().take(160).collect();
            report.lines.push(format!(
                "MASKING_CONFORMANCE dialect={} case={} failed={} failure={} output={:?} result={}",
                dialect.as_str(),
                case.id,
                first.failed(),
                first.failure().map(|f| f.as_str()).unwrap_or("-"),
                shown,
                if problems.is_empty() { "ok" } else { "FAIL" }
            ));
            for problem in problems {
                report
                    .failures
                    .push(format!("{} [{}]: {problem}", case.id, dialect.as_str()));
            }
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_is_historical_value() {
        assert_eq!(UNPARSEABLE_SQL_PLACEHOLDER, "<unparseable>");
    }

    #[test]
    fn empty_masked_text_fails_closed() {
        let masked = MaskedSql::masked("  ".to_string());
        assert!(masked.failed());
        assert_eq!(masked.as_str(), UNPARSEABLE_SQL_PLACEHOLDER);
        assert_eq!(masked.failure(), Some(MaskFailure::Empty));
    }

    #[test]
    fn corpus_lines_parse() {
        let cases = conformance::parse_corpus(
            r#"{"id":"a","dialects":["pg","mysql"],"sql":"SELECT 1","expect":"either"}"#,
        )
        .unwrap();
        assert_eq!(
            cases[0].dialects,
            vec![SqlDialect::Postgres, SqlDialect::Mysql]
        );
    }
}
