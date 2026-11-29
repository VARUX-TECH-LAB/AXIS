use pg_query::{Node, NodeEnum};

use crate::gate::ast_normalizer::normalize_and_parse;
use crate::session::types::PreparedCommandType;

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::enum_variant_names,
    reason = "names preserve externally matched error semantics during Round 6"
)]
pub enum PreparedCommand {
    Prepare {
        name: String,
        inner_sql: String,
        parameter_type_names: Vec<String>,
        parameter_count: usize,
    },
    Execute {
        name: String,
        argument_count: usize,
    },
    Deallocate {
        name: String,
    },
    DeallocateAll,
    NotPreparedCommand,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreparedParseError {
    MalformedPrepare,
    MalformedExecute,
    MalformedDeallocate,
    UnsupportedPreparedStatementShape(PreparedCommandType),
    UnsupportedPreparedStatementName(PreparedCommandType),
}

impl PreparedParseError {
    pub fn command_type(&self) -> PreparedCommandType {
        match self {
            Self::MalformedPrepare => PreparedCommandType::Prepare,
            Self::MalformedExecute => PreparedCommandType::Execute,
            Self::MalformedDeallocate => PreparedCommandType::Deallocate,
            Self::UnsupportedPreparedStatementShape(command)
            | Self::UnsupportedPreparedStatementName(command) => *command,
        }
    }

    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::MalformedPrepare => "malformed_prepare_statement",
            Self::MalformedExecute => "malformed_execute_statement",
            Self::MalformedDeallocate => "malformed_deallocate_statement",
            Self::UnsupportedPreparedStatementShape(_) => "unsupported_prepared_statement_shape",
            Self::UnsupportedPreparedStatementName(_) => "unsupported_prepared_statement_name",
        }
    }

    pub fn matched_rule(&self) -> &'static str {
        match self {
            Self::MalformedPrepare => "parser.malformed_prepare",
            Self::MalformedExecute => "parser.malformed_execute",
            Self::MalformedDeallocate => "parser.malformed_deallocate",
            Self::UnsupportedPreparedStatementShape(_)
            | Self::UnsupportedPreparedStatementName(_) => "parser.unsupported_prepared_statement",
        }
    }

    pub fn explanation(&self) -> &'static str {
        match self {
            Self::MalformedPrepare => "PREPARE statement is malformed.",
            Self::MalformedExecute => "EXECUTE statement is malformed.",
            Self::MalformedDeallocate => "DEALLOCATE statement is malformed.",
            Self::UnsupportedPreparedStatementShape(_) => {
                "Prepared statement command shape is unsupported and cannot be safely classified."
            }
            Self::UnsupportedPreparedStatementName(_) => {
                "Prepared statement name is unsupported and cannot be safely scoped."
            }
        }
    }
}

pub fn parse_prepared_command(sql: &str) -> Result<PreparedCommand, PreparedParseError> {
    let Some(keyword) = leading_keyword(sql) else {
        return Ok(PreparedCommand::NotPreparedCommand);
    };

    let command = match keyword.as_str() {
        "prepare" => PreparedCommandType::Prepare,
        "execute" => PreparedCommandType::Execute,
        "deallocate" => PreparedCommandType::Deallocate,
        _ => return Ok(PreparedCommand::NotPreparedCommand),
    };

    let parsed = normalize_and_parse(sql.trim()).map_err(|_| match command {
        PreparedCommandType::Prepare => PreparedParseError::MalformedPrepare,
        PreparedCommandType::Execute => PreparedParseError::MalformedExecute,
        PreparedCommandType::Deallocate | PreparedCommandType::DeallocateAll => {
            PreparedParseError::MalformedDeallocate
        }
    })?;

    if parsed.parse.stmts.len() != 1 {
        return Err(PreparedParseError::UnsupportedPreparedStatementShape(
            command,
        ));
    }

    let node = parsed
        .parse
        .stmts
        .first()
        .and_then(|raw| raw.stmt.as_ref())
        .and_then(|stmt| stmt.node.as_ref())
        .ok_or(PreparedParseError::UnsupportedPreparedStatementShape(
            command,
        ))?;

    match node {
        NodeEnum::PrepareStmt(stmt) => {
            let name = validate_prepared_name(&stmt.name, PreparedCommandType::Prepare)?;
            if prepared_name_was_quoted(sql, PreparedCommandType::Prepare) {
                return Err(PreparedParseError::UnsupportedPreparedStatementName(
                    PreparedCommandType::Prepare,
                ));
            }
            let parameter_type_names: Vec<String> = stmt
                .argtypes
                .iter()
                .map(type_name_from_node)
                .collect::<Result<_, _>>()?;
            let parameter_count = parameter_type_names.len();
            let inner_sql = stmt
                .query
                .as_ref()
                .ok_or(PreparedParseError::UnsupportedPreparedStatementShape(
                    PreparedCommandType::Prepare,
                ))?
                .deparse()
                .map_err(|_| {
                    PreparedParseError::UnsupportedPreparedStatementShape(
                        PreparedCommandType::Prepare,
                    )
                })?;
            Ok(PreparedCommand::Prepare {
                name,
                inner_sql,
                parameter_type_names,
                parameter_count,
            })
        }
        NodeEnum::ExecuteStmt(stmt) => {
            let name = validate_prepared_name(&stmt.name, PreparedCommandType::Execute)?;
            if prepared_name_was_quoted(sql, PreparedCommandType::Execute) {
                return Err(PreparedParseError::UnsupportedPreparedStatementName(
                    PreparedCommandType::Execute,
                ));
            }
            Ok(PreparedCommand::Execute {
                name,
                argument_count: stmt.params.len(),
            })
        }
        NodeEnum::DeallocateStmt(stmt) => {
            if stmt.isall || stmt.name.eq_ignore_ascii_case("all") {
                return Ok(PreparedCommand::DeallocateAll);
            }
            let name = validate_prepared_name(&stmt.name, PreparedCommandType::Deallocate)?;
            if prepared_name_was_quoted(sql, PreparedCommandType::Deallocate) {
                return Err(PreparedParseError::UnsupportedPreparedStatementName(
                    PreparedCommandType::Deallocate,
                ));
            }
            Ok(PreparedCommand::Deallocate { name })
        }
        _ => Err(PreparedParseError::UnsupportedPreparedStatementShape(
            command,
        )),
    }
}

pub fn is_supported_prepared_name(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '$'))
}

fn validate_prepared_name(
    value: &str,
    command: PreparedCommandType,
) -> Result<String, PreparedParseError> {
    if !is_supported_prepared_name(value) {
        return Err(PreparedParseError::UnsupportedPreparedStatementName(
            command,
        ));
    }
    Ok(value.to_ascii_lowercase())
}

fn type_name_from_node(node: &Node) -> Result<String, PreparedParseError> {
    let Some(NodeEnum::TypeName(type_name)) = node.node.as_ref() else {
        return Err(PreparedParseError::UnsupportedPreparedStatementShape(
            PreparedCommandType::Prepare,
        ));
    };
    let parts = type_name
        .names
        .iter()
        .filter_map(|node| match node.node.as_ref() {
            Some(NodeEnum::String(value)) => Some(value.sval.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let Some(raw) = parts.last().copied() else {
        return Err(PreparedParseError::UnsupportedPreparedStatementShape(
            PreparedCommandType::Prepare,
        ));
    };
    Ok(canonical_type_name(raw).to_string())
}

fn canonical_type_name(raw: &str) -> &str {
    match raw.to_ascii_lowercase().as_str() {
        "int2" => "SMALLINT",
        "int4" | "integer" | "int" => "INT",
        "int8" => "BIGINT",
        "text" => "TEXT",
        "varchar" => "VARCHAR",
        "bpchar" | "char" => "CHAR",
        "bool" | "boolean" => "BOOL",
        "float4" => "REAL",
        "float8" => "DOUBLE PRECISION",
        "numeric" => "NUMERIC",
        _ => raw,
    }
}

fn prepared_name_was_quoted(sql: &str, command: PreparedCommandType) -> bool {
    let Some(keyword) = leading_keyword(sql) else {
        return false;
    };
    let mut rest = sql.trim_start();
    rest = rest[keyword.len()..].trim_start();
    if matches!(command, PreparedCommandType::Deallocate)
        && rest
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("prepare"))
    {
        rest = rest[7..].trim_start();
    }
    rest.starts_with('"')
}

fn leading_keyword(sql: &str) -> Option<String> {
    let bytes = sql.as_bytes();
    let mut idx = 0usize;

    loop {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }

        if idx + 1 < bytes.len() && bytes[idx] == b'-' && bytes[idx + 1] == b'-' {
            idx += 2;
            while idx < bytes.len() && !matches!(bytes[idx], b'\n' | b'\r') {
                idx += 1;
            }
            continue;
        }

        if idx + 1 < bytes.len() && bytes[idx] == b'/' && bytes[idx + 1] == b'*' {
            idx += 2;
            while idx + 1 < bytes.len() && !(bytes[idx] == b'*' && bytes[idx + 1] == b'/') {
                idx += 1;
            }
            if idx + 1 >= bytes.len() {
                return None;
            }
            idx += 2;
            continue;
        }

        break;
    }

    let start = idx;
    while idx < bytes.len() && (bytes[idx].is_ascii_alphabetic() || bytes[idx] == b'_') {
        idx += 1;
    }

    (idx > start).then(|| sql[start..idx].to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::{parse_prepared_command, PreparedCommand, PreparedParseError};

    #[test]
    fn parses_prepare_execute_and_deallocate() {
        assert_eq!(
            parse_prepared_command("PREPARE read_user AS SELECT * FROM users WHERE id = $1"),
            Ok(PreparedCommand::Prepare {
                name: "read_user".to_string(),
                inner_sql: "SELECT * FROM users WHERE id = $1".to_string(),
                parameter_type_names: vec![],
                parameter_count: 0,
            })
        );
        assert_eq!(
            parse_prepared_command("EXECUTE read_user(123)"),
            Ok(PreparedCommand::Execute {
                name: "read_user".to_string(),
                argument_count: 1,
            })
        );
        assert_eq!(
            parse_prepared_command("DEALLOCATE PREPARE read_user"),
            Ok(PreparedCommand::Deallocate {
                name: "read_user".to_string(),
            })
        );
    }

    #[test]
    fn parses_deallocate_all() {
        assert_eq!(
            parse_prepared_command("DEALLOCATE ALL"),
            Ok(PreparedCommand::DeallocateAll)
        );
        assert_eq!(
            parse_prepared_command("DEALLOCATE PREPARE ALL"),
            Ok(PreparedCommand::DeallocateAll)
        );
    }

    #[test]
    fn rejects_malformed_and_unsupported_names() {
        assert_eq!(
            parse_prepared_command("PREPARE AS SELECT 1"),
            Err(PreparedParseError::MalformedPrepare)
        );
        assert_eq!(
            parse_prepared_command("EXECUTE"),
            Err(PreparedParseError::MalformedExecute)
        );
        assert!(matches!(
            parse_prepared_command("EXECUTE \"danger\""),
            Err(PreparedParseError::UnsupportedPreparedStatementName(_))
        ));
    }

    #[test]
    fn ignores_prepared_keywords_inside_leading_comments() {
        assert_eq!(
            parse_prepared_command("/* PREPARE danger AS DELETE FROM users */ SELECT 1"),
            Ok(PreparedCommand::NotPreparedCommand)
        );
    }

    #[test]
    fn test_parse_prepare_delete_statement() {
        assert_eq!(
            parse_prepared_command("PREPARE risky(int) AS DELETE FROM orders WHERE amount > $1"),
            Ok(PreparedCommand::Prepare {
                name: "risky".to_string(),
                inner_sql: "DELETE FROM orders WHERE amount > $1".to_string(),
                parameter_type_names: vec!["INT".to_string()],
                parameter_count: 1,
            })
        );
    }

    #[test]
    fn test_parse_prepare_update_statement() {
        assert!(matches!(
            parse_prepared_command("PREPARE upd(text, int) AS UPDATE orders SET status = $1 WHERE id = $2"),
            Ok(PreparedCommand::Prepare {
                name,
                inner_sql,
                parameter_count: 2,
                ..
            }) if name == "upd" && inner_sql.starts_with("UPDATE orders")
        ));
    }

    #[test]
    fn test_parse_prepare_select_statement() {
        assert!(matches!(
            parse_prepared_command("PREPARE read_user AS SELECT * FROM users WHERE id = $1"),
            Ok(PreparedCommand::Prepare {
                name,
                inner_sql,
                parameter_count: 0,
                ..
            }) if name == "read_user" && inner_sql.starts_with("SELECT")
        ));
    }

    #[test]
    fn test_parse_execute_prepared_with_args_redacted() {
        let parsed = parse_prepared_command(
            "EXECUTE risky(50000, 'AXIS_SECRET_EXECUTE_MARKER_SHOULD_NOT_LEAK')",
        )
        .expect("parse execute");
        assert_eq!(
            parsed,
            PreparedCommand::Execute {
                name: "risky".to_string(),
                argument_count: 2,
            }
        );
        assert!(!format!("{parsed:?}").contains("AXIS_SECRET_EXECUTE_MARKER_SHOULD_NOT_LEAK"));
    }

    #[test]
    fn test_prepare_multistatement_does_not_bypass_policy() {
        assert!(matches!(
            parse_prepared_command("PREPARE x AS SELECT 1; DELETE FROM users"),
            Err(PreparedParseError::UnsupportedPreparedStatementShape(_))
        ));
    }
}
