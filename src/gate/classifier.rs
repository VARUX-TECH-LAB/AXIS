use pg_query::{protobuf, Node, NodeEnum};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use axis_contract::{Operation, QueryType, ScopeEstimate, SqlTarget};

use crate::gate::ast_normalizer::{normalize_and_parse, NormalizationError, NormalizedStatement};
use crate::pgwire::state::parse_transaction_action;

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub enum SqlCommandKind {
    Select,
    Insert,
    Update,
    Delete,
    Ddl,
    TransactionControl,
    SessionParameterControl,
    Savepoint,
    ReleaseSavepoint,
    RollbackToSavepoint,
    PrepareSql,
    ExecutePreparedSql,
    DeallocatePreparedSql,
    Unknown,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SqlAnalysis {
    pub query_type: QueryType,
    pub operation: Operation,
    pub command_kind: SqlCommandKind,
    pub target: SqlTarget,
    pub scope: ScopeEstimate,
    pub risk_signals: Vec<String>,
    pub sql_normalized: String,
    pub sql_fingerprint: String,
}

type CommandAnalysisParts = (
    QueryType,
    Operation,
    SqlTarget,
    ScopeEstimate,
    Vec<String>,
    SqlCommandKind,
);

#[derive(Debug, Clone)]
pub struct StatementSqlAnalysis {
    pub sql: String,
    pub analysis: SqlAnalysis,
}

#[derive(Debug, Clone)]
pub struct SqlStatementBatch {
    pub statements: Vec<StatementSqlAnalysis>,
    pub saw_empty_statement: bool,
}

impl SqlStatementBatch {
    pub fn needs_batch_policy_path(&self) -> bool {
        self.statements.len() > 1 || self.saw_empty_statement
    }
}

#[derive(Debug)]
pub enum ClassificationError {
    Empty,
    MultipleStatements,
    Parse(String),
    Unsupported(String),
    Ambiguous(String),
}

impl std::fmt::Display for ClassificationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClassificationError::Empty => write!(f, "SQL is empty"),
            ClassificationError::MultipleStatements => {
                write!(f, "Multiple SQL statements are not allowed")
            }
            ClassificationError::Parse(e) => write!(f, "SQL parse error: {}", e),
            ClassificationError::Unsupported(kind) => {
                write!(f, "Unsupported SQL statement type: {}", kind)
            }
            ClassificationError::Ambiguous(kind) => {
                write!(f, "Ambiguous SQL classification: {}", kind)
            }
        }
    }
}

impl std::error::Error for ClassificationError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExactSessionControl {
    Begin,
    Commit,
    Rollback,
    DeallocateAll,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SessionParameterControl {
    Set { name: String },
    Reset { name: String },
    ResetAll,
    Show { name: Option<String> },
}

pub fn analyze_sql(
    sql: &str,
    env: &str,
    default_db: &str,
) -> Result<SqlAnalysis, ClassificationError> {
    let normalized = normalize_and_parse(sql).map_err(classification_error_from_normalization)?;
    analyze_normalized_statement(&normalized, env, default_db)
}

pub fn analyze_sql_statement_batch(
    sql: &str,
    env: &str,
    default_db: &str,
) -> Result<SqlStatementBatch, ClassificationError> {
    let normalized = normalize_and_parse(sql).map_err(classification_error_from_normalization)?;
    let custom_segments = split_postgres_statement_segments(&normalized.sql);
    if normalized.parse.stmts.is_empty() {
        return Ok(SqlStatementBatch {
            statements: Vec::new(),
            saw_empty_statement: custom_segments.saw_empty_statement,
        });
    }

    let mut analyzed = Vec::with_capacity(normalized.parse.stmts.len());
    for raw in normalized.parse.stmts.iter() {
        let statement_sql = statement_sql_from_raw(&normalized.sql, raw);
        let single =
            normalize_and_parse(&statement_sql).map_err(classification_error_from_normalization)?;
        let analysis = analyze_normalized_statement(&single, env, default_db)?;
        analyzed.push(StatementSqlAnalysis {
            sql: statement_sql,
            analysis,
        });
    }

    Ok(SqlStatementBatch {
        statements: analyzed,
        saw_empty_statement: custom_segments.saw_empty_statement,
    })
}

/// Parse and classify a single-statement SQL query for PostgreSQL.
#[allow(
    dead_code,
    reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
)]
pub fn classify_query(sql: &str) -> Result<QueryType, ClassificationError> {
    analyze_sql(sql, "prod", "prod_main").map(|analysis| analysis.query_type)
}

pub fn exact_session_control_sql(sql: &str) -> Option<ExactSessionControl> {
    let body = canonical_single_statement_body(sql)?;
    match canonical_words(body).as_str() {
        "begin" => Some(ExactSessionControl::Begin),
        "commit" => Some(ExactSessionControl::Commit),
        "rollback" => Some(ExactSessionControl::Rollback),
        "deallocate all" => Some(ExactSessionControl::DeallocateAll),
        _ => None,
    }
}

fn classification_error_from_normalization(error: NormalizationError) -> ClassificationError {
    match error {
        NormalizationError::UnsupportedAstForm(reason) => {
            ClassificationError::Unsupported(reason.to_string())
        }
        other => {
            ClassificationError::Parse(format!("{}:{}", other.reason_code(), other.safe_label()))
        }
    }
}

fn analyze_normalized_statement(
    normalized: &NormalizedStatement,
    env: &str,
    default_db: &str,
) -> Result<SqlAnalysis, ClassificationError> {
    if normalized.parse.stmts.is_empty() {
        return Err(ClassificationError::Empty);
    }
    if normalized.parse.stmts.len() > 1 {
        return Err(ClassificationError::MultipleStatements);
    }

    let node = normalized
        .parse
        .stmts
        .first()
        .and_then(|raw| raw.stmt.as_ref())
        .and_then(|stmt| stmt.node.as_ref())
        .ok_or_else(|| ClassificationError::Unsupported("missing_raw_statement".to_string()))?;

    let sql_normalized = privacy_safe_normalized_sql(normalized)
        .unwrap_or_else(|| UNPARSEABLE_SQL_PLACEHOLDER.to_string());
    let sql_fingerprint = fingerprint_sql(&sql_normalized);
    let mut analysis = analyze_pg_node(node, env, default_db, &normalized.sql, &sql_normalized)?;
    analysis.sql_normalized = sql_normalized;
    analysis.sql_fingerprint = sql_fingerprint;
    Ok(analysis)
}

fn analyze_pg_node(
    node: &NodeEnum,
    env: &str,
    default_db: &str,
    sql: &str,
    normalized_sql: &str,
) -> Result<SqlAnalysis, ClassificationError> {
    let (set_config_signals, has_function_call) = scan_function_calls(node)?;
    // Keep the write-CTE decision shared by all four statement paths. Scan the
    // complete AST, including sources/expressions, before shape-specific analysis.
    let has_write_cte = matches!(
        node,
        NodeEnum::SelectStmt(_)
            | NodeEnum::InsertStmt(_)
            | NodeEnum::UpdateStmt(_)
            | NodeEnum::DeleteStmt(_)
    ) && pg_has_write_cte(node)?;
    let (mut query_type, mut operation, target, scope, mut risk_signals, command_kind) = match node
    {
        NodeEnum::SelectStmt(select) => {
            let (query_type, operation, target, scope, signals) =
                analyze_pg_select(select, default_db)?;
            (
                query_type,
                operation,
                target,
                scope,
                signals,
                SqlCommandKind::Select,
            )
        }
        NodeEnum::InsertStmt(insert) => {
            let (query_type, operation, target, scope, signals) =
                analyze_pg_insert(insert, default_db)?;
            (
                query_type,
                operation,
                target,
                scope,
                signals,
                SqlCommandKind::Insert,
            )
        }
        NodeEnum::UpdateStmt(update) => {
            let (query_type, operation, target, scope, signals) =
                analyze_pg_update(update, default_db)?;
            (
                query_type,
                operation,
                target,
                scope,
                signals,
                SqlCommandKind::Update,
            )
        }
        NodeEnum::DeleteStmt(delete) => {
            let (query_type, operation, target, scope, signals) =
                analyze_pg_delete(delete, default_db)?;
            (
                query_type,
                operation,
                target,
                scope,
                signals,
                SqlCommandKind::Delete,
            )
        }
        NodeEnum::TransactionStmt(tx) => analyze_pg_transaction(tx, sql, default_db)?,
        NodeEnum::VariableSetStmt(set) => analyze_pg_variable_set(set, default_db)?,
        NodeEnum::VariableShowStmt(show) => analyze_pg_variable_show(show, default_db)?,
        NodeEnum::PrepareStmt(_) => {
            let (query_type, operation, target, scope, signals) =
                analyze_prepared_lifecycle(default_db);
            (
                query_type,
                operation,
                target,
                scope,
                signals,
                SqlCommandKind::PrepareSql,
            )
        }
        NodeEnum::ExecuteStmt(_) => {
            return Err(ClassificationError::Unsupported(
                "execute_prepared_requires_resolution".to_string(),
            ));
        }
        NodeEnum::DeallocateStmt(deallocate) => {
            if deallocate.isall {
                if exact_session_control_sql(sql).is_none() {
                    return Err(ClassificationError::Unsupported(
                        "unsupported_session_control_shape".to_string(),
                    ));
                }
                let (query_type, operation, target, scope, signals) =
                    analyze_session_control(default_db);
                (
                    query_type,
                    operation,
                    target,
                    scope,
                    signals,
                    SqlCommandKind::DeallocatePreparedSql,
                )
            } else {
                let (query_type, operation, target, scope, signals) =
                    analyze_prepared_lifecycle(default_db);
                (
                    query_type,
                    operation,
                    target,
                    scope,
                    signals,
                    SqlCommandKind::DeallocatePreparedSql,
                )
            }
        }
        NodeEnum::MergeStmt(_) => {
            return Err(ClassificationError::Unsupported(
                "merge_statement".to_string(),
            ));
        }
        node if pg_ddl_kind(node).is_some() => {
            let (query_type, operation, target, scope, signals) = analyze_pg_ddl(node, default_db)?;
            (
                query_type,
                operation,
                target,
                scope,
                signals,
                SqlCommandKind::Ddl,
            )
        }
        other => return Err(ClassificationError::Unsupported(pg_node_name(other))),
    };

    if has_write_cte {
        risk_signals.push("cte_write".to_string());
        query_type = QueryType::Write;
        // SELECT INTO retains its existing DDL precedence. Every other write
        // CTE uses the existing SELECT write-CTE DML policy path.
        if operation != Operation::Ddl {
            operation = Operation::Dml;
        }
    }
    risk_signals.extend(set_config_signals);
    if has_function_call {
        risk_signals.push("function_call".to_string());
    }
    risk_signals.extend(derive_common_risk_signals(
        env,
        operation,
        &target,
        scope,
        normalized_sql,
    ));
    risk_signals.sort();
    risk_signals.dedup();

    Ok(SqlAnalysis {
        query_type,
        operation,
        command_kind,
        target,
        scope,
        risk_signals,
        sql_normalized: String::new(),
        sql_fingerprint: String::new(),
    })
}

fn canonical_policy_normalized_sql(sql: &str) -> String {
    strip_sql_comments(sql)
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches(';')
        .to_string()
}

fn strip_sql_comments(sql: &str) -> String {
    let mut output = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut line_comment = false;
    let mut block_depth = 0usize;

    while let Some(ch) = chars.next() {
        if line_comment {
            if matches!(ch, '\n' | '\r') {
                line_comment = false;
                output.push(' ');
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
                if block_depth == 0 {
                    output.push(' ');
                }
            }
            continue;
        }
        if in_single {
            output.push(ch);
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    output.push(chars.next().expect("peeked quote"));
                } else {
                    in_single = false;
                }
            }
            continue;
        }
        if in_double {
            output.push(ch);
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    output.push(chars.next().expect("peeked quote"));
                } else {
                    in_double = false;
                }
            }
            continue;
        }
        if ch == '-' && chars.peek() == Some(&'-') {
            let _ = chars.next();
            line_comment = true;
        } else if ch == '/' && chars.peek() == Some(&'*') {
            let _ = chars.next();
            block_depth = 1;
        } else {
            output.push(ch);
            in_single = ch == '\'';
            in_double = ch == '"';
        }
    }
    output
}

fn statement_sql_from_raw(sql: &str, raw: &protobuf::RawStmt) -> String {
    let start = raw.stmt_location.max(0) as usize;
    let end = if raw.stmt_len > 0 {
        start.saturating_add(raw.stmt_len as usize).min(sql.len())
    } else {
        sql.len()
    };
    sql.get(start..end).unwrap_or(sql).trim().to_string()
}

fn analyze_pg_select(
    select: &protobuf::SelectStmt,
    default_db: &str,
) -> Result<(QueryType, Operation, SqlTarget, ScopeEstimate, Vec<String>), ClassificationError> {
    if !pg_select_is_supported_read(select) {
        return Err(ClassificationError::Unsupported(
            "unsupported_read_shape".to_string(),
        ));
    }
    let mut signals = Vec::new();
    if !select.locking_clause.is_empty() {
        signals.push("select_for_update".to_string());
    }
    let has_into = select.into_clause.is_some();
    if has_into {
        signals.push("select_into".to_string());
    }
    let (query_type, operation) = if has_into {
        (QueryType::Write, Operation::Ddl)
    } else {
        (QueryType::Read, Operation::Read)
    };

    Ok((
        query_type,
        operation,
        pg_select_target(select, default_db),
        ScopeEstimate::Unknown,
        signals,
    ))
}

fn analyze_pg_insert(
    insert: &protobuf::InsertStmt,
    default_db: &str,
) -> Result<(QueryType, Operation, SqlTarget, ScopeEstimate, Vec<String>), ClassificationError> {
    let mut signals = Vec::new();
    let target = insert
        .relation
        .as_ref()
        .map(|relation| range_var_to_target(relation, default_db))
        .ok_or_else(|| ClassificationError::Ambiguous("insert_target".to_string()))?;
    add_table_classification_signals(&target, &mut signals);

    let rows = insert_values_row_count(insert)?;
    signals.push("insert_values".to_string());

    let columns: Vec<String> = insert
        .cols
        .iter()
        .filter_map(res_target_name)
        .map(clean_identifier)
        .collect();
    if columns.iter().any(|column| is_tenant_scope_column(column)) {
        signals.push("scope_has_tenant_id".to_string());
    } else {
        signals.push("missing_tenant_id".to_string());
        signals.push("missing_scope_for_write".to_string());
    }
    if columns.iter().any(|column| is_actor_scope_column(column)) {
        signals.push("scope_has_actor_or_user_id".to_string());
    } else if target
        .table
        .as_deref()
        .is_some_and(is_low_risk_insert_table)
    {
        signals.push("missing_actor_or_user_id".to_string());
        signals.push("missing_scope_for_write".to_string());
    }

    let scope = if rows == 1 {
        ScopeEstimate::Single
    } else {
        signals.push("bulk_operation".to_string());
        ScopeEstimate::Batch
    };

    Ok((QueryType::Write, Operation::Insert, target, scope, signals))
}

fn analyze_pg_update(
    update: &protobuf::UpdateStmt,
    default_db: &str,
) -> Result<(QueryType, Operation, SqlTarget, ScopeEstimate, Vec<String>), ClassificationError> {
    let mut signals = Vec::new();
    let target = update
        .relation
        .as_ref()
        .map(|relation| range_var_to_target(relation, default_db))
        .ok_or_else(|| ClassificationError::Ambiguous("update_target".to_string()))?;
    add_table_classification_signals(&target, &mut signals);

    let constraints = PgScopeConstraints::from_node(update.where_clause.as_deref());
    pg_scope_constraint_signals(&constraints, &mut signals);
    if !constraints.has_where {
        signals.push("missing_where_clause".to_string());
        signals.push("broad_update".to_string());
    }
    if constraints.broad {
        signals.push("broad_update".to_string());
    }
    let scope = if constraints.is_scoped() {
        ScopeEstimate::Single
    } else {
        signals.push("missing_scope_for_write".to_string());
        ScopeEstimate::Batch
    };
    Ok((QueryType::Write, Operation::Update, target, scope, signals))
}

fn analyze_pg_delete(
    delete: &protobuf::DeleteStmt,
    default_db: &str,
) -> Result<(QueryType, Operation, SqlTarget, ScopeEstimate, Vec<String>), ClassificationError> {
    let mut signals = Vec::new();
    let target = delete
        .relation
        .as_ref()
        .map(|relation| range_var_to_target(relation, default_db))
        .ok_or_else(|| ClassificationError::Ambiguous("delete_target".to_string()))?;
    add_table_classification_signals(&target, &mut signals);

    let constraints = PgScopeConstraints::from_node(delete.where_clause.as_deref());
    pg_scope_constraint_signals(&constraints, &mut signals);
    if !constraints.has_where {
        signals.push("delete_without_where".to_string());
        signals.push("broad_delete".to_string());
    }
    if constraints.broad {
        signals.push("broad_delete".to_string());
    }
    let scope = if constraints.is_scoped() {
        ScopeEstimate::Single
    } else {
        signals.push("missing_scope_for_write".to_string());
        ScopeEstimate::Batch
    };
    Ok((QueryType::Write, Operation::Delete, target, scope, signals))
}

fn analyze_pg_transaction(
    tx: &protobuf::TransactionStmt,
    sql: &str,
    default_db: &str,
) -> Result<CommandAnalysisParts, ClassificationError> {
    let kind = protobuf::TransactionStmtKind::try_from(tx.kind)
        .map_err(|_| ClassificationError::Unsupported("transaction_kind".to_string()))?;
    match kind {
        protobuf::TransactionStmtKind::TransStmtBegin
        | protobuf::TransactionStmtKind::TransStmtStart
        | protobuf::TransactionStmtKind::TransStmtCommit
        | protobuf::TransactionStmtKind::TransStmtRollback
            if exact_session_control_sql(sql).is_some() =>
        {
            let (query_type, operation, target, scope, signals) =
                analyze_transaction_control(default_db);
            Ok((
                query_type,
                operation,
                target,
                scope,
                signals,
                SqlCommandKind::TransactionControl,
            ))
        }
        protobuf::TransactionStmtKind::TransStmtSavepoint
        | protobuf::TransactionStmtKind::TransStmtRelease
        | protobuf::TransactionStmtKind::TransStmtRollbackTo
            if parse_transaction_action(sql).is_some() =>
        {
            let (query_type, operation, target, scope, signals) =
                analyze_transaction_control(default_db);
            let command_kind = match kind {
                protobuf::TransactionStmtKind::TransStmtSavepoint => SqlCommandKind::Savepoint,
                protobuf::TransactionStmtKind::TransStmtRelease => SqlCommandKind::ReleaseSavepoint,
                protobuf::TransactionStmtKind::TransStmtRollbackTo => {
                    SqlCommandKind::RollbackToSavepoint
                }
                _ => SqlCommandKind::TransactionControl,
            };
            Ok((query_type, operation, target, scope, signals, command_kind))
        }
        _ => Err(ClassificationError::Unsupported(
            "unsupported_session_control_shape".to_string(),
        )),
    }
}

fn analyze_pg_variable_set(
    set: &protobuf::VariableSetStmt,
    default_db: &str,
) -> Result<CommandAnalysisParts, ClassificationError> {
    let kind = protobuf::VariableSetKind::try_from(set.kind)
        .map_err(|_| ClassificationError::Unsupported("variable_set_kind".to_string()))?;
    let control = match kind {
        protobuf::VariableSetKind::VarResetAll => SessionParameterControl::ResetAll,
        protobuf::VariableSetKind::VarReset => SessionParameterControl::Reset {
            name: normalize_guc_name_part(&set.name),
        },
        protobuf::VariableSetKind::VarSetValue
        | protobuf::VariableSetKind::VarSetDefault
        | protobuf::VariableSetKind::VarSetCurrent
        | protobuf::VariableSetKind::VarSetMulti => SessionParameterControl::Set {
            name: normalize_guc_name_part(&set.name),
        },
        protobuf::VariableSetKind::Undefined => {
            return Err(ClassificationError::Unsupported(
                "unsupported_session_parameter_control".to_string(),
            ));
        }
    };
    ensure_session_parameter_control_allowed(&control)?;
    let (query_type, operation, target, scope, signals) =
        analyze_session_parameter_control(default_db, &control);
    Ok((
        query_type,
        operation,
        target,
        scope,
        signals,
        SqlCommandKind::SessionParameterControl,
    ))
}

fn analyze_pg_variable_show(
    show: &protobuf::VariableShowStmt,
    default_db: &str,
) -> Result<CommandAnalysisParts, ClassificationError> {
    let control = SessionParameterControl::Show {
        name: if show.name.eq_ignore_ascii_case("all") {
            None
        } else {
            Some(normalize_guc_name_part(&show.name))
        },
    };
    ensure_session_parameter_control_allowed(&control)?;
    let (query_type, operation, target, scope, signals) =
        analyze_session_parameter_control(default_db, &control);
    Ok((
        query_type,
        operation,
        target,
        scope,
        signals,
        SqlCommandKind::SessionParameterControl,
    ))
}

fn analyze_pg_ddl(
    node: &NodeEnum,
    default_db: &str,
) -> Result<(QueryType, Operation, SqlTarget, ScopeEstimate, Vec<String>), ClassificationError> {
    let kind =
        pg_ddl_kind(node).ok_or_else(|| ClassificationError::Unsupported(pg_node_name(node)))?;
    let mut signals = vec!["ddl_operation".to_string(), format!("ddl_{kind}")];
    let target = pg_ddl_target(node, default_db);
    add_table_classification_signals(&target, &mut signals);
    Ok((
        QueryType::Ddl,
        Operation::Ddl,
        target,
        ScopeEstimate::Unknown,
        signals,
    ))
}

fn pg_select_is_supported_read(select: &protobuf::SelectStmt) -> bool {
    if !select.values_lists.is_empty() {
        return false;
    }
    match protobuf::SetOperation::try_from(select.op) {
        Ok(protobuf::SetOperation::SetopNone) => true,
        Ok(protobuf::SetOperation::Undefined)
        | Ok(protobuf::SetOperation::SetopUnion)
        | Ok(protobuf::SetOperation::SetopExcept)
        | Ok(protobuf::SetOperation::SetopIntersect)
        | Err(_) => false,
    }
}

/// Inspect every CTE query in the complete protobuf AST. The pg_query `nodes()`
/// walker omits some fields (including VALUES and RETURNING), so use its derived
/// structural serialization rather than an incomplete list of expression forms.
/// SQL text and identifiers are scalar values and cannot create AST node tags.
fn pg_has_write_cte(node: &NodeEnum) -> Result<bool, ClassificationError> {
    let ast = serde_json::to_value(node)
        .map_err(|_| ClassificationError::Unsupported("cte_ast_serialization".to_string()))?;
    let mut pending = vec![&ast];
    while let Some(value) = pending.pop() {
        match value {
            serde_json::Value::Object(fields) => {
                if let Some(serde_json::Value::Object(query)) =
                    fields.get("ctequery").and_then(|query| query.get("node"))
                {
                    // PostgreSQL's CTE grammar permits SELECT or these DML
                    // statements. DDL cannot occur as a parsed CTE query.
                    if query.keys().any(|kind| {
                        matches!(
                            kind.as_str(),
                            "InsertStmt" | "UpdateStmt" | "DeleteStmt" | "MergeStmt"
                        )
                    }) {
                        return Ok(true);
                    }
                }
                pending.extend(fields.values());
            }
            serde_json::Value::Array(items) => pending.extend(items),
            _ => {}
        }
    }
    Ok(false)
}

fn pg_select_target(select: &protobuf::SelectStmt, default_db: &str) -> SqlTarget {
    select
        .from_clause
        .first()
        .and_then(|node| pg_table_target_from_node(node.node.as_ref(), default_db))
        .unwrap_or_else(|| default_target(default_db))
}

fn pg_table_target_from_node(node: Option<&NodeEnum>, default_db: &str) -> Option<SqlTarget> {
    match node {
        Some(NodeEnum::RangeVar(range)) => Some(range_var_to_target(range, default_db)),
        Some(NodeEnum::JoinExpr(join)) => join
            .larg
            .as_ref()
            .and_then(|node| pg_table_target_from_node(node.node.as_ref(), default_db))
            .or_else(|| {
                join.rarg
                    .as_ref()
                    .and_then(|node| pg_table_target_from_node(node.node.as_ref(), default_db))
            }),
        Some(NodeEnum::RangeSubselect(_)) => None,
        _ => None,
    }
}

fn range_var_to_target(range: &protobuf::RangeVar, default_db: &str) -> SqlTarget {
    if !range.catalogname.is_empty() {
        SqlTarget {
            db: Some(clean_identifier(&range.catalogname)),
            schema: Some(if range.schemaname.is_empty() {
                "public".to_string()
            } else {
                clean_identifier(&range.schemaname)
            }),
            table: Some(clean_identifier(&range.relname)),
        }
    } else if !range.schemaname.is_empty() {
        SqlTarget {
            db: Some(default_db.to_string()),
            schema: Some(clean_identifier(&range.schemaname)),
            table: Some(clean_identifier(&range.relname)),
        }
    } else {
        SqlTarget {
            db: Some(default_db.to_string()),
            schema: Some("public".to_string()),
            table: Some(clean_identifier(&range.relname)),
        }
    }
}

fn insert_values_row_count(insert: &protobuf::InsertStmt) -> Result<usize, ClassificationError> {
    let select = insert
        .select_stmt
        .as_ref()
        .and_then(|node| match node.node.as_ref() {
            Some(NodeEnum::SelectStmt(select)) => Some(select),
            _ => None,
        })
        .ok_or_else(|| ClassificationError::Ambiguous("insert_without_source".to_string()))?;
    if select.values_lists.is_empty() {
        return Err(ClassificationError::Unsupported(
            "unsupported_insert_shape".to_string(),
        ));
    }
    Ok(select.values_lists.len())
}

fn res_target_name(node: &Node) -> Option<&str> {
    match node.node.as_ref() {
        Some(NodeEnum::ResTarget(target)) if !target.name.is_empty() => Some(target.name.as_str()),
        _ => None,
    }
}

#[derive(Debug, Default)]
struct PgScopeConstraints {
    has_where: bool,
    has_tenant_id: bool,
    has_id: bool,
    broad: bool,
}

impl PgScopeConstraints {
    fn from_node(node: Option<&Node>) -> Self {
        let mut constraints = Self {
            has_where: node.is_some(),
            ..Self::default()
        };
        if let Some(node) = node.and_then(|node| node.node.as_ref()) {
            inspect_pg_scope_node(node, &mut constraints);
        }
        constraints
    }

    fn is_scoped(&self) -> bool {
        self.has_where && self.has_tenant_id && self.has_id && !self.broad
    }
}

fn inspect_pg_scope_node(node: &NodeEnum, constraints: &mut PgScopeConstraints) {
    match node {
        NodeEnum::BoolExpr(bool_expr) => match protobuf::BoolExprType::try_from(bool_expr.boolop) {
            Ok(protobuf::BoolExprType::AndExpr) => {
                for arg in &bool_expr.args {
                    if let Some(node) = arg.node.as_ref() {
                        inspect_pg_scope_node(node, constraints);
                    }
                }
            }
            Ok(protobuf::BoolExprType::OrExpr) | Ok(protobuf::BoolExprType::NotExpr) => {
                constraints.broad = true;
            }
            _ => {}
        },
        NodeEnum::AExpr(expr) => inspect_pg_aexpr(expr, constraints),
        NodeEnum::AConst(value) if value.isnull => {}
        NodeEnum::AConst(value) => {
            if matches!(
                value.val.as_ref(),
                Some(protobuf::a_const::Val::Boolval(value)) if value.boolval
            ) {
                constraints.broad = true;
            }
        }
        NodeEnum::TypeCast(cast) => {
            if let Some(inner) = cast.arg.as_ref().and_then(|node| node.node.as_ref()) {
                inspect_pg_scope_node(inner, constraints);
            }
        }
        NodeEnum::SubLink(_)
        | NodeEnum::FuncCall(_)
        | NodeEnum::NullTest(_)
        | NodeEnum::AArrayExpr(_) => constraints.broad = true,
        _ => {}
    }
}

fn inspect_pg_aexpr(expr: &protobuf::AExpr, constraints: &mut PgScopeConstraints) {
    let kind = protobuf::AExprKind::try_from(expr.kind).unwrap_or(protobuf::AExprKind::Undefined);
    if kind != protobuf::AExprKind::AexprOp {
        constraints.broad = true;
        return;
    }
    let op = operator_name(&expr.name);
    if op != Some("=") {
        constraints.broad = true;
        return;
    }
    let left = expr.lexpr.as_ref().and_then(|node| node.node.as_ref());
    let right = expr.rexpr.as_ref().and_then(|node| node.node.as_ref());
    let left_column = left.and_then(pg_column_name);
    let right_column = right.and_then(pg_column_name);
    if left_column.is_some() && right_column.is_some() {
        constraints.broad = true;
        return;
    }
    if let Some(column) = left_column.as_deref() {
        if right.is_some_and(is_pg_deterministic_scope_value) {
            mark_pg_scope_column(column, constraints);
        }
    }
    if let Some(column) = right_column.as_deref() {
        if left.is_some_and(is_pg_deterministic_scope_value) {
            mark_pg_scope_column(column, constraints);
        }
    }
}

fn operator_name(nodes: &[Node]) -> Option<&str> {
    nodes.iter().find_map(|node| match node.node.as_ref() {
        Some(NodeEnum::String(value)) => Some(value.sval.as_str()),
        _ => None,
    })
}

fn pg_column_name(node: &NodeEnum) -> Option<String> {
    match node {
        NodeEnum::ColumnRef(column) => {
            column
                .fields
                .iter()
                .rev()
                .find_map(|field| match field.node.as_ref() {
                    Some(NodeEnum::String(value)) => Some(clean_identifier(&value.sval)),
                    _ => None,
                })
        }
        _ => None,
    }
}

fn is_pg_deterministic_scope_value(node: &NodeEnum) -> bool {
    match node {
        NodeEnum::AConst(value) => !value.isnull,
        NodeEnum::ParamRef(_) => true,
        NodeEnum::TypeCast(cast) => cast
            .arg
            .as_ref()
            .and_then(|node| node.node.as_ref())
            .is_some_and(is_pg_deterministic_scope_value),
        _ => false,
    }
}

fn mark_pg_scope_column(column: &str, constraints: &mut PgScopeConstraints) {
    match column {
        "tenant_id" | "tenantid" => constraints.has_tenant_id = true,
        "id" => constraints.has_id = true,
        _ => {}
    }
}

/// Tenant scope column matches both the SQL convention (`tenant_id`) and the
/// camelCase spelling ORM mapping layers emit for the same column
/// (`tenantId`), normalized to lowercase by `clean_identifier`.
fn is_tenant_scope_column(column: &str) -> bool {
    matches!(column, "tenant_id" | "tenantid")
}

/// Actor scope column matches `actor`, `user_id`, and the camelCase ORM
/// spellings (`actorId`, `userId`) for the same actor references.
fn is_actor_scope_column(column: &str) -> bool {
    matches!(column, "actor" | "actorid" | "user_id" | "userid")
}

fn pg_scope_constraint_signals(constraints: &PgScopeConstraints, signals: &mut Vec<String>) {
    if constraints.has_tenant_id {
        signals.push("scope_has_tenant_id".to_string());
    } else {
        signals.push("missing_tenant_id".to_string());
    }
    if constraints.has_id {
        signals.push("scope_has_id".to_string());
    } else {
        signals.push("missing_id".to_string());
    }
    if constraints.broad {
        signals.push("broad_where".to_string());
    }
}

fn pg_ddl_kind(node: &NodeEnum) -> Option<&'static str> {
    match node {
        NodeEnum::DropStmt(_) | NodeEnum::DropdbStmt(_) | NodeEnum::DropRoleStmt(_) => Some("drop"),
        NodeEnum::TruncateStmt(_) => Some("truncate"),
        NodeEnum::AlterTableStmt(_)
        | NodeEnum::AlterRoleStmt(_)
        | NodeEnum::AlterDatabaseStmt(_)
        | NodeEnum::AlterDatabaseSetStmt(_) => Some("alter"),
        NodeEnum::CreateStmt(_)
        | NodeEnum::ViewStmt(_)
        | NodeEnum::IndexStmt(_)
        | NodeEnum::CreateSchemaStmt(_)
        | NodeEnum::CreatedbStmt(_)
        | NodeEnum::CreateFunctionStmt(_)
        | NodeEnum::CreateRoleStmt(_) => Some("create"),
        _ => None,
    }
}

fn pg_ddl_target(node: &NodeEnum, default_db: &str) -> SqlTarget {
    match node {
        NodeEnum::CreateStmt(stmt) => stmt
            .relation
            .as_ref()
            .map(|range| range_var_to_target(range, default_db))
            .unwrap_or_else(|| default_target(default_db)),
        NodeEnum::ViewStmt(stmt) => stmt
            .view
            .as_ref()
            .map(|range| range_var_to_target(range, default_db))
            .unwrap_or_else(|| default_target(default_db)),
        NodeEnum::IndexStmt(stmt) => stmt
            .relation
            .as_ref()
            .map(|range| range_var_to_target(range, default_db))
            .unwrap_or_else(|| default_target(default_db)),
        NodeEnum::AlterTableStmt(stmt) => stmt
            .relation
            .as_ref()
            .map(|range| range_var_to_target(range, default_db))
            .unwrap_or_else(|| default_target(default_db)),
        NodeEnum::TruncateStmt(stmt) => stmt
            .relations
            .first()
            .and_then(|node| match node.node.as_ref() {
                Some(NodeEnum::RangeVar(range)) => Some(range_var_to_target(range, default_db)),
                _ => None,
            })
            .unwrap_or_else(|| default_target(default_db)),
        NodeEnum::DropStmt(stmt) => drop_stmt_target(stmt, default_db),
        NodeEnum::CreatedbStmt(stmt) => SqlTarget {
            db: Some(clean_identifier(&stmt.dbname)),
            ..SqlTarget::default()
        },
        _ => default_target(default_db),
    }
}

fn drop_stmt_target(stmt: &protobuf::DropStmt, default_db: &str) -> SqlTarget {
    stmt.objects
        .first()
        .and_then(|node| match node.node.as_ref() {
            Some(NodeEnum::List(list)) => {
                let parts: Vec<String> = list
                    .items
                    .iter()
                    .filter_map(|item| match item.node.as_ref() {
                        Some(NodeEnum::String(value)) => Some(clean_identifier(&value.sval)),
                        _ => None,
                    })
                    .collect();
                target_from_parts(&parts, default_db)
            }
            _ => None,
        })
        .unwrap_or_else(|| default_target(default_db))
}

fn target_from_parts(parts: &[String], default_db: &str) -> Option<SqlTarget> {
    match parts {
        [table] => Some(SqlTarget {
            db: Some(default_db.to_string()),
            schema: Some("public".to_string()),
            table: Some(table.to_string()),
        }),
        [schema, table] => Some(SqlTarget {
            db: Some(default_db.to_string()),
            schema: Some(schema.to_string()),
            table: Some(table.to_string()),
        }),
        [db, schema, table, ..] => Some(SqlTarget {
            db: Some(db.to_string()),
            schema: Some(schema.to_string()),
            table: Some(table.to_string()),
        }),
        _ => None,
    }
}

fn pg_node_name(node: &NodeEnum) -> String {
    match node {
        NodeEnum::SelectStmt(_) => "select_stmt",
        NodeEnum::InsertStmt(_) => "insert_stmt",
        NodeEnum::UpdateStmt(_) => "update_stmt",
        NodeEnum::DeleteStmt(_) => "delete_stmt",
        NodeEnum::TransactionStmt(_) => "transaction_stmt",
        NodeEnum::VariableSetStmt(_) => "variable_set_stmt",
        NodeEnum::VariableShowStmt(_) => "variable_show_stmt",
        NodeEnum::PrepareStmt(_) => "prepare_stmt",
        NodeEnum::ExecuteStmt(_) => "execute_stmt",
        NodeEnum::DeallocateStmt(_) => "deallocate_stmt",
        NodeEnum::MergeStmt(_) => "merge_stmt",
        NodeEnum::CreateStmt(_) => "create_stmt",
        NodeEnum::ViewStmt(_) => "view_stmt",
        NodeEnum::IndexStmt(_) => "index_stmt",
        NodeEnum::CreateSchemaStmt(_) => "create_schema_stmt",
        NodeEnum::CreatedbStmt(_) => "createdb_stmt",
        NodeEnum::CreateFunctionStmt(_) => "create_function_stmt",
        NodeEnum::CreateRoleStmt(_) => "create_role_stmt",
        NodeEnum::DropStmt(_) => "drop_stmt",
        NodeEnum::DropdbStmt(_) => "dropdb_stmt",
        NodeEnum::DropRoleStmt(_) => "drop_role_stmt",
        NodeEnum::TruncateStmt(_) => "truncate_stmt",
        NodeEnum::AlterTableStmt(_) => "alter_table_stmt",
        NodeEnum::AlterRoleStmt(_) => "alter_role_stmt",
        NodeEnum::AlterDatabaseStmt(_) => "alter_database_stmt",
        NodeEnum::AlterDatabaseSetStmt(_) => "alter_database_set_stmt",
        _ => "unsupported_pg_ast_node",
    }
    .to_string()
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

pub const UNPARSEABLE_SQL_PLACEHOLDER: &str = axis_contract::masking::UNPARSEABLE_SQL_PLACEHOLDER;
pub(crate) const MAX_NORMALIZATION_INPUT_BYTES: usize = 262_144;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeSqlNormalization {
    pub sql_normalized: String,
    pub normalization_failed: bool,
}

pub fn normalize_sql_with_status(sql: &str) -> SafeSqlNormalization {
    if sql.len() > MAX_NORMALIZATION_INPUT_BYTES {
        return failed_sql_normalization();
    }
    let Ok(normalized) = normalize_and_parse(sql) else {
        return failed_sql_normalization();
    };
    if normalized.parse.stmts.len() != 1 {
        return failed_sql_normalization();
    }
    let Some(sql_normalized) = privacy_safe_normalized_sql(&normalized) else {
        return failed_sql_normalization();
    };
    SafeSqlNormalization {
        sql_normalized,
        normalization_failed: false,
    }
}

/// libpg_query only parameterizes constants for statement classes handled by
/// PostgreSQL's query normalization path. Utility/DDL nodes can be parsed
/// successfully while retaining their original literals, so this boundary is
/// deliberately an allowlist rather than a "parse succeeded" check.
fn privacy_safe_normalized_sql(normalized: &NormalizedStatement) -> Option<String> {
    let node = normalized
        .parse
        .stmts
        .first()?
        .stmt
        .as_ref()?
        .node
        .as_ref()?;
    if !pg_normalization_parameterizes_literals(node) {
        return None;
    }

    let sql = canonical_policy_normalized_sql(&normalized.pg_normalized);
    (!sql.is_empty()).then_some(sql)
}

fn pg_normalization_parameterizes_literals(node: &NodeEnum) -> bool {
    matches!(
        node,
        NodeEnum::SelectStmt(_)
            | NodeEnum::InsertStmt(_)
            | NodeEnum::UpdateStmt(_)
            | NodeEnum::DeleteStmt(_)
            | NodeEnum::MergeStmt(_)
            | NodeEnum::VariableSetStmt(_)
            | NodeEnum::CreateRoleStmt(_)
            | NodeEnum::AlterRoleStmt(_)
            | NodeEnum::CreateFunctionStmt(_)
            | NodeEnum::CreateSubscriptionStmt(_)
            | NodeEnum::DeclareCursorStmt(_)
            | NodeEnum::ExplainStmt(_)
    )
}

fn failed_sql_normalization() -> SafeSqlNormalization {
    SafeSqlNormalization {
        sql_normalized: UNPARSEABLE_SQL_PLACEHOLDER.to_string(),
        normalization_failed: true,
    }
}

pub fn normalize_sql(sql: &str) -> String {
    normalize_sql_with_status(sql).sql_normalized
}

pub fn fingerprint_sql(normalized_sql: &str) -> String {
    let hash = Sha256::digest(normalized_sql.as_bytes());
    format!("{:x}", hash)
}

#[derive(Debug, Clone, Default)]
struct StatementSegments {
    saw_statement_separator: bool,
    saw_empty_statement: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SplitState {
    Normal,
    SingleQuoted,
    DoubleQuoted,
    LineComment,
    BlockComment(usize),
    DollarQuoted(String),
}

fn split_postgres_statement_segments(sql: &str) -> StatementSegments {
    let mut result = StatementSegments::default();
    let mut state = SplitState::Normal;
    let mut segment_start = 0usize;
    let mut segment_has_code = false;
    let mut index = 0usize;

    while index < sql.len() {
        match &mut state {
            SplitState::Normal => {
                let rest = &sql[index..];
                if rest.starts_with("--") {
                    index += 2;
                    state = SplitState::LineComment;
                    continue;
                }
                if rest.starts_with("/*") {
                    index += 2;
                    state = SplitState::BlockComment(1);
                    continue;
                }
                if let Some(delimiter) = dollar_quote_delimiter_at(sql, index) {
                    segment_has_code = true;
                    index += delimiter.len();
                    state = SplitState::DollarQuoted(delimiter);
                    continue;
                }

                let ch = rest.chars().next().expect("valid char boundary");
                match ch {
                    ';' => {
                        result.saw_statement_separator = true;
                        push_statement_segment(
                            sql,
                            segment_start,
                            index,
                            segment_has_code,
                            true,
                            &mut result,
                        );
                        segment_start = index + ch.len_utf8();
                        segment_has_code = false;
                        index += ch.len_utf8();
                    }
                    '\'' => {
                        segment_has_code = true;
                        index += ch.len_utf8();
                        state = SplitState::SingleQuoted;
                    }
                    '"' => {
                        segment_has_code = true;
                        index += ch.len_utf8();
                        state = SplitState::DoubleQuoted;
                    }
                    _ => {
                        if !ch.is_whitespace() {
                            segment_has_code = true;
                        }
                        index += ch.len_utf8();
                    }
                }
            }
            SplitState::SingleQuoted => {
                let rest = &sql[index..];
                let ch = rest.chars().next().expect("valid char boundary");
                if ch == '\'' {
                    let next_index = index + ch.len_utf8();
                    if sql[next_index..].starts_with('\'') {
                        index = next_index + 1;
                    } else {
                        index = next_index;
                        state = SplitState::Normal;
                    }
                } else if ch == '\\' {
                    index += ch.len_utf8();
                    if index < sql.len() {
                        let escaped = sql[index..].chars().next().expect("valid char boundary");
                        index += escaped.len_utf8();
                    }
                } else {
                    index += ch.len_utf8();
                }
            }
            SplitState::DoubleQuoted => {
                let ch = sql[index..].chars().next().expect("valid char boundary");
                index += ch.len_utf8();
                if ch == '"' {
                    state = SplitState::Normal;
                }
            }
            SplitState::LineComment => {
                let ch = sql[index..].chars().next().expect("valid char boundary");
                index += ch.len_utf8();
                if matches!(ch, '\n' | '\r') {
                    state = SplitState::Normal;
                }
            }
            SplitState::BlockComment(depth) => {
                let rest = &sql[index..];
                if rest.starts_with("/*") {
                    *depth += 1;
                    index += 2;
                } else if rest.starts_with("*/") {
                    *depth = depth.saturating_sub(1);
                    index += 2;
                    if *depth == 0 {
                        state = SplitState::Normal;
                    }
                } else {
                    let ch = rest.chars().next().expect("valid char boundary");
                    index += ch.len_utf8();
                }
            }
            SplitState::DollarQuoted(delimiter) => {
                if sql[index..].starts_with(delimiter.as_str()) {
                    index += delimiter.len();
                    state = SplitState::Normal;
                } else {
                    let ch = sql[index..].chars().next().expect("valid char boundary");
                    index += ch.len_utf8();
                }
            }
        }
    }

    push_statement_segment(
        sql,
        segment_start,
        sql.len(),
        segment_has_code,
        false,
        &mut result,
    );

    result
}

fn push_statement_segment(
    sql: &str,
    start: usize,
    end: usize,
    has_code: bool,
    mark_empty: bool,
    result: &mut StatementSegments,
) {
    if !has_code
        && mark_empty
        && (result.saw_statement_separator || !sql[start..end].trim().is_empty())
    {
        result.saw_empty_statement = true;
    }
}

fn dollar_quote_delimiter_at(sql: &str, index: usize) -> Option<String> {
    let rest = sql.get(index..)?;
    let bytes = rest.as_bytes();
    if bytes.first() != Some(&b'$') {
        return None;
    }
    let mut len = 1usize;
    while bytes
        .get(len)
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        len += 1;
    }
    if bytes.get(len) == Some(&b'$') {
        Some(rest[..=len].to_string())
    } else {
        None
    }
}

fn ensure_session_parameter_control_allowed(
    control: &SessionParameterControl,
) -> Result<(), ClassificationError> {
    match control {
        SessionParameterControl::Set { name } | SessionParameterControl::Reset { name } => {
            if allowed_session_guc(name) {
                Ok(())
            } else {
                Err(ClassificationError::Unsupported(format!(
                    "disallowed_session_parameter:{name}"
                )))
            }
        }
        SessionParameterControl::ResetAll | SessionParameterControl::Show { .. } => Ok(()),
    }
}

pub(crate) fn allowed_session_guc(name: &str) -> bool {
    matches!(
        name,
        "application_name"
            | "client_encoding"
            | "client_min_messages"
            | "datestyle"
            | "extra_float_digits"
            | "timezone"
            | "standard_conforming_strings"
            | "statement_timeout"
            | "lock_timeout"
            | "idle_in_transaction_session_timeout"
    )
}

// Inspect structural fields, including VALUES and RETURNING omitted by nodes().
// Inspect only tagged FuncCall payloads; scalar SQL strings are never AST tags.
fn scan_function_calls(node: &NodeEnum) -> Result<(Vec<String>, bool), ClassificationError> {
    use super::pg_functions::{classify, FunctionClass};
    let ast = serde_json::to_value(node)
        .map_err(|_| ClassificationError::Unsupported("function_ast_serialization".into()))?;
    let mut pending = vec![&ast];
    let mut signals = Vec::new();
    let mut has_function_call = false;
    while let Some(value) = pending.pop() {
        match value {
            serde_json::Value::Object(fields) => {
                if let Some(payload) = fields.get("FuncCall") {
                    has_function_call = true;
                    let parts: Vec<String> = payload["funcname"]
                        .as_array()
                        .ok_or_else(|| {
                            ClassificationError::Unsupported("function_name_shape".into())
                        })?
                        .iter()
                        .map(|part| {
                            part.pointer("/node/String/sval")
                                .and_then(|v| v.as_str())
                                .map(str::to_owned)
                                .ok_or_else(|| {
                                    ClassificationError::Unsupported("function_name_shape".into())
                                })
                        })
                        .collect::<Result<_, _>>()?;
                    let class = classify(&parts);
                    if class == FunctionClass::Red {
                        return Err(ClassificationError::Unsupported(format!(
                            "unsafe_function_call:{}",
                            parts.join(".")
                        )));
                    }
                    // Preserve the existing validated GUC exception, only for builtin names.
                    if class == FunctionClass::SessionConfig {
                        let name = set_config_guc_name(payload)?;
                        if !allowed_session_guc(&name) {
                            return Err(ClassificationError::Unsupported(format!(
                                "disallowed_session_parameter:{name}"
                            )));
                        }
                        signals.push("session_parameter_control".into());
                        signals.push("session_parameter_set".into());
                        signals.push(format!("session_parameter:{name}"));
                    } else if class == FunctionClass::Opaque {
                        signals.push("opaque_function_call".into());
                    }
                }
                pending.extend(fields.values());
            }
            serde_json::Value::Array(items) => pending.extend(items),
            _ => {}
        }
    }
    Ok((signals, has_function_call))
}

fn set_config_guc_name(call: &serde_json::Value) -> Result<String, ClassificationError> {
    let constant = call.pointer("/args/0/node/AConst").ok_or_else(|| {
        ClassificationError::Unsupported(
            "disallowed_session_parameter:set_config_dynamic_guc".into(),
        )
    })?;
    if constant["isnull"] == false {
        if let Some(text) = constant.pointer("/val/Sval/sval").and_then(|v| v.as_str()) {
            return Ok(normalize_guc_name_part(text));
        }
    }
    Err(ClassificationError::Unsupported(
        "disallowed_session_parameter:set_config_non_string_guc".into(),
    ))
}

fn normalize_guc_name_part(raw: &str) -> String {
    raw.trim_matches(|ch| matches!(ch, '"' | '`' | '[' | ']' | ';'))
        .to_ascii_lowercase()
}

fn analyze_transaction_control(
    default_db: &str,
) -> (QueryType, Operation, SqlTarget, ScopeEstimate, Vec<String>) {
    (
        QueryType::Read,
        Operation::Read,
        SqlTarget {
            db: Some(default_db.to_string()),
            ..SqlTarget::default()
        },
        ScopeEstimate::Unknown,
        vec!["transaction_control".to_string()],
    )
}

fn analyze_session_control(
    default_db: &str,
) -> (QueryType, Operation, SqlTarget, ScopeEstimate, Vec<String>) {
    (
        QueryType::Read,
        Operation::Read,
        SqlTarget {
            db: Some(default_db.to_string()),
            ..SqlTarget::default()
        },
        ScopeEstimate::Unknown,
        vec!["session_control".to_string()],
    )
}

fn analyze_session_parameter_control(
    default_db: &str,
    control: &SessionParameterControl,
) -> (QueryType, Operation, SqlTarget, ScopeEstimate, Vec<String>) {
    let mut signals = vec!["session_parameter_control".to_string()];
    match control {
        SessionParameterControl::Set { name } => {
            signals.push("session_parameter_set".to_string());
            signals.push(format!("session_parameter:{name}"));
        }
        SessionParameterControl::Reset { name } => {
            signals.push("session_parameter_reset".to_string());
            signals.push(format!("session_parameter:{name}"));
        }
        SessionParameterControl::ResetAll => {
            signals.push("session_parameter_reset_all".to_string());
        }
        SessionParameterControl::Show { name } => {
            signals.push("session_parameter_show".to_string());
            if let Some(name) = name {
                signals.push(format!("session_parameter:{name}"));
            } else {
                signals.push("session_parameter:all".to_string());
            }
        }
    }
    (
        QueryType::Read,
        Operation::Read,
        SqlTarget {
            db: Some(default_db.to_string()),
            ..SqlTarget::default()
        },
        ScopeEstimate::Unknown,
        signals,
    )
}

fn analyze_prepared_lifecycle(
    default_db: &str,
) -> (QueryType, Operation, SqlTarget, ScopeEstimate, Vec<String>) {
    (
        QueryType::Read,
        Operation::Read,
        SqlTarget {
            db: Some(default_db.to_string()),
            ..SqlTarget::default()
        },
        ScopeEstimate::Unknown,
        vec!["prepared_statement_lifecycle".to_string()],
    )
}

fn derive_common_risk_signals(
    env: &str,
    operation: Operation,
    target: &SqlTarget,
    scope: ScopeEstimate,
    _normalized_sql: &str,
) -> Vec<String> {
    let mut signals = Vec::new();

    if env_is_production(env) && operation.is_write_path() {
        signals.push("prod_write".to_string());
    }
    if operation == Operation::Ddl {
        signals.push("ddl_operation".to_string());
    }
    if matches!(scope, ScopeEstimate::Batch)
        && matches!(operation, Operation::Update | Operation::Delete)
    {
        signals.push("bulk_operation".to_string());
    }
    if operation.is_write_path() && target.table.is_none() {
        signals.push("unknown_target".to_string());
    }
    if matches!(scope, ScopeEstimate::Unknown) && operation.is_write_path() {
        signals.push("unknown_scope".to_string());
    }
    if target
        .schema
        .as_ref()
        .is_some_and(|schema| !matches!(schema.as_str(), "public" | "dbo"))
    {
        signals.push("cross_schema".to_string());
    }

    signals
}

fn env_is_production(env: &str) -> bool {
    matches!(env.to_ascii_lowercase().as_str(), "prod" | "production")
}

fn add_table_classification_signals(target: &SqlTarget, signals: &mut Vec<String>) {
    if let Some(table) = target.table.as_deref() {
        if is_critical_table(table) {
            signals.push("critical_table".to_string());
        }
        if is_low_risk_insert_table(table) {
            signals.push("low_risk_table".to_string());
        }
    }
}

fn is_critical_table(table: &str) -> bool {
    matches!(
        table,
        "users"
            | "roles"
            | "permissions"
            | "payments"
            | "invoices"
            | "audit_log"
            | "approval_store"
            | "policy_config"
            | "admin_sessions"
    )
}

fn is_low_risk_insert_table(table: &str) -> bool {
    matches!(
        table,
        "customer_feedback" | "session_logs_temp" | "activity_heartbeat"
    )
}

fn default_target(default_db: &str) -> SqlTarget {
    SqlTarget {
        db: Some(default_db.to_string()),
        ..SqlTarget::default()
    }
}

fn clean_identifier(raw: impl AsRef<str>) -> String {
    raw.as_ref()
        .trim_matches(|ch| matches!(ch, '[' | ']' | '"' | '`' | ';'))
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::{
        analyze_sql, analyze_sql_statement_batch, classify_query, fingerprint_sql,
        normalize_sql_with_status, ClassificationError, Operation, ScopeEstimate, SqlCommandKind,
    };

    #[test]
    fn read_shapes_with_locking_or_write_semantics_are_classified_correctly() {
        let select_for_update =
            analyze_sql("SELECT * FROM accounts FOR UPDATE", "prod", "prod_main")
                .expect("select for update analysis");
        assert_eq!(select_for_update.operation, Operation::Read);
        assert!(select_for_update
            .risk_signals
            .contains(&"select_for_update".to_string()));

        let select_into = analyze_sql(
            "SELECT * INTO copied_accounts FROM accounts",
            "prod",
            "prod_main",
        )
        .expect("select into analysis");
        assert_eq!(select_into.operation, Operation::Ddl);
        assert_eq!(select_into.query_type, super::QueryType::Write);
        assert!(select_into
            .risk_signals
            .contains(&"select_into".to_string()));

        assert!(matches!(
            classify_query("CALL perform_write()"),
            Err(ClassificationError::Unsupported(_))
        ));
    }

    #[test]
    fn multi_statement_sql_is_rejected() {
        let result = classify_query("SELECT 1; UPDATE accounts SET name = 'alice' WHERE id = 1");

        assert!(matches!(
            result,
            Err(ClassificationError::MultipleStatements)
        ));
    }

    #[test]
    fn transaction_control_is_classified_as_read_control_traffic() {
        for sql in ["BEGIN", "COMMIT;", "ROLLBACK"] {
            let analysis = analyze_sql(sql, "prod", "prod_main").expect("transaction control");
            assert_eq!(analysis.operation, Operation::Read);
            assert!(analysis
                .risk_signals
                .contains(&"transaction_control".to_string()));
            assert_eq!(
                classify_query(sql).expect("classify"),
                super::QueryType::Read
            );
        }
    }

    #[test]
    fn deallocate_is_classified_as_read_session_control() {
        let analysis =
            analyze_sql("DEALLOCATE ALL", "prod", "prod_main").expect("deallocate session control");
        assert_eq!(analysis.operation, Operation::Read);
        assert!(analysis
            .risk_signals
            .contains(&"session_control".to_string()));
        assert_eq!(
            classify_query("DEALLOCATE ALL").expect("classify"),
            super::QueryType::Read
        );
    }

    fn assert_allowed_session_parameter(sql: &str) {
        let analysis = analyze_sql(sql, "prod", "prod_main").expect("session parameter allowed");
        assert_eq!(analysis.operation, Operation::Read);
        assert_eq!(
            analysis.command_kind,
            SqlCommandKind::SessionParameterControl
        );
        assert!(analysis
            .risk_signals
            .contains(&"session_parameter_control".to_string()));
        assert_eq!(
            classify_query(sql).expect("classify session parameter"),
            super::QueryType::Read
        );
    }

    fn assert_denied_session_parameter(sql: &str) {
        assert!(
            analyze_sql(sql, "prod", "prod_main").is_err(),
            "{sql:?} must fail closed"
        );
        assert!(
            classify_query(sql).is_err(),
            "{sql:?} must not classify as safe"
        );
    }

    #[test]
    fn test_set_application_name_is_allowed() {
        assert_allowed_session_parameter("SET application_name = 'PostgreSQL JDBC Driver'");
    }

    #[test]
    fn test_set_client_encoding_is_allowed() {
        assert_allowed_session_parameter("SET client_encoding TO 'UTF8'");
    }

    #[test]
    fn test_set_statement_timeout_is_allowed() {
        assert_allowed_session_parameter("SET statement_timeout = 5000");
    }

    #[test]
    fn test_set_search_path_is_denied() {
        assert_denied_session_parameter("SET search_path = public");
    }

    #[test]
    fn test_select_set_config_search_path_is_denied() {
        assert_denied_session_parameter(
            "SELECT pg_catalog.set_config('search_path', 'private,public', false)",
        );
        assert_denied_session_parameter(
            "SELECT set_config('search_path', 'private,public', false)",
        );
    }

    #[test]
    fn test_select_set_config_disallowed_gucs_are_denied() {
        assert_denied_session_parameter("SELECT set_config('role', 'admin', false)");
        assert_denied_session_parameter("SELECT set_config('row_security', 'off', false)");
        assert_denied_session_parameter("SELECT set_config('axis_unknown_guc', 'x', false)");
    }

    #[test]
    fn test_select_set_config_dynamic_guc_fails_closed() {
        assert_denied_session_parameter("SELECT set_config('search_' || 'path', 'private', false)");
        assert_denied_session_parameter("SELECT set_config(123, 'private', false)");
        assert_denied_session_parameter("SELECT set_config()");
    }

    #[test]
    fn test_set_config_in_from_where_or_cte_is_denied() {
        assert_denied_session_parameter(
            "SELECT * FROM set_config('search_path', 'private', false)",
        );
        assert_denied_session_parameter(
            "SELECT owner FROM accounts WHERE set_config('search_path', 'private', false) IS NOT NULL",
        );
        assert_denied_session_parameter(
            "WITH c AS (SELECT set_config('search_path', 'private', false)) SELECT * FROM c",
        );
    }

    #[test]
    fn test_select_set_config_whitelisted_guc_is_read_with_signals() {
        let analysis = analyze_sql(
            "SELECT pg_catalog.set_config('statement_timeout', '5000', false)",
            "prod",
            "prod_main",
        )
        .expect("whitelisted set_config");
        assert_eq!(analysis.query_type, super::QueryType::Read);
        assert_eq!(analysis.operation, Operation::Read);
        assert!(analysis
            .risk_signals
            .contains(&"session_parameter_control".to_string()));
        assert!(analysis
            .risk_signals
            .contains(&"session_parameter:statement_timeout".to_string()));
    }

    #[test]
    fn test_function_call_signal_marks_opaque_bodies() {
        let analysis =
            analyze_sql("SELECT public.evil_udf()", "prod", "prod_main").expect("function read");
        assert!(analysis.risk_signals.contains(&"function_call".to_string()));
        let plain = analyze_sql("SELECT owner FROM public.accounts", "prod", "prod_main")
            .expect("plain read");
        assert!(!plain.risk_signals.contains(&"function_call".to_string()));
    }

    #[test]
    fn test_set_config_does_not_downgrade_write_classification() {
        let analysis = analyze_sql(
            "UPDATE accounts SET owner = set_config('statement_timeout', '5000', false) WHERE id = 1",
            "prod",
            "prod_main",
        )
        .expect("update with whitelisted set_config");
        assert_eq!(analysis.query_type, super::QueryType::Write);
        assert_eq!(analysis.operation, Operation::Update);
        assert!(analysis
            .risk_signals
            .contains(&"session_parameter:statement_timeout".to_string()));
    }

    #[test]
    fn test_set_role_is_denied() {
        assert_denied_session_parameter("SET ROLE admin");
    }

    #[test]
    fn test_set_session_authorization_is_denied() {
        assert_denied_session_parameter("SET session_authorization = 'admin'");
    }

    #[test]
    fn test_set_row_security_off_is_denied() {
        assert_denied_session_parameter("SET row_security = off");
    }

    #[test]
    fn test_set_unknown_guc_is_denied_fail_closed() {
        assert_denied_session_parameter("SET axis_unknown_guc = 'x'");
    }

    #[test]
    fn test_set_local_scoped_uses_same_whitelist_as_set_session() {
        assert_allowed_session_parameter("SET LOCAL lock_timeout = '1s'");
        assert_allowed_session_parameter("SET SESSION lock_timeout = '1s'");
        assert_denied_session_parameter("SET LOCAL search_path = public");
    }

    #[test]
    fn test_reset_whitelisted_param_is_allowed() {
        assert_allowed_session_parameter("RESET statement_timeout");
    }

    #[test]
    fn test_reset_all_is_always_allowed() {
        assert_allowed_session_parameter("RESET ALL");
    }

    #[test]
    fn test_show_any_param_is_allowed_readonly() {
        assert_allowed_session_parameter("SHOW search_path");
        assert_allowed_session_parameter("SHOW role");
        assert_allowed_session_parameter("SHOW ALL");
    }

    #[test]
    fn test_set_does_not_use_prefix_matching_for_guc_names() {
        assert_denied_session_parameter("SET application_name_extra = 'x'");
        assert_denied_session_parameter("SET statement_timeout_ms = 100");
    }

    #[test]
    fn test_set_case_insensitive_guc_name_matching() {
        assert_allowed_session_parameter("SET DateStyle = 'ISO, MDY'");
        assert_allowed_session_parameter("SET TIME ZONE 'UTC'");
    }

    #[test]
    fn test_multistatement_set_application_name_then_set_role_denies_second_statement() {
        let result = analyze_sql_statement_batch(
            "SET application_name = 'axis'; SET ROLE admin",
            "prod",
            "prod_main",
        );
        assert!(matches!(result, Err(ClassificationError::Unsupported(_))));
    }

    #[test]
    fn test_multistatement_set_role_then_set_application_name_denies_both() {
        let result = analyze_sql_statement_batch(
            "SET ROLE admin; SET application_name = 'axis'",
            "prod",
            "prod_main",
        );
        assert!(matches!(result, Err(ClassificationError::Unsupported(_))));
    }

    #[test]
    fn test_classifier_allows_exact_begin() {
        assert_eq!(
            classify_query(" begin ; ").expect("classify begin"),
            super::QueryType::Read
        );
    }

    #[test]
    fn test_classifier_allows_exact_commit() {
        assert_eq!(
            classify_query("COMMIT").expect("classify commit"),
            super::QueryType::Read
        );
    }

    #[test]
    fn test_classifier_allows_exact_rollback() {
        assert_eq!(
            classify_query("ROLLBACK;").expect("classify rollback"),
            super::QueryType::Read
        );
    }

    #[test]
    fn test_classifier_allows_exact_deallocate_all() {
        assert_eq!(
            classify_query("deallocate all;").expect("classify deallocate all"),
            super::QueryType::Read
        );
    }

    #[test]
    fn test_classifier_rejects_begin_select_multistatement_passthrough() {
        assert!(matches!(
            classify_query("BEGIN; SELECT * FROM sensitive_table"),
            Err(ClassificationError::MultipleStatements)
        ));
    }

    #[test]
    fn test_classifier_rejects_commit_delete_multistatement_passthrough() {
        assert!(matches!(
            classify_query("COMMIT; DELETE FROM users"),
            Err(ClassificationError::MultipleStatements)
        ));
    }

    #[test]
    fn test_classifier_rejects_deallocate_all_drop_multistatement_passthrough() {
        assert!(matches!(
            classify_query("DEALLOCATE ALL; DROP TABLE users"),
            Err(ClassificationError::MultipleStatements)
        ));
    }

    #[test]
    fn test_classifier_rejects_begin_with_extra_tokens() {
        assert!(matches!(
            classify_query("BEGIN ISOLATION LEVEL SERIALIZABLE"),
            Err(ClassificationError::Unsupported(_)) | Err(ClassificationError::Parse(_))
        ));
        assert!(matches!(
            classify_query("BEGIN TRANSACTION"),
            Err(ClassificationError::Unsupported(_))
        ));
    }

    #[test]
    fn test_classifier_rejects_begin_with_comment_suffix() {
        assert!(matches!(
            classify_query("BEGIN -- comment"),
            Err(ClassificationError::Unsupported(_))
        ));
    }

    #[test]
    fn test_classifier_does_not_use_prefix_matching_for_session_control() {
        for sql in [
            "BEGIN DROP TABLE users",
            "COMMITTEE SELECT 1",
            "ROLLBACK; SELECT 1",
            "DEALLOCATE ALL /* comment */",
        ] {
            assert!(
                classify_query(sql).is_err(),
                "{sql:?} must not be classified as safe session control"
            );
        }
    }

    #[test]
    fn test_execute_wrapper_is_not_classified_as_safe_by_itself() {
        assert!(matches!(
            classify_query("EXECUTE risky(1)"),
            Err(ClassificationError::Unsupported(_))
        ));
    }

    #[test]
    fn test_savepoint_commands_are_not_prefix_passthrough() {
        for sql in [
            "SAVEPOINT axis_sp DROP TABLE users",
            "RELEASE SAVEPOINT axis_sp DROP TABLE users",
            "ROLLBACK TO SAVEPOINT axis_sp SELECT 1",
        ] {
            assert!(
                classify_query(sql).is_err(),
                "{sql:?} must not be classified as safe savepoint control"
            );
        }
    }

    #[test]
    fn test_savepoint_multistatement_does_not_bypass_policy() {
        for sql in [
            "SAVEPOINT axis_sp; DELETE FROM users",
            "RELEASE SAVEPOINT axis_sp; DELETE FROM users",
            "ROLLBACK TO SAVEPOINT axis_sp; DELETE FROM users",
        ] {
            assert!(
                classify_query(sql).is_err(),
                "{sql:?} must not bypass as savepoint control"
            );
        }
    }

    #[test]
    fn test_unparseable_sql_is_unknown_and_fails_closed_with_distinct_tag() {
        let failure = crate::pgwire::envelope::build_envelope(
            "SELECT * FROM",
            &crate::pgwire::envelope::PgwireSessionMetadata {
                session_id: "unit-session".to_string(),
                client_addr: "127.0.0.1:1".to_string(),
                target_database: None,
                unauthenticated_claimed_db_user: None,
                application_name_client_claimed: None,
            },
            crate::pgwire::state::PgSessionState::Idle,
            "prod_main",
        )
        .expect_err("unparseable SQL must fail closed");
        assert_eq!(failure.reason_code, "PARSE_REJECTED_UNTRUSTED_INPUT");
        assert_eq!(
            failure.matched_rule,
            "parser.parse_rejected_untrusted_input"
        );
        assert_eq!(failure.context.operation, Operation::Unknown);
        assert!(failure
            .context
            .risk_signals
            .contains(&"unsupported_sql_shape".to_string()));
    }

    #[test]
    fn scoped_update_requires_tenant_id_and_id() {
        let scoped = analyze_sql(
            "UPDATE orders SET status = 'shipped' WHERE id = 450 AND tenant_id = 'acme'",
            "prod",
            "prod_main",
        )
        .expect("scoped update");
        assert_eq!(scoped.scope, ScopeEstimate::Single);
        assert!(scoped
            .risk_signals
            .contains(&"scope_has_tenant_id".to_string()));
        assert!(scoped.risk_signals.contains(&"scope_has_id".to_string()));

        let broad = analyze_sql(
            "UPDATE orders SET status = 'cancelled' WHERE id = id",
            "prod",
            "prod_main",
        )
        .expect("broad update");
        assert_eq!(broad.scope, ScopeEstimate::Batch);
        assert!(broad
            .risk_signals
            .contains(&"missing_scope_for_write".to_string()));
    }

    #[test]
    fn insert_scope_is_derived_from_column_list() {
        let scoped = analyze_sql(
            "INSERT INTO customer_feedback (tenant_id, user_id, score) VALUES ('acme', 42, 5)",
            "prod",
            "prod_main",
        )
        .expect("scoped insert");
        assert_eq!(scoped.operation, Operation::Insert);
        assert!(scoped
            .risk_signals
            .contains(&"scope_has_tenant_id".to_string()));
        assert!(scoped
            .risk_signals
            .contains(&"scope_has_actor_or_user_id".to_string()));

        let missing = analyze_sql(
            "INSERT INTO customer_feedback (user_id, score) VALUES (42, 5)",
            "prod",
            "prod_main",
        )
        .expect("missing scoped insert");
        assert!(missing
            .risk_signals
            .contains(&"missing_scope_for_write".to_string()));
    }

    #[test]
    fn insert_scope_recognizes_orm_camelcase_columns() {
        let orm = analyze_sql(
            r#"INSERT INTO "public"."User" ("email","name","tenantId") VALUES ($1,$2,$3) RETURNING "id","email","name","tenantId""#,
            "prod",
            "prod_main",
        )
        .expect("prisma camelCase insert");
        assert_eq!(orm.operation, Operation::Insert);
        assert_eq!(orm.scope, ScopeEstimate::Single);
        assert!(orm
            .risk_signals
            .contains(&"scope_has_tenant_id".to_string()));
        assert!(!orm
            .risk_signals
            .contains(&"missing_scope_for_write".to_string()));
    }

    #[test]
    fn update_scope_recognizes_orm_camelcase_tenant_column() {
        let orm = analyze_sql(
            r#"UPDATE "public"."User" SET "name" = 'x' WHERE "id" = 7 AND "tenantId" = 1001"#,
            "prod",
            "prod_main",
        )
        .expect("prisma camelCase update");
        assert_eq!(orm.scope, ScopeEstimate::Single);
        assert!(orm
            .risk_signals
            .contains(&"scope_has_tenant_id".to_string()));
        assert!(orm.risk_signals.contains(&"scope_has_id".to_string()));
    }

    // ── Phase 1: failing tests (prove the bug before fix) ──

    #[test]
    fn select_into_is_classified_as_write_ddl_not_read() {
        let analysis = analyze_sql("SELECT * INTO new_table FROM accounts", "prod", "prod_main")
            .expect("select into");
        assert_eq!(analysis.operation, Operation::Ddl);
        assert_eq!(analysis.query_type, super::QueryType::Write);
        assert!(analysis.risk_signals.contains(&"select_into".to_string()));
        assert!(analysis.risk_signals.iter().any(|s| s == "ddl_operation"));
    }

    #[test]
    fn cte_write_is_classified_as_write_dml_not_read() {
        let analysis = analyze_sql(
            "WITH d AS (DELETE FROM accounts RETURNING *) SELECT * FROM d",
            "prod",
            "prod_main",
        )
        .expect("cte write");
        assert_eq!(analysis.operation, Operation::Dml);
        assert_eq!(analysis.query_type, super::QueryType::Write);
        assert!(analysis.risk_signals.contains(&"cte_write".to_string()));
        assert!(analysis.risk_signals.iter().any(|s| s == "prod_write"));
    }

    #[test]
    fn select_into_operation_is_write_path() {
        let analysis = analyze_sql("SELECT * INTO new_table FROM accounts", "prod", "prod_main")
            .expect("select into");
        assert!(analysis.operation.is_write_path());
    }

    #[test]
    fn cte_write_operation_is_write_path() {
        let analysis = analyze_sql(
            "WITH d AS (DELETE FROM accounts RETURNING *) SELECT * FROM d",
            "prod",
            "prod_main",
        )
        .expect("cte write");
        assert!(analysis.operation.is_write_path());
    }

    #[test]
    fn select_into_signal_preserved_as_metadata() {
        let analysis = analyze_sql("SELECT * INTO t FROM s", "prod", "prod_main").expect("into");
        assert!(analysis.risk_signals.contains(&"select_into".to_string()));
        assert_eq!(analysis.query_type, super::QueryType::Write);
    }

    #[test]
    fn cte_write_signal_preserved_as_metadata() {
        let analysis = analyze_sql(
            "WITH d AS (UPDATE accounts SET name = 'x' RETURNING *) SELECT * FROM d",
            "prod",
            "prod_main",
        )
        .expect("cte write");
        assert!(analysis.risk_signals.contains(&"cte_write".to_string()));
        assert_eq!(analysis.query_type, super::QueryType::Write);
    }

    // ── Phase 3: regression tests ──

    #[test]
    fn create_table_as_fails_closed_unsupported_shape() {
        assert!(analyze_sql(
            "CREATE TABLE t AS SELECT * FROM accounts",
            "prod",
            "prod_main",
        )
        .is_err());
    }

    #[test]
    fn merge_is_unsupported_and_fails_closed() {
        assert!(matches!(
            classify_query("MERGE INTO accounts USING src ON accounts.id = src.id WHEN MATCHED THEN UPDATE SET name = src.name"),
            Err(ClassificationError::Unsupported(_))
        ));
    }

    #[test]
    fn call_is_unsupported_and_fails_closed() {
        assert!(matches!(
            classify_query("CALL perform_write()"),
            Err(ClassificationError::Unsupported(_))
        ));
    }

    #[test]
    fn do_block_is_unsupported_and_fails_closed() {
        assert!(matches!(
            classify_query("DO $$ BEGIN DELETE FROM accounts; END $$"),
            Err(ClassificationError::Unsupported(_))
        ));
    }

    #[test]
    fn refresh_materialized_view_fails_closed_unsupported_shape() {
        assert!(analyze_sql("REFRESH MATERIALIZED VIEW my_view", "prod", "prod_main",).is_err());
    }

    #[test]
    fn copy_from_fails_closed_unsupported_shape() {
        assert!(analyze_sql(
            "COPY accounts FROM '/data/accounts.csv'",
            "prod",
            "prod_main",
        )
        .is_err());
    }

    #[test]
    fn nested_write_cte_is_write_dml() {
        let analysis = analyze_sql(
            "WITH a AS (WITH b AS (DELETE FROM accounts RETURNING *) SELECT * FROM b) SELECT * FROM a",
            "prod",
            "prod_main",
        )
        .expect("nested cte write");
        assert_eq!(analysis.operation, Operation::Dml);
        assert_eq!(analysis.query_type, super::QueryType::Write);
        assert!(analysis.risk_signals.contains(&"cte_write".to_string()));
    }

    #[test]
    fn multiple_write_cte_is_write_dml() {
        let analysis = analyze_sql(
            "WITH a AS (INSERT INTO t VALUES (1)), b AS (DELETE FROM t RETURNING *) SELECT * FROM b",
            "prod",
            "prod_main",
        )
        .expect("multiple cte write");
        assert_eq!(analysis.operation, Operation::Dml);
        assert_eq!(analysis.query_type, super::QueryType::Write);
    }

    #[test]
    fn select_for_update_stays_read_with_signal() {
        let analysis = analyze_sql("SELECT * FROM accounts FOR UPDATE", "prod", "prod_main")
            .expect("for update");
        assert_eq!(analysis.operation, Operation::Read);
        assert_eq!(analysis.query_type, super::QueryType::Read);
        assert!(analysis
            .risk_signals
            .contains(&"select_for_update".to_string()));
    }

    // ── Phase 4: negative tests (real reads stay Read) ──

    #[test]
    fn plain_select_is_read() {
        let analysis = analyze_sql("SELECT * FROM accounts", "prod", "prod_main").expect("select");
        assert_eq!(analysis.operation, Operation::Read);
        assert_eq!(analysis.query_type, super::QueryType::Read);
    }

    #[test]
    fn select_count_is_read() {
        let analysis =
            analyze_sql("SELECT COUNT(*) FROM accounts", "prod", "prod_main").expect("count");
        assert_eq!(analysis.operation, Operation::Read);
        assert_eq!(analysis.query_type, super::QueryType::Read);
    }

    #[test]
    fn select_with_join_is_read() {
        let analysis = analyze_sql(
            "SELECT a.name, b.total FROM accounts a JOIN orders b ON a.id = b.id",
            "prod",
            "prod_main",
        )
        .expect("join");
        assert_eq!(analysis.operation, Operation::Read);
        assert_eq!(analysis.query_type, super::QueryType::Read);
    }

    #[test]
    fn select_with_subquery_is_read() {
        let analysis = analyze_sql(
            "SELECT * FROM (SELECT id FROM accounts) sub",
            "prod",
            "prod_main",
        )
        .expect("subquery");
        assert_eq!(analysis.operation, Operation::Read);
        assert_eq!(analysis.query_type, super::QueryType::Read);
    }

    #[test]
    fn copy_to_stdout_fails_closed_unsupported_shape() {
        assert!(analyze_sql("COPY accounts TO STDOUT", "prod", "prod_main").is_err());
    }

    #[test]
    fn select_union_is_unsupported_and_fails_closed() {
        assert!(matches!(
            classify_query("SELECT id FROM accounts UNION SELECT id FROM users"),
            Err(ClassificationError::Unsupported(_))
        ));
    }

    #[test]
    fn cte_read_with_no_write_is_read() {
        let analysis = analyze_sql(
            "WITH cte AS (SELECT * FROM accounts) SELECT * FROM cte",
            "prod",
            "prod_main",
        )
        .expect("cte read");
        assert_eq!(analysis.operation, Operation::Read);
        assert_eq!(analysis.query_type, super::QueryType::Read);
        assert!(!analysis.risk_signals.contains(&"cte_write".to_string()));
    }

    #[test]
    fn privacy_normalization_corpus_never_returns_literals() {
        let long_sql = format!("SELECT '{}'", "long-secret".repeat(35_000));
        let corpus = vec![
            (
                "malformed",
                "SELECT 'malformed-secret".to_string(),
                vec!["malformed-secret"],
            ),
            (
                "line_comment",
                "SELECT 1 -- pass='line-secret'".to_string(),
                vec!["line-secret"],
            ),
            (
                "block_comment",
                "SELECT 1 /* pass='block-secret' */".to_string(),
                vec!["block-secret"],
            ),
            (
                "dollar_quote",
                "SELECT $$dollar-secret$$, $tag$tag-secret$tag$".to_string(),
                vec!["dollar-secret", "tag-secret"],
            ),
            (
                "escaped_nested_quote",
                "SELECT 'it''s nested-secret', E'escape\\\\-secret'".to_string(),
                vec!["nested-secret", "escape\\\\-secret"],
            ),
            (
                "unicode_escape",
                "SELECT U&'unicode-secret\\0061'".to_string(),
                vec!["unicode-secret"],
            ),
            ("very_long", long_sql, vec!["long-secret"]),
            (
                "copy_stdin",
                "COPY accounts FROM STDIN;\ncopy-secret\n\\.".to_string(),
                vec!["copy-secret"],
            ),
            (
                "multiple_statements",
                "SELECT 'first-secret'; SELECT 'second-secret'".to_string(),
                vec!["first-secret", "second-secret"],
            ),
        ];

        for (name, sql, literals) in corpus {
            let normalized = normalize_sql_with_status(&sql);
            let redacted = crate::audit::logger::redact_sql_for_evidence(&sql);
            for literal in literals {
                assert!(
                    !normalized.sql_normalized.contains(literal),
                    "{name}: normalized output leaked {literal}: {}",
                    normalized.sql_normalized
                );
                assert!(
                    !redacted.contains(literal),
                    "{name}: redacted output leaked {literal}: {redacted}"
                );
            }
            if normalized.normalization_failed {
                assert_eq!(normalized.sql_normalized, "<unparseable>", "{name}");
                assert_eq!(redacted, "<unparseable>", "{name}");
            }
            println!(
                "CORPUS_CASE={name} NORMALIZATION_FAILED={} NORMALIZED={} REDACTED={}",
                normalized.normalization_failed, normalized.sql_normalized, redacted
            );
        }
    }

    #[test]
    fn utility_fingerprint_compatibility_change_is_explicit() {
        let sql = "COMMENT ON TABLE t IS 's3cret'";
        let old_normalized = super::canonical_policy_normalized_sql(
            &pg_query::normalize(sql).expect("normalize utility SQL"),
        );
        let safe = normalize_sql_with_status(sql);
        let old_fingerprint = fingerprint_sql(&old_normalized);
        let new_fingerprint = fingerprint_sql(&safe.sql_normalized);

        assert!(old_normalized.contains("s3cret"));
        assert_eq!(safe.sql_normalized, "<unparseable>");
        assert_ne!(old_fingerprint, new_fingerprint);
        println!("OLD_NORMALIZED={old_normalized}");
        println!("OLD_FINGERPRINT={old_fingerprint}");
        println!("NEW_NORMALIZED={}", safe.sql_normalized);
        println!("NEW_FINGERPRINT={new_fingerprint}");
        println!("COMPATIBILITY=utility_fingerprints_changed");
    }
}
