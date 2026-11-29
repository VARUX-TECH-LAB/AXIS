use std::collections::{HashMap, VecDeque};
use std::fmt;

use pg_query::{protobuf, Node, NodeEnum, NodeRef};
use sha2::{Digest, Sha256};

use super::messages::{BindMessage, BoundParameterBytes, ExtendedProtocolError};
use super::statement::StatementState;
use crate::gate::ast_normalizer::{normalize_and_parse, strict_utf8_to_string};
use crate::gate::classifier::{
    analyze_sql, fingerprint_sql, normalize_sql, ClassificationError, SqlAnalysis,
};

const DEFAULT_TEMPLATE_CACHE_CAPACITY: usize = 256;
const OID_BOOL: u32 = 16;
const OID_INT8: u32 = 20;
const OID_INT2: u32 = 21;
const OID_INT4: u32 = 23;
const OID_TEXT: u32 = 25;
const OID_OID: u32 = 26;
const OID_FLOAT4: u32 = 700;
const OID_FLOAT8: u32 = 701;
const OID_BPCHAR: u32 = 1042;
const OID_VARCHAR: u32 = 1043;
const OID_DATE: u32 = 1082;
const OID_TIMESTAMP: u32 = 1114;
const OID_TIMESTAMPTZ: u32 = 1184;
const OID_NUMERIC: u32 = 1700;
const OID_UUID: u32 = 2950;

#[derive(Debug, Clone)]
pub struct ParsedTemplateCache {
    capacity: usize,
    entries: HashMap<String, protobuf::ParseResult>,
    order: VecDeque<String>,
}

impl Default for ParsedTemplateCache {
    fn default() -> Self {
        Self::new(DEFAULT_TEMPLATE_CACHE_CAPACITY)
    }
}

impl ParsedTemplateCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get_or_parse(
        &mut self,
        sql_template: &str,
        parameter_type_oids: &[u32],
    ) -> Result<protobuf::ParseResult, ExtendedProtocolError> {
        let key = template_cache_key(sql_template, parameter_type_oids);
        if let Some(parse) = self.entries.get(&key).cloned() {
            self.touch(&key);
            return Ok(parse);
        }

        let normalized = normalize_and_parse(sql_template)
            .map_err(|_| ExtendedProtocolError::new("PARSE_REJECTED_UNTRUSTED_INPUT"))?;
        let parse = normalized.parse;
        self.entries.insert(key.clone(), parse.clone());
        self.order.push_back(key);
        while self.entries.len() > self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.entries.remove(&evicted);
            }
        }
        Ok(parse)
    }

    fn touch(&mut self, key: &str) {
        if let Some(position) = self.order.iter().position(|candidate| candidate == key) {
            let Some(existing) = self.order.remove(position) else {
                return;
            };
            self.order.push_back(existing);
        }
    }
}

#[derive(Clone, PartialEq)]
enum TypedParameterValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(String),
    Text(String),
}

impl fmt::Debug for TypedParameterValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("Null"),
            Self::Bool(_) => f.write_str("Bool(<redacted>)"),
            Self::Int(_) => f.write_str("Int(<redacted>)"),
            Self::Float(_) => f.write_str("Float(<redacted>)"),
            Self::Text(value) => f
                .debug_struct("Text")
                .field("len", &value.len())
                .field("value", &"<redacted>")
                .finish(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedBindAnalysis {
    pub analysis: SqlAnalysis,
    pub parameter_types_inferred: bool,
    pub effective_parameter_type_oids: Vec<u32>,
}

pub fn analyze_bind_with_typed_parameters(
    cache: &mut ParsedTemplateCache,
    statement: &StatementState,
    bind: &BindMessage,
    env: &str,
    default_db: &str,
) -> Result<ResolvedBindAnalysis, ExtendedProtocolError> {
    let mut parse = cache.get_or_parse(&statement.sql_template, &statement.parameter_type_oids)?;
    let (effective_parameter_type_oids, parameter_types_inferred) =
        resolve_parameter_type_oids(&parse, &statement.parameter_type_oids, bind.parameter_count);
    let typed_parameters = decode_typed_parameters(
        &effective_parameter_type_oids,
        bind,
        parameter_types_inferred,
    )?;
    let max_param = max_param_ref_number(&parse)?;
    if max_param > typed_parameters.len() {
        return Err(ExtendedProtocolError::new("bind_parameter_count_mismatch"));
    }

    let param_ref_count = deep_param_ref_count(&parse);
    let replaced = substitute_parameters(&mut parse, &typed_parameters)?;
    if replaced != param_ref_count {
        return Err(ExtendedProtocolError::new(
            "unsupported_bind_parameter_ast_shape",
        ));
    }
    if deep_param_ref_count(&parse) != 0 {
        return Err(ExtendedProtocolError::new("unresolved_bind_parameter_ref"));
    }

    let resolved_sql = parse
        .deparse()
        .map_err(|_| ExtendedProtocolError::new("PARSE_REJECTED_UNTRUSTED_INPUT"))?;
    let mut analysis =
        analyze_sql(&resolved_sql, env, default_db).map_err(classification_to_protocol_error)?;

    let template_normalized = normalize_sql(&statement.sql_template);
    analysis.sql_normalized = template_normalized.clone();
    analysis.sql_fingerprint = fingerprint_sql(&format!(
        "extended-template:{template_normalized}:params:{}",
        bind.parameters_hash
    ));

    Ok(ResolvedBindAnalysis {
        analysis,
        parameter_types_inferred,
        effective_parameter_type_oids,
    })
}

fn classification_to_protocol_error(error: ClassificationError) -> ExtendedProtocolError {
    ExtendedProtocolError::new(match error {
        ClassificationError::Empty => "empty_sql".to_string(),
        ClassificationError::MultipleStatements => "multi_statement_rejected".to_string(),
        ClassificationError::Parse(_) => "PARSE_REJECTED_UNTRUSTED_INPUT".to_string(),
        ClassificationError::Ambiguous(_) => "ambiguous_classification".to_string(),
        ClassificationError::Unsupported(kind)
            if kind.contains("write-like") || kind.contains("locking") =>
        {
            "unsafe_read_shape".to_string()
        }
        ClassificationError::Unsupported(kind)
            if kind.starts_with("disallowed_session_parameter:") =>
        {
            kind
        }
        ClassificationError::Unsupported(_) => "unsupported_sql_shape".to_string(),
    })
}

fn template_cache_key(sql_template: &str, parameter_type_oids: &[u32]) -> String {
    let mut hash = Sha256::new();
    hash.update(sql_template.as_bytes());
    hash.update([0]);
    for oid in parameter_type_oids {
        hash.update(oid.to_be_bytes());
    }
    format!("sha256:{:x}", hash.finalize())
}

fn resolve_parameter_type_oids(
    parse: &protobuf::ParseResult,
    provided: &[u32],
    parameter_count: usize,
) -> (Vec<u32>, bool) {
    let cast_oids = collect_cast_context_oids(parse);
    let mut effective = Vec::with_capacity(parameter_count);
    let mut inferred = false;
    for index in 0..parameter_count {
        let oid = provided.get(index).copied().unwrap_or(0);
        if oid != 0 {
            effective.push(oid);
            continue;
        }
        let from_cast = cast_oids
            .get(&((index + 1) as u32))
            .copied()
            .unwrap_or(OID_TEXT);
        effective.push(from_cast);
        inferred = true;
    }
    (effective, inferred)
}

fn collect_cast_context_oids(parse: &protobuf::ParseResult) -> HashMap<u32, u32> {
    let mut inferred = HashMap::new();
    for (node_ref, _, _, _) in parse.nodes() {
        let NodeRef::TypeCast(cast) = node_ref else {
            continue;
        };
        let Some(arg) = cast.arg.as_deref() else {
            continue;
        };
        let Some(NodeEnum::ParamRef(param)) = arg.node.as_ref() else {
            continue;
        };
        if param.number <= 0 {
            continue;
        }
        let Some(oid) = cast.type_name.as_ref().and_then(type_name_to_oid) else {
            continue;
        };
        inferred.entry(param.number as u32).or_insert(oid);
    }
    inferred
}

fn type_name_to_oid(type_name: &protobuf::TypeName) -> Option<u32> {
    let name = type_name
        .names
        .iter()
        .rev()
        .find_map(|node| match node.node.as_ref() {
            Some(NodeEnum::String(value)) => Some(value.sval.to_ascii_lowercase()),
            _ => None,
        })?;
    match name.as_str() {
        "bool" => Some(OID_BOOL),
        "int2" => Some(OID_INT2),
        "int4" => Some(OID_INT4),
        "int8" => Some(OID_INT8),
        "oid" => Some(OID_OID),
        "float4" => Some(OID_FLOAT4),
        "float8" => Some(OID_FLOAT8),
        "numeric" => Some(OID_NUMERIC),
        "text" => Some(OID_TEXT),
        "bpchar" => Some(OID_BPCHAR),
        "varchar" => Some(OID_VARCHAR),
        "date" => Some(OID_DATE),
        "timestamp" => Some(OID_TIMESTAMP),
        "timestamptz" => Some(OID_TIMESTAMPTZ),
        "uuid" => Some(OID_UUID),
        _ => None,
    }
}

fn decode_typed_parameters(
    effective_parameter_type_oids: &[u32],
    bind: &BindMessage,
    parameter_types_inferred: bool,
) -> Result<Vec<TypedParameterValue>, ExtendedProtocolError> {
    if bind.parameter_values.len() != bind.parameter_count {
        return Err(ExtendedProtocolError::new("bind_parameter_count_mismatch"));
    }
    if effective_parameter_type_oids.len() != bind.parameter_count {
        return Err(ExtendedProtocolError::new("bind_parameter_count_mismatch"));
    }

    bind.parameter_values
        .iter()
        .zip(effective_parameter_type_oids.iter().copied())
        .map(|(value, oid)| decode_typed_parameter(oid, value, parameter_types_inferred))
        .collect()
}

fn decode_typed_parameter(
    oid: u32,
    value: &BoundParameterBytes,
    parameter_types_inferred: bool,
) -> Result<TypedParameterValue, ExtendedProtocolError> {
    match value {
        BoundParameterBytes::Null => Ok(TypedParameterValue::Null),
        BoundParameterBytes::Value {
            format_code: 0,
            bytes,
        } => decode_text_parameter(oid, bytes),
        BoundParameterBytes::Value {
            format_code: 1,
            bytes,
        } => decode_binary_parameter(oid, bytes, parameter_types_inferred),
        BoundParameterBytes::Value { .. } => Err(ExtendedProtocolError::new(
            "invalid_bind_parameter_format_code",
        )),
    }
}

/// Binary-parameter heuristic for drivers that send values in binary format
/// without declaring parameter type OIDs in the Parse message (Prisma does
/// this for LIMIT/OFFSET and integer columns). The bind value format is a
/// length-delimited byte string, so a value whose length matches a fixed-size
/// integer encoding and round-trips through it is decoded numerically instead
/// of being treated as text. Only applied when the effective OID was inferred
/// (defaulted), so an explicit client-declared type is never overridden.
fn sniff_binary_integer(bytes: &[u8]) -> Option<TypedParameterValue> {
    match bytes.len() {
        2 => Some(TypedParameterValue::Int(
            i16::from_be_bytes([bytes[0], bytes[1]]) as i64,
        )),
        4 => Some(TypedParameterValue::Int(i32::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]) as i64)),
        8 => Some(TypedParameterValue::Int(i64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))),
        _ => None,
    }
}

fn decode_text_parameter(
    oid: u32,
    bytes: &[u8],
) -> Result<TypedParameterValue, ExtendedProtocolError> {
    let text = strict_utf8_to_string(bytes)
        .map_err(|_| ExtendedProtocolError::new("PARSE_REJECTED_UNTRUSTED_INPUT"))?;
    match oid {
        OID_BOOL => parse_bool_text(&text).map(TypedParameterValue::Bool),
        OID_INT2 | OID_INT4 | OID_INT8 | OID_OID => text
            .parse::<i64>()
            .map(TypedParameterValue::Int)
            .map_err(|_| ExtendedProtocolError::new("invalid_bind_parameter_value")),
        OID_FLOAT4 | OID_FLOAT8 | OID_NUMERIC => parse_numeric_text(&text),
        OID_TEXT | OID_BPCHAR | OID_VARCHAR | OID_DATE | OID_TIMESTAMP | OID_TIMESTAMPTZ
        | OID_UUID => Ok(TypedParameterValue::Text(text)),
        _ => Err(ExtendedProtocolError::new("unsupported_bind_parameter_oid")),
    }
}

fn decode_binary_parameter(
    oid: u32,
    bytes: &[u8],
    parameter_types_inferred: bool,
) -> Result<TypedParameterValue, ExtendedProtocolError> {
    match oid {
        OID_BOOL if bytes.len() == 1 => Ok(TypedParameterValue::Bool(bytes[0] != 0)),
        OID_INT2 if bytes.len() == 2 => {
            Ok(TypedParameterValue::Int(
                i16::from_be_bytes([bytes[0], bytes[1]]) as i64,
            ))
        }
        OID_INT4 | OID_OID if bytes.len() == 4 => Ok(TypedParameterValue::Int(
            i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as i64,
        )),
        OID_INT8 if bytes.len() == 8 => Ok(TypedParameterValue::Int(i64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))),
        OID_FLOAT4 if bytes.len() == 4 => {
            let value =
                f32::from_bits(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
            finite_float(value as f64)
        }
        OID_FLOAT8 if bytes.len() == 8 => {
            let value = f64::from_bits(u64::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]));
            finite_float(value)
        }
        OID_TEXT | OID_BPCHAR | OID_VARCHAR | OID_DATE | OID_TIMESTAMP | OID_TIMESTAMPTZ
        | OID_UUID => {
            if parameter_types_inferred && oid == OID_TEXT {
                if let Some(sniffed) = sniff_binary_integer(bytes) {
                    return Ok(sniffed);
                }
            }
            strict_utf8_to_string(bytes)
                .map(TypedParameterValue::Text)
                .map_err(|_| ExtendedProtocolError::new("PARSE_REJECTED_UNTRUSTED_INPUT"))
        }
        _ => Err(ExtendedProtocolError::new("unsupported_bind_parameter_oid")),
    }
}

fn parse_bool_text(value: &str) -> Result<bool, ExtendedProtocolError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "t" | "true" | "1" | "yes" | "on" => Ok(true),
        "f" | "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(ExtendedProtocolError::new("invalid_bind_parameter_value")),
    }
}

fn parse_numeric_text(value: &str) -> Result<TypedParameterValue, ExtendedProtocolError> {
    if value.parse::<f64>().is_ok_and(|parsed| parsed.is_finite()) {
        Ok(TypedParameterValue::Float(value.to_string()))
    } else {
        Err(ExtendedProtocolError::new("invalid_bind_parameter_value"))
    }
}

fn finite_float(value: f64) -> Result<TypedParameterValue, ExtendedProtocolError> {
    if value.is_finite() {
        Ok(TypedParameterValue::Float(value.to_string()))
    } else {
        Err(ExtendedProtocolError::new("invalid_bind_parameter_value"))
    }
}

fn max_param_ref_number(parse: &protobuf::ParseResult) -> Result<usize, ExtendedProtocolError> {
    parse
        .nodes()
        .into_iter()
        .filter_map(|(node, _, _, _)| match node {
            NodeRef::ParamRef(param) => usize::try_from(param.number).ok(),
            _ => None,
        })
        .max()
        .map(Ok)
        .unwrap_or(Ok(0))
}

fn deep_param_ref_count(parse: &protobuf::ParseResult) -> usize {
    parse
        .stmts
        .iter()
        .filter_map(|raw| raw.stmt.as_ref())
        .filter_map(|stmt| stmt.node.as_ref())
        .map(deep_param_ref_count_node)
        .sum()
}

/// Recursive walker that mirrors `substitute_node` traversal so the count of
/// bind parameter references always matches the positions substitution can
/// reach. `ParseResult::nodes()` skips some boxed node positions (notably
/// `SelectStmt.limit_offset` / `limit_count`), which would otherwise make
/// Prisma `LIMIT $1 OFFSET $2` templates fail the replaced-vs-count check.
fn deep_param_ref_count_node(node: &NodeEnum) -> usize {
    match node {
        NodeEnum::ParamRef(param) if param.number > 0 => 1,
        NodeEnum::SelectStmt(stmt) => deep_param_ref_count_select(stmt),
        NodeEnum::InsertStmt(stmt) => {
            deep_param_ref_count_vec(&stmt.cols)
                + deep_param_ref_count_opt(&stmt.select_stmt)
                + stmt
                    .on_conflict_clause
                    .as_deref()
                    .map(deep_param_ref_count_on_conflict)
                    .unwrap_or(0)
                + deep_param_ref_count_vec(&stmt.returning_list)
                + deep_param_ref_count_with(&stmt.with_clause)
        }
        NodeEnum::UpdateStmt(stmt) => {
            deep_param_ref_count_vec(&stmt.target_list)
                + deep_param_ref_count_opt(&stmt.where_clause)
                + deep_param_ref_count_vec(&stmt.from_clause)
                + deep_param_ref_count_vec(&stmt.returning_list)
                + deep_param_ref_count_with(&stmt.with_clause)
        }
        NodeEnum::DeleteStmt(stmt) => {
            deep_param_ref_count_vec(&stmt.using_clause)
                + deep_param_ref_count_opt(&stmt.where_clause)
                + deep_param_ref_count_vec(&stmt.returning_list)
                + deep_param_ref_count_with(&stmt.with_clause)
        }
        NodeEnum::AExpr(expr) => {
            deep_param_ref_count_opt(&expr.lexpr) + deep_param_ref_count_opt(&expr.rexpr)
        }
        NodeEnum::BoolExpr(expr) => deep_param_ref_count_vec(&expr.args),
        NodeEnum::TypeCast(cast) => deep_param_ref_count_opt(&cast.arg),
        NodeEnum::CollateClause(clause) => deep_param_ref_count_opt(&clause.arg),
        NodeEnum::FuncCall(call) => {
            deep_param_ref_count_vec(&call.args)
                + deep_param_ref_count_vec(&call.agg_order)
                + deep_param_ref_count_opt(&call.agg_filter)
                + call
                    .over
                    .as_deref()
                    .map(deep_param_ref_count_window)
                    .unwrap_or(0)
        }
        NodeEnum::AIndirection(indirection) => {
            deep_param_ref_count_opt(&indirection.arg)
                + deep_param_ref_count_vec(&indirection.indirection)
        }
        NodeEnum::AIndices(indices) => {
            deep_param_ref_count_opt(&indices.lidx) + deep_param_ref_count_opt(&indices.uidx)
        }
        NodeEnum::AArrayExpr(array) => deep_param_ref_count_vec(&array.elements),
        NodeEnum::ArrayExpr(array) => deep_param_ref_count_vec(&array.elements),
        NodeEnum::ResTarget(target) => {
            deep_param_ref_count_opt(&target.val) + deep_param_ref_count_vec(&target.indirection)
        }
        NodeEnum::MultiAssignRef(reference) => deep_param_ref_count_opt(&reference.source),
        NodeEnum::SortBy(sort) => deep_param_ref_count_opt(&sort.node),
        NodeEnum::List(list) => deep_param_ref_count_vec(&list.items),
        NodeEnum::SubLink(link) => {
            deep_param_ref_count_opt(&link.testexpr) + deep_param_ref_count_opt(&link.subselect)
        }
        NodeEnum::NullTest(test) => deep_param_ref_count_opt(&test.arg),
        NodeEnum::BooleanTest(test) => deep_param_ref_count_opt(&test.arg),
        NodeEnum::CaseExpr(expr) => {
            deep_param_ref_count_opt(&expr.arg)
                + deep_param_ref_count_vec(&expr.args)
                + deep_param_ref_count_opt(&expr.defresult)
        }
        NodeEnum::CaseWhen(when) => {
            deep_param_ref_count_opt(&when.expr) + deep_param_ref_count_opt(&when.result)
        }
        NodeEnum::RowExpr(row) => deep_param_ref_count_vec(&row.args),
        NodeEnum::RowCompareExpr(row) => {
            deep_param_ref_count_vec(&row.largs) + deep_param_ref_count_vec(&row.rargs)
        }
        NodeEnum::CoalesceExpr(expr) => deep_param_ref_count_vec(&expr.args),
        NodeEnum::MinMaxExpr(expr) => deep_param_ref_count_vec(&expr.args),
        NodeEnum::JoinExpr(join) => {
            deep_param_ref_count_opt(&join.larg)
                + deep_param_ref_count_opt(&join.rarg)
                + deep_param_ref_count_opt(&join.quals)
        }
        NodeEnum::FromExpr(from) => {
            deep_param_ref_count_vec(&from.fromlist) + deep_param_ref_count_opt(&from.quals)
        }
        NodeEnum::RangeSubselect(subselect) => deep_param_ref_count_opt(&subselect.subquery),
        NodeEnum::RangeFunction(function) => deep_param_ref_count_vec(&function.functions),
        NodeEnum::CommonTableExpr(cte) => deep_param_ref_count_opt(&cte.ctequery),
        NodeEnum::CreateTableAsStmt(stmt) => deep_param_ref_count_opt(&stmt.query),
        NodeEnum::ViewStmt(stmt) => deep_param_ref_count_opt(&stmt.query),
        NodeEnum::CallStmt(stmt) => stmt
            .funccall
            .as_deref()
            .map(|call| deep_param_ref_count_vec(&call.args))
            .unwrap_or(0),
        NodeEnum::CopyStmt(stmt) => deep_param_ref_count_opt(&stmt.query),
        NodeEnum::MergeStmt(stmt) => deep_param_ref_count_vec(&stmt.merge_when_clauses),
        NodeEnum::MergeWhenClause(clause) => {
            deep_param_ref_count_opt(&clause.condition)
                + deep_param_ref_count_vec(&clause.target_list)
                + deep_param_ref_count_vec(&clause.values)
        }
        NodeEnum::MergeAction(action) => {
            deep_param_ref_count_opt(&action.qual) + deep_param_ref_count_vec(&action.target_list)
        }
        _ => 0,
    }
}

fn deep_param_ref_count_select(stmt: &protobuf::SelectStmt) -> usize {
    deep_param_ref_count_vec(&stmt.distinct_clause)
        + deep_param_ref_count_vec(&stmt.target_list)
        + deep_param_ref_count_vec(&stmt.from_clause)
        + deep_param_ref_count_opt(&stmt.where_clause)
        + deep_param_ref_count_vec(&stmt.group_clause)
        + deep_param_ref_count_opt(&stmt.having_clause)
        + deep_param_ref_count_vec(&stmt.window_clause)
        + deep_param_ref_count_vec(&stmt.values_lists)
        + deep_param_ref_count_vec(&stmt.sort_clause)
        + deep_param_ref_count_opt(&stmt.limit_offset)
        + deep_param_ref_count_opt(&stmt.limit_count)
        + deep_param_ref_count_vec(&stmt.locking_clause)
        + deep_param_ref_count_with(&stmt.with_clause)
        + deep_param_ref_count_box_select(&stmt.larg)
        + deep_param_ref_count_box_select(&stmt.rarg)
}

fn deep_param_ref_count_box_select(stmt: &Option<Box<protobuf::SelectStmt>>) -> usize {
    stmt.as_deref()
        .map(deep_param_ref_count_select)
        .unwrap_or(0)
}

fn deep_param_ref_count_with(clause: &Option<protobuf::WithClause>) -> usize {
    clause
        .as_ref()
        .map(|with| deep_param_ref_count_vec(&with.ctes))
        .unwrap_or(0)
}

fn deep_param_ref_count_window(window: &protobuf::WindowDef) -> usize {
    deep_param_ref_count_vec(&window.partition_clause)
        + deep_param_ref_count_vec(&window.order_clause)
        + deep_param_ref_count_opt(&window.start_offset)
        + deep_param_ref_count_opt(&window.end_offset)
}

fn deep_param_ref_count_on_conflict(conflict: &protobuf::OnConflictClause) -> usize {
    deep_param_ref_count_vec(&conflict.target_list)
        + deep_param_ref_count_opt(&conflict.where_clause)
        + conflict
            .infer
            .as_deref()
            .map(|infer| {
                deep_param_ref_count_vec(&infer.index_elems)
                    + deep_param_ref_count_opt(&infer.where_clause)
            })
            .unwrap_or(0)
}

fn deep_param_ref_count_opt(node: &Option<Box<Node>>) -> usize {
    node.as_deref()
        .and_then(|node| node.node.as_ref())
        .map(deep_param_ref_count_node)
        .unwrap_or(0)
}

fn deep_param_ref_count_vec(nodes: &[Node]) -> usize {
    nodes
        .iter()
        .filter_map(|node| node.node.as_ref())
        .map(deep_param_ref_count_node)
        .sum()
}

fn substitute_parameters(
    parse: &mut protobuf::ParseResult,
    values: &[TypedParameterValue],
) -> Result<usize, ExtendedProtocolError> {
    let mut replaced = 0usize;
    for raw in &mut parse.stmts {
        if let Some(stmt) = raw.stmt.as_deref_mut() {
            replaced += substitute_node(stmt, values)?;
        }
    }
    Ok(replaced)
}

fn substitute_node(
    node: &mut Node,
    values: &[TypedParameterValue],
) -> Result<usize, ExtendedProtocolError> {
    let Some(kind) = node.node.as_mut() else {
        return Ok(0);
    };
    if let NodeEnum::ParamRef(param) = kind {
        if param.number <= 0 {
            return Err(ExtendedProtocolError::new("invalid_bind_parameter_ref"));
        }
        let index = (param.number - 1) as usize;
        let Some(value) = values.get(index) else {
            return Err(ExtendedProtocolError::new("bind_parameter_count_mismatch"));
        };
        node.node = literal_node(value).node;
        return Ok(1);
    }

    match kind {
        NodeEnum::SelectStmt(stmt) => substitute_select(stmt, values),
        NodeEnum::InsertStmt(stmt) => {
            let mut count = 0;
            count += substitute_node_vec(&mut stmt.cols, values)?;
            count += substitute_boxed_node(&mut stmt.select_stmt, values)?;
            if let Some(conflict) = stmt.on_conflict_clause.as_deref_mut() {
                count += substitute_on_conflict(conflict, values)?;
            }
            count += substitute_node_vec(&mut stmt.returning_list, values)?;
            count += substitute_with_clause(&mut stmt.with_clause, values)?;
            Ok(count)
        }
        NodeEnum::UpdateStmt(stmt) => {
            let mut count = 0;
            count += substitute_node_vec(&mut stmt.target_list, values)?;
            count += substitute_boxed_node(&mut stmt.where_clause, values)?;
            count += substitute_node_vec(&mut stmt.from_clause, values)?;
            count += substitute_node_vec(&mut stmt.returning_list, values)?;
            count += substitute_with_clause(&mut stmt.with_clause, values)?;
            Ok(count)
        }
        NodeEnum::DeleteStmt(stmt) => {
            let mut count = 0;
            count += substitute_node_vec(&mut stmt.using_clause, values)?;
            count += substitute_boxed_node(&mut stmt.where_clause, values)?;
            count += substitute_node_vec(&mut stmt.returning_list, values)?;
            count += substitute_with_clause(&mut stmt.with_clause, values)?;
            Ok(count)
        }
        NodeEnum::AExpr(expr) => substitute_boxed_node(&mut expr.lexpr, values)?
            .checked_add(substitute_boxed_node(&mut expr.rexpr, values)?)
            .ok_or_else(|| ExtendedProtocolError::new("extended_parameter_overflow")),
        NodeEnum::BoolExpr(expr) => substitute_node_vec(&mut expr.args, values),
        NodeEnum::TypeCast(cast) => substitute_boxed_node(&mut cast.arg, values),
        NodeEnum::CollateClause(clause) => substitute_boxed_node(&mut clause.arg, values),
        NodeEnum::FuncCall(call) => {
            let mut count = 0;
            count += substitute_node_vec(&mut call.args, values)?;
            count += substitute_node_vec(&mut call.agg_order, values)?;
            count += substitute_boxed_node(&mut call.agg_filter, values)?;
            if let Some(window) = call.over.as_deref_mut() {
                count += substitute_window(window, values)?;
            }
            Ok(count)
        }
        NodeEnum::AIndirection(indirection) => {
            let mut count = substitute_boxed_node(&mut indirection.arg, values)?;
            count += substitute_node_vec(&mut indirection.indirection, values)?;
            Ok(count)
        }
        NodeEnum::AIndices(indices) => {
            let mut count = substitute_boxed_node(&mut indices.lidx, values)?;
            count += substitute_boxed_node(&mut indices.uidx, values)?;
            Ok(count)
        }
        NodeEnum::AArrayExpr(array) => substitute_node_vec(&mut array.elements, values),
        NodeEnum::ArrayExpr(array) => substitute_node_vec(&mut array.elements, values),
        NodeEnum::ResTarget(target) => {
            let mut count = substitute_boxed_node(&mut target.val, values)?;
            count += substitute_node_vec(&mut target.indirection, values)?;
            Ok(count)
        }
        NodeEnum::MultiAssignRef(reference) => substitute_boxed_node(&mut reference.source, values),
        NodeEnum::SortBy(sort) => substitute_boxed_node(&mut sort.node, values),
        NodeEnum::List(list) => substitute_node_vec(&mut list.items, values),
        NodeEnum::SubLink(link) => {
            let mut count = substitute_boxed_node(&mut link.testexpr, values)?;
            count += substitute_boxed_node(&mut link.subselect, values)?;
            Ok(count)
        }
        NodeEnum::NullTest(test) => substitute_boxed_node(&mut test.arg, values),
        NodeEnum::BooleanTest(test) => substitute_boxed_node(&mut test.arg, values),
        NodeEnum::CaseExpr(expr) => {
            let mut count = substitute_boxed_node(&mut expr.arg, values)?;
            count += substitute_node_vec(&mut expr.args, values)?;
            count += substitute_boxed_node(&mut expr.defresult, values)?;
            Ok(count)
        }
        NodeEnum::CaseWhen(when) => {
            let mut count = substitute_boxed_node(&mut when.expr, values)?;
            count += substitute_boxed_node(&mut when.result, values)?;
            Ok(count)
        }
        NodeEnum::RowExpr(row) => substitute_node_vec(&mut row.args, values),
        NodeEnum::RowCompareExpr(row) => {
            let mut count = substitute_node_vec(&mut row.largs, values)?;
            count += substitute_node_vec(&mut row.rargs, values)?;
            Ok(count)
        }
        NodeEnum::CoalesceExpr(expr) => substitute_node_vec(&mut expr.args, values),
        NodeEnum::MinMaxExpr(expr) => substitute_node_vec(&mut expr.args, values),
        NodeEnum::JoinExpr(join) => {
            let mut count = substitute_boxed_node(&mut join.larg, values)?;
            count += substitute_boxed_node(&mut join.rarg, values)?;
            count += substitute_boxed_node(&mut join.quals, values)?;
            Ok(count)
        }
        NodeEnum::FromExpr(from) => {
            let mut count = substitute_node_vec(&mut from.fromlist, values)?;
            count += substitute_boxed_node(&mut from.quals, values)?;
            Ok(count)
        }
        NodeEnum::RangeSubselect(subselect) => {
            substitute_boxed_node(&mut subselect.subquery, values)
        }
        NodeEnum::RangeFunction(function) => substitute_node_vec(&mut function.functions, values),
        NodeEnum::CommonTableExpr(cte) => substitute_boxed_node(&mut cte.ctequery, values),
        _ => Ok(0),
    }
}

fn substitute_select(
    stmt: &mut protobuf::SelectStmt,
    values: &[TypedParameterValue],
) -> Result<usize, ExtendedProtocolError> {
    let mut count = 0usize;
    count += substitute_node_vec(&mut stmt.distinct_clause, values)?;
    count += substitute_node_vec(&mut stmt.target_list, values)?;
    count += substitute_node_vec(&mut stmt.from_clause, values)?;
    count += substitute_boxed_node(&mut stmt.where_clause, values)?;
    count += substitute_node_vec(&mut stmt.group_clause, values)?;
    count += substitute_boxed_node(&mut stmt.having_clause, values)?;
    count += substitute_node_vec(&mut stmt.window_clause, values)?;
    count += substitute_node_vec(&mut stmt.values_lists, values)?;
    count += substitute_node_vec(&mut stmt.sort_clause, values)?;
    count += substitute_boxed_node(&mut stmt.limit_offset, values)?;
    count += substitute_boxed_node(&mut stmt.limit_count, values)?;
    count += substitute_node_vec(&mut stmt.locking_clause, values)?;
    count += substitute_with_clause(&mut stmt.with_clause, values)?;
    if let Some(left) = stmt.larg.as_deref_mut() {
        count += substitute_select(left, values)?;
    }
    if let Some(right) = stmt.rarg.as_deref_mut() {
        count += substitute_select(right, values)?;
    }
    Ok(count)
}

fn substitute_window(
    window: &mut protobuf::WindowDef,
    values: &[TypedParameterValue],
) -> Result<usize, ExtendedProtocolError> {
    let mut count = substitute_node_vec(&mut window.partition_clause, values)?;
    count += substitute_node_vec(&mut window.order_clause, values)?;
    count += substitute_boxed_node(&mut window.start_offset, values)?;
    count += substitute_boxed_node(&mut window.end_offset, values)?;
    Ok(count)
}

fn substitute_on_conflict(
    conflict: &mut protobuf::OnConflictClause,
    values: &[TypedParameterValue],
) -> Result<usize, ExtendedProtocolError> {
    let mut count = substitute_node_vec(&mut conflict.target_list, values)?;
    count += substitute_boxed_node(&mut conflict.where_clause, values)?;
    if let Some(infer) = conflict.infer.as_deref_mut() {
        count += substitute_node_vec(&mut infer.index_elems, values)?;
        count += substitute_boxed_node(&mut infer.where_clause, values)?;
    }
    Ok(count)
}

fn substitute_with_clause(
    clause: &mut Option<protobuf::WithClause>,
    values: &[TypedParameterValue],
) -> Result<usize, ExtendedProtocolError> {
    match clause {
        Some(clause) => substitute_node_vec(&mut clause.ctes, values),
        None => Ok(0),
    }
}

fn substitute_boxed_node(
    node: &mut Option<Box<Node>>,
    values: &[TypedParameterValue],
) -> Result<usize, ExtendedProtocolError> {
    match node.as_deref_mut() {
        Some(node) => substitute_node(node, values),
        None => Ok(0),
    }
}

fn substitute_node_vec(
    nodes: &mut [Node],
    values: &[TypedParameterValue],
) -> Result<usize, ExtendedProtocolError> {
    let mut count = 0usize;
    for node in nodes {
        count += substitute_node(node, values)?;
    }
    Ok(count)
}

fn literal_node(value: &TypedParameterValue) -> Node {
    let constant = match value {
        TypedParameterValue::Null => protobuf::AConst {
            isnull: true,
            location: -1,
            val: None,
        },
        TypedParameterValue::Bool(value) => protobuf::AConst {
            isnull: false,
            location: -1,
            val: Some(protobuf::a_const::Val::Boolval(protobuf::Boolean {
                boolval: *value,
            })),
        },
        TypedParameterValue::Int(value) => {
            if let Ok(ival) = i32::try_from(*value) {
                protobuf::AConst {
                    isnull: false,
                    location: -1,
                    val: Some(protobuf::a_const::Val::Ival(protobuf::Integer { ival })),
                }
            } else {
                protobuf::AConst {
                    isnull: false,
                    location: -1,
                    val: Some(protobuf::a_const::Val::Fval(protobuf::Float {
                        fval: value.to_string(),
                    })),
                }
            }
        }
        TypedParameterValue::Float(value) => protobuf::AConst {
            isnull: false,
            location: -1,
            val: Some(protobuf::a_const::Val::Fval(protobuf::Float {
                fval: value.clone(),
            })),
        },
        TypedParameterValue::Text(value) => protobuf::AConst {
            isnull: false,
            location: -1,
            val: Some(protobuf::a_const::Val::Sval(protobuf::String {
                sval: value.clone(),
            })),
        },
    };
    Node {
        node: Some(NodeEnum::AConst(constant)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pgwire::extended::messages::build_bind_frame;
    use crate::pgwire::extended::messages::decode_bind_payload;

    #[test]
    fn text_bind_values_are_resolved_without_debug_leak() {
        let frame = build_bind_frame("portal", "stmt", &[0], &[Some(b"acme"), Some(b"42")], &[0]);
        let bind = decode_bind_payload(&frame[5..]).expect("bind");
        let statement = StatementState::new(
            "stmt",
            "UPDATE orders SET status = 'done' WHERE tenant_id = $1 AND id = $2",
            vec![OID_TEXT, OID_INT4],
        );
        let mut cache = ParsedTemplateCache::default();

        let resolved =
            analyze_bind_with_typed_parameters(&mut cache, &statement, &bind, "prod", "prod_main")
                .expect("resolved bind");

        assert_eq!(
            resolved.analysis.scope,
            crate::gate::classifier::ScopeEstimate::Single
        );
        assert!(resolved
            .analysis
            .risk_signals
            .contains(&"scope_has_tenant_id".to_string()));
        assert!(!format!("{bind:?}").contains("acme"));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn binary_bind_values_are_decoded_by_oid() {
        let frame = build_bind_frame(
            "portal",
            "stmt",
            &[1],
            &[Some(&42i32.to_be_bytes()), Some(b"acme")],
            &[0],
        );
        let bind = decode_bind_payload(&frame[5..]).expect("bind");
        let statement = StatementState::new(
            "stmt",
            "DELETE FROM orders WHERE id = $1 AND tenant_id = $2",
            vec![OID_INT4, OID_TEXT],
        );
        let mut cache = ParsedTemplateCache::default();

        let resolved =
            analyze_bind_with_typed_parameters(&mut cache, &statement, &bind, "prod", "prod_main")
                .expect("resolved bind");

        assert_eq!(
            resolved.analysis.scope,
            crate::gate::classifier::ScopeEstimate::Single
        );
    }

    #[test]
    fn unsupported_oid_fails_closed() {
        let frame = build_bind_frame("portal", "stmt", &[0], &[Some(b"value")], &[0]);
        let bind = decode_bind_payload(&frame[5..]).expect("bind");
        let statement = StatementState::new("stmt", "SELECT $1", vec![999_999]);
        let mut cache = ParsedTemplateCache::default();

        let error =
            analyze_bind_with_typed_parameters(&mut cache, &statement, &bind, "prod", "prod_main")
                .expect_err("unsupported oid");

        assert_eq!(error.reason(), "unsupported_bind_parameter_oid");
    }

    #[test]
    fn invalid_integer_text_parameter_fails_closed() {
        let frame = build_bind_frame("portal", "stmt", &[0], &[Some(b"not-an-int")], &[0]);
        let bind = decode_bind_payload(&frame[5..]).expect("bind");
        let statement = StatementState::new(
            "stmt",
            "SELECT * FROM accounts WHERE id = $1",
            vec![OID_INT4],
        );
        let mut cache = ParsedTemplateCache::default();

        let error =
            analyze_bind_with_typed_parameters(&mut cache, &statement, &bind, "prod", "prod_main")
                .expect_err("invalid int4 text");

        assert_eq!(error.reason(), "invalid_bind_parameter_value");
    }

    #[test]
    fn parameter_sets_do_not_reuse_resolved_fingerprint() {
        let first = build_bind_frame("portal1", "stmt", &[0], &[Some(b"1")], &[0]);
        let second = build_bind_frame("portal2", "stmt", &[0], &[Some(b"2")], &[0]);
        let first = decode_bind_payload(&first[5..]).expect("first bind");
        let second = decode_bind_payload(&second[5..]).expect("second bind");
        let statement = StatementState::new(
            "stmt",
            "UPDATE orders SET status = 'x' WHERE id = $1",
            vec![OID_INT4],
        );
        let mut cache = ParsedTemplateCache::default();

        let first =
            analyze_bind_with_typed_parameters(&mut cache, &statement, &first, "prod", "prod_main")
                .expect("first resolved");
        let second = analyze_bind_with_typed_parameters(
            &mut cache,
            &statement,
            &second,
            "prod",
            "prod_main",
        )
        .expect("second resolved");

        assert_ne!(
            first.analysis.sql_fingerprint,
            second.analysis.sql_fingerprint
        );
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn prisma_findmany_binary_limit_offset_binds_resolve() {
        let frame = build_bind_frame(
            "",
            "s2",
            &[1, 1],
            &[Some(&1i64.to_be_bytes()), Some(&0i64.to_be_bytes())],
            &[1],
        );
        let bind = decode_bind_payload(&frame[5..]).expect("bind");
        let statement = StatementState::new(
            "s2",
            r#"SELECT "public"."User"."id", "public"."User"."email", "public"."User"."name", "public"."User"."tenantId" FROM "public"."User" WHERE 1=1 ORDER BY "public"."User"."id" ASC LIMIT $1 OFFSET $2"#,
            vec![],
        );
        let mut cache = ParsedTemplateCache::default();

        let resolved =
            analyze_bind_with_typed_parameters(&mut cache, &statement, &bind, "prod", "prod_main")
                .expect("prisma findMany LIMIT/OFFSET bind must resolve");

        assert!(resolved.parameter_types_inferred);
        assert_eq!(
            resolved.analysis.query_type,
            crate::gate::classifier::QueryType::Read
        );
        assert_eq!(
            resolved.effective_parameter_type_oids,
            vec![OID_TEXT, OID_TEXT]
        );
    }

    #[test]
    fn prisma_insert_binary_values_resolve_with_scope() {
        let frame = build_bind_frame(
            "",
            "s0",
            &[1, 1, 1],
            &[
                Some(b"alice@axis.test"),
                Some(b"Alice"),
                Some(&1001i32.to_be_bytes()),
            ],
            &[1],
        );
        let bind = decode_bind_payload(&frame[5..]).expect("bind");
        let statement = StatementState::new(
            "s0",
            r#"INSERT INTO "public"."User" ("email","name","tenantId") VALUES ($1,$2,$3) RETURNING "public"."User"."id", "public"."User"."email", "public"."User"."name", "public"."User"."tenantId""#,
            vec![],
        );
        let mut cache = ParsedTemplateCache::default();

        let resolved =
            analyze_bind_with_typed_parameters(&mut cache, &statement, &bind, "prod", "prod_main")
                .expect("prisma INSERT bind must resolve");

        assert_eq!(
            resolved.analysis.query_type,
            crate::gate::classifier::QueryType::Write
        );
        assert_eq!(
            resolved.analysis.scope,
            crate::gate::classifier::ScopeEstimate::Single
        );
    }

    #[test]
    fn oid_less_bind_parameters_default_to_text_and_stay_typed() {
        let frame = build_bind_frame("portal", "stmt", &[0], &[Some(b"acme"), Some(b"42")], &[0]);
        let bind = decode_bind_payload(&frame[5..]).expect("bind");
        let statement = StatementState::new(
            "stmt",
            "UPDATE orders SET status = 'done' WHERE tenant_id = $1 AND id = $2",
            vec![],
        );
        let mut cache = ParsedTemplateCache::default();

        let resolved =
            analyze_bind_with_typed_parameters(&mut cache, &statement, &bind, "prod", "prod_main")
                .expect("oid-less bind must resolve");

        assert!(resolved.parameter_types_inferred);
        assert_eq!(
            resolved.effective_parameter_type_oids,
            vec![OID_TEXT, OID_TEXT]
        );
        assert!(resolved
            .analysis
            .risk_signals
            .contains(&"scope_has_tenant_id".to_string()));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn oid_less_bind_with_cast_context_infers_int8() {
        let frame = build_bind_frame("portal", "stmt", &[0], &[Some(b"9007199254740993")], &[0]);
        let bind = decode_bind_payload(&frame[5..]).expect("bind");
        let statement =
            StatementState::new("stmt", "SELECT * FROM accounts WHERE id = $1::int8", vec![]);
        let mut cache = ParsedTemplateCache::default();

        let resolved =
            analyze_bind_with_typed_parameters(&mut cache, &statement, &bind, "prod", "prod_main")
                .expect("cast-inferred bind must resolve");

        assert!(resolved.parameter_types_inferred);
        assert_eq!(resolved.effective_parameter_type_oids, vec![OID_INT8]);
    }

    #[test]
    fn oid_less_bind_mixed_cast_and_default_types() {
        let frame = build_bind_frame("portal", "stmt", &[0], &[Some(b"7"), Some(b"acme")], &[0]);
        let bind = decode_bind_payload(&frame[5..]).expect("bind");
        let statement = StatementState::new(
            "stmt",
            "SELECT * FROM accounts WHERE id = $1::int4 AND name = $2",
            vec![],
        );
        let mut cache = ParsedTemplateCache::default();

        let resolved =
            analyze_bind_with_typed_parameters(&mut cache, &statement, &bind, "prod", "prod_main")
                .expect("mixed bind must resolve");

        assert!(resolved.parameter_types_inferred);
        assert_eq!(
            resolved.effective_parameter_type_oids,
            vec![OID_INT4, OID_TEXT]
        );
    }
}
