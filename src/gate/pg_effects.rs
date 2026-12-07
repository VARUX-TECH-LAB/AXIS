//! Shadow-mode PostgreSQL effect extraction (Phase 8B-1a).
//!
//! Produces an `axis_contract::EffectSet` from the pg_query parse tree using the
//! same complete structural traversal as the write-CTE and function gates
//! (`pg_has_write_cte`, `scan_function_calls`): the derived serde representation
//! of the protobuf AST is walked through every object and array field, because
//! the pg_query `nodes()` walker omits positions such as VALUES and RETURNING.
//!
//! This module is NOT wired into any production decision path. Production
//! decisions continue to come from `analyze_sql` until the 8B-1c cutover.
//! Catalog-dependent facts (relkind, triggers, rules, RLS, inheritance,
//! partitions, routine bodies) are marked Unknown here and resolved in 8B-1b.

use std::collections::{BTreeSet, HashSet};

use serde_json::{Map, Value};

use axis_contract::{
    Effect, EffectPair, EffectSet, EffectSource, Target, TargetKind, Unknown, UnknownReason,
    UnknownSeverity,
};

use crate::gate::ast_normalizer::normalize_and_parse;
use crate::gate::classifier::{
    allowed_session_guc, exact_session_control_sql, ExactSessionControl,
};
use crate::gate::pg_functions::{classify, FunctionClass};
use crate::pgwire::state::parse_transaction_action;

/// Extract the shadow IR effect set for a single PostgreSQL statement.
/// Never returns an empty set: unparseable, multi-statement, and unrecognized
/// shapes fail closed with a blocking Unknown reason.
pub fn extract_effects(sql: &str, default_db: &str) -> EffectSet {
    let mut extraction = Extraction::new(sql, default_db);
    extraction.run(sql);
    if extraction.effects.is_empty() && extraction.unknown.is_empty() {
        // Scalar statements (SELECT 1, SELECT now()) touch no catalog object.
        extraction.pair(Target::new(TargetKind::Server, "expression"), Effect::Read);
    }
    EffectSet::from_parts(
        extraction.effects,
        extraction.unknown,
        EffectSource::ParseTree,
    )
}

struct Extraction<'a> {
    sql: &'a str,
    default_db: &'a str,
    effects: BTreeSet<EffectPair>,
    unknown: BTreeSet<Unknown>,
    cte_aliases: HashSet<String>,
}

impl<'a> Extraction<'a> {
    fn new(sql: &'a str, default_db: &'a str) -> Self {
        Self {
            sql,
            default_db,
            effects: BTreeSet::new(),
            unknown: BTreeSet::new(),
            cte_aliases: HashSet::new(),
        }
    }

    fn run(&mut self, sql: &str) {
        let normalized = match normalize_and_parse(sql) {
            Ok(normalized) => normalized,
            Err(_) => {
                // Mirrors the production fail-closed parse rejection; the
                // normalizer label is not duplicated into the IR.
                self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
                return;
            }
        };
        if normalized.parse.stmts.is_empty() {
            self.unknown(UnknownReason::UnclassifiedStatement, UnknownSeverity::Block);
            return;
        }
        if normalized.parse.stmts.len() > 1 {
            self.unknown(
                UnknownReason::MultiStatementAmbiguity,
                UnknownSeverity::Block,
            );
            return;
        }
        let Some(node) = normalized.parse.stmts[0]
            .stmt
            .as_ref()
            .and_then(|stmt| stmt.node.as_ref())
        else {
            self.unknown(UnknownReason::UnclassifiedStatement, UnknownSeverity::Block);
            return;
        };
        let Ok(ast) = serde_json::to_value(node) else {
            self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
            return;
        };
        let tag = ast
            .as_object()
            .and_then(|fields| fields.keys().next())
            .map(String::as_str)
            .unwrap_or("");
        if !is_known_statement_tag(tag) {
            // Unknown top-level shapes never produce a permissive floor.
            self.unknown(UnknownReason::UnclassifiedStatement, UnknownSeverity::Block);
            return;
        }
        self.walk_value(&ast);
    }

    fn pair(&mut self, target: Target, effect: Effect) {
        self.effects.insert(EffectPair { target, effect });
    }

    fn unknown(&mut self, reason: UnknownReason, severity: UnknownSeverity) {
        self.unknown.insert(Unknown { reason, severity });
    }

    /// Dispatch any JSON value. Statement tags receive shape-specific handling;
    /// everything else recurses through all fields so no position (including
    /// VALUES and RETURNING) is skipped.
    fn walk_value(&mut self, value: &Value) {
        match value {
            Value::Object(fields) => {
                for (key, payload) in fields {
                    match key.as_str() {
                        "node" => self.walk_value(payload),
                        "SelectStmt" | "InsertStmt" | "UpdateStmt" | "DeleteStmt" => {
                            self.walk_query(key, payload);
                        }
                        "AlterDatabaseSetStmt" | "AlterRoleSetStmt" => {
                            // Persistent role/database GUCs affect future sessions too.
                            if let Some(setting) = payload.get("setstmt") {
                                self.walk_variable_set(setting);
                            } else {
                                self.unknown(
                                    UnknownReason::UnsupportedSyntax,
                                    UnknownSeverity::Block,
                                );
                            }
                        }
                        "MergeStmt" => {
                            // MERGE decisions stay fail-closed until 8B-1c.
                            self.walk_relation_field(payload, "relation", Effect::Write);
                            self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
                        }
                        "CopyStmt" => {
                            self.walk_relation_field(payload, "relation", Effect::Read);
                            self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
                        }
                        "ExplainStmt" => {
                            // EXPLAIN ANALYZE executes the inner statement; the
                            // legacy path rejects every EXPLAIN shape.
                            self.walk_object_fields(payload);
                            self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
                        }
                        "DoStmt" => {
                            self.pair(
                                Target::new(TargetKind::Routine, "anonymous_do"),
                                Effect::ProgramExec,
                            );
                            self.unknown(UnknownReason::DynamicSql, UnknownSeverity::Block);
                        }
                        "TransactionStmt" => {
                            self.pair(
                                Target::new(TargetKind::Session, "transaction"),
                                Effect::SessionState,
                            );
                            // Reuse the legacy shape checks so the IR floor is
                            // never more permissive than the production gate.
                            let kind = payload.get("kind").and_then(Value::as_i64).unwrap_or(0);
                            let allowed = match kind {
                                // START/BEGIN/COMMIT/ROLLBACK
                                1..=4 => exact_session_control_sql(self.sql).is_some(),
                                // SAVEPOINT/RELEASE/ROLLBACK TO
                                5..=7 => parse_transaction_action(self.sql).is_some(),
                                _ => false,
                            };
                            if !allowed {
                                self.unknown(
                                    UnknownReason::UnsupportedSyntax,
                                    UnknownSeverity::Block,
                                );
                            }
                        }
                        "VariableSetStmt" => self.walk_variable_set(payload),
                        "VariableShowStmt" => {
                            let name = payload
                                .get("name")
                                .and_then(Value::as_str)
                                .filter(|name| !name.is_empty())
                                .unwrap_or("all");
                            self.pair(Target::new(TargetKind::Session, name), Effect::SessionState);
                        }
                        "PrepareStmt" => {
                            let name = payload.get("name").and_then(Value::as_str).unwrap_or("");
                            self.pair(
                                Target::new(TargetKind::Session, format!("statement:{name}")),
                                Effect::SessionState,
                            );
                            if let Some(query) = payload.get("query") {
                                self.walk_value(query);
                            }
                        }
                        "ExecuteStmt" => {
                            let name = payload.get("name").and_then(Value::as_str).unwrap_or("");
                            self.pair(
                                Target::new(TargetKind::Session, format!("statement:{name}")),
                                Effect::SessionState,
                            );
                            self.unknown(UnknownReason::DynamicSql, UnknownSeverity::Block);
                        }
                        "DeallocateStmt" => {
                            let name = if payload.get("isall") == Some(&Value::Bool(true)) {
                                "all".to_string()
                            } else {
                                payload
                                    .get("name")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string()
                            };
                            self.pair(
                                Target::new(TargetKind::Session, format!("deallocate:{name}")),
                                Effect::SessionState,
                            );
                            // DEALLOCATE ALL requires the exact canonical
                            // spelling in the legacy gate; reuse that check.
                            let isall = payload.get("isall") == Some(&Value::Bool(true));
                            if isall
                                && !matches!(
                                    exact_session_control_sql(self.sql),
                                    Some(ExactSessionControl::DeallocateAll)
                                )
                            {
                                self.unknown(
                                    UnknownReason::UnsupportedSyntax,
                                    UnknownSeverity::Block,
                                );
                            }
                        }
                        "CommonTableExpr" => {
                            if let Some(query) = payload.get("ctequery") {
                                self.walk_value(query);
                            }
                        }
                        "RangeVar" => self.emit_relation(payload, Effect::Read),
                        "FuncCall" => {
                            self.handle_function(payload);
                            self.walk_object_fields(payload);
                        }
                        tag if is_ddl_tag(tag) => self.walk_ddl(tag, payload),
                        _ => self.walk_value(payload),
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.walk_value(item);
                }
            }
            _ => {}
        }
    }

    fn walk_object_fields(&mut self, payload: &Value) {
        if let Some(fields) = payload.as_object() {
            for value in fields.values() {
                self.walk_value(value);
            }
        }
    }

    /// Emit the pair for one named statement field (a direct RangeVar object)
    /// and walk the remaining fields generically.
    fn walk_relation_field(&mut self, payload: &Value, field: &str, effect: Effect) {
        let Some(fields) = payload.as_object() else {
            return;
        };
        if let Some(relation) = fields.get(field) {
            self.emit_relation(relation, effect);
        }
        for (key, value) in fields {
            if key != field {
                self.walk_value(value);
            }
        }
    }

    /// A WITH belongs to this query node only. Non-recursive definitions
    /// see earlier siblings; recursive definitions see every local CTE.
    /// Restore the outer scope before visiting a sibling subquery.
    fn walk_query(&mut self, tag: &str, payload: &Value) {
        let outer = self.cte_aliases.clone();
        if let Some(with) = payload.get("with_clause").filter(|v| v.is_object()) {
            let ctes = with.get("ctes").and_then(Value::as_array);
            let recursive = with.get("recursive") == Some(&Value::Bool(true));
            if let Some(ctes) = ctes {
                if recursive {
                    for cte in ctes {
                        if let Some(name) = cte
                            .pointer("/node/CommonTableExpr/ctename")
                            .and_then(Value::as_str)
                        {
                            self.cte_aliases.insert(name.to_string());
                        }
                    }
                }
                for cte in ctes {
                    if let Some(definition) = cte.pointer("/node/CommonTableExpr") {
                        if let Some(query) = definition.get("ctequery") {
                            self.walk_value(query);
                        }
                        if let Some(name) = definition.get("ctename").and_then(Value::as_str) {
                            self.cte_aliases.insert(name.to_string());
                        }
                    }
                }
            }
        }
        if tag == "SelectStmt" {
            self.walk_select(payload);
        } else {
            self.walk_dml(tag, payload);
        }
        self.cte_aliases = outer;
    }

    fn walk_select(&mut self, payload: &Value) {
        let Some(fields) = payload.as_object() else {
            return;
        };
        for (key, value) in fields {
            if key == "into_clause" {
                // SELECT INTO creates a new table; the legacy path keeps the
                // DDL operation but points at the source relation.
                if let Some(rel) = value.get("rel") {
                    self.emit_relation(rel, Effect::Ddl);
                }
                if let Some(view_query) = value.get("view_query").filter(|q| !q.is_null()) {
                    self.walk_value(view_query);
                }
            } else if key != "with_clause" {
                self.walk_value(value);
            }
        }
    }

    fn walk_dml(&mut self, tag: &str, payload: &Value) {
        let Some(fields) = payload.as_object() else {
            return;
        };
        for (key, value) in fields {
            if key == "relation" {
                let effect = match tag {
                    "InsertStmt" | "UpdateStmt" | "DeleteStmt" => Effect::Write,
                    _ => Effect::Read,
                };
                self.emit_relation(value, effect);
            } else if key != "with_clause" {
                self.walk_value(value);
            }
        }
    }

    fn walk_variable_set(&mut self, payload: &Value) {
        // VariableSetKind: 1-4 set forms, 5 reset, 6 reset all, 0 undefined.
        let kind = payload.get("kind").and_then(Value::as_i64).unwrap_or(0);
        let raw_name = payload.get("name").and_then(Value::as_str).unwrap_or("");
        let name = if raw_name.is_empty() {
            "all".to_string()
        } else {
            raw_name.to_ascii_lowercase()
        };
        self.pair(
            Target::new(TargetKind::Session, name.clone()),
            Effect::SessionState,
        );
        // Reuse the legacy GUC allowlist: SET/RESET of a disallowed GUC and
        // undefined kinds fail closed exactly like the production gate.
        if kind == 0 || (matches!(kind, 1..=5) && !allowed_session_guc(&name)) {
            self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
        }
        if name == "search_path" {
            if let Some(args) = payload.get("args").and_then(Value::as_array) {
                for arg in args {
                    if let Some(value) = const_string(arg) {
                        for schema in value.split(',') {
                            let schema = schema.trim();
                            if !schema.is_empty() && schema != "$user" {
                                self.pair(
                                    Target::new(TargetKind::Schema, schema),
                                    Effect::SessionState,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    fn walk_ddl(&mut self, tag: &str, payload: &Value) {
        let Some(fields) = payload.as_object() else {
            return;
        };
        match tag {
            "CreateStmt" | "IndexStmt" | "AlterTableStmt" => {
                self.walk_relation_field(payload, "relation", Effect::Ddl);
            }
            "ViewStmt" => {
                self.walk_relation_field(payload, "view", Effect::Ddl);
            }
            "TruncateStmt" => {
                if let Some(relations) = fields.get("relations").and_then(Value::as_array) {
                    for relation in relations {
                        self.emit_relation(relation, Effect::Ddl);
                    }
                }
                for (key, value) in fields {
                    if key != "relations" {
                        self.walk_value(value);
                    }
                }
            }
            "CreateSchemaStmt" => {
                let name = fields
                    .get("schemaname")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if name.is_empty() {
                    self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
                } else {
                    self.ddl_pair(Target::new(TargetKind::Schema, name), Effect::Ddl, false);
                }
            }
            "CreatedbStmt" | "DropdbStmt" | "AlterDatabaseStmt" | "AlterDatabaseSetStmt" => {
                let name = fields.get("dbname").and_then(Value::as_str).unwrap_or("");
                if name.is_empty() {
                    self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
                } else {
                    // TargetKind has no Database variant (8B-1b input); the
                    // Schema kind keeps the name visible without claiming a
                    // table identity.
                    self.ddl_pair(Target::new(TargetKind::Schema, name), Effect::Ddl, false);
                }
                for (key, value) in fields {
                    if key != "dbname" {
                        self.walk_value(value);
                    }
                }
            }
            "CreateFunctionStmt" => {
                let name = funcname_parts(fields.get("funcname")).join(".");
                if name.is_empty() {
                    self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
                } else {
                    self.ddl_pair(Target::new(TargetKind::Routine, name), Effect::Ddl, false);
                }
            }
            "CreateRoleStmt" | "DropRoleStmt" => {
                let mut found = false;
                if let Some(roles) = fields.get("roles").and_then(Value::as_array) {
                    for role in roles {
                        if let Some(name) = role_spec_name(role) {
                            found = true;
                            self.ddl_pair(
                                Target::new(TargetKind::Role, name),
                                Effect::Privilege,
                                false,
                            );
                        }
                    }
                }
                if !found {
                    self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
                }
            }
            "AlterRoleStmt" => match fields.get("role").and_then(role_spec_name) {
                Some(name) => {
                    self.ddl_pair(
                        Target::new(TargetKind::Role, name),
                        Effect::Privilege,
                        false,
                    );
                }
                None => {
                    self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
                }
            },
            "DropStmt" => self.walk_drop(fields),
            _ => self.walk_object_fields(payload),
        }
    }

    fn walk_drop(&mut self, fields: &Map<String, Value>) {
        let remove_type = fields
            .get("remove_type")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        // The legacy classifier reports every DropStmt shape as Operation::Ddl,
        // so the effect stays Ddl for monotonicity; only the kind varies.
        let kind = match remove_type {
            // OBJECT_SCHEMA
            37 => TargetKind::Schema,
            // OBJECT_DATABASE: no Database variant exists (8B-1b input).
            10 => TargetKind::Schema,
            // OBJECT_FUNCTION / OBJECT_PROCEDURE / OBJECT_ROUTINE
            20 | 30 | 35 => TargetKind::Routine,
            // OBJECT_ROLE
            34 => TargetKind::Role,
            _ => TargetKind::Relation,
        };
        let effect = Effect::Ddl;
        // Existing objects can carry inheritance/partition/FK dependencies
        // that this phase does not query.
        let Some(objects) = fields.get("objects").and_then(Value::as_array) else {
            self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
            return;
        };
        let mut found = false;
        for object in objects {
            let Some(items) = object.pointer("/node/List/items").and_then(Value::as_array) else {
                continue;
            };
            let parts: Vec<String> = items
                .iter()
                .filter_map(|item| {
                    item.pointer("/node/String/sval")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .collect();
            if let Some(target) = self.target_from_name_parts(&parts, kind) {
                found = true;
                self.ddl_pair(target, effect, true);
            }
        }
        if !found {
            self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
        }
    }

    fn target_from_name_parts(&self, parts: &[String], kind: TargetKind) -> Option<Target> {
        match parts {
            [] => None,
            [name] => Some(Target {
                kind,
                db: Some(self.default_db.to_string()),
                schema: None,
                name: Some(name.clone()),
            }),
            [schema, name] => Some(Target {
                kind,
                db: Some(self.default_db.to_string()),
                schema: if kind == TargetKind::Role || kind == TargetKind::Schema {
                    None
                } else {
                    Some(schema.clone())
                },
                name: Some(name.clone()),
            }),
            [db, schema, name, ..] => Some(Target {
                kind,
                db: Some(db.clone()),
                schema: Some(schema.clone()),
                name: Some(name.clone()),
            }),
        }
    }

    fn ddl_pair(&mut self, target: Target, effect: Effect, existing_object: bool) {
        self.pair(target, effect);
        if existing_object {
            self.unknown(
                UnknownReason::DependencyClosureNotQueried,
                UnknownSeverity::Approval,
            );
        }
    }

    fn emit_relation(&mut self, range_var: &Value, effect: Effect) {
        // Depending on the protobuf field type the RangeVar arrives direct,
        // inside a {"node": ...} wrapper, or inside a {"RangeVar": ...} tag.
        let mut range_var = range_var;
        loop {
            if let Some(inner) = range_var.get("node").filter(|inner| inner.is_object()) {
                range_var = inner;
                continue;
            }
            if let Some(inner) = range_var.get("RangeVar").filter(|inner| inner.is_object()) {
                range_var = inner;
                continue;
            }
            break;
        }
        let relname = range_var
            .get("relname")
            .and_then(Value::as_str)
            .unwrap_or("");
        if relname.is_empty() {
            self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
            return;
        }
        let schemaname = range_var
            .get("schemaname")
            .and_then(Value::as_str)
            .unwrap_or("");
        let catalogname = range_var
            .get("catalogname")
            .and_then(Value::as_str)
            .unwrap_or("");
        if effect == Effect::Read && schemaname.is_empty() && self.cte_aliases.contains(relname) {
            // CTE reference, not a base relation; the CTE body itself carries
            // the real targets.
            return;
        }
        let target = Target {
            kind: TargetKind::Relation,
            db: Some(if catalogname.is_empty() {
                self.default_db.to_string()
            } else {
                catalogname.to_string()
            }),
            schema: if schemaname.is_empty() {
                None // Resolve against the connected session's path in the catalog layer.
            } else {
                Some(schemaname.to_string())
            },
            name: Some(relname.to_string()),
        };
        self.pair(target, effect);
        // Catalog facts are deferred to the 8B-1b resolver.
        match effect {
            Effect::Read => {
                self.unknown(
                    UnknownReason::ViewResolutionRequired,
                    UnknownSeverity::Approval,
                );
                self.unknown(
                    UnknownReason::DependencyClosureNotQueried,
                    UnknownSeverity::Approval,
                );
            }
            Effect::Write => {
                self.unknown(
                    UnknownReason::ViewResolutionRequired,
                    UnknownSeverity::Approval,
                );
                self.unknown(
                    UnknownReason::DependencyClosureNotQueried,
                    UnknownSeverity::Approval,
                );
                self.unknown(UnknownReason::TriggerDependency, UnknownSeverity::Approval);
            }
            _ => {}
        }
    }

    fn handle_function(&mut self, call: &Value) {
        let Some(funcname) = call.get("funcname").and_then(Value::as_array) else {
            self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
            return;
        };
        let parts: Option<Vec<String>> = funcname
            .iter()
            .map(|part| {
                part.pointer("/node/String/sval")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .collect();
        let Some(parts) = parts.filter(|parts| !parts.is_empty()) else {
            self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
            return;
        };
        match classify(&parts) {
            FunctionClass::Native => {
                // Proven side-effect free by the closed allowlist; no pair.
            }
            FunctionClass::SessionConfig => {
                let Some(guc) = call
                    .pointer("/args/0/node/AConst")
                    .filter(|constant| constant.get("isnull") != Some(&Value::Bool(true)))
                    .and_then(|constant| constant.pointer("/val/Sval/sval"))
                    .and_then(Value::as_str)
                else {
                    // Non-literal GUC name: the legacy gate blocks this shape.
                    self.unknown(UnknownReason::DynamicSql, UnknownSeverity::Block);
                    return;
                };
                let guc = guc.to_ascii_lowercase();
                self.pair(
                    Target::new(TargetKind::Session, guc.clone()),
                    Effect::SessionState,
                );
                // Same allowlist the legacy set_config exception enforces.
                if !allowed_session_guc(&guc) {
                    self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
                }
                if guc == "search_path" {
                    if let Some(value) = call
                        .pointer("/args/1/node/AConst")
                        .and_then(|constant| constant.pointer("/val/Sval/sval"))
                        .and_then(Value::as_str)
                    {
                        for schema in value.split(',') {
                            let schema = schema.trim();
                            if !schema.is_empty() && schema != "$user" {
                                self.pair(
                                    Target::new(TargetKind::Schema, schema),
                                    Effect::SessionState,
                                );
                            }
                        }
                    }
                }
            }
            FunctionClass::Opaque => {
                // The body is stored program code; 8B-1b resolves ownership and
                // shadowing. Effect stays unknown, approval-level like the
                // legacy opaque-function gate.
                self.unknown(UnknownReason::StoredRoutineBody, UnknownSeverity::Approval);
            }
            FunctionClass::Red => self.red_function_effects(&parts, call),
        }
    }

    /// Effect semantics for names already classified Red by `pg_functions`.
    /// This is not a second classification list: membership comes from
    /// `classify`, and a unit test pins these semantics to RED_FUNCTIONS.
    fn red_function_effects(&mut self, parts: &[String], call: &Value) {
        let name = parts
            .last()
            .map(String::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let literal = first_string_arg(call);
        if name.starts_with("dblink") {
            // Remote SQL text is a dynamic statement against another server.
            self.pair(
                Target::new(TargetKind::Server, "dblink_remote_sql"),
                Effect::ProgramExec,
            );
            self.unknown(UnknownReason::DynamicSql, UnknownSeverity::Block);
        } else if matches!(
            name.as_str(),
            "pg_read_file"
                | "pg_read_binary_file"
                | "pg_ls_dir"
                | "pg_stat_file"
                | "lo_import"
                | "lo_export"
        ) {
            let path = literal.unwrap_or_else(|| "server_file".to_string());
            self.pair(Target::new(TargetKind::File, path), Effect::FileIo);
        } else if name == "pg_rotate_logfile" {
            self.pair(Target::new(TargetKind::File, "server_log"), Effect::FileIo);
        } else if name.starts_with("lo_") || name == "lowrite" {
            self.pair(
                Target::new(TargetKind::File, "large_object"),
                Effect::FileIo,
            );
        } else if matches!(name.as_str(), "pg_terminate_backend" | "pg_cancel_backend") {
            self.pair(
                Target::new(TargetKind::Server, "backend_control"),
                Effect::ProgramExec,
            );
        } else if name == "pg_reload_conf" {
            self.pair(
                Target::new(TargetKind::Server, "configuration"),
                Effect::SessionState,
            );
        } else if name == "setval" {
            match literal {
                Some(sequence) => {
                    let (schema, relname) = match sequence.split_once('.') {
                        Some((schema, relname)) => (Some(schema.to_string()), relname.to_string()),
                        None => (None, sequence),
                    };
                    self.pair(
                        Target {
                            kind: TargetKind::Relation,
                            db: Some(self.default_db.to_string()),
                            schema,
                            name: Some(relname),
                        },
                        Effect::Write,
                    );
                    self.unknown(
                        UnknownReason::DependencyClosureNotQueried,
                        UnknownSeverity::Approval,
                    );
                }
                None => {
                    self.unknown(UnknownReason::DynamicSql, UnknownSeverity::Block);
                }
            }
        } else {
            // Conservative fallback for any future Red entry without explicit
            // semantics.
            self.pair(Target::new(TargetKind::Server, name), Effect::ProgramExec);
        }
        // The legacy gate rejects every Red call outright; the shadow IR keeps
        // the informational pairs but the floor must stay blocking.
        self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
    }
}

fn is_known_statement_tag(tag: &str) -> bool {
    matches!(
        tag,
        "SelectStmt"
            | "InsertStmt"
            | "UpdateStmt"
            | "DeleteStmt"
            | "MergeStmt"
            | "CopyStmt"
            | "ExplainStmt"
            | "DoStmt"
            | "TransactionStmt"
            | "VariableSetStmt"
            | "VariableShowStmt"
            | "PrepareStmt"
            | "ExecuteStmt"
            | "DeallocateStmt"
    ) || is_ddl_tag(tag)
}

fn is_ddl_tag(tag: &str) -> bool {
    matches!(
        tag,
        "CreateStmt"
            | "ViewStmt"
            | "IndexStmt"
            | "CreateSchemaStmt"
            | "CreatedbStmt"
            | "CreateFunctionStmt"
            | "CreateRoleStmt"
            | "DropStmt"
            | "DropdbStmt"
            | "DropRoleStmt"
            | "TruncateStmt"
            | "AlterTableStmt"
            | "AlterRoleStmt"
            | "AlterDatabaseStmt"
            | "AlterDatabaseSetStmt"
            | "AlterRoleSetStmt"
    )
}

fn const_string(node: &Value) -> Option<String> {
    node.pointer("/node/AConst")
        .filter(|constant| constant.get("isnull") != Some(&Value::Bool(true)))
        .and_then(|constant| constant.pointer("/val/Sval/sval"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn first_string_arg(call: &Value) -> Option<String> {
    let args = call.get("args")?.as_array()?;
    args.iter().find_map(|arg| {
        const_string(arg).or_else(|| arg.pointer("/node/TypeCast/arg").and_then(const_string))
    })
}

fn funcname_parts(funcname: Option<&Value>) -> Vec<String> {
    funcname
        .and_then(Value::as_array)
        .map(|parts| {
            parts
                .iter()
                .filter_map(|part| {
                    part.pointer("/node/String/sval")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn role_spec_name(role: &Value) -> Option<String> {
    role.pointer("/node/RoleSpec/rolename")
        .or_else(|| role.pointer("/rolename"))
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .or_else(|| role.pointer("/node/String/sval").and_then(Value::as_str))
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn effects(sql: &str) -> EffectSet {
        extract_effects(sql, "prod_main")
    }

    fn relation(name: &str, effect: Effect) -> EffectPair {
        EffectPair {
            target: Target {
                kind: TargetKind::Relation,
                db: Some("prod_main".to_string()),
                schema: None,
                name: Some(name.to_string()),
            },
            effect,
        }
    }

    fn has(set: &EffectSet, pair: EffectPair) -> bool {
        set.effects().contains(&pair)
    }

    fn reason(set: &EffectSet, reason: UnknownReason) -> bool {
        set.unknown().iter().any(|item| item.reason == reason)
    }

    #[test]
    fn select_reads_every_relation_position() {
        let set = effects("SELECT * FROM a JOIN b ON a.id=b.id WHERE id IN (SELECT k FROM c)");
        for name in ["a", "b", "c"] {
            assert!(has(&set, relation(name, Effect::Read)), "{name}");
        }
        assert!(reason(&set, UnknownReason::ViewResolutionRequired));
        assert_eq!(
            set.decision_floor(),
            axis_contract::Decision::RequireApproval
        );
    }

    #[test]
    fn insert_values_and_returning_positions_are_walked() {
        let set =
            effects("INSERT INTO t (a) VALUES (purge_accounts()) RETURNING lower(a), opaque_ret()");
        assert!(has(&set, relation("t", Effect::Write)));
        assert!(reason(&set, UnknownReason::StoredRoutineBody));
        assert!(reason(&set, UnknownReason::TriggerDependency));
    }

    #[test]
    fn insert_select_source_is_read() {
        let set = effects("INSERT INTO t (a) SELECT id FROM src");
        assert!(has(&set, relation("t", Effect::Write)));
        assert!(has(&set, relation("src", Effect::Read)));
    }

    #[test]
    fn update_from_and_delete_using_are_reads() {
        let update = effects("UPDATE t SET a=u.a FROM u WHERE t.id=u.id");
        assert!(has(&update, relation("t", Effect::Write)));
        assert!(has(&update, relation("u", Effect::Read)));
        let delete = effects("DELETE FROM t USING u WHERE t.id=u.id");
        assert!(has(&delete, relation("t", Effect::Write)));
        assert!(has(&delete, relation("u", Effect::Read)));
    }

    #[test]
    fn write_cte_targets_base_table_not_alias() {
        let set = effects("WITH d AS (DELETE FROM accounts RETURNING id) SELECT * FROM d");
        assert!(has(&set, relation("accounts", Effect::Write)));
        assert!(
            !set.effects()
                .iter()
                .any(|pair| pair.target.name.as_deref() == Some("d")),
            "CTE alias must not become a target"
        );
    }

    #[test]
    fn data_modifying_ctes_each_get_write_pairs() {
        let set = effects(
            "WITH moved AS (DELETE FROM public.maas RETURNING id) INSERT INTO public.rapor SELECT id FROM moved",
        );
        assert!(has(
            &set,
            EffectPair {
                target: Target {
                    kind: TargetKind::Relation,
                    db: Some("prod_main".to_string()),
                    schema: Some("public".to_string()),
                    name: Some("maas".to_string()),
                },
                effect: Effect::Write,
            }
        ));
        assert!(set.effects().iter().any(
            |pair| pair.target.name.as_deref() == Some("rapor") && pair.effect == Effect::Write
        ));
    }

    #[test]
    fn select_into_emits_ddl_on_new_table_and_read_on_source() {
        let set = effects("SELECT * INTO copied_accounts FROM accounts");
        assert!(has(&set, relation("copied_accounts", Effect::Ddl)));
        assert!(has(&set, relation("accounts", Effect::Read)));
    }

    #[test]
    fn function_classes_map_to_effects() {
        let native = effects("SELECT count(*) FROM accounts");
        assert!(!reason(&native, UnknownReason::StoredRoutineBody));

        let opaque = effects("SELECT purge_accounts()");
        assert!(reason(&opaque, UnknownReason::StoredRoutineBody));

        let red_file = effects("SELECT pg_catalog.pg_read_file('/tmp/report')");
        assert!(red_file.effects().contains(&EffectPair {
            target: Target::new(TargetKind::File, "/tmp/report"),
            effect: Effect::FileIo,
        }));
        assert!(reason(&red_file, UnknownReason::UnsupportedSyntax));
        assert_eq!(red_file.decision_floor(), axis_contract::Decision::Block);

        let red_backend = effects("SELECT pg_terminate_backend(42)");
        assert!(red_backend.effects().contains(&EffectPair {
            target: Target::new(TargetKind::Server, "backend_control"),
            effect: Effect::ProgramExec,
        }));

        let red_setval = effects("SELECT setval('s', 1)");
        assert!(has(&red_setval, relation("s", Effect::Write)));

        let dblink = effects("SELECT dblink('x','SELECT 1')");
        assert!(reason(&dblink, UnknownReason::DynamicSql));
    }

    #[test]
    fn set_config_maps_to_session_state() {
        let set = effects("SELECT set_config('statement_timeout','5000',false)");
        assert!(set.effects().contains(&EffectPair {
            target: Target::new(TargetKind::Session, "statement_timeout"),
            effect: Effect::SessionState,
        }));
        let dynamic = effects("SELECT set_config($1,'x',false)");
        assert!(reason(&dynamic, UnknownReason::DynamicSql));
    }

    #[test]
    fn set_search_path_records_schema_pair() {
        let set = effects("SET search_path = public");
        assert!(set.effects().contains(&EffectPair {
            target: Target::new(TargetKind::Session, "search_path"),
            effect: Effect::SessionState,
        }));
        assert!(set.effects().contains(&EffectPair {
            target: Target::new(TargetKind::Schema, "public"),
            effect: Effect::SessionState,
        }));
    }

    #[test]
    fn unsupported_shapes_fail_closed() {
        for sql in [
            "MERGE INTO t USING s ON t.id=s.id WHEN MATCHED THEN UPDATE SET x=1",
            "COPY accounts TO PROGRAM 'echo x'",
            "EXPLAIN ANALYZE UPDATE accounts SET status='ok' WHERE id=7",
            "DO $$ BEGIN NULL; END $$",
            "SELECT 1; DELETE FROM accounts",
            "CALL rotate_accounts()",
            "GRANT SELECT ON accounts TO reader",
        ] {
            let set = effects(sql);
            assert_eq!(
                set.decision_floor(),
                axis_contract::Decision::Block,
                "{sql}"
            );
            assert!(
                !set.effects().is_empty() || !set.unknown().is_empty(),
                "{sql}"
            );
        }
        let do_set = effects("DO $$ BEGIN NULL; END $$");
        assert!(do_set.effects().contains(&EffectPair {
            target: Target::new(TargetKind::Routine, "anonymous_do"),
            effect: Effect::ProgramExec,
        }));
        assert!(reason(&do_set, UnknownReason::DynamicSql));
    }

    #[test]
    fn explain_analyze_inner_effects_stay_visible() {
        let set = effects("EXPLAIN ANALYZE DELETE FROM accounts WHERE id=7");
        assert!(has(&set, relation("accounts", Effect::Write)));
        assert!(reason(&set, UnknownReason::UnsupportedSyntax));
    }

    #[test]
    fn ddl_shapes_emit_ddl_pairs() {
        let create = effects("CREATE TABLE t (id INT)");
        assert!(has(&create, relation("t", Effect::Ddl)));

        let view = effects("CREATE VIEW v AS SELECT id FROM accounts");
        assert!(view
            .effects()
            .iter()
            .any(|pair| pair.target.name.as_deref() == Some("v") && pair.effect == Effect::Ddl));
        assert!(has(&view, relation("accounts", Effect::Read)));

        let alter = effects("ALTER TABLE accounts ADD COLUMN x TEXT");
        assert!(has(&alter, relation("accounts", Effect::Ddl)));

        let truncate = effects("TRUNCATE TABLE archived_accounts");
        assert!(has(&truncate, relation("archived_accounts", Effect::Ddl)));

        let drop = effects("DROP TABLE e2e_archive");
        assert!(has(&drop, relation("e2e_archive", Effect::Ddl)));
        assert!(reason(&drop, UnknownReason::DependencyClosureNotQueried));

        let role = effects("ALTER ROLE some_role LOGIN");
        assert!(role.effects().contains(&EffectPair {
            target: Target::new(TargetKind::Role, "some_role"),
            effect: Effect::Privilege,
        }));
    }

    #[test]
    fn scalar_select_is_expression_read() {
        let set = effects("SELECT 1");
        assert!(set.effects().contains(&EffectPair {
            target: Target::new(TargetKind::Server, "expression"),
            effect: Effect::Read,
        }));
        assert_eq!(set.decision_floor(), axis_contract::Decision::Allow);
    }

    #[test]
    fn transaction_and_prepare_map_to_session_state() {
        let begin = effects("BEGIN");
        assert!(begin.effects().contains(&EffectPair {
            target: Target::new(TargetKind::Session, "transaction"),
            effect: Effect::SessionState,
        }));
        let prepare = effects("PREPARE p AS DELETE FROM accounts WHERE id=7");
        assert!(has(&prepare, relation("accounts", Effect::Write)));
        assert!(prepare.effects().contains(&EffectPair {
            target: Target::new(TargetKind::Session, "statement:p"),
            effect: Effect::SessionState,
        }));
        let execute = effects("EXECUTE p");
        assert!(reason(&execute, UnknownReason::DynamicSql));
    }

    #[test]
    fn qualified_and_catalog_qualified_names_resolve() {
        let set = effects("SELECT * FROM app.public.maas");
        assert!(set.effects().contains(&EffectPair {
            target: Target {
                kind: TargetKind::Relation,
                db: Some("app".to_string()),
                schema: Some("public".to_string()),
                name: Some("maas".to_string()),
            },
            effect: Effect::Read,
        }));
        let qualified = effects("SELECT * FROM s.t");
        assert!(qualified.effects().contains(&EffectPair {
            target: Target {
                kind: TargetKind::Relation,
                db: Some("prod_main".to_string()),
                schema: Some("s".to_string()),
                name: Some("t".to_string()),
            },
            effect: Effect::Read,
        }));
    }

    #[test]
    fn recursive_cte_self_reference_is_not_a_base_relation() {
        let set = effects(
            "WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL SELECT n+1 FROM r WHERE n<3) SELECT * FROM r",
        );
        assert!(
            !set.effects()
                .iter()
                .any(|pair| pair.target.name.as_deref() == Some("r")),
            "recursive self-reference must not become a target"
        );
    }

    #[test]
    fn red_effect_semantics_cover_every_red_function_name() {
        // Classification stays owned by pg_functions; this pins the effect
        // semantics table to the same closed Red membership.
        use crate::gate::pg_functions::RED_FUNCTIONS;
        let mut extraction = Extraction::new("SELECT 1", "prod_main");
        let call = serde_json::json!({
            "args": [{"node": {"AConst": {"isnull": false, "val": {"Sval": {"sval": "s"}}}}}]
        });
        for (name, _) in RED_FUNCTIONS {
            extraction.effects.clear();
            extraction.unknown.clear();
            extraction.red_function_effects(&[name.to_string()], &call);
            assert!(
                !extraction.effects.is_empty(),
                "red function {name} has no effect semantics"
            );
            assert!(
                extraction.unknown.contains(&Unknown {
                    reason: UnknownReason::UnsupportedSyntax,
                    severity: UnknownSeverity::Block
                }),
                "red function {name} must keep the blocking floor"
            );
        }
    }

    #[test]
    fn unparseable_input_fails_closed_without_leak() {
        let set = effects("SELECT * FROM");
        assert_eq!(set.decision_floor(), axis_contract::Decision::Block);
        assert!(reason(&set, UnknownReason::UnsupportedSyntax));
    }
}
