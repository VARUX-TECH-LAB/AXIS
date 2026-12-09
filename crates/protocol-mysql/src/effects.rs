//! Policy-independent MySQL statement extraction. Unresolved dependencies are
//! retained alongside syntactically visible effects.

use std::collections::BTreeSet;
use std::ops::ControlFlow;

use axis_contract::{
    Effect, EffectPair, EffectSet, EffectSource, Target, TargetKind, Unknown, UnknownReason,
    UnknownSeverity,
};
use sqlparser::ast::{
    AlterTableOperation, Expr, FromTable, GrantObjects, ObjectName, ObjectType, Query, SetExpr,
    Statement, TableFactor, TableWithJoins, Use, Value, Visit, Visitor,
};
use sqlparser::dialect::{Dialect, MySqlDialect};
use sqlparser::keywords::Keyword;
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Token, Tokenizer, Whitespace};

pub fn extract_effects(sql: &str, database: &str) -> EffectSet {
    let mut extraction = Extraction {
        database,
        effects: BTreeSet::new(),
        unknown: BTreeSet::new(),
        separated_function_names: BTreeSet::new(),
    };
    extraction.parse(sql);
    EffectSet::from_parts(
        extraction.effects,
        extraction.unknown,
        EffectSource::ParseTree,
    )
}

pub fn ping_effects() -> EffectSet {
    wire_effect(Target::new(TargetKind::Session, "ping"), Effect::NoOp)
}

pub(crate) fn wire_effect(target: Target, effect: Effect) -> EffectSet {
    EffectSet::from_parts(
        [EffectPair { target, effect }].into(),
        BTreeSet::new(),
        EffectSource::WireCommand,
    )
}

struct Extraction<'a> {
    database: &'a str,
    effects: BTreeSet<EffectPair>,
    unknown: BTreeSet<Unknown>,
    // The AST construction below drops whitespace. If any occurrence of a
    // name has a gap before '(', keep that name opaque throughout the statement.
    separated_function_names: BTreeSet<String>,
}

impl Extraction<'_> {
    fn parse(&mut self, sql: &str) {
        use UnknownReason as Reason;
        use UnknownSeverity::{Approval, Block};

        // Load-bearing security boundary: extraction has no session sql_mode
        // or server-version context. Backslashes and double quotes can tokenize
        // differently on the server; executable comments are ignored by the
        // third-party parser even though MySQL executes their contents. Keep
        // this raw-text guard independent of the parse-state gate: removing it
        // can hide server-side effects from policy. It deliberately also blocks
        // mysqldump's executable-comment SET statements (restore limitation).
        if sql.contains("/*!")
            || sql.contains("/*M!")
            || sql.contains("/*+")
            || sql.contains(['\\', '"', '\0'])
            || sql
                .as_bytes()
                .windows(3)
                .any(|bytes| bytes.starts_with(b"--") && !bytes[2].is_ascii_whitespace())
        {
            self.unknown(Reason::UnsupportedSyntax, Block);
            return;
        }

        if crate::security::detect_file_io(sql).is_some() || crate::security::is_load_data_any(sql)
        {
            self.effect(Target::new(TargetKind::File, "server_file"), Effect::FileIo);
            self.unknown(Reason::UnsupportedSyntax, Block);
            return;
        }

        let dialect = MySqlDialect {};
        let privilege_command = sql.split_ascii_whitespace().next().is_some_and(|word| {
            word.eq_ignore_ascii_case("GRANT") || word.eq_ignore_ascii_case("REVOKE")
        });
        let lexer: &dyn Dialect = if privilege_command {
            &GrantDialect
        } else {
            &dialect
        };
        let tokenized = Tokenizer::new(lexer, sql).tokenize();
        let Ok(tokens) = tokenized else {
            self.unknown(Reason::UnsupportedSyntax, Block);
            return;
        };
        if tokens.len() > 4096
            || tokens.iter().any(|token| {
                matches!(token, Token::Word(word) if word.keyword == sqlparser::keywords::Keyword::DIV)
                || matches!(token, Token::Whitespace(Whitespace::MultiLineComment(comment)) if comment.starts_with("M!"))
            })
        {
            self.unknown(Reason::UnsupportedSyntax, Block);
            return;
        }
        let words: Vec<&Token> = tokens
            .iter()
            .filter(|token| !matches!(token, Token::Whitespace(_)))
            .collect();
        for (index, token) in tokens.iter().enumerate() {
            if let Token::Word(word) = token {
                if crate::builtin_functions::contains(&word.value)
                    && matches!(tokens.get(index + 1), Some(Token::Whitespace(_)))
                    && matches!(
                        tokens[index + 1..]
                            .iter()
                            .find(|token| !matches!(token, Token::Whitespace(_))),
                        Some(Token::LParen)
                    )
                {
                    self.separated_function_names
                        .insert(word.value.to_ascii_uppercase());
                }
            }
        }
        if matches!(words.first(), Some(Token::Word(word)) if matches!(
            word.keyword, Keyword::PREPARE | Keyword::EXECUTE | Keyword::DEALLOCATE
        )) {
            self.unknown(Reason::DynamicSql, Block);
            return;
        }
        if matches!(words.as_slice(), [Token::Word(verb), Token::Word(noun), ..] if
            ["START", "STOP", "RESET", "CHANGE"].iter().any(|term| verb.value.eq_ignore_ascii_case(term)) &&
            ["REPLICA", "REPLICATION", "SLAVE", "MASTER"].iter().any(|term| noun.value.eq_ignore_ascii_case(term))
        ) || matches!(words.first(), Some(Token::Word(word)) if word.value.eq_ignore_ascii_case("binlog"))
        {
            self.effect(
                Target::new(TargetKind::Server, "replication"),
                Effect::Replication,
            );
            self.unknown(Reason::UnsupportedSyntax, Block);
            return;
        }
        if let Some((target, roles)) = mysql_privileges(&words) {
            self.effect(target, Effect::Privilege);
            for role in roles {
                self.effect(Target::new(TargetKind::Role, role), Effect::Privilege);
            }
            return;
        }
        if let Some(name) = describe_column_table(&words).or_else(|| show_index_table(&words)) {
            self.named(TargetKind::Relation, &name, Effect::Metadata);
            return;
        }
        if is_transaction_isolation(&words) {
            self.effect(
                Target::new(TargetKind::Session, "transaction_isolation"),
                Effect::SessionState,
            );
            return;
        }
        if words.contains(&&Token::Assignment) {
            self.effect(
                Target::new(TargetKind::Session, "user_variable"),
                Effect::SessionState,
            );
            self.unknown(Reason::UnsupportedSyntax, Block);
            return;
        }
        let session_set = matches!(
            words.as_slice(),
            [Token::Word(set), Token::Word(variable), Token::Eq, ..]
                if set.keyword == Keyword::SET && variable.quote_style.is_none()
        ) || matches!(
            words.as_slice(),
            [Token::Word(set), Token::Word(scope), Token::Word(variable), Token::Eq, ..]
                if set.keyword == Keyword::SET && matches!(scope.keyword, Keyword::SESSION | Keyword::LOCAL)
                    && variable.quote_style.is_none()
        );
        let tokens = if let [Token::Word(explain), Token::Word(format), Token::Eq, Token::Word(value), rest @ ..] =
            words.as_slice()
        {
            if explain.keyword == Keyword::EXPLAIN
                && format.keyword == Keyword::FORMAT
                && ["JSON", "TREE", "TRADITIONAL"]
                    .iter()
                    .any(|name| value.value.eq_ignore_ascii_case(name))
            {
                // The parser accepts EXPLAIN but omits MySQL's format clause.
                std::iter::once(words[0].clone())
                    .chain(rest.iter().map(|token| (*token).clone()))
                    .collect()
            } else {
                tokens
            }
        } else {
            tokens
        };
        let parsed = Parser::new(&dialect).with_tokens(tokens).parse_statements();
        let Ok(statements) = &parsed else {
            self.unknown(Reason::UnsupportedSyntax, Block);
            return;
        };
        let statements = statements.as_slice();
        let [statement] = statements else {
            self.unknown(Reason::MultiStatementAmbiguity, Block);
            return;
        };

        match statement {
            Statement::Query(query) => {
                if is_health_check(sql) {
                    self.effect(
                        Target::new(TargetKind::Session, "health_check"),
                        Effect::NoOp,
                    );
                    return;
                }
                let _ = query.visit(self);
                if self.effects.is_empty() && self.unknown.is_empty() {
                    self.effect(Target::new(TargetKind::Server, "expression"), Effect::Read);
                }
            }
            Statement::Insert(insert) => {
                self.relation(&insert.table_name, Effect::Write);
                let _ = insert.source.visit(self);
                let _ = insert.on.visit(self);
                if insert.on.is_some() {
                    self.relation(&insert.table_name, Effect::Read);
                }
            }
            Statement::Update {
                table,
                assignments,
                from,
                selection,
                returning,
                ..
            } => {
                self.write_tables(table);
                let _ = from.visit(self);
                let _ = assignments.visit(self);
                let _ = selection.visit(self);
                let _ = returning.visit(self);
            }
            Statement::Delete(delete) => {
                let (FromTable::WithFromKeyword(tables) | FromTable::WithoutKeyword(tables)) =
                    &delete.from;
                if delete.tables.is_empty() && delete.using.is_none() && tables.len() == 1 {
                    self.write_tables(&tables[0]);
                } else {
                    // DELETE targets can be aliases. Cover all visible source
                    // relations and require approval of the unresolved aliases.
                    // Catalog facts cannot resolve an alias, so this reason
                    // is separate from the dependency closure.
                    for table in tables.iter().chain(delete.using.iter().flatten()) {
                        self.write_tables(table);
                    }
                    self.unknown(Reason::DeleteTargetAlias, Approval);
                }
                let _ = delete.selection.visit(self);
                let _ = delete.order_by.visit(self);
                let _ = delete.limit.visit(self);
                let _ = delete.returning.visit(self);
            }
            Statement::CreateTable(table) => {
                if table.temporary {
                    self.effect(
                        Target::new(TargetKind::Session, "temporary_table"),
                        Effect::SessionState,
                    );
                }
                self.named(TargetKind::Table, &table.name, Effect::Ddl);
                for like in [&table.like, &table.clone].into_iter().flatten() {
                    self.relation(like, Effect::Read);
                }
                if table.query.is_some() {
                    self.named(TargetKind::Table, &table.name, Effect::Write);
                    let _ = table.query.visit(self);
                }
                for constraint in &table.constraints {
                    if let sqlparser::ast::TableConstraint::ForeignKey { foreign_table, .. } =
                        constraint
                    {
                        self.named(TargetKind::Table, foreign_table, Effect::Metadata);
                    }
                }
                for column in &table.columns {
                    for option in &column.options {
                        if let sqlparser::ast::ColumnOption::ForeignKey { foreign_table, .. } =
                            &option.option
                        {
                            self.named(TargetKind::Table, foreign_table, Effect::Metadata);
                        }
                    }
                }
            }
            Statement::AlterTable {
                name, operations, ..
            } => {
                self.named(TargetKind::Table, name, Effect::Ddl);
                for operation in operations {
                    match operation {
                        AlterTableOperation::RenameTable { table_name } => {
                            self.named(TargetKind::Table, table_name, Effect::Ddl);
                        }
                        AlterTableOperation::AddConstraint(
                            sqlparser::ast::TableConstraint::ForeignKey { foreign_table, .. },
                        ) => self.named(TargetKind::Table, foreign_table, Effect::Metadata),
                        AlterTableOperation::AddColumn { .. }
                        | AlterTableOperation::DropColumn { .. }
                        | AlterTableOperation::RenameColumn { .. }
                        | AlterTableOperation::DropConstraint { .. } => {}
                        _ => self.unknown(Reason::UnsupportedSyntax, Block),
                    }
                }
            }
            Statement::Truncate { table_names, .. } => {
                for table in table_names {
                    self.named(TargetKind::Table, &table.name, Effect::Ddl);
                }
            }
            Statement::CreateView { name, query, .. }
            | Statement::AlterView { name, query, .. } => {
                self.named(TargetKind::View, name, Effect::Ddl);
                let _ = query.visit(self);
            }
            Statement::CreateIndex(index) => {
                self.named(TargetKind::Table, &index.table_name, Effect::Ddl);
                let _ = index.columns.visit(self);
            }
            Statement::CreateDatabase { db_name, .. } => {
                self.named(TargetKind::Schema, db_name, Effect::Ddl);
            }
            Statement::Drop {
                object_type, names, ..
            } => {
                let (kind, effect) = match object_type {
                    ObjectType::Table => (TargetKind::Table, Effect::Ddl),
                    ObjectType::View => (TargetKind::View, Effect::Ddl),
                    ObjectType::Schema | ObjectType::Database => (TargetKind::Schema, Effect::Ddl),
                    ObjectType::Role => (TargetKind::Role, Effect::Privilege),
                    _ => {
                        self.unknown(Reason::UnsupportedSyntax, Block);
                        return;
                    }
                };
                for name in names {
                    self.named(kind, name, effect);
                }
            }
            Statement::Grant {
                objects, grantees, ..
            }
            | Statement::Revoke {
                objects, grantees, ..
            } => {
                match objects {
                    GrantObjects::Tables(names) => {
                        for name in names {
                            self.named(TargetKind::Relation, name, Effect::Privilege);
                        }
                    }
                    GrantObjects::Schemas(names)
                    | GrantObjects::AllTablesInSchema { schemas: names }
                    | GrantObjects::AllSequencesInSchema { schemas: names } => {
                        for name in names {
                            self.named(TargetKind::Schema, name, Effect::Privilege);
                        }
                    }
                    _ => self.unknown(Reason::UnsupportedSyntax, Block),
                }
                for grantee in grantees {
                    self.effect(
                        Target::new(TargetKind::Role, &grantee.value),
                        Effect::Privilege,
                    );
                }
            }
            Statement::CreateRole { names, .. } => {
                for name in names {
                    self.named(TargetKind::Role, name, Effect::Privilege);
                }
            }
            Statement::AlterRole { name, .. } => {
                self.effect(
                    Target::new(TargetKind::Role, &name.value),
                    Effect::Privilege,
                );
            }
            Statement::Use(Use::Object(name)) if matches!(name.0.as_slice(), [part] if crate::session::is_use_statement(sql).as_deref() == Some(part.value.as_str())) =>
            {
                self.named(TargetKind::Schema, name, Effect::SessionState);
            }
            Statement::SetVariable {
                variables, value, ..
            } if session_set
                && matches!(
                    (&variables[..], value.as_slice()),
                    ([name], [value]) if matches!(name.0.as_slice(), [part] if (
                        part.value.eq_ignore_ascii_case("autocommit")
                            && crate::session::parse_autocommit(sql).is_some()
                    ) || (
                        part.value.eq_ignore_ascii_case("sql_mode")
                            && matches!(value, Expr::Value(Value::SingleQuotedString(_)))
                            && crate::session::parse_sql_mode(sql).is_some()
                    ))
                ) =>
            {
                self.effect(
                    Target::new(TargetKind::Session, variables.to_string()),
                    Effect::SessionState,
                );
            }
            Statement::SetNames { charset_name, .. }
                if crate::session::parse_set_names(sql).is_some() =>
            {
                self.effect(
                    Target::new(TargetKind::Session, charset_name),
                    Effect::SessionState,
                );
            }
            Statement::StartTransaction { .. }
            | Statement::Commit { .. }
            | Statement::Rollback { .. } => {
                self.effect(
                    Target::new(TargetKind::Session, "transaction"),
                    Effect::SessionState,
                );
            }
            Statement::Savepoint { .. } | Statement::ReleaseSavepoint { .. } => {
                self.effect(
                    Target::new(TargetKind::Session, "savepoint"),
                    Effect::SessionState,
                );
            }
            Statement::ExplainTable { table_name, .. } => {
                self.named(TargetKind::Relation, table_name, Effect::Metadata);
            }
            Statement::Explain { statement, .. }
                if matches!(statement.as_ref(), Statement::Query(_)) =>
            {
                let _ = statement.visit(self);
                if self.effects.is_empty() && self.unknown.is_empty() {
                    self.effect(
                        Target::new(TargetKind::Server, "query_plan"),
                        Effect::Metadata,
                    );
                }
            }
            Statement::ShowCreate { obj_type, obj_name } => {
                use sqlparser::ast::ShowCreateObject;
                let kind = match obj_type {
                    ShowCreateObject::Table => TargetKind::Relation,
                    ShowCreateObject::View => TargetKind::View,
                    ShowCreateObject::Procedure | ShowCreateObject::Function => TargetKind::Routine,
                    _ => {
                        self.unknown(Reason::UnsupportedSyntax, Block);
                        return;
                    }
                };
                self.named(kind, obj_name, Effect::Metadata);
            }
            Statement::SetTransaction { snapshot: None, .. } => {
                self.effect(
                    Target::new(TargetKind::Session, "transaction_characteristics"),
                    Effect::SessionState,
                );
            }
            Statement::ShowVariables { .. }
            | Statement::ShowStatus { .. }
            | Statement::ShowDatabases { .. }
            | Statement::ShowTables { .. }
            | Statement::ShowCollation { .. } => {
                self.effect(
                    Target::new(TargetKind::Server, "metadata"),
                    Effect::Metadata,
                );
                let _ = statement.visit(self);
            }
            Statement::Kill { id, .. } => {
                self.effect(
                    Target::new(TargetKind::Session, id.to_string()),
                    Effect::SessionState,
                );
                self.unknown(Reason::UnclassifiedStatement, Block);
            }
            Statement::Call(function) => {
                self.named(TargetKind::Routine, &function.name, Effect::ProgramExec);
                self.unknown(Reason::StoredRoutineBody, Approval);
                let _ = function.args.visit(self);
            }
            Statement::Prepare { .. }
            | Statement::Execute { .. }
            | Statement::Deallocate { .. } => {
                self.unknown(Reason::DynamicSql, Block);
            }
            _ => self.unknown(Reason::UnclassifiedStatement, Block),
        }
    }

    fn write_tables(&mut self, table: &TableWithJoins) {
        for factor in
            std::iter::once(&table.relation).chain(table.joins.iter().map(|join| &join.relation))
        {
            if let TableFactor::Table {
                name, args: None, ..
            } = factor
            {
                self.relation(name, Effect::Write);
            } else {
                self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
            }
        }
        let _ = table.visit(self);
    }

    fn named(&mut self, kind: TargetKind, name: &ObjectName, effect: Effect) {
        let mut target = Target::new(
            kind,
            name.0
                .last()
                .map(|part| part.value.as_str())
                .unwrap_or_default(),
        );
        match name.0.as_slice() {
            [db, _] => target.db = Some(db.value.clone()),
            [_] if matches!(
                kind,
                TargetKind::Table | TargetKind::View | TargetKind::Relation | TargetKind::Routine
            ) =>
            {
                if !self.database.is_empty() {
                    target.db = Some(self.database.to_owned());
                }
            }
            [name] if kind == TargetKind::Schema => target.db = Some(name.value.clone()),
            [_] => {}
            _ => self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block),
        }
        let system = matches!(target.db.as_deref(), Some(db) if is_system_schema(db));
        if system
            && matches!(
                kind,
                TargetKind::Relation | TargetKind::Table | TargetKind::View | TargetKind::Schema
            )
        {
            if matches!(effect, Effect::Read | Effect::Metadata) {
                target.kind = TargetKind::SystemCatalog;
                self.effect(target, Effect::Metadata);
                return;
            }
            if matches!(effect, Effect::Write | Effect::Ddl | Effect::Privilege) {
                // Some performance_schema tables are writable. The read-only
                // catalog classification must never open that write surface.
                self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
            }
        }
        self.effect(target, effect);
    }

    fn relation(&mut self, name: &ObjectName, effect: Effect) {
        self.named(TargetKind::Relation, name, effect);
        if effect == Effect::Read && relation_is_system_catalog(name, self.database) {
            return;
        }
        self.unknown(
            UnknownReason::ViewResolutionRequired,
            UnknownSeverity::Approval,
        );
        self.unknown(
            UnknownReason::DependencyClosureNotQueried,
            UnknownSeverity::Approval,
        );
        if effect == Effect::Write {
            self.unknown(UnknownReason::TriggerDependency, UnknownSeverity::Approval);
        }
    }

    fn effect(&mut self, target: Target, effect: Effect) {
        self.effects.insert(EffectPair { target, effect });
    }

    fn unknown(&mut self, reason: UnknownReason, severity: UnknownSeverity) {
        self.unknown.insert(Unknown { reason, severity });
    }
}

impl Visitor for Extraction<'_> {
    type Break = ();

    fn pre_visit_relation(&mut self, name: &ObjectName) -> ControlFlow<Self::Break> {
        // Keep CTE aliases in the approximation. Removing an alias by name
        // could hide a base table in a nested scope or non-recursive CTE body.
        self.relation(name, Effect::Read);
        ControlFlow::Continue(())
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        if matches!(query.body.as_ref(), SetExpr::Select(select) if select.into.is_some())
            || matches!(query.body.as_ref(), SetExpr::Insert(_) | SetExpr::Update(_))
        {
            self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
        }
        if !query.locks.is_empty() {
            self.effect(
                Target::new(TargetKind::Session, "row_locks"),
                Effect::SessionState,
            );
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        match expr {
            Expr::Function(function) => {
                if matches!(function.name.0.as_slice(), [name] if name.quote_style.is_none()
                    && crate::builtin_functions::contains(&name.value)
                    && !self.separated_function_names.contains(&name.value.to_ascii_uppercase())
                ) {
                    // Arguments/subqueries are still visited. FROM supplies
                    // all relation targets; the native call adds none.
                    return ControlFlow::Continue(());
                }
                if matches!(function.name.0.as_slice(), [name] if name.value.eq_ignore_ascii_case("load_file"))
                {
                    self.effect(Target::new(TargetKind::File, "server_file"), Effect::FileIo);
                    self.unknown(UnknownReason::UnsupportedSyntax, UnknownSeverity::Block);
                }
                self.named(TargetKind::Routine, &function.name, Effect::ProgramExec);
                self.unknown(UnknownReason::StoredRoutineBody, UnknownSeverity::Approval);
            }
            Expr::Value(Value::Placeholder(_)) => {
                // A value placeholder does not change a SQL target. Its
                // eventual binary value is bound by the EXECUTE wire hash.
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        match factor {
            TableFactor::Table { args: None, .. }
            | TableFactor::Derived { .. }
            | TableFactor::NestedJoin { .. } => {}
            _ => self.unknown(UnknownReason::UnclassifiedStatement, UnknownSeverity::Block),
        }
        ControlFlow::Continue(())
    }
}

fn is_system_schema(name: &str) -> bool {
    name.eq_ignore_ascii_case("information_schema")
        || name.eq_ignore_ascii_case("performance_schema")
}

fn relation_is_system_catalog(name: &ObjectName, database: &str) -> bool {
    match name.0.as_slice() {
        [db, _] => is_system_schema(&db.value),
        [_] => is_system_schema(database),
        _ => false,
    }
}

#[derive(Debug)]
struct GrantDialect;

impl Dialect for GrantDialect {
    fn is_identifier_start(&self, ch: char) -> bool {
        ch != '@' && MySqlDialect {}.is_identifier_start(ch)
    }

    fn is_identifier_part(&self, ch: char) -> bool {
        ch != '@' && MySqlDialect {}.is_identifier_part(ch)
    }

    fn is_delimited_identifier_start(&self, ch: char) -> bool {
        ch == '`'
    }
}

fn describe_column_table(tokens: &[&Token]) -> Option<ObjectName> {
    let tokens = tokens.strip_suffix(&[&Token::SemiColon]).unwrap_or(tokens);
    let [Token::Word(verb), ..] = tokens else {
        return None;
    };
    if !matches!(verb.keyword, Keyword::DESC | Keyword::DESCRIBE) {
        return None;
    }
    let identifiers = match tokens {
        [_, Token::Word(table), Token::Word(column)] if column.keyword == Keyword::NoKeyword => {
            vec![table]
        }
        [_, Token::Word(db), Token::Period, Token::Word(table), Token::Word(column)]
            if column.keyword == Keyword::NoKeyword =>
        {
            vec![db, table]
        }
        _ => return None,
    };
    Some(ObjectName(
        identifiers
            .into_iter()
            .map(|word| sqlparser::ast::Ident {
                value: word.value.clone(),
                quote_style: word.quote_style,
                span: sqlparser::tokenizer::Span::empty(),
            })
            .collect(),
    ))
}

fn is_transaction_isolation(tokens: &[&Token]) -> bool {
    let tokens = tokens.strip_suffix(&[&Token::SemiColon]).unwrap_or(tokens);
    let Some(mut words) = tokens
        .iter()
        .map(|token| match token {
            Token::Word(word) if word.quote_style.is_none() => Some(word.keyword),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    use Keyword::*;
    if words.get(1) == Some(&SESSION) {
        words.remove(1);
    }
    matches!(
        words.as_slice(),
        [
            SET,
            TRANSACTION,
            ISOLATION,
            LEVEL,
            READ,
            COMMITTED | UNCOMMITTED
        ] | [SET, TRANSACTION, ISOLATION, LEVEL, REPEATABLE, READ]
            | [SET, TRANSACTION, ISOLATION, LEVEL, SERIALIZABLE]
    )
}

fn show_index_table(tokens: &[&Token]) -> Option<ObjectName> {
    let tokens = tokens.strip_suffix(&[&Token::SemiColon]).unwrap_or(tokens);
    let [Token::Word(show), Token::Word(kind), Token::Word(from), Token::Word(table)] = tokens
    else {
        return None;
    };
    if show.keyword != Keyword::SHOW
        || !["INDEX", "INDEXES", "KEYS"]
            .iter()
            .any(|word| kind.value.eq_ignore_ascii_case(word))
        || !matches!(from.keyword, Keyword::FROM | Keyword::IN)
    {
        return None;
    }
    Some(ObjectName(vec![sqlparser::ast::Ident {
        value: table.value.clone(),
        quote_style: table.quote_style,
        span: sqlparser::tokenizer::Span::empty(),
    }]))
}

fn mysql_privileges(tokens: &[&Token]) -> Option<(Target, Vec<String>)> {
    let [Token::Word(verb), Token::Word(privilege), Token::Word(on), database, Token::Period, relation, Token::Word(direction), principals @ ..] =
        tokens
    else {
        return None;
    };
    if !matches!(
        (verb.keyword, direction.keyword),
        (Keyword::GRANT, Keyword::TO) | (Keyword::REVOKE, Keyword::FROM)
    ) || on.keyword != Keyword::ON
        || !matches!(
            privilege.keyword,
            Keyword::SELECT
                | Keyword::INSERT
                | Keyword::UPDATE
                | Keyword::DELETE
                | Keyword::ALTER
                | Keyword::DROP
                | Keyword::CREATE
                | Keyword::EXECUTE
        )
    {
        return None;
    }
    let target = match (database, relation) {
        (Token::Mul, Token::Mul) => Target::new(TargetKind::Server, "*.*"),
        (Token::Word(database), Token::Mul) => {
            let mut target = Target::new(TargetKind::Schema, &database.value);
            target.db = Some(database.value.clone());
            target
        }
        (Token::Word(database), Token::Word(relation)) => {
            let mut target = Target::new(TargetKind::Relation, &relation.value);
            target.db = Some(database.value.clone());
            target
        }
        _ => return None,
    };
    let principals = principals
        .strip_suffix(&[&Token::SemiColon])
        .unwrap_or(principals);
    let mut roles = Vec::new();
    for part in principals.split(|token| **token == Token::Comma) {
        let role = match part {
            [user, Token::AtSign, host] => {
                format!(
                    "{:?}@{:?}",
                    account_component(user)?,
                    account_component(host)?
                )
            }
            [user] => account_component(user)?.to_string(),
            _ => return None,
        };
        roles.push(role);
    }
    Some((target, roles))
}

fn account_component(token: &Token) -> Option<&str> {
    match token {
        Token::Word(word) if !word.value.starts_with('@') => Some(&word.value),
        Token::SingleQuotedString(value) => Some(value),
        _ => None,
    }
}

fn is_health_check(sql: &str) -> bool {
    let normalized = sql
        .trim()
        .trim_end_matches(';')
        .split_ascii_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_uppercase();
    matches!(
        normalized.as_str(),
        "SELECT 1" | "SELECT 1 AS HEALTH" | "SELECT 1 AS PING" | "SELECT 1 AS OK"
    )
}

#[cfg(test)]
mod parse_context_guard_tests {
    use super::*;

    #[test]
    fn ambiguous_parse_context_is_blocked_before_extraction() {
        // Harmless statements isolate each raw-text trigger without writes.
        for sql in [r"SELECT 'a\b'", r#"SELECT "value""#, "/*!40101 SELECT 1 */"] {
            let effects = extract_effects(sql, "testdb");
            assert_eq!(
                effects.decision_floor(),
                axis_contract::Decision::Block,
                "{sql}"
            );
        }
    }
}
