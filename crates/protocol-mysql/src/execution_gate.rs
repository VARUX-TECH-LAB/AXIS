//! Command classification and the final sealed policy evaluation before IO.
use std::io;

use axis_contract::{Effect, EffectSet, Target, TargetKind};
use axis_policy::gate::{EvaluatedDecision, PermitEpochs};

use crate::{
    classifier::classify_mysql_sql,
    com_query::{decide_com_query_with_catalog, Decision},
    command::CommandCode,
    policy_bridge::{MysqlDecisionPhase, MysqlPolicyOptions, MysqlPolicyRuntime},
    prepared_enforce::{
        decide_execute_with_policy, decide_prepare_with_policy, evaluate_prepared_catalog,
    },
    prepared_registry::PreparedRegistry,
    session::MySqlSessionState,
    tap::{TapConfig, TapSessionLinks},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommandClass {
    Execution,
    Lifecycle(axis_policy::gate::LifecycleKind),
    LongData,
    Deny,
}

// Deliberately exhaustive: a new protocol variant requires a classification.
pub(crate) fn classify(command: Option<CommandCode>) -> CommandClass {
    use CommandCode::*;
    match command {
        Some(
            Query | StmtPrepare | StmtExecute | InitDb | FieldList | Ping | Statistics | SetOption,
        ) => CommandClass::Execution,
        Some(Quit) => CommandClass::Lifecycle(axis_policy::gate::LifecycleKind::Quit),
        Some(StmtClose) => {
            CommandClass::Lifecycle(axis_policy::gate::LifecycleKind::StatementClose)
        }
        Some(StmtReset) => {
            CommandClass::Lifecycle(axis_policy::gate::LifecycleKind::StatementReset)
        }
        Some(ResetConnection) => {
            CommandClass::Lifecycle(axis_policy::gate::LifecycleKind::ResetConnection)
        }
        Some(StmtSendLongData) => CommandClass::LongData,
        Some(
            ProcessKill | Debug | ChangeUser | StmtFetch | BinlogDump | TableDump | ConnectOut
            | RegisterSlave | BinlogDumpGtid,
        )
        | None => CommandClass::Deny,
    }
}

pub(crate) fn denied(reason: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason.to_string())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate(
    command: CommandCode,
    payload: &[u8],
    session: &MySqlSessionState,
    registry: &PreparedRegistry,
    config: &TapConfig,
    links: Option<&TapSessionLinks>,
    scope_tainted: bool,
    epochs: PermitEpochs,
    tracker: &crate::engine_safety::TransactionEngineTracker,
) -> io::Result<EvaluatedDecision> {
    let options = MysqlPolicyOptions {
        allow_tx_write: config.test_allow_tx_write,
        allow_write_tables: config.test_allow_write_tables.clone(),
        require_approval_write_tables: config.test_require_approval_write_tables.clone(),
        allow_ddl: config.test_allow_ddl,
        file_io_require_approval: config.test_file_io_require_approval,
    };
    let resolver = links
        .filter(|_| !scope_tainted)
        .map(|l| l.resolver.as_ref());
    let mut floor_decision = Decision::Allow;
    let mut requests: Vec<(String, EffectSet, MysqlDecisionPhase)> = Vec::new();
    match command {
        CommandCode::Query => {
            let d = decide_com_query_with_catalog(
                payload,
                session,
                &config.mysql_policy,
                &options,
                resolver,
            )
            .await
            .map_err(|e| denied(format!("{e:?}")))?;
            floor_decision = d.decision;
            if d.decision == Decision::Block {
                return Err(denied(d.reason_code));
            }
            for (sql, statement) in d.statements.into_iter().zip(d.statement_decisions) {
                requests.push((sql, statement.effects, MysqlDecisionPhase::ComQuery));
            }
        }
        CommandCode::StmtPrepare | CommandCode::StmtExecute => {
            let phase;
            let (sql, mut effects, mut decision) = if command == CommandCode::StmtPrepare {
                phase = MysqlDecisionPhase::Prepare;
                let d = decide_prepare_with_policy(
                    payload,
                    session,
                    "",
                    &config.mysql_policy,
                    &options,
                )
                .map_err(denied)?;
                (d.sql, d.effects, d.decision)
            } else {
                phase = MysqlDecisionPhase::Execute;
                let d = decide_execute_with_policy(
                    payload,
                    registry,
                    session,
                    "",
                    &config.mysql_policy,
                    &options,
                )
                .map_err(denied)?;
                (d.sql, d.effects, d.decision)
            };
            if let Some(resolver) = resolver {
                if let Some(d) = evaluate_prepared_catalog(
                    resolver,
                    &config.mysql_policy,
                    &options,
                    phase,
                    &sql,
                    &effects,
                )
                .await
                {
                    effects = d.effects;
                    decision = d.decision;
                }
            }
            floor_decision = decision;
            if decision == Decision::Block {
                return Err(denied("fresh prepared evaluation denied"));
            }
            requests.push((sql, effects, phase));
        }
        CommandCode::Ping | CommandCode::Statistics => {
            let effects = if command == CommandCode::Ping {
                crate::effects::ping_effects()
            } else {
                crate::effects::wire_effect(
                    Target::new(TargetKind::Server, "statistics"),
                    Effect::Metadata,
                )
            };
            requests.push(("SELECT 1".into(), effects, MysqlDecisionPhase::ComQuery));
        }
        CommandCode::InitDb => {
            let db = crate::charset::decode_sql_bytes(&payload[1..], session.charset_client)
                .map_err(denied)?;
            if let Some(deny) = crate::policy_bridge::mysql_database_security_hard_deny(&db) {
                return Err(denied(deny.reason_code));
            }
            let mut target = Target::new(TargetKind::Schema, &db);
            target.db = Some(db);
            requests.push((
                "USE db".into(),
                crate::effects::wire_effect(target, Effect::SessionState),
                MysqlDecisionPhase::ComQuery,
            ));
        }
        CommandCode::SetOption => {
            let effects = crate::effects::wire_effect(
                Target::new(TargetKind::Session, "multi_statements"),
                Effect::SessionState,
            );
            requests.push(("USE db".into(), effects, MysqlDecisionPhase::ComQuery));
        }
        CommandCode::FieldList => requests.push((
            "SELECT 1".into(),
            crate::tap::field_list_effects(payload, session).map_err(denied)?,
            MysqlDecisionPhase::ComQuery,
        )),
        CommandCode::Quit
        | CommandCode::StmtClose
        | CommandCode::StmtReset
        | CommandCode::ResetConnection
        | CommandCode::StmtSendLongData
        | CommandCode::ProcessKill
        | CommandCode::Debug
        | CommandCode::ChangeUser
        | CommandCode::StmtFetch
        | CommandCode::BinlogDump
        | CommandCode::TableDump
        | CommandCode::ConnectOut
        | CommandCode::RegisterSlave
        | CommandCode::BinlogDumpGtid => return Err(denied("not an execution command")),
    }
    let MysqlPolicyRuntime::Loaded(engine) = &config.mysql_policy else {
        return Err(denied("policy unavailable"));
    };
    let mut strictest: Option<EvaluatedDecision> = None;
    for (sql, effects, phase) in requests {
        if let Some(links) = links.filter(|_| config.engine_safety.enabled) {
            let implicit = if session.transaction_active {
                crate::implicit_commit::is_implicit_commit_statement(&sql)
            } else {
                None
            };
            if implicit.is_some()
                || effects
                    .effects()
                    .iter()
                    .any(|pair| matches!(pair.effect, Effect::Write | Effect::Ddl))
            {
                let mut tables = Vec::new();
                for table in crate::engine_safety::extract_referenced_tables(&sql) {
                    let db = table
                        .schema
                        .as_deref()
                        .or(session.active_database.as_deref())
                        .unwrap_or(&config.default_db);
                    let resolved = links.resolver.resolve_fresh(db, &table.table).await;
                    if resolved.source == crate::engine_metadata::ResolutionSource::BreakerOpen {
                        return Err(denied("fresh engine introspection unavailable"));
                    }
                    tables.push(crate::engine_safety::TableEngine {
                        schema: Some(db.to_owned()),
                        table: table.table,
                        engine: resolved.engine,
                        category: resolved.category,
                    });
                }
                if crate::engine_safety::assess_write(tracker, &tables, implicit).escalate {
                    floor_decision = Decision::RequireApproval;
                }
            }
        }
        let cls = classify_mysql_sql(&sql, session.active_database.as_deref().unwrap_or(""))
            .map_err(denied)?;
        let d = engine
            .evaluate_gate_effects(&cls, &sql, phase, &options, effects, epochs)
            .map_err(denied)?;
        if strictest
            .as_ref()
            .is_none_or(|old| old.result().decision.severity() < d.result().decision.severity())
        {
            strictest = Some(d);
        }
    }
    let decision = strictest.ok_or_else(|| denied("no evaluated decision"))?;
    Ok(if floor_decision == Decision::RequireApproval {
        decision.tighten_to_approval("fresh effect floor requires approval")
    } else {
        decision
    })
}

pub(crate) fn seal(
    classification: &crate::classifier::MysqlClassification,
    sql: &str,
    effects: EffectSet,
    phase: MysqlDecisionPhase,
    config: &TapConfig,
    epochs: PermitEpochs,
) -> io::Result<EvaluatedDecision> {
    let MysqlPolicyRuntime::Loaded(engine) = &config.mysql_policy else {
        return Err(denied("policy unavailable"));
    };
    let options = MysqlPolicyOptions {
        allow_tx_write: config.test_allow_tx_write,
        allow_write_tables: config.test_allow_write_tables.clone(),
        require_approval_write_tables: config.test_require_approval_write_tables.clone(),
        allow_ddl: config.test_allow_ddl,
        file_io_require_approval: config.test_file_io_require_approval,
    };
    engine
        .evaluate_gate_effects(classification, sql, phase, &options, effects, epochs)
        .map_err(denied)
}

pub(crate) fn seal_sql(
    sql: &str,
    effects: EffectSet,
    phase: MysqlDecisionPhase,
    config: &TapConfig,
    epochs: PermitEpochs,
    database: &str,
) -> io::Result<EvaluatedDecision> {
    let cls = classify_mysql_sql(sql, database).map_err(denied)?;
    seal(&cls, sql, effects, phase, config, epochs)
}
