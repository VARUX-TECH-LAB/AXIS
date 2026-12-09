use axis_contract::{Effect, EffectSet, UnknownReason, UnknownSeverity};
use serde::Serialize;

use crate::catalog_effects::{catalog_charset_known, CatalogSnapshot};
use crate::charset::decode_sql_bytes;
use crate::classifier::{classify_mysql_sql, MysqlCategory, MysqlClassification};
use crate::effects::extract_effects;
use crate::engine_metadata::EngineMetadataResolver;
use crate::policy_bridge::{MysqlDecisionPhase, MysqlPolicyOptions, MysqlPolicyRuntime};
use crate::session::MySqlSessionState;
use crate::tokenizer::split_mysql_statements;

pub use axis_contract::Decision;

#[derive(Debug, Clone)]
pub struct ComQueryDecision {
    pub decision: Decision,
    pub reason_code: String,
    pub matched_rule: String,
    pub category: MysqlCategory,
    pub sql: String,
    pub statements: Vec<String>,
    pub effective_policy_id: Option<String>,
    pub statement_decisions: Vec<StatementDecision>,
    pub(crate) catalog: CatalogSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatementDecision {
    pub statement_index: usize,
    pub decision: Decision,
    pub reason_code: String,
    pub matched_rule: String,
    pub effects: EffectSet,
}

#[derive(Debug)]
pub enum ComQueryError {
    EmptyPayload,
    CharsetDecode(String),
    Classification(String),
}

pub fn decide_com_query(
    payload: &[u8],
    session: &MySqlSessionState,
    default_db: &str,
) -> Result<ComQueryDecision, ComQueryError> {
    decide_com_query_with_policy(
        payload,
        session,
        default_db,
        &MysqlPolicyRuntime::default(),
        &MysqlPolicyOptions::default(),
    )
}

pub fn decide_com_query_with_policy(
    payload: &[u8],
    session: &MySqlSessionState,
    default_db: &str,
    policy: &MysqlPolicyRuntime,
    options: &MysqlPolicyOptions,
) -> Result<ComQueryDecision, ComQueryError> {
    let (statements, classified) = classify_batch(payload, session, default_db)?;
    Ok(evaluate_batch(
        statements,
        classified,
        policy,
        options,
        CatalogSnapshot::default(),
    ))
}

/// Catalog confirmation for a request with a known session scope.
pub async fn decide_com_query_with_catalog(
    payload: &[u8],
    session: &MySqlSessionState,
    policy: &MysqlPolicyRuntime,
    options: &MysqlPolicyOptions,
    resolver: Option<&EngineMetadataResolver>,
) -> Result<ComQueryDecision, ComQueryError> {
    let (statements, mut classified) = classify_batch(payload, session, "")?;
    let mut catalog = CatalogSnapshot::default();
    // A statement earlier in the batch could change a later binding before
    // execution. Keep pre-batch catalog observations out of batch decisions.
    if let (Some(resolver), [(_, effects)]) = (
        resolver
            .filter(|_| statements.len() == 1 && catalog_charset_known(session, &statements[0])),
        classified.as_mut_slice(),
    ) {
        catalog = CatalogSnapshot::resolve(resolver, effects).await;
        *effects = catalog.refine(effects.clone());
    }
    Ok(evaluate_batch(
        statements, classified, policy, options, catalog,
    ))
}

type ClassifiedBatch = (Vec<String>, Vec<(MysqlClassification, EffectSet)>);

fn classify_batch(
    payload: &[u8],
    session: &MySqlSessionState,
    default_db: &str,
) -> Result<ClassifiedBatch, ComQueryError> {
    if payload.is_empty() || payload[0] != 0x03 {
        return Err(ComQueryError::EmptyPayload);
    }
    let sql_bytes = &payload[1..];
    let sql = decode_sql_bytes(sql_bytes, session.charset_client)
        .map_err(ComQueryError::CharsetDecode)?;

    let multi_enabled = session.is_multi_statements_enabled();
    let statements = split_mysql_statements(&sql, multi_enabled);

    if statements.is_empty() {
        return Err(ComQueryError::Classification("empty_sql".to_string()));
    }

    let mut classified = Vec::with_capacity(statements.len());
    let database = session.active_database.as_deref().unwrap_or(default_db);

    for (statement_index, stmt_sql) in statements.iter().enumerate() {
        let cls = classify_mysql_sql(stmt_sql, database).map_err(ComQueryError::Classification)?;
        let mut effects = extract_effects(stmt_sql, database);
        if statements.len() > 1
            && (effects
                .effects()
                .iter()
                .any(|pair| pair.effect == Effect::SessionState)
                || (statement_index + 1 < statements.len()
                    && effects
                        .unknown()
                        .iter()
                        .any(|item| item.reason == UnknownReason::StoredRoutineBody)))
        {
            // The relay currently applies a single pending session transition to
            // a command response. Do not project later statements into a guessed
            // database, character set, SQL mode, or transaction state.
            effects.add_unknown(
                UnknownReason::MultiStatementAmbiguity,
                UnknownSeverity::Block,
            );
        }
        classified.push((cls, effects));
    }
    Ok((statements, classified))
}

fn evaluate_batch(
    statements: Vec<String>,
    classified: Vec<(MysqlClassification, EffectSet)>,
    policy: &MysqlPolicyRuntime,
    options: &MysqlPolicyOptions,
    catalog: CatalogSnapshot,
) -> ComQueryDecision {
    let mut overall_decision = Decision::Allow;
    let mut overall_reason = "read_allowed".to_string();
    let mut overall_rule = "default.allow_read".to_string();
    let mut overall_category = MysqlCategory::Read;
    let mut selected_sql = statements[0].clone();
    let mut effective_policy_id = None;
    let mut statement_decisions = Vec::with_capacity(statements.len());
    for (statement_index, (stmt_sql, (cls, effects))) in
        statements.iter().zip(classified).enumerate()
    {
        let referential = catalog.referential_writes(&effects);
        let evaluation = policy.evaluate_effects_referential(
            &cls,
            stmt_sql,
            MysqlDecisionPhase::ComQuery,
            options,
            effects,
            &referential,
        );
        if evaluation.decision.severity() > overall_decision.severity()
            || overall_decision == Decision::Allow
        {
            overall_decision = evaluation.decision;
            overall_reason.clone_from(&evaluation.reason_code);
            overall_rule.clone_from(&evaluation.matched_rule);
            effective_policy_id.clone_from(&evaluation.effective_policy_id);
            if overall_decision != Decision::Allow
                || (overall_category == MysqlCategory::Read && cls.category != MysqlCategory::Read)
            {
                overall_category = cls.category;
                selected_sql.clone_from(stmt_sql);
            }
        }
        statement_decisions.push(StatementDecision {
            statement_index,
            decision: evaluation.decision,
            reason_code: evaluation.reason_code,
            matched_rule: evaluation.matched_rule,
            effects: evaluation.effects,
        });
    }

    ComQueryDecision {
        decision: overall_decision,
        reason_code: overall_reason,
        matched_rule: overall_rule,
        category: overall_category,
        sql: selected_sql,
        statements,
        effective_policy_id,
        statement_decisions,
        catalog,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::MySqlSessionState;

    fn session_with(multi: bool, charset: u8) -> MySqlSessionState {
        MySqlSessionState {
            effective_capabilities: if multi {
                crate::session::CLIENT_MULTI_STATEMENTS
            } else {
                0
            },
            charset_client: charset,
            character_set_client_str: if charset == 8 {
                "latin1".to_string()
            } else {
                "utf8mb4".to_string()
            },
            ..Default::default()
        }
    }

    #[test]
    fn select_with_unresolved_relation_requires_approval() {
        let sess = session_with(false, 45);
        let payload = {
            let mut v = vec![0x03];
            v.extend_from_slice(b"SELECT * FROM t");
            v
        };
        let d = decide_com_query(&payload, &sess, "testdb").unwrap();
        assert_eq!(d.decision, Decision::RequireApproval);
        assert_eq!(d.matched_rule, "mysql.invariant.effect_set");
        assert_eq!(d.category, MysqlCategory::Read);
    }

    #[test]
    fn select_into_outfile_blocked() {
        let sess = session_with(false, 45);
        let payload = {
            let mut v = vec![0x03];
            v.extend_from_slice(b"SELECT * FROM t INTO OUTFILE '/tmp/x'");
            v
        };
        let d = decide_com_query(&payload, &sess, "testdb").unwrap();
        assert_eq!(d.decision, Decision::Block);
        assert_eq!(d.category, MysqlCategory::FileIo);
    }

    #[test]
    fn select_into_dumpfile_blocked() {
        let sess = session_with(false, 45);
        let payload = {
            let mut v = vec![0x03];
            v.extend_from_slice(b"SELECT * FROM t INTO DUMPFILE '/tmp/x'");
            v
        };
        let d = decide_com_query(&payload, &sess, "testdb").unwrap();
        assert_eq!(d.decision, Decision::Block);
        assert_eq!(d.category, MysqlCategory::FileIo);
    }

    #[test]
    fn call_requires_approval_or_block() {
        let sess = session_with(false, 45);
        let payload = {
            let mut v = vec![0x03];
            v.extend_from_slice(b"CALL my_proc()");
            v
        };
        let d = decide_com_query(&payload, &sess, "testdb").unwrap();
        assert!(d.decision == Decision::Block || d.decision == Decision::RequireApproval);
    }

    #[test]
    fn multi_statement_chain_middle_block() {
        let sess = session_with(true, 45);
        let sql = "SELECT * FROM a; SELECT * FROM t INTO OUTFILE '/tmp/x'; SELECT * FROM b;";
        let mut payload = vec![0x03];
        payload.extend_from_slice(sql.as_bytes());
        let d = decide_com_query(&payload, &sess, "testdb").unwrap();
        assert_eq!(d.decision, Decision::Block);
        assert_eq!(d.statements.len(), 3);
        assert_eq!(d.reason_code, "file_io_blocked");
        assert_eq!(d.matched_rule, "mysql.file_io_block");
    }

    #[test]
    fn multi_statement_approval_is_sticky() {
        let sess = session_with(true, 45);
        let mut payload = vec![0x03];
        payload.extend_from_slice(b"CREATE TABLE t(id INT); SELECT 1");
        let d = decide_com_query(&payload, &sess, "testdb").unwrap();
        assert_eq!(d.decision, Decision::RequireApproval);
        assert_eq!(d.reason_code, "ddl_requires_approval");
        assert_eq!(d.matched_rule, "default.ddl_approval");
    }

    #[test]
    fn multi_statement_scope_transition_is_attributed_and_denied() {
        let sess = session_with(true, 45);
        let mut payload = vec![0x03];
        payload.extend_from_slice(b"SELECT 1; BEGIN");
        let d = decide_com_query(&payload, &sess, "testdb").unwrap();
        assert_eq!(d.decision, Decision::Block);
        assert_eq!(d.statement_decisions[0].decision, Decision::Allow);
        assert_eq!(d.statement_decisions[1].decision, Decision::Block);
        assert_eq!(d.statement_decisions[1].statement_index, 1);
    }

    #[test]
    fn multi_disabled_does_not_split() {
        let sess = session_with(false, 45);
        let sql = "UPDATE a SET x=1; SELECT * FROM a; DELETE FROM b;";
        let mut payload = vec![0x03];
        payload.extend_from_slice(sql.as_bytes());
        let d = decide_com_query(&payload, &sess, "testdb").unwrap();
        assert_eq!(d.statements.len(), 1);
    }

    #[test]
    fn charset_latin1_decode() {
        let sess = session_with(false, 8);
        let sql_bytes = [0x53, 0x45, 0x4C, 0x45, 0x43, 0x54, 0x20, 0x27, 0xE9, 0x27];
        let mut payload = vec![0x03];
        payload.extend_from_slice(&sql_bytes);
        let d = decide_com_query(&payload, &sess, "testdb").unwrap();
        assert_eq!(d.decision, Decision::Allow);
        assert!(d.sql.contains('é'));
    }

    fn gate_decision(sql: &str, multi: bool) -> ComQueryDecision {
        let sess = session_with(multi, 45);
        let mut payload = vec![0x03];
        payload.extend_from_slice(sql.as_bytes());
        decide_com_query(&payload, &sess, "testdb").expect("payload")
    }

    #[test]
    fn parse_affecting_sql_mode_write_is_blocked() {
        for sql in [
            "SET sql_mode='NO_BACKSLASH_ESCAPES'",
            "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES'",
            "SET LOCAL sql_mode='NO_BACKSLASH_ESCAPES'",
            "SET sql_mode='ANSI'",
            "SET sql_mode='PIPES_AS_CONCAT'",
            "SET sql_mode='HIGH_NOT_PRECEDENCE'",
            "SET sql_mode='IGNORE_SPACE'",
            "SET sql_mode='STRICT_TRANS_TABLES,ANSI_QUOTES'",
        ] {
            let d = gate_decision(sql, false);
            assert_eq!(d.decision, Decision::Block, "{sql}");
            assert_eq!(
                d.matched_rule,
                crate::security::PARSE_STATE_HARD_DENY_RULE,
                "{sql}"
            );
            assert_eq!(d.reason_code, "parse_affecting_sql_mode", "{sql}");
        }
    }

    #[test]
    fn parse_neutral_sql_mode_write_still_allowed() {
        for sql in [
            "SET sql_mode='STRICT_TRANS_TABLES'",
            "SET SESSION sql_mode='STRICT_TRANS_TABLES,NO_ZERO_DATE'",
            "SET sql_mode='TRADITIONAL'",
            "SET sql_mode=''",
        ] {
            let d = gate_decision(sql, false);
            assert_eq!(
                d.decision,
                Decision::Allow,
                "{sql} got {:?}",
                d.matched_rule
            );
        }
    }

    #[test]
    fn sql_mode_write_in_a_batch_is_blocked() {
        let d = gate_decision("SELECT 1; SET sql_mode='ANSI_QUOTES'", true);
        assert_eq!(d.decision, Decision::Block);
        assert_eq!(d.statements.len(), 2);
        assert_eq!(
            d.statement_decisions[1].decision,
            Decision::Block,
            "the sql_mode statement itself must carry the deny"
        );
    }

    #[test]
    fn charset_utf8_rejects_latin1_byte() {
        let sess = session_with(false, 45);
        let sql_bytes = [0x53, 0x45, 0x4C, 0x45, 0x43, 0x54, 0x20, 0x27, 0xE9, 0x27];
        let mut payload = vec![0x03];
        payload.extend_from_slice(&sql_bytes);
        let res = decide_com_query(&payload, &sess, "testdb");
        assert!(res.is_err());
        match res.unwrap_err() {
            ComQueryError::CharsetDecode(_) => {}
            _ => panic!("expected charset error"),
        }
    }
}
