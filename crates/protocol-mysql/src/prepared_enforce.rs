//! Phase C - Prepare/Execute policy enforcement

use std::time::Instant;

use axis_contract::{EffectSet, UnknownReason, UnknownSeverity};
use sha2::{Digest, Sha256};

use crate::binary_params::decode_execute_params;
use crate::charset::decode_sql_bytes;
use crate::classifier::{classify_mysql_sql, MysqlCategory};
use crate::com_query::Decision;
use crate::policy_bridge::{MysqlDecisionPhase, MysqlPolicyOptions, MysqlPolicyRuntime};
use crate::prepared_registry::{PreparedRegistry, PreparedStatementEntry, SessionScopeSnapshot};
use crate::session::MySqlSessionState;

#[derive(Debug, Clone)]
pub struct PrepareDecision {
    pub decision: Decision,
    pub reason_code: String,
    pub matched_rule: String,
    pub category: MysqlCategory,
    pub sql: String,
    pub effective_policy_id: Option<String>,
    pub effects: EffectSet,
}

#[derive(Debug, Clone)]
pub struct ExecuteDecision {
    pub decision: Decision,
    pub reason_code: String,
    pub matched_rule: String,
    pub category: MysqlCategory,
    pub sql: String,
    pub param_hashes: Vec<String>,
    pub drift_detected: bool,
    pub old_db: Option<String>,
    pub new_db: Option<String>,
    pub scope_changed: bool,
    pub effective_policy_id: Option<String>,
    pub effects: EffectSet,
}

pub fn decide_prepare(
    payload: &[u8], // COM_STMT_PREPARE payload: 0x16 + SQL
    session: &MySqlSessionState,
    default_db: &str,
) -> Result<PrepareDecision, String> {
    admit_prepare(payload, session, default_db)
}

pub fn decide_prepare_v2(
    payload: &[u8],
    session: &MySqlSessionState,
    default_db: &str,
) -> Result<PrepareDecision, String> {
    admit_prepare(payload, session, default_db)
}

/// Reason code of an admitted PREPARE. Admission is not execution authority.
pub const PREPARE_ONLY_ADMITTED: &str = "prepare_only_admitted";
/// Rule name recorded for an admitted PREPARE.
pub const PREPARE_ONLY_RULE: &str = "mysql.invariant.prepare_only";

/// Faz 6.3B PREPARE admission.
///
/// `Decision::Allow` here means *PrepareOnly*: the server may parse and
/// register the statement, nothing more. COM_STMT_PREPARE executes no SQL, so
/// write, DDL and approval policy is not applied here; the authoritative
/// decision is recomputed for every COM_STMT_EXECUTE from the registered SQL
/// (`decide_execute_with_policy`). Only policy-independent invariants deny a
/// PREPARE: unparseable/unsupported SQL, file I/O, replication, system schema
/// `USE`, and Block-severity unknown effects. `mysql.prepare` policy rules are
/// therefore no longer consulted for authorization.
pub fn admit_prepare(
    payload: &[u8],
    session: &MySqlSessionState,
    default_db: &str,
) -> Result<PrepareDecision, String> {
    if payload.is_empty() || payload[0] != 0x16 {
        return Err("invalid_prepare_payload".to_string());
    }
    let sql_bytes = &payload[1..];
    let sql = decode_sql_bytes(sql_bytes, session.charset_client)
        .map_err(|e| format!("charset: {}", e))?;
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err("empty_sql".to_string());
    }
    let database = session.active_database.as_deref().unwrap_or(default_db);
    let cls = classify_mysql_sql(trimmed, database)?;
    let effects = crate::effects::extract_effects(trimmed, database);
    let deny: Option<(&str, &str)> = if cls.category == MysqlCategory::Unsupported {
        Some(("unsupported", "mysql.invariant.prepare_unsupported"))
    } else if let Some(deny) = crate::policy_bridge::mysql_security_hard_deny(cls.category, trimmed)
    {
        Some((deny.reason_code, deny.matched_rule))
    } else if effects.decision_floor() == Decision::Block {
        Some(("mysql_effects_unknown", "mysql.invariant.effect_set"))
    } else {
        None
    };
    let (decision, reason_code, matched_rule) = match deny {
        Some((reason, rule)) => (Decision::Block, reason, rule),
        None => (Decision::Allow, PREPARE_ONLY_ADMITTED, PREPARE_ONLY_RULE),
    };
    Ok(PrepareDecision {
        decision,
        reason_code: reason_code.to_string(),
        matched_rule: matched_rule.to_string(),
        category: cls.category,
        sql: trimmed.to_string(),
        effective_policy_id: None,
        effects,
    })
}

pub fn decide_execute(
    payload: &[u8], // COM_STMT_EXECUTE payload
    registry: &PreparedRegistry,
    session: &MySqlSessionState,
    _default_db: &str,
) -> Result<ExecuteDecision, String> {
    decide_execute_with_policy(
        payload,
        registry,
        session,
        _default_db,
        &MysqlPolicyRuntime::default(),
        &MysqlPolicyOptions::default(),
    )
}

pub fn decide_execute_with_policy(
    payload: &[u8],
    registry: &PreparedRegistry,
    session: &MySqlSessionState,
    default_db: &str,
    policy: &MysqlPolicyRuntime,
    options: &MysqlPolicyOptions,
) -> Result<ExecuteDecision, String> {
    if payload.is_empty() || payload[0] != 0x17 {
        return Err("invalid_execute_payload".to_string());
    }
    // Extract statement_id
    if payload.len() < 5 {
        return Err("truncated_execute".to_string());
    }
    let stmt_id = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
    let entry = registry
        .get(stmt_id)
        .ok_or_else(|| format!("unknown_statement: {}", stmt_id))?;

    // Decode params with hashes
    let exec = decode_execute_params(payload, entry.parameter_count)
        .map_err(|e| format!("param_decode: {}", e))?;
    let param_hashes: Vec<String> = exec
        .params
        .iter()
        .map(|p| {
            if p.is_null {
                "NULL".to_string()
            } else {
                p.hash_hex.clone()
            }
        })
        .collect();

    // Session scope drift detection
    let drift = is_scope_drift(&entry.session_scope_snapshot, session);
    let old_db = entry.session_scope_snapshot.active_database.clone();
    let new_db = session.active_database.clone();
    let scope_changed = old_db != new_db;

    // The server prepared the statement under its original scope. A
    // change of scope is ambiguous without server-side re-resolution.
    let database = old_db.as_deref().unwrap_or(default_db);
    let cls = classify_mysql_sql(&entry.canonical_sql, database)?;
    let mut effects = crate::effects::extract_effects(&entry.canonical_sql, database);
    if drift || !entry.long_data.is_empty() {
        effects.add_unknown(
            UnknownReason::PreparedParameterDependent,
            UnknownSeverity::Block,
        );
    }
    let evaluation = policy.evaluate_effects(
        &cls,
        &entry.canonical_sql,
        MysqlDecisionPhase::Execute,
        options,
        effects,
    );

    Ok(ExecuteDecision {
        decision: evaluation.decision,
        reason_code: evaluation.reason_code,
        matched_rule: evaluation.matched_rule,
        category: cls.category,
        sql: entry.canonical_sql.clone(),
        param_hashes,
        drift_detected: drift,
        old_db: old_db.clone(),
        new_db: new_db.clone(),
        scope_changed,
        effective_policy_id: evaluation.effective_policy_id,
        effects: evaluation.effects,
    })
}

fn is_scope_drift(snapshot: &SessionScopeSnapshot, current: &MySqlSessionState) -> bool {
    if snapshot.active_database != current.active_database {
        return true;
    }
    if snapshot.charset_client != current.charset_client {
        return true;
    }
    if snapshot.character_set_client_str != current.character_set_client_str {
        return true;
    }
    if snapshot.sql_mode != current.sql_mode {
        return true;
    }
    false
}

pub fn create_entry_from_prepare(
    statement_id: u32,
    canonical_sql: String,
    param_count: u16,
    session: &MySqlSessionState,
) -> PreparedStatementEntry {
    let snapshot = SessionScopeSnapshot {
        active_database: session.active_database.clone(),
        charset_client: session.charset_client,
        character_set_client_str: session.character_set_client_str.clone(),
        sql_mode: session.sql_mode.clone(),
        prepared_at_seq: 0,
    };
    PreparedStatementEntry {
        statement_id,
        canonical_sql,
        parameter_count: param_count,
        parameter_types: Vec::new(),
        column_count: 0,
        prepared_at: Instant::now(),
        session_scope_snapshot: snapshot,
        long_data: std::collections::HashMap::new(),
    }
}

pub fn fingerprint_sql(sql: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sql.trim().as_bytes());
    let result = hasher.finalize();
    result.iter().map(|b| format!("{:02x}", b)).collect()
}

pub(crate) async fn evaluate_prepared_catalog(
    resolver: &crate::engine_metadata::EngineMetadataResolver,
    policy: &MysqlPolicyRuntime,
    options: &MysqlPolicyOptions,
    phase: MysqlDecisionPhase,
    sql: &str,
    effects: &EffectSet,
) -> Option<crate::policy_bridge::MysqlPolicyEvaluation> {
    let catalog = crate::catalog_effects::CatalogSnapshot::resolve(resolver, effects).await;
    let refined = catalog.refine(effects.clone());
    if refined == *effects {
        return None;
    }
    let classification = classify_mysql_sql(sql, "").ok()?;
    let referential = catalog.referential_writes(&refined);
    Some(policy.evaluate_effects_referential(
        &classification,
        sql,
        phase,
        options,
        refined,
        &referential,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::MySqlSessionState;

    #[test]
    fn prepare_safe_value_placeholder_allow() {
        let sess = MySqlSessionState::default();
        let payload = {
            let mut v = vec![0x16];
            v.extend_from_slice(b"SELECT ?");
            v
        };
        let d = decide_prepare_v2(&payload, &sess, "testdb").unwrap();
        assert_eq!(d.decision, Decision::Allow);
    }

    #[test]
    fn prepare_outfile_block() {
        let sess = MySqlSessionState::default();
        let payload = {
            let mut v = vec![0x16];
            v.extend_from_slice(b"SELECT * FROM t INTO OUTFILE '/tmp/x'");
            v
        };
        let d = decide_prepare_v2(&payload, &sess, "testdb").unwrap();
        assert_eq!(d.decision, Decision::Block);
    }

    #[test]
    fn execute_missing_registry() {
        let reg = crate::prepared_registry::PreparedRegistry::new(10);
        let sess = MySqlSessionState::default();
        let mut payload = vec![0x17];
        payload.extend_from_slice(&999u32.to_le_bytes());
        payload.push(0);
        payload.extend_from_slice(&1u32.to_le_bytes());
        let res = decide_execute(&payload, &reg, &sess, "testdb");
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("unknown_statement"));
    }

    #[test]
    fn drift_detection() {
        let mut sess = MySqlSessionState {
            active_database: Some("db1".to_string()),
            ..Default::default()
        };
        let snapshot = SessionScopeSnapshot {
            active_database: Some("db1".to_string()),
            charset_client: 45,
            character_set_client_str: "utf8mb4".to_string(),
            sql_mode: String::new(),
            prepared_at_seq: 0,
        };
        assert!(!is_scope_drift(&snapshot, &sess));
        sess.active_database = Some("db2".to_string());
        assert!(is_scope_drift(&snapshot, &sess));
    }

    #[test]
    fn sql_mode_change_is_scope_drift() {
        let mut sess = MySqlSessionState {
            sql_mode: "STRICT_TRANS_TABLES".to_string(),
            ..Default::default()
        };
        let entry = create_entry_from_prepare(1, "SELECT ?".to_string(), 1, &sess);
        assert_eq!(entry.session_scope_snapshot.sql_mode, "STRICT_TRANS_TABLES");
        assert!(!is_scope_drift(&entry.session_scope_snapshot, &sess));
        sess.sql_mode = "ANSI_QUOTES".to_string();
        assert!(is_scope_drift(&entry.session_scope_snapshot, &sess));
    }

    fn execute_one_null(id: u32) -> Vec<u8> {
        let mut payload = vec![0x17];
        payload.extend_from_slice(&id.to_le_bytes());
        payload.push(0);
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.extend_from_slice(&[0x01, 1, 0x06, 0]);
        payload
    }

    #[test]
    fn execute_blocks_on_sql_mode_drift_after_prepare() {
        let mut sess = MySqlSessionState::default();
        let mut reg = crate::prepared_registry::PreparedRegistry::new(4);
        reg.insert(create_entry_from_prepare(
            3,
            "SELECT ?".to_string(),
            1,
            &sess,
        ))
        .unwrap();
        let same = decide_execute(&execute_one_null(3), &reg, &sess, "testdb").unwrap();
        assert_eq!(same.decision, Decision::Allow);
        assert!(!same.drift_detected);

        sess.apply_sql_mode_update("ANSI_QUOTES".to_string());
        let drifted = decide_execute(&execute_one_null(3), &reg, &sess, "testdb").unwrap();
        assert!(drifted.drift_detected);
        assert!(!drifted.scope_changed, "database did not change");
        assert_eq!(drifted.decision, Decision::Block);
        assert!(drifted
            .effects
            .unknown()
            .iter()
            .any(|u| u.reason == UnknownReason::PreparedParameterDependent
                && u.severity == UnknownSeverity::Block));
    }

    #[test]
    fn prepare_admits_write_and_ddl_but_not_invariant_denies() {
        let sess = MySqlSessionState::default();
        let prepare = |sql: &str| {
            let mut payload = vec![0x16];
            payload.extend_from_slice(sql.as_bytes());
            admit_prepare(&payload, &sess, "testdb").unwrap()
        };
        for sql in [
            "INSERT INTO t VALUES (?, ?)",
            "UPDATE t SET x = ? WHERE id = ?",
            "DELETE FROM t WHERE id = ?",
            "CREATE TABLE t2 (id INT)",
            "SELECT * FROM t WHERE id = ?",
        ] {
            let d = prepare(sql);
            assert_eq!(d.decision, Decision::Allow, "{sql}");
            assert_eq!(d.reason_code, PREPARE_ONLY_ADMITTED, "{sql}");
            assert_eq!(d.matched_rule, PREPARE_ONLY_RULE, "{sql}");
        }
        for (sql, reason) in [
            (
                "SELECT * FROM t INTO OUTFILE '/tmp/x'",
                "mysql_file_io_hard_deny",
            ),
            (
                "LOAD DATA INFILE '/etc/passwd' INTO TABLE t",
                "mysql_file_io_hard_deny",
            ),
            ("SELECT * FROM ?", "mysql_effects_unknown"),
        ] {
            let d = prepare(sql);
            assert_eq!(d.decision, Decision::Block, "{sql}");
            assert_eq!(d.reason_code, reason, "{sql}");
        }
    }
}
