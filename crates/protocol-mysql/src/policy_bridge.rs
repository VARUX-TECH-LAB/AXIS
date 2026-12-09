//! MySQL adapter for the protocol-independent AXIS policy evaluator.
//!
//! Classification stays protocol-owned. Decision selection is delegated to
//! `axis_policy::evaluator::PolicyEvaluator`; only policy-independent MySQL
//! invariants may tighten its result.

use std::path::Path;
use std::sync::Arc;

use axis_contract::{
    ActorType, Decision, Effect, EffectSet, OperatingMode, Operation, QueryType, RequestContext,
};
use axis_policy::effective_policy::active_mysql_effective_policy_id;
use axis_policy::evaluator::PolicyEvaluator;
use axis_policy::loader::Policy;
use axis_policy::validator::validate_policy_value;
use sha2::{Digest, Sha256};

use crate::classifier::{MysqlCategory, MysqlClassification};
use crate::command::CommandCode;
use crate::effects::extract_effects;

/// Tables, as (database, name), written by foreign-key referential actions.
pub(crate) type ReferentialWrites = std::collections::BTreeSet<(String, String)>;

const BASELINE_POLICY: &[u8] = include_bytes!("../../../policies/mysql_baseline_v1.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MysqlDecisionPhase {
    ComQuery,
    Prepare,
    Execute,
}

impl MysqlDecisionPhase {
    fn app(self) -> &'static str {
        match self {
            Self::ComQuery => "mysql.com_query",
            Self::Prepare => "mysql.prepare",
            Self::Execute => "mysql.execute",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct MysqlPolicyOptions {
    pub allow_tx_write: bool,
    pub allow_write_tables: Vec<String>,
    pub require_approval_write_tables: Vec<String>,
    pub allow_ddl: bool,
    pub file_io_require_approval: bool,
}

#[derive(Debug, Clone)]
pub struct MysqlPolicyEvaluation {
    pub decision: Decision,
    pub reason_code: String,
    pub matched_rule: String,
    pub effective_policy_id: Option<String>,
    pub effects: EffectSet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MysqlInvariantDeny {
    pub reason_code: &'static str,
    pub matched_rule: &'static str,
}

#[derive(Debug, Clone)]
pub struct MysqlPolicyEngine {
    policy: Policy,
    policy_sha256: String,
    effective_policy_id: String,
}

impl MysqlPolicyEngine {
    pub fn baseline() -> Result<Self, String> {
        Self::from_bytes(BASELINE_POLICY)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(path)
            .map_err(|error| format!("mysql_policy_read_failed:{}:{error}", path.display()))?;
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let value: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|error| format!("mysql_policy_json_failed:{error}"))?;
        let validation = validate_policy_value(&value);
        if !validation.valid {
            let details = validation
                .errors
                .iter()
                .map(|issue| format!("{}@{}", issue.code, issue.path))
                .collect::<Vec<_>>()
                .join(",");
            return Err(format!("mysql_policy_validation_failed:{details}"));
        }
        let policy: Policy = serde_json::from_value(value)
            .map_err(|error| format!("mysql_policy_schema_failed:{error}"))?;
        let policy_sha256 = format!("{:x}", Sha256::digest(bytes));
        let effective_policy_id = active_mysql_effective_policy_id(&policy_sha256);
        Ok(Self {
            policy,
            policy_sha256,
            effective_policy_id,
        })
    }

    pub fn policy_sha256(&self) -> &str {
        &self.policy_sha256
    }

    pub fn effective_policy_id(&self) -> &str {
        &self.effective_policy_id
    }

    pub fn evaluate(
        &self,
        classification: &MysqlClassification,
        sql: &str,
        phase: MysqlDecisionPhase,
        options: &MysqlPolicyOptions,
    ) -> MysqlPolicyEvaluation {
        let database = classification.target.db.as_deref().unwrap_or_default();
        self.evaluate_effects(
            classification,
            sql,
            phase,
            options,
            extract_effects(sql, database),
        )
    }

    pub(crate) fn evaluate_effects(
        &self,
        classification: &MysqlClassification,
        sql: &str,
        phase: MysqlDecisionPhase,
        options: &MysqlPolicyOptions,
        effects: EffectSet,
    ) -> MysqlPolicyEvaluation {
        self.evaluate_effects_referential(
            classification,
            sql,
            phase,
            options,
            effects,
            &ReferentialWrites::new(),
        )
    }

    /// `referential` names tables written by foreign-key actions. Such a
    /// write deletes or updates rows whatever the statement's own operation
    /// is, so each of those operations is evaluated and the strictest wins.
    pub(crate) fn evaluate_effects_referential(
        &self,
        classification: &MysqlClassification,
        sql: &str,
        phase: MysqlDecisionPhase,
        options: &MysqlPolicyOptions,
        effects: EffectSet,
        referential: &ReferentialWrites,
    ) -> MysqlPolicyEvaluation {
        let context = request_context(classification, sql, phase, effects);
        let evaluator = PolicyEvaluator::new(&self.policy);
        let mut projected = context.with_target(axis_contract::SqlTarget::default());
        let strictest = context
            .target
            .effects()
            .iter()
            .flat_map(|pair| {
                let (category, query_type, operation) = project_effect(pair.effect, classification);
                let mut operations = vec![operation];
                let key = pair.target.db.clone().zip(pair.target.name.clone());
                if pair.effect == Effect::Write && key.is_some_and(|key| referential.contains(&key))
                {
                    for action in [Operation::Update, Operation::Delete] {
                        if !operations.contains(&action) {
                            operations.push(action);
                        }
                    }
                }
                operations
                    .into_iter()
                    .map(move |operation| (pair, category, query_type, operation))
            })
            .map(|(pair, category, query_type, operation)| {
                projected.target = pair.target.policy_target();
                projected.query_type = query_type;
                projected.operation = operation;
                projected.risk_signals.clear();
                if category == classification.category {
                    projected.risk_signals.clone_from(&context.risk_signals);
                }
                projected
                    .risk_signals
                    .push(category_signal(category).to_string());
                if pair.effect == Effect::NoOp {
                    projected
                        .risk_signals
                        .push("mysql.effect.no_op".to_string());
                }
                if phase == MysqlDecisionPhase::ComQuery {
                    append_test_policy_signals(
                        &mut projected.risk_signals,
                        category,
                        &projected.target,
                        options,
                    );
                }
                evaluator.evaluate(&projected, OperatingMode::Enforce)
            })
            .max_by_key(|result| result.decision.severity());

        let floor = context.target.decision_floor();
        let (decision, reason_code, matched_rule) = match strictest {
            Some(result) if result.decision.severity() >= floor.severity() => (
                result.decision,
                result.reason_code,
                compatibility_rule_name(&result.matched_rule).to_string(),
            ),
            _ => (
                floor,
                "mysql_effects_unknown".to_string(),
                "mysql.invariant.effect_set".to_string(),
            ),
        };
        let mut evaluation = MysqlPolicyEvaluation {
            decision,
            reason_code,
            matched_rule,
            effective_policy_id: Some(self.effective_policy_id.clone()),
            effects: context.target,
        };

        // Faz F invariants are deliberately evaluated after policy. An ALLOW-all
        // policy can never enable server/client file I/O or replication SQL.
        if evaluation.decision != Decision::Block {
            if let Some(deny) = mysql_security_hard_deny(classification.category, sql) {
                evaluation.decision = Decision::Block;
                evaluation.reason_code = deny.reason_code.to_string();
                evaluation.matched_rule = deny.matched_rule.to_string();
            }
        }

        evaluation
    }
    pub(crate) fn evaluate_gate_effects(
        &self,
        classification: &MysqlClassification,
        sql: &str,
        phase: MysqlDecisionPhase,
        options: &MysqlPolicyOptions,
        effects: EffectSet,
        epochs: axis_policy::gate::PermitEpochs,
    ) -> Result<axis_policy::gate::EvaluatedDecision, &'static str> {
        let referential = ReferentialWrites::new();
        let context = request_context(classification, sql, phase, effects);
        let evaluator = PolicyEvaluator::new(&self.policy);
        let mut projected = context.with_target(axis_contract::SqlTarget::default());
        let strictest = context
            .target
            .effects()
            .iter()
            .flat_map(|pair| {
                let (category, query_type, operation) = project_effect(pair.effect, classification);
                let mut operations = vec![operation];
                let key = pair.target.db.clone().zip(pair.target.name.clone());
                if pair.effect == Effect::Write && key.is_some_and(|key| referential.contains(&key))
                {
                    for action in [Operation::Update, Operation::Delete] {
                        if !operations.contains(&action) {
                            operations.push(action);
                        }
                    }
                }
                operations
                    .into_iter()
                    .map(move |operation| (pair, category, query_type, operation))
            })
            .map(|(pair, category, query_type, operation)| {
                projected.target = pair.target.policy_target();
                projected.query_type = query_type;
                projected.operation = operation;
                projected.risk_signals.clear();
                if category == classification.category {
                    projected.risk_signals.clone_from(&context.risk_signals);
                }
                projected
                    .risk_signals
                    .push(category_signal(category).to_string());
                if pair.effect == Effect::NoOp {
                    projected
                        .risk_signals
                        .push("mysql.effect.no_op".to_string());
                }
                if phase == MysqlDecisionPhase::ComQuery {
                    append_test_policy_signals(
                        &mut projected.risk_signals,
                        category,
                        &projected.target,
                        options,
                    );
                }
                evaluator.evaluate_for_gate(&projected, OperatingMode::Enforce, epochs)
            })
            .max_by_key(|result| result.result().decision.severity());

        let floor = context.target.decision_floor();
        let mut decision = strictest.ok_or("empty effect evaluation")?;
        if floor == Decision::Block {
            decision = decision.tighten_to_deny("mysql_effects_unknown");
        } else if floor == Decision::RequireApproval {
            decision = decision.tighten_to_approval("mysql_effects_unknown");
        }
        if let Some(deny) = mysql_security_hard_deny(classification.category, sql) {
            decision = decision.tighten_to_deny(deny.reason_code);
        }
        Ok(decision)
    }
}

fn compatibility_rule_name(rule: &str) -> &str {
    match rule {
        "default.allow_session.transaction" => "default.allow_session",
        "default.block_admin.administrative" | "default.block_admin.process_control" => {
            "default.block_admin"
        }
        other => other,
    }
}

#[derive(Debug, Clone)]
pub enum MysqlPolicyRuntime {
    Loaded(Arc<MysqlPolicyEngine>),
    Failed(Arc<str>),
}

impl Default for MysqlPolicyRuntime {
    fn default() -> Self {
        match MysqlPolicyEngine::baseline() {
            Ok(engine) => Self::Loaded(Arc::new(engine)),
            Err(error) => Self::Failed(Arc::from(error)),
        }
    }
}

impl MysqlPolicyRuntime {
    pub fn from_path(path: &Path) -> Self {
        match MysqlPolicyEngine::load(path) {
            Ok(engine) => Self::Loaded(Arc::new(engine)),
            Err(error) => Self::Failed(Arc::from(error)),
        }
    }

    pub fn from_engine(engine: MysqlPolicyEngine) -> Self {
        Self::Loaded(Arc::new(engine))
    }

    pub fn load_error(&self) -> Option<&str> {
        match self {
            Self::Loaded(_) => None,
            Self::Failed(error) => Some(error),
        }
    }

    pub fn evaluate(
        &self,
        classification: &MysqlClassification,
        sql: &str,
        phase: MysqlDecisionPhase,
        options: &MysqlPolicyOptions,
    ) -> MysqlPolicyEvaluation {
        let database = classification.target.db.as_deref().unwrap_or_default();
        self.evaluate_effects(
            classification,
            sql,
            phase,
            options,
            extract_effects(sql, database),
        )
    }

    pub(crate) fn evaluate_effects(
        &self,
        classification: &MysqlClassification,
        sql: &str,
        phase: MysqlDecisionPhase,
        options: &MysqlPolicyOptions,
        effects: EffectSet,
    ) -> MysqlPolicyEvaluation {
        self.evaluate_effects_referential(
            classification,
            sql,
            phase,
            options,
            effects,
            &ReferentialWrites::new(),
        )
    }

    pub(crate) fn evaluate_effects_referential(
        &self,
        classification: &MysqlClassification,
        sql: &str,
        phase: MysqlDecisionPhase,
        options: &MysqlPolicyOptions,
        effects: EffectSet,
        referential: &ReferentialWrites,
    ) -> MysqlPolicyEvaluation {
        match self {
            Self::Loaded(engine) => engine.evaluate_effects_referential(
                classification,
                sql,
                phase,
                options,
                effects,
                referential,
            ),
            Self::Failed(error) => MysqlPolicyEvaluation {
                decision: Decision::Block,
                reason_code: format!("mysql_policy_load_failed:{error}"),
                matched_rule: "mysql.fail_closed.policy_load".to_string(),
                effective_policy_id: None,
                effects,
            },
        }
    }
}

fn project_effect(
    effect: Effect,
    classification: &MysqlClassification,
) -> (MysqlCategory, QueryType, Operation) {
    match effect {
        Effect::Metadata if classification.category == MysqlCategory::SessionControl => (
            MysqlCategory::SessionControl,
            QueryType::Read,
            Operation::Read,
        ),
        Effect::Read | Effect::Metadata | Effect::NoOp => {
            (MysqlCategory::Read, QueryType::Read, Operation::Read)
        }
        Effect::Write => (
            MysqlCategory::Write,
            QueryType::Write,
            if matches!(
                classification.operation,
                Operation::Insert | Operation::Update | Operation::Delete
            ) {
                classification.operation
            } else {
                Operation::Dml
            },
        ),
        Effect::Ddl => (MysqlCategory::Ddl, QueryType::Ddl, Operation::Ddl),
        Effect::Privilege => (MysqlCategory::Dcl, QueryType::Ddl, Operation::Ddl),
        Effect::SessionState if classification.category == MysqlCategory::ProcessControl => {
            (classification.category, QueryType::Write, Operation::Ddl)
        }
        Effect::SessionState => (
            if classification.category == MysqlCategory::TransactionControl {
                MysqlCategory::TransactionControl
            } else {
                MysqlCategory::SessionControl
            },
            QueryType::Read,
            Operation::Read,
        ),
        Effect::FileIo => (MysqlCategory::FileIo, QueryType::Write, Operation::Ddl),
        Effect::ProgramExec => (MysqlCategory::RoutineCall, QueryType::Write, Operation::Dml),
        Effect::Replication => (MysqlCategory::Replication, QueryType::Write, Operation::Ddl),
        Effect::Unknown => (
            MysqlCategory::Unsupported,
            QueryType::Write,
            Operation::Unknown,
        ),
    }
}

fn request_context(
    classification: &MysqlClassification,
    sql: &str,
    phase: MysqlDecisionPhase,
    effects: EffectSet,
) -> RequestContext {
    RequestContext {
        request_id: uuid::Uuid::new_v4(),
        actor: "mysql-client".to_string(),
        actor_type: Some(ActorType::Service),
        app: phase.app().to_string(),
        tenant: "mysql".to_string(),
        role: "mysql-client".to_string(),
        host: "mysql-tap".to_string(),
        env: "mysql".to_string(),
        session_id: None,
        prepared_statement: None,
        sql: sql.to_string(),
        sql_normalized: classification.sql_normalized.clone(),
        sql_fingerprint: format!("{:x}", Sha256::digest(sql.trim().as_bytes())),
        query_type: classification.query_type,
        operation: classification.operation,
        target: effects,
        scope: classification.scope,
        risk_signals: classification.risk_signals.clone(),
        params: None,
        trusted_context: None,
        identity_conflicts: Vec::new(),
    }
}

fn append_test_policy_signals(
    risk_signals: &mut Vec<String>,
    category: MysqlCategory,
    target: &axis_contract::SqlTarget,
    options: &MysqlPolicyOptions,
) {
    if let Some(table) = target
        .table
        .as_deref()
        .filter(|_| category == MysqlCategory::Write)
    {
        let allow_tx_write = options.allow_tx_write && table.eq_ignore_ascii_case("tx_test");
        let allow_table = options
            .allow_write_tables
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(table));
        if allow_tx_write {
            risk_signals.push("mysql.test.allow_tx_write".to_string());
        }
        if allow_table {
            risk_signals.push("mysql.test.allow_write_table".to_string());
        }
        if (allow_tx_write || allow_table)
            && options
                .require_approval_write_tables
                .iter()
                .any(|required| required.eq_ignore_ascii_case(table))
        {
            risk_signals.push("mysql.test.require_approval_write_table".to_string());
        }
    }

    if category == MysqlCategory::Ddl && options.allow_ddl {
        risk_signals.push("mysql.test.allow_ddl".to_string());
    }
    if category == MysqlCategory::FileIo && options.file_io_require_approval {
        risk_signals.push("mysql.test.file_io_require_approval".to_string());
    }
}

fn category_signal(category: MysqlCategory) -> &'static str {
    match category {
        MysqlCategory::Read => "mysql.category.read",
        MysqlCategory::Write => "mysql.category.write",
        MysqlCategory::Ddl => "mysql.category.ddl",
        MysqlCategory::Dcl => "mysql.category.dcl",
        MysqlCategory::TransactionControl => "mysql.category.transaction_control",
        MysqlCategory::SessionControl => "mysql.category.session_control",
        MysqlCategory::Administrative => "mysql.category.administrative",
        MysqlCategory::FileIo => "mysql.file_io",
        MysqlCategory::RoutineCall => "mysql.category.routine_call",
        MysqlCategory::Replication => "mysql.replication",
        MysqlCategory::ProcessControl => "mysql.category.process_control",
        MysqlCategory::Unsupported => "mysql.category.unsupported",
    }
}

pub(crate) fn mysql_security_hard_deny(
    category: MysqlCategory,
    sql: &str,
) -> Option<MysqlInvariantDeny> {
    // Parse-state gate: a sql_mode write that changes how the server tokenizes
    // or parses SQL makes every later AXIS parse untrustworthy, so enabling one
    // is denied here instead of being modelled. Checked before the category
    // match so no policy ALLOW and no other classification can bypass it; the
    // same helper is reached from COM_QUERY, PREPARE and EXECUTE.
    if let crate::security::SqlModeWrite::Denied { reason, flags: _ } =
        crate::security::sql_mode_write(sql)
    {
        return Some(MysqlInvariantDeny {
            reason_code: reason,
            matched_rule: crate::security::PARSE_STATE_HARD_DENY_RULE,
        });
    }
    match category {
        MysqlCategory::FileIo => Some(MysqlInvariantDeny {
            reason_code: "mysql_file_io_hard_deny",
            matched_rule: "mysql.invariant.file_io_hard_deny",
        }),
        MysqlCategory::Replication => Some(MysqlInvariantDeny {
            reason_code: "mysql_replication_hard_deny",
            matched_rule: "mysql.invariant.replication_hard_deny",
        }),
        _ => crate::session::is_use_statement(sql)
            .as_deref()
            .and_then(mysql_database_security_hard_deny),
    }
}

/// Policy-independent database boundary shared by COM_QUERY `USE` and the
/// wire-level COM_INIT_DB command. System schemas stay inaccessible even under
/// an ALLOW-all policy; application database authorization remains policy-owned.
pub fn mysql_database_security_hard_deny(db: &str) -> Option<MysqlInvariantDeny> {
    let lower = db.trim().to_ascii_lowercase();
    if lower.is_empty() || db.contains('\0') {
        return Some(MysqlInvariantDeny {
            reason_code: "mysql_database_name_required",
            matched_rule: "mysql.invariant.database_name_required",
        });
    }
    if ["mysql", "information_schema", "performance_schema", "sys"].contains(&lower.as_str()) {
        return Some(MysqlInvariantDeny {
            reason_code: "mysql_database_hard_deny",
            matched_rule: "mysql.invariant.database_hard_deny",
        });
    }
    None
}

pub(crate) fn mysql_command_security_hard_deny(code: CommandCode) -> Option<&'static str> {
    if code == CommandCode::ChangeUser {
        Some("mysql.change_user_hard_deny")
    } else if code == CommandCode::ProcessKill {
        Some("admin_blocked")
    } else if code == CommandCode::Debug {
        Some("mysql.debug_hard_deny")
    } else if crate::security::is_replication_command(code) {
        Some("mysql.replication_command_hard_deny")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::classifier::classify_mysql_sql;

    fn allow_all_policy() -> MysqlPolicyEngine {
        let policy = json!({
            "schema_version": "1.0",
            "policy_version": "allow-all-test",
            "defaults": {"read": "ALLOW", "write": "ALLOW", "ddl": "ALLOW"},
            "write_rules": []
        });
        MysqlPolicyEngine::from_bytes(&serde_json::to_vec(&policy).unwrap()).unwrap()
    }

    #[test]
    fn phase5a_monotonic_effect_set_policy() {
        use axis_contract::{
            EffectPair, EffectSource, Target, TargetKind, Unknown, UnknownReason, UnknownSeverity,
        };
        use std::collections::BTreeSet;

        let sql = "SELECT 1";
        let classification = classify_mysql_sql(sql, "testdb").unwrap();
        let pair = |name, effect| EffectPair {
            target: Target::new(TargetKind::Table, name),
            effect,
        };
        let universe = [
            pair("maas", Effect::Read),
            pair("maas", Effect::Ddl),
            pair("rapor", Effect::Write),
            pair("reader", Effect::Privilege),
            pair("scope", Effect::SessionState),
            pair("extra", Effect::Read),
            pair("health_check", Effect::NoOp),
        ];
        let policy = json!({
            "schema_version": "1.0",
            "policy_version": "effect-monotonicity",
            "defaults": {"read": "ALLOW", "write": "REQUIRE_APPROVAL", "ddl": "BLOCK"},
            "write_rules": [
                {"id": "read-extra", "match": {"target": {"table": ["extra"]}}, "decision": "BLOCK", "reason_code": "extra_restricted"}
            ]
        });
        let strict = MysqlPolicyEngine::from_bytes(&serde_json::to_vec(&policy).unwrap()).unwrap();
        let permissive = allow_all_policy();
        let options = MysqlPolicyOptions::default();
        let evaluate = |engine: &MysqlPolicyEngine, mask, unknown_level| {
            let pairs: BTreeSet<_> = universe
                .iter()
                .enumerate()
                .filter(|(bit, _)| mask & (1usize << bit) != 0usize)
                .map(|(_, pair)| pair.clone())
                .collect();
            let unknown: BTreeSet<_> = [
                Unknown {
                    reason: UnknownReason::StoredRoutineBody,
                    severity: UnknownSeverity::Approval,
                },
                Unknown {
                    reason: UnknownReason::UnsupportedSyntax,
                    severity: UnknownSeverity::Block,
                },
            ]
            .into_iter()
            .take(unknown_level)
            .collect();
            let effects = EffectSet::from_parts(pairs, unknown, EffectSource::ParseTree);
            engine
                .evaluate_effects(
                    &classification,
                    sql,
                    MysqlDecisionPhase::ComQuery,
                    &options,
                    effects,
                )
                .decision
        };
        let count = 1 << universe.len();
        let mut comparisons = 0;
        for engine in [&strict, &permissive] {
            let decisions: Vec<Vec<_>> = (0..count)
                .map(|mask| {
                    (0..=2)
                        .map(|unknown| evaluate(engine, mask, unknown))
                        .collect()
                })
                .collect();
            for smaller in 0..count {
                for larger in 0..count {
                    if smaller & larger != smaller {
                        continue;
                    }
                    for small_unknown in 0..=2 {
                        if smaller == 0 && small_unknown == 0 {
                            continue;
                        }
                        for large_unknown in small_unknown..=2 {
                            assert!(
                                decisions[smaller][small_unknown].severity() <= decisions[larger][large_unknown].severity(),
                                "subset={smaller:b} superset={larger:b} unknown={small_unknown}->{large_unknown}"
                            );
                            comparisons += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(evaluate(&strict, 1, 0), Decision::Allow);
        assert_eq!(evaluate(&strict, 3, 0), Decision::Block);
        assert_eq!(evaluate(&permissive, 64, 0), Decision::Allow);
        assert_eq!(evaluate(&permissive, 65, 0), Decision::Block);
        assert_eq!(evaluate(&permissive, 64, 1), Decision::Block);
        assert_eq!(evaluate(&permissive, 1, 1), Decision::RequireApproval);
        println!("monotonicity_comparisons={comparisons}");
    }

    #[test]
    fn baseline_loads_and_has_mysql_identity() {
        let engine = MysqlPolicyEngine::baseline().expect("baseline policy");
        println!("MYSQL_POLICY_SHA256={}", engine.policy_sha256());
        println!("MYSQL_EFFECTIVE_POLICY_ID={}", engine.effective_policy_id());
        assert_eq!(engine.policy_sha256().len(), 64);
        assert_eq!(engine.effective_policy_id().len(), 64);
    }

    #[test]
    fn com_query_approval_overrides_test_allow_without_authorizing_prepared_writes() {
        let engine = MysqlPolicyEngine::baseline().unwrap();
        let sql = "INSERT INTO tx_test VALUES (1)";
        let classification = classify_mysql_sql(sql, "testdb").unwrap();
        let mut options = MysqlPolicyOptions {
            allow_tx_write: true,
            allow_write_tables: vec!["tx_test".to_string()],
            require_approval_write_tables: vec!["tx_test".to_string()],
            ..Default::default()
        };
        let required =
            engine.evaluate(&classification, sql, MysqlDecisionPhase::ComQuery, &options);
        assert_eq!(required.decision, Decision::RequireApproval);
        assert_eq!(required.matched_rule, "test.require_approval_write_table");

        for phase in [MysqlDecisionPhase::Prepare, MysqlDecisionPhase::Execute] {
            assert_eq!(
                engine
                    .evaluate(&classification, sql, phase, &options)
                    .decision,
                Decision::Block,
                "{phase:?} must apply its own policy"
            );
        }

        options.allow_tx_write = false;
        options.allow_write_tables.clear();
        let required_without_allow =
            engine.evaluate(&classification, sql, MysqlDecisionPhase::ComQuery, &options);
        assert_eq!(required_without_allow.decision, Decision::Block);
    }

    #[test]
    fn allow_all_cannot_enable_file_io_or_replication() {
        let engine = allow_all_policy();
        for phase in [
            MysqlDecisionPhase::ComQuery,
            MysqlDecisionPhase::Prepare,
            MysqlDecisionPhase::Execute,
        ] {
            for sql in [
                "SELECT * FROM t INTO OUTFILE '/tmp/x'",
                "SELECT * FROM t INTO DUMPFILE '/tmp/x'",
                "LOAD DATA LOCAL INFILE '/tmp/x' INTO TABLE t",
                "START REPLICA",
                "USE mysql",
            ] {
                let classification = classify_mysql_sql(sql, "testdb").unwrap();
                let result =
                    engine.evaluate(&classification, sql, phase, &MysqlPolicyOptions::default());
                assert_eq!(result.decision, Decision::Block, "{phase:?} {sql}");
                assert!(
                    result.matched_rule.starts_with("mysql.invariant."),
                    "{phase:?} {sql}"
                );
                println!(
                    "ALLOW_ALL_HARD_DENY phase={phase:?} sql={sql:?} decision={} reason={} rule={}",
                    result.decision.as_str(),
                    result.reason_code,
                    result.matched_rule
                );
            }
        }

        let change_user = mysql_command_security_hard_deny(CommandCode::ChangeUser);
        let binlog_dump = mysql_command_security_hard_deny(CommandCode::BinlogDump);
        let unsupported =
            crate::engine_safety::engine_safety_hard_deny(true, 1, MysqlCategory::Unsupported);
        let multi_statement =
            crate::engine_safety::engine_safety_hard_deny(true, 2, MysqlCategory::Read);

        assert_eq!(change_user, Some("mysql.change_user_hard_deny"));
        assert_eq!(binlog_dump, Some("mysql.replication_command_hard_deny"));
        assert_eq!(unsupported, Some("engine.unsupported_hard_deny"));
        assert_eq!(multi_statement, Some("engine.multi_statement_hard_deny"));
        println!("ALLOW_ALL_COMMAND_HARD_DENY command=COM_CHANGE_USER reason={change_user:?}");
        println!("ALLOW_ALL_COMMAND_HARD_DENY command=COM_BINLOG_DUMP reason={binlog_dump:?}");
        println!("ALLOW_ALL_ENGINE_HARD_DENY shape=unsupported reason={unsupported:?}");
        println!("ALLOW_ALL_ENGINE_HARD_DENY shape=multi_statement reason={multi_statement:?}");

        let init_db = mysql_database_security_hard_deny("mysql")
            .expect("COM_INIT_DB system schema must remain blocked");
        println!(
            "ALLOW_ALL_DATABASE_HARD_DENY command=COM_INIT_DB db=mysql decision=BLOCK reason={} rule={}",
            init_db.reason_code, init_db.matched_rule
        );
        for fixture in ["blocked_db", "forbidden_db"] {
            assert!(mysql_database_security_hard_deny(fixture).is_none());
            println!(
                "DATABASE_FIXTURE_MOVED_TO_TEST db={fixture} invariant=NONE decision=POLICY_OWNED"
            );
        }
    }

    /// Parse-state gate: no policy may let a session enter a sql_mode that
    /// changes how MySQL tokenizes or parses SQL, because AXIS would then be
    /// reading subsequent traffic with a parse model the server does not use.
    #[test]
    fn allow_all_cannot_enable_parse_affecting_session_state() {
        let engine = allow_all_policy();
        for phase in [
            MysqlDecisionPhase::ComQuery,
            MysqlDecisionPhase::Prepare,
            MysqlDecisionPhase::Execute,
        ] {
            // Gate-owned: these spellings reach the policy as ALLOW today, so
            // only the parse-state hard deny can stop them.
            for sql in [
                "SET sql_mode='NO_BACKSLASH_ESCAPES'",
                "SET SESSION sql_mode='ANSI_QUOTES'",
                "SET LOCAL sql_mode='IGNORE_SPACE'",
                "SET sql_mode='ANSI'",
                "SET sql_mode='PIPES_AS_CONCAT'",
                "SET sql_mode='HIGH_NOT_PRECEDENCE'",
                "SET sql_mode='STRICT_TRANS_TABLES,NO_BACKSLASH_ESCAPES'",
            ] {
                let classification = classify_mysql_sql(sql, "testdb").unwrap();
                let result =
                    engine.evaluate(&classification, sql, phase, &MysqlPolicyOptions::default());
                assert_eq!(result.decision, Decision::Block, "{phase:?} {sql}");
                assert_eq!(
                    result.matched_rule,
                    crate::security::PARSE_STATE_HARD_DENY_RULE,
                    "{phase:?} {sql}"
                );
                println!(
                    "ALLOW_ALL_PARSE_STATE_DENY phase={phase:?} sql={sql:?} decision={} reason={} rule={}",
                    result.decision.as_str(),
                    result.reason_code,
                    result.matched_rule
                );
            }
            // Already fail-closed through the effect set; the gate adds a second
            // independent deny, so the exact rule id may be either invariant.
            for sql in [
                "SET GLOBAL sql_mode='STRICT_TRANS_TABLES'",
                "SET sql_mode=CONCAT('NO_','BACKSLASH_ESCAPES')",
                "SET @@session.sql_mode='ANSI_QUOTES'",
                "SET sql_mode='ANSI_QUOTES",
            ] {
                let classification = classify_mysql_sql(sql, "testdb")
                    .unwrap_or_else(|_| panic!("classification must not fail: {sql}"));
                let result =
                    engine.evaluate(&classification, sql, phase, &MysqlPolicyOptions::default());
                assert_eq!(result.decision, Decision::Block, "{phase:?} {sql}");
                assert!(
                    result.matched_rule.starts_with("mysql.invariant."),
                    "{phase:?} {sql} rule={}",
                    result.matched_rule
                );
                println!(
                    "PARSE_STATE_DEFENCE_IN_DEPTH phase={phase:?} sql={sql:?} decision={} reason={} rule={}",
                    result.decision.as_str(),
                    result.reason_code,
                    result.matched_rule
                );
            }
            // Parse-neutral writes must not be caught by the gate: this is the
            // no-relaxation counterpart of the assertion above.
            for sql in [
                "SET sql_mode='STRICT_TRANS_TABLES'",
                "SET sql_mode='TRADITIONAL'",
            ] {
                let classification = classify_mysql_sql(sql, "testdb").unwrap();
                let result =
                    engine.evaluate(&classification, sql, phase, &MysqlPolicyOptions::default());
                assert_ne!(
                    result.matched_rule,
                    crate::security::PARSE_STATE_HARD_DENY_RULE,
                    "{phase:?} {sql}"
                );
            }
        }
    }

    #[test]
    fn missing_policy_fails_closed() {
        let path = std::env::temp_dir().join(format!(
            "axis-missing-mysql-policy-{}.json",
            uuid::Uuid::new_v4()
        ));
        let runtime = MysqlPolicyRuntime::from_path(&path);
        let sql = "SELECT 1";
        let classification = classify_mysql_sql(sql, "testdb").unwrap();
        let result = runtime.evaluate(
            &classification,
            sql,
            MysqlDecisionPhase::ComQuery,
            &MysqlPolicyOptions::default(),
        );
        assert_eq!(result.decision, Decision::Block);
        assert_eq!(result.matched_rule, "mysql.fail_closed.policy_load");
        println!(
            "FAIL_CLOSED decision={} reason={} rule={}",
            result.decision.as_str(),
            result.reason_code,
            result.matched_rule
        );
    }

    #[test]
    fn unknown_mysql_signal_fails_loading() {
        let policy = json!({
            "schema_version": "1.0",
            "policy_version": "bad-signal",
            "defaults": {"read": "ALLOW", "write": "BLOCK", "ddl": "BLOCK"},
            "write_rules": [{
                "id": "bad",
                "match": {"risk_signals": ["mysql.typo_signal"]},
                "decision": "BLOCK",
                "reason_code": "bad"
            }]
        });
        let error = MysqlPolicyEngine::from_bytes(&serde_json::to_vec(&policy).unwrap())
            .expect_err("unknown signal must fail");
        assert!(error.contains("unknown_risk_signal"));
        println!("UNKNOWN_SIGNAL_LOAD_ERROR={error}");
    }
}
