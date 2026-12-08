//! PostgreSQL's only IR policy bridge. Classifier and function membership stay
//! owned by their existing modules; this adapter owns projection and cutover.
use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

use crate::session::parser::{parse_prepared_command, PreparedCommand};
use crate::session::types::PreparedCommandType;
use axis_contract::{Decision, Effect, EffectSet, Operation, QueryType};
use axis_policy::evaluator::{EvaluationResult, PolicyEvaluator};

use crate::config::OperatingMode;
use crate::gate::classifier::analyze_sql;
use crate::gate::pg_catalog::{CatalogResolver, Resolution};
use crate::gate::pg_effects::extract_effects;
use crate::gate::types::RequestContext;
use crate::policy::manifest::ActivePolicy;
use crate::policy::types::RiskLevel;

pub type ReferentialWrites = BTreeSet<(Option<String>, Option<String>)>;

#[derive(Debug)]
pub struct PgEvaluation {
    pub legacy: EvaluationResult,
    pub ir: EvaluationResult,
    pub cutover: EvaluationResult,
}

/// The same evaluator is used for the old context and every IR projection.
/// Referential writes additionally evaluate Update and Delete, as in MySQL.
pub fn evaluate_effects_referential(
    evaluator: &PolicyEvaluator<'_>,
    context: &RequestContext,
    mode: OperatingMode,
    effects: &EffectSet,
    referential: &ReferentialWrites,
) -> PgEvaluation {
    // Registration is a Read/lifecycle decision, never a projection of the
    // stored query. EXECUTE supplies the inner SQL with command=Execute.
    let lifecycle = context
        .prepared_statement
        .as_ref()
        .is_some_and(|p| p.command == PreparedCommandType::Prepare)
        || matches!(
            parse_prepared_command(&context.sql),
            Ok(PreparedCommand::Prepare { .. })
        );
    let mut lifecycle_context;
    let context = if lifecycle {
        lifecycle_context = context.clone();
        lifecycle_context.query_type = QueryType::Read;
        lifecycle_context.operation = Operation::Read;
        lifecycle_context.target = axis_contract::SqlTarget {
            db: context.target.db.clone(),
            ..Default::default()
        };
        lifecycle_context.scope = axis_contract::ScopeEstimate::Unknown;
        lifecycle_context.risk_signals = vec!["prepared_statement_lifecycle".into()];
        &lifecycle_context
    } else {
        context
    };
    let mut legacy = evaluator.evaluate(context, mode);
    let mut strictest: Option<EvaluationResult> = None;
    for pair in effects.effects().iter().filter(|_| !lifecycle) {
        let mut projected = context.with_target(pair.target.policy_target());
        (projected.query_type, projected.operation) = match pair.effect {
            Effect::Read | Effect::Metadata | Effect::NoOp | Effect::SessionState => {
                (QueryType::Read, Operation::Read)
            }
            Effect::Write => (
                QueryType::Write,
                if matches!(
                    context.operation,
                    Operation::Insert | Operation::Update | Operation::Delete
                ) {
                    context.operation
                } else {
                    Operation::Dml
                },
            ),
            Effect::Ddl | Effect::Privilege => (QueryType::Ddl, Operation::Ddl),
            Effect::ProgramExec => (context.query_type, context.operation),
            Effect::FileIo | Effect::Replication | Effect::Unknown => {
                (QueryType::Write, Operation::Unknown)
            }
        };
        let mut operations = vec![projected.operation];
        if pair.effect == Effect::Write
            && referential.contains(&(pair.target.schema.clone(), pair.target.name.clone()))
        {
            for op in [Operation::Update, Operation::Delete] {
                if !operations.contains(&op) {
                    operations.push(op);
                }
            }
        }
        for operation in operations {
            projected.operation = operation;
            let result = evaluator.evaluate(&projected, mode);
            if strictest
                .as_ref()
                .is_none_or(|current| result.decision.severity() > current.decision.severity())
            {
                strictest = Some(result);
            }
        }
    }
    let mut ir = strictest.unwrap_or_else(|| legacy.clone());
    tighten(
        &mut ir,
        if lifecycle {
            Decision::Allow
        } else {
            effects.decision_floor()
        },
        "pg_effects_unknown",
        "pg.invariant.effect_set",
    );

    // Run the existing complete classifier (including pg_functions' closed
    // RED/native/opaque gate) AFTER policy. No second membership list lives
    // here, and an ALLOW-all policy cannot turn a rejected shape into Allow.
    let rejected = analyze_sql(
        &context.sql,
        &context.env,
        context.target.db.as_deref().unwrap_or_default(),
    )
    .is_err();
    if rejected {
        tighten(
            &mut legacy,
            Decision::Block,
            "unsupported_sql_shape",
            "pg.invariant.classifier",
        );
        tighten(
            &mut ir,
            Decision::Block,
            "unsupported_sql_shape",
            "pg.invariant.classifier",
        );
    }

    // This is the ONLY cutover max. Compare FINAL paths, after policy, floor
    // and invariants. Keeping the old winner on ties also preserves its audit
    // reason. Removing this max would permit IR-only projection gaps to relax
    // existing decisions; using only the old side would lose IR tightenings.
    let cutover = if ir.decision.severity() > legacy.decision.severity() {
        ir.clone()
    } else {
        legacy.clone()
    };
    PgEvaluation {
        legacy,
        ir,
        cutover,
    }
}

fn tighten(result: &mut EvaluationResult, floor: Decision, reason: &str, rule: &str) {
    if result.decision.severity() >= floor.severity() {
        return;
    }
    result.decision = floor;
    result.policy_decision = floor;
    result.reason_code = reason.into();
    result.matched_rule = rule.into();
    result.matched_rule_id = Some(rule.into());
    result.risk_level = if floor == Decision::Block {
        RiskLevel::Critical
    } else {
        RiskLevel::High
    };
    result.explanation =
        "PostgreSQL effect proof imposes a policy-independent decision floor.".into();
    result.approval = if floor == Decision::RequireApproval {
        Some(Default::default())
    } else {
        None
    };
}

/// A bridge result that cannot be fabricated. Its fields are private to this
/// module, so the only way to hold an `Allow` here is to have run the real
/// PostgreSQL bridge on a real request context. The upstream permit mint is
/// the consumer that acts on it and refuses anything below `Allow`.
#[derive(Debug, Clone)]
pub struct SealedPgDecision {
    result: EvaluationResult,
    sql: String,
    digest: [u8; 32],
}

impl SealedPgDecision {
    fn seal(result: EvaluationResult, sql: String) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"axis-pg-sealed-decision-v1\0");
        hash.update(sql.as_bytes());
        hash.update([0]);
        if let Ok(body) = serde_json::to_vec(&result) {
            hash.update(body);
        }
        Self {
            result,
            sql,
            digest: hash.finalize().into(),
        }
    }

    pub fn result(&self) -> &EvaluationResult {
        &self.result
    }

    pub fn decision(&self) -> Decision {
        self.result.decision
    }

    /// The exact SQL text the bridge evaluated; permits bind frame bytes to it.
    pub fn sql(&self) -> &str {
        &self.sql
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

/// Resolve against the connected session before invoking the single bridge.
pub fn evaluate_pg(
    context: &RequestContext,
    active: &ActivePolicy,
    mode: OperatingMode,
    resolver: Option<&CatalogResolver>,
    parameter_status: Option<&str>,
    role: Option<&str>,
) -> EvaluationResult {
    evaluate_pg_with_evaluator(
        context,
        &PolicyEvaluator::new_active(active),
        mode,
        resolver,
        parameter_status,
        role,
    )
}

/// Same resolution and final decision as `evaluate_pg`, additionally sealed so
/// that minting an upstream permit requires having run the real bridge.
pub fn evaluate_pg_sealed(
    context: &RequestContext,
    active: &ActivePolicy,
    mode: OperatingMode,
    resolver: Option<&CatalogResolver>,
    parameter_status: Option<&str>,
    role: Option<&str>,
) -> SealedPgDecision {
    let result = evaluate_pg(context, active, mode, resolver, parameter_status, role);
    SealedPgDecision::seal(result, context.sql.clone())
}

/// Preview policies use the same resolution and final decision as active requests.
pub fn evaluate_pg_with_evaluator(
    context: &RequestContext,
    evaluator: &PolicyEvaluator<'_>,
    mode: OperatingMode,
    resolver: Option<&CatalogResolver>,
    parameter_status: Option<&str>,
    role: Option<&str>,
) -> EvaluationResult {
    let parsed = extract_effects(
        &context.sql,
        context.target.db.as_deref().unwrap_or_default(),
    );
    let unavailable = CatalogResolver::new(None, Default::default());
    let resolution = resolver.unwrap_or(&unavailable).resolve_for_session(
        &context.sql,
        &parsed,
        parameter_status,
        role,
    );
    let referential = referential_writes(&parsed, &resolution);
    evaluate_effects_referential(evaluator, context, mode, &resolution.effects, &referential)
        .cutover
}

pub fn referential_writes(parsed: &EffectSet, resolution: &Resolution) -> ReferentialWrites {
    resolution
        .effects
        .effects()
        .iter()
        .filter(|pair| {
            pair.effect == Effect::Write
                && !parsed.effects().iter().any(|before| {
                    before.effect == Effect::Write
                        && before.target.name == pair.target.name
                        && (before.target.schema.is_none()
                            || before.target.schema == pair.target.schema)
                })
        })
        .map(|pair| (pair.target.schema.clone(), pair.target.name.clone()))
        .collect()
}
