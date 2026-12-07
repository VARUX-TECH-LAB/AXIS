use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{Decision, SqlTarget};

// Version 2 adds the system_catalog target discriminant on the MySQL IR wire.
// PostgreSQL continues to use its separate legacy IR (version 0).
pub const IR_VERSION: &str = "2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Table,
    Schema,
    View,
    Routine,
    Collection,
    Role,
    Session,
    Server,
    File,
    // A relation name in DML whose catalog object type is unknown.
    Relation,
    // Read-only MySQL information_schema/performance_schema projection.
    SystemCatalog,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Target {
    pub kind: TargetKind,
    pub db: Option<String>,
    pub schema: Option<String>,
    pub name: Option<String>,
}

impl Target {
    pub fn new(kind: TargetKind, name: impl Into<String>) -> Self {
        Self {
            kind,
            db: None,
            schema: None,
            name: Some(name.into()),
        }
    }

    pub fn policy_target(&self) -> SqlTarget {
        SqlTarget {
            db: self.db.clone(),
            schema: self.schema.clone(),
            table: if matches!(
                self.kind,
                TargetKind::Table
                    | TargetKind::View
                    | TargetKind::Relation
                    | TargetKind::SystemCatalog
            ) {
                self.name.clone()
            } else {
                None
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Read,
    Write,
    Ddl,
    FileIo,
    ProgramExec,
    Replication,
    Metadata,
    Privilege,
    SessionState,
    NoOp,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EffectPair {
    pub target: Target,
    pub effect: Effect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownReason {
    UnsupportedSyntax,
    DynamicSql,
    StoredRoutineBody,
    TriggerDependency,
    ViewResolutionRequired,
    CatalogUnavailable,
    DependencyClosureNotQueried,
    // A multi-table DELETE names its targets through aliases.
    DeleteTargetAlias,
    PreparedParameterDependent,
    MultiStatementAmbiguity,
    PlannerNotApplicable,
    UnclassifiedStatement,
    // Phase 8B-1b (PostgreSQL catalog resolver): a non-SELECT rewrite rule
    // rewrites the statement before execution. Emitted only by the PG shadow
    // resolver; no other protocol adapter produces it.
    RewriteRule,
    // Phase 8B-1b: an allowlisted native name can resolve to a user-defined
    // routine in the session search_path (see PHASE8B0_REPORT shadowing probe).
    // Emitted only by the PG shadow resolver.
    RoutineShadowing,
    // PG 8B-1c: the connected session path cannot be proven.
    SearchPathUnknown,
    #[serde(other)]
    Unrecognized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownSeverity {
    Approval,
    #[serde(other)]
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Unknown {
    pub reason: UnknownReason,
    pub severity: UnknownSeverity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectSource {
    ParseTree,
    WireCommand,
    Catalog,
}

/// Either at least one known pair or at least one reason for incomplete extraction.
/// A positive NoOp is represented by a single pair with no unknowns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "EffectSetFields")]
pub struct EffectSet {
    effects: BTreeSet<EffectPair>,
    unknown: BTreeSet<Unknown>,
    pub source: EffectSource,
}

#[derive(Deserialize)]
struct EffectSetFields {
    effects: BTreeSet<EffectPair>,
    unknown: BTreeSet<Unknown>,
    source: EffectSource,
}

impl From<EffectSetFields> for EffectSet {
    fn from(fields: EffectSetFields) -> Self {
        Self::from_parts(fields.effects, fields.unknown, fields.source)
    }
}

impl EffectSet {
    pub fn from_parts(
        effects: BTreeSet<EffectPair>,
        unknown: BTreeSet<Unknown>,
        source: EffectSource,
    ) -> Self {
        let mut result = Self {
            effects,
            unknown,
            source,
        };
        if result.effects.is_empty() && result.unknown.is_empty() {
            result.add_unknown(UnknownReason::UnclassifiedStatement, UnknownSeverity::Block);
        }
        if result
            .effects
            .iter()
            .any(|pair| pair.effect == Effect::Unknown)
        {
            result.add_unknown(UnknownReason::Unrecognized, UnknownSeverity::Block);
        }
        result
    }

    pub fn effects(&self) -> &BTreeSet<EffectPair> {
        &self.effects
    }

    pub fn unknown(&self) -> &BTreeSet<Unknown> {
        &self.unknown
    }

    pub fn add_unknown(&mut self, reason: UnknownReason, severity: UnknownSeverity) {
        self.unknown.insert(Unknown { reason, severity });
    }

    /// Update the kind of a catalog-identified relation without clearing any
    /// uncertainty about its dependencies.
    pub fn identify_view(&mut self, relation: &Target) {
        for effect in [
            Effect::Read,
            Effect::Write,
            Effect::Metadata,
            Effect::Privilege,
        ] {
            let mut pair = EffectPair {
                target: relation.clone(),
                effect,
            };
            if self.effects.remove(&pair) {
                pair.target.kind = TargetKind::View;
                self.effects.insert(pair);
            }
        }
    }

    pub fn decision_floor(&self) -> Decision {
        let invalid_noop = self.effects.iter().any(|pair| pair.effect == Effect::NoOp)
            && (self.effects.len() != 1 || !self.unknown.is_empty());
        if invalid_noop
            || (self.effects.is_empty() && self.unknown.is_empty())
            || self
                .effects
                .iter()
                .any(|pair| pair.effect == Effect::Unknown)
            || self.unknown.iter().any(|item| {
                item.severity == UnknownSeverity::Block
                    || item.reason == UnknownReason::Unrecognized
            })
        {
            return Decision::Block;
        }
        if !self.unknown.is_empty() {
            return Decision::RequireApproval;
        }
        Decision::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase8b1b_new_reasons_keep_existing_serde_representations() {
        // 8B-1b added RewriteRule and RoutineShadowing ahead of the serde
        // catch-all. Existing reason names must round-trip unchanged so the
        // MySQL wire representation and historical fixtures stay byte-identical.
        for name in [
            "unsupported_syntax",
            "dynamic_sql",
            "stored_routine_body",
            "trigger_dependency",
            "view_resolution_required",
            "catalog_unavailable",
            "dependency_closure_not_queried",
            "delete_target_alias",
            "prepared_parameter_dependent",
            "multi_statement_ambiguity",
            "planner_not_applicable",
            "unclassified_statement",
        ] {
            let value = serde_json::Value::String(name.to_string());
            let reason: UnknownReason = serde_json::from_value(value.clone()).unwrap();
            assert_ne!(reason, UnknownReason::Unrecognized, "regressed: {name}");
            assert_eq!(serde_json::to_value(reason).unwrap(), value);
        }
        let added: UnknownReason =
            serde_json::from_value(serde_json::json!("rewrite_rule")).unwrap();
        assert_eq!(added, UnknownReason::RewriteRule);
        let shadowed: UnknownReason =
            serde_json::from_value(serde_json::json!("routine_shadowing")).unwrap();
        assert_eq!(shadowed, UnknownReason::RoutineShadowing);
        // The catch-all still folds genuinely unknown names.
        let future: UnknownReason =
            serde_json::from_value(serde_json::json!("future_reason")).unwrap();
        assert_eq!(future, UnknownReason::Unrecognized);
    }

    #[test]
    fn phase5a_future_effect_cannot_deserialize_as_allow() {
        let value = serde_json::json!({
            "effects": [{"target": {"kind": "table", "name": "t"}, "effect": "future_effect"}],
            "unknown": [],
            "source": "parse_tree"
        });
        let actual: EffectSet = serde_json::from_value(value).unwrap();
        assert_eq!(actual.effects().first().unwrap().effect, Effect::Unknown);
        assert_eq!(
            actual.unknown().first().unwrap().reason,
            UnknownReason::Unrecognized
        );
        assert_eq!(actual.decision_floor(), Decision::Block);
        println!("{}", serde_json::to_string(&actual).unwrap());
    }
}
