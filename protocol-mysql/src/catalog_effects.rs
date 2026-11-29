//! Refine parse-tree dependencies using the existing O8/O9 resolver.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use axis_contract::{
    Effect, EffectPair, EffectSet, Target, TargetKind, UnknownReason, UnknownSeverity,
};

use crate::engine_metadata::{
    BreakerState, EngineMetadataResolver, EngineResolution, ForeignKeyEvidence, RelationEvidence,
    RelationKind, ResolutionSource, TriggerEvidence,
};

type RelationKey = (String, String);

#[derive(Debug, Clone, Default)]
pub(crate) struct CatalogSnapshot {
    resolutions: BTreeMap<RelationKey, EngineResolution>,
    fresh: bool,
}

/// Why the set of tables written by referential actions is not established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClosureGap {
    /// A needed response was an error, a breaker refusal or a cache entry.
    Unavailable,
    /// A response lacked proof, or a needed table was never queried.
    Unproven,
}

impl CatalogSnapshot {
    pub(crate) async fn resolve(resolver: &EngineMetadataResolver, effects: &EffectSet) -> Self {
        let mut snapshot = Self::default();
        if !resolver.configured()
            || !effects
                .unknown()
                .iter()
                .any(|item| item.reason == UnknownReason::ViewResolutionRequired)
        {
            return snapshot;
        }

        let was_closed = resolver.breaker_state() == BreakerState::Closed;
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut queue = VecDeque::new();
        let mut written = BTreeSet::new();
        for pair in effects.effects() {
            let target = &pair.target;
            if target.kind != TargetKind::Relation
                || !matches!(pair.effect, Effect::Read | Effect::Write)
            {
                continue;
            }
            let (Some(db), Some(name)) = (&target.db, &target.name) else {
                continue;
            };
            let key = (db.clone(), name.clone());
            if pair.effect == Effect::Write {
                written.insert(key.clone());
            }
            queue.push_back(key);
        }
        while let Some(key) = queue.pop_front() {
            if Instant::now() >= deadline {
                // Tables left unqueried keep their dependency uncertainty.
                break;
            }
            if snapshot.resolutions.contains_key(&key) {
                continue;
            }
            // Only a response obtained for this statement can clear an
            // unknown. Reads bypass TTL too, because a table can become a view.
            let resolution = resolver.resolve_fresh(&key.0, &key.1).await;
            if written.contains(&key) {
                if let Some(RelationEvidence {
                    foreign_keys: ForeignKeyEvidence::Visible { writing_children },
                    ..
                }) = resolution
                    .relation
                    .as_ref()
                    .filter(|_| resolution.source == ResolutionSource::Introspection)
                {
                    // A referential action writes the referencing table, whose
                    // own constraints can continue the chain.
                    for child in writing_children {
                        if written.insert(child.clone()) {
                            queue.push_back(child.clone());
                        }
                    }
                }
            }
            snapshot.resolutions.insert(key, resolution);
        }
        snapshot.fresh = was_closed && resolver.breaker_state() == BreakerState::Closed;
        snapshot
    }

    pub(crate) fn engine_resolution(&self, db: &str, name: &str) -> Option<&EngineResolution> {
        self.resolutions.get(&(db.to_owned(), name.to_owned()))
    }

    /// Facts from an authoritative response for this statement, if any.
    fn evidence(&self, db: &str, name: &str) -> Option<&RelationEvidence> {
        self.engine_resolution(db, name)
            .filter(|result| self.fresh && result.source == ResolutionSource::Introspection)
            .and_then(|result| result.relation.as_ref())
            .filter(|relation| relation.session_init_empty)
    }

    /// Tables written by referential actions when `root` is written, followed
    /// transitively. Every table on the way must be a confirmed base table
    /// whose constraint list is complete.
    fn write_closure(&self, root: &RelationKey) -> Result<BTreeSet<RelationKey>, ClosureGap> {
        let mut seen = BTreeSet::from([root.clone()]);
        let mut stack = vec![root.clone()];
        let mut children = BTreeSet::new();
        while let Some(key) = stack.pop() {
            let Some(resolution) = self.engine_resolution(&key.0, &key.1) else {
                return Err(ClosureGap::Unproven);
            };
            if resolution.source.is_error() || resolution.source == ResolutionSource::Cache {
                return Err(ClosureGap::Unavailable);
            }
            // A local FK catalog cannot describe writes performed by an
            // opaque/remote storage engine (the same limit applies to reads).
            if !local_engine(resolution) {
                return Err(ClosureGap::Unproven);
            }
            let Some(RelationEvidence {
                kind: RelationKind::BaseTable,
                foreign_keys: ForeignKeyEvidence::Visible { writing_children },
                ..
            }) = self.evidence(&key.0, &key.1)
            else {
                return Err(ClosureGap::Unproven);
            };
            for child in writing_children {
                // A self-reference, or a cycle back to the root, can update
                // rows in the directly written table (e.g. DELETE SET NULL).
                // Keep that table in the referential operation projection too.
                children.insert(child.clone());
                if seen.insert(child.clone()) {
                    stack.push(child.clone());
                }
            }
        }
        Ok(children)
    }

    /// Tables that refined `effects` report because a referential action
    /// writes them. Policy evaluates these as both updated and deleted.
    pub(crate) fn referential_writes(
        &self,
        effects: &EffectSet,
    ) -> crate::policy_bridge::ReferentialWrites {
        effects
            .effects()
            .iter()
            .filter(|pair| pair.effect == Effect::Write)
            .filter_map(|pair| pair.target.db.clone().zip(pair.target.name.clone()))
            .filter_map(|key| self.write_closure(&key).ok())
            .flatten()
            .collect()
    }

    fn triggers_absent(&self, db: &str, name: &str) -> bool {
        matches!(
            self.evidence(db, name),
            Some(RelationEvidence {
                kind: RelationKind::BaseTable,
                triggers: TriggerEvidence::Absent,
                ..
            })
        )
    }

    pub(crate) fn refine(&self, effects: EffectSet) -> EffectSet {
        use UnknownReason::{
            CatalogUnavailable, DependencyClosureNotQueried, TriggerDependency,
            ViewResolutionRequired,
        };
        if self.resolutions.is_empty() {
            return effects;
        }

        let mut view_unresolved = false;
        let mut trigger_unresolved = false;
        let mut catalog_unavailable = false;
        let mut closure_unqueried = false;
        let mut cascaded = BTreeSet::new();
        let mut pairs: BTreeSet<EffectPair> = effects
            .effects()
            .iter()
            .cloned()
            .map(|mut pair| {
                if pair.target.kind != TargetKind::Relation
                    || !matches!(pair.effect, Effect::Read | Effect::Write)
                {
                    return pair;
                }
                let key = pair.target.db.clone().zip(pair.target.name.clone());
                let resolution = key
                    .as_ref()
                    .and_then(|(db, name)| self.engine_resolution(db, name));
                let evidence = key.as_ref().and_then(|(db, name)| self.evidence(db, name));
                catalog_unavailable |= resolution.is_some_and(|result| {
                    result.source.is_error() || result.source == ResolutionSource::Cache
                });

                match evidence.map(|evidence| evidence.kind) {
                    Some(RelationKind::BaseTable) => pair.target.kind = TargetKind::Table,
                    Some(RelationKind::View) => {
                        pair.target.kind = TargetKind::View;
                        view_unresolved = true;
                    }
                    None => view_unresolved = true,
                }
                if pair.effect == Effect::Write {
                    trigger_unresolved |= !key
                        .as_ref()
                        .is_some_and(|(db, name)| self.triggers_absent(db, name));
                    // Referential actions are part of the write. Without a
                    // complete constraint list the written tables are unknown.
                    match key.as_ref().map(|key| self.write_closure(key)) {
                        Some(Ok(children)) => cascaded.extend(children),
                        Some(Err(ClosureGap::Unavailable)) => {
                            catalog_unavailable = true;
                            closure_unqueried = true;
                        }
                        Some(Err(ClosureGap::Unproven)) | None => closure_unqueried = true,
                    }
                } else if evidence.is_none() {
                    closure_unqueried |= resolution
                        .is_none_or(|result| result.source == ResolutionSource::Introspection);
                } else if evidence.is_some_and(|row| row.kind == RelationKind::BaseTable) {
                    // A base table backed by a remote/opaque engine can access
                    // other data even for a simple SELECT.
                    closure_unqueried |= !resolution.is_some_and(local_engine);
                }
                pair
            })
            .collect();

        // Each table reached by a referential action is reported as written,
        // so policy decides on it. Its own triggers must be proven absent.
        for (db, name) in cascaded {
            trigger_unresolved |= !self.triggers_absent(&db, &name);
            pairs.insert(EffectPair {
                target: Target {
                    kind: TargetKind::Table,
                    db: Some(db),
                    schema: None,
                    name: Some(name),
                },
                effect: Effect::Write,
            });
        }

        let unknown = effects
            .unknown()
            .iter()
            .copied()
            .filter(|item| {
                item.severity != UnknownSeverity::Approval
                    || !matches!(
                        item.reason,
                        ViewResolutionRequired | TriggerDependency | DependencyClosureNotQueried
                    )
            })
            .collect();
        let mut result = EffectSet::from_parts(pairs, unknown, effects.source);
        for (present, reason) in [
            (view_unresolved, ViewResolutionRequired),
            (trigger_unresolved, TriggerDependency),
            (catalog_unavailable, CatalogUnavailable),
            (closure_unqueried, DependencyClosureNotQueried),
        ] {
            if present {
                result.add_unknown(reason, UnknownSeverity::Approval);
            }
        }
        result
    }
}

fn local_engine(resolution: &EngineResolution) -> bool {
    resolution.engine.as_deref().is_some_and(|engine| {
        ["InnoDB", "MyISAM", "MEMORY"]
            .iter()
            .any(|local| engine.eq_ignore_ascii_case(local))
    })
}

/// A server-side program or temporary DDL may affect bindings in this
/// connection. A separate catalog session cannot confirm those bindings.
pub(crate) fn may_shadow_relations(effects: &EffectSet) -> bool {
    effects.effects().iter().any(|pair| {
        pair.effect == Effect::ProgramExec
            || (pair.effect == Effect::SessionState
                && pair.target.name.as_deref() == Some("temporary_table"))
            || (pair.effect == Effect::Write && pair.target.kind == TargetKind::View)
    }) || effects.unknown().iter().any(|item| {
        matches!(
            item.reason,
            UnknownReason::TriggerDependency | UnknownReason::ViewResolutionRequired
        )
    })
}

pub(crate) fn catalog_charset_known(
    session: &crate::session::MySqlSessionState,
    sql: &str,
) -> bool {
    // The existing decoder guesses for unknown charset IDs. Only ASCII
    // survives that fallback without ambiguity. The login parser separately
    // uses UTF-8 for the database name.
    let utf8 = matches!(session.charset_client, 33 | 45 | 255);
    (utf8 || sql.is_ascii())
        && session
            .active_database
            .as_deref()
            .is_none_or(|db| (utf8 && !db.contains(char::REPLACEMENT_CHARACTER)) || db.is_ascii())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::effects::extract_effects;
    use crate::engine_metadata::EngineCategory;
    use axis_contract::Decision;

    fn row(
        name: &str,
        triggers: TriggerEvidence,
        foreign_keys: ForeignKeyEvidence,
        source: ResolutionSource,
    ) -> ((String, String), EngineResolution) {
        let key = ("db".to_owned(), name.to_owned());
        let resolution = EngineResolution {
            schema: key.0.clone(),
            table: key.1.clone(),
            engine: Some("InnoDB".into()),
            category: EngineCategory::Transactional,
            source,
            elapsed_ms: 0,
            relation: Some(RelationEvidence {
                kind: RelationKind::BaseTable,
                triggers,
                foreign_keys,
                session_init_empty: true,
            }),
        };
        (key, resolution)
    }

    fn visible(children: &[&str]) -> ForeignKeyEvidence {
        ForeignKeyEvidence::Visible {
            writing_children: children
                .iter()
                .map(|name| ("db".to_owned(), (*name).to_owned()))
                .collect(),
        }
    }

    fn snapshot(fresh: bool, rows: Vec<((String, String), EngineResolution)>) -> CatalogSnapshot {
        CatalogSnapshot {
            resolutions: rows.into_iter().collect(),
            fresh,
        }
    }

    fn reasons(effects: &EffectSet) -> Vec<UnknownReason> {
        effects.unknown().iter().map(|item| item.reason).collect()
    }

    fn written(effects: &EffectSet) -> Vec<(TargetKind, String)> {
        effects
            .effects()
            .iter()
            .filter(|pair| pair.effect == Effect::Write)
            .map(|pair| (pair.target.kind, pair.target.name.clone().unwrap()))
            .collect()
    }

    fn report(label: &str, effects: &EffectSet) {
        println!("{label} {}", serde_json::to_string(effects).unwrap());
    }

    use ResolutionSource::Introspection;
    use TriggerEvidence::{Absent, Present};

    #[test]
    fn phase5a2_write_closure_requires_complete_constraint_evidence() {
        use UnknownReason::{CatalogUnavailable, DependencyClosureNotQueried, TriggerDependency};
        for sql in [
            "INSERT INTO t VALUES (1)",
            "UPDATE t SET a = 1 WHERE id = 1",
            "DELETE FROM t WHERE id = 1",
        ] {
            let effects = extract_effects(sql, "db");
            let plain = snapshot(true, vec![row("t", Absent, visible(&[]), Introspection)]);
            let refined = plain.refine(effects.clone());
            report("plain", &refined);
            assert!(refined.unknown().is_empty(), "{sql}");
            assert_eq!(refined.decision_floor(), Decision::Allow);
            assert_eq!(written(&refined), [(TargetKind::Table, "t".to_owned())]);

            let unproven = snapshot(
                true,
                vec![row(
                    "t",
                    Absent,
                    ForeignKeyEvidence::VisibilityUnproven,
                    Introspection,
                )],
            );
            let refined = unproven.refine(effects.clone());
            report("fk_visibility_unproven", &refined);
            assert_eq!(reasons(&refined), [DependencyClosureNotQueried]);

            let stale = snapshot(false, vec![row("t", Absent, visible(&[]), Introspection)]);
            let refined = stale.refine(effects.clone());
            report("not_fresh", &refined);
            assert!(reasons(&refined).contains(&DependencyClosureNotQueried));
            assert!(reasons(&refined).contains(&TriggerDependency));

            let cached = snapshot(
                true,
                vec![row("t", Absent, visible(&[]), ResolutionSource::Cache)],
            );
            let refined = cached.refine(effects.clone());
            report("cache_source", &refined);
            for reason in [CatalogUnavailable, DependencyClosureNotQueried] {
                assert!(reasons(&refined).contains(&reason));
            }
        }
    }

    #[test]
    fn phase5a2_cascade_targets_are_reported_transitively() {
        use UnknownReason::{CatalogUnavailable, DependencyClosureNotQueried, TriggerDependency};
        let effects = extract_effects("DELETE FROM parent WHERE id = 1", "db");
        let rows = || {
            vec![
                row(
                    "parent",
                    Absent,
                    visible(&["child", "parent"]),
                    Introspection,
                ),
                row("child", Absent, visible(&["grandchild"]), Introspection),
                row("grandchild", Absent, visible(&["child"]), Introspection),
            ]
        };
        let refined = snapshot(true, rows()).refine(effects.clone());
        report("cascade_chain", &refined);
        assert!(refined.unknown().is_empty());
        assert_eq!(
            written(&refined),
            ["child", "grandchild", "parent"].map(|name| (TargetKind::Table, name.to_owned()))
        );

        // A table reached by a referential action is checked for triggers.
        let mut with_trigger = rows();
        with_trigger[2] = row("grandchild", Present, visible(&[]), Introspection);
        let refined = snapshot(true, with_trigger).refine(effects.clone());
        report("cascade_child_trigger", &refined);
        assert_eq!(reasons(&refined), [TriggerDependency]);

        // A referencing table that was not queried keeps the closure open
        // and is not reported as a confirmed target.
        let mut missing = rows();
        missing.pop();
        let refined = snapshot(true, missing).refine(effects.clone());
        report("cascade_child_not_queried", &refined);
        assert!(reasons(&refined).contains(&DependencyClosureNotQueried));
        assert!(!written(&refined)
            .iter()
            .any(|(_, name)| name == "grandchild"));

        let mut failed = rows();
        failed[1].1.source = ResolutionSource::Error;
        let refined = snapshot(true, failed).refine(effects.clone());
        report("cascade_child_error", &refined);
        for reason in [CatalogUnavailable, DependencyClosureNotQueried] {
            assert!(reasons(&refined).contains(&reason));
        }

        let mut unproven = rows();
        unproven[1].1.relation.as_mut().unwrap().foreign_keys =
            ForeignKeyEvidence::VisibilityUnproven;
        let refined = snapshot(true, unproven).refine(effects);
        report("cascade_child_visibility_unproven", &refined);
        assert!(reasons(&refined).contains(&DependencyClosureNotQueried));
    }

    #[test]
    fn phase5a2_referential_write_is_evaluated_as_update_and_delete() {
        use crate::classifier::classify_mysql_sql;
        use crate::policy_bridge::{
            MysqlDecisionPhase, MysqlPolicyEngine, MysqlPolicyOptions, MysqlPolicyRuntime,
        };
        // ON DELETE SET NULL updates the child while the statement deletes.
        let policy = serde_json::json!({
            "schema_version": "1.0",
            "policy_version": "phase5a2-child-update",
            "defaults": {"read": "ALLOW", "write": "ALLOW", "ddl": "ALLOW"},
            "write_rules": [{
                "id": "child-no-update",
                "match": {"target": {"db": ["db"], "table": ["child"]}, "operation": ["UPDATE"]},
                "decision": "BLOCK",
                "reason_code": "child_update_denied"
            }]
        });
        let policy = MysqlPolicyRuntime::from_engine(
            MysqlPolicyEngine::from_bytes(&serde_json::to_vec(&policy).unwrap()).unwrap(),
        );
        let sql = "DELETE FROM parent WHERE id = 1";
        let catalog = snapshot(
            true,
            vec![
                row("parent", Absent, visible(&["child"]), Introspection),
                row("child", Absent, visible(&[]), Introspection),
            ],
        );
        let refined = catalog.refine(extract_effects(sql, "db"));
        let referential = catalog.referential_writes(&refined);
        assert_eq!(referential, [("db".to_owned(), "child".to_owned())].into());
        let classification = classify_mysql_sql(sql, "db").unwrap();
        let options = MysqlPolicyOptions::default();
        let decide = |referential| {
            policy.evaluate_effects_referential(
                &classification,
                sql,
                MysqlDecisionPhase::ComQuery,
                &options,
                refined.clone(),
                referential,
            )
        };
        let tagged = decide(&referential);
        println!(
            "referential decision={:?} rule={} reason={}",
            tagged.decision, tagged.matched_rule, tagged.reason_code
        );
        assert_eq!(tagged.decision, Decision::Block);
        assert_eq!(tagged.reason_code, "child_update_denied");
        // The statement's own DELETE alone would not match the rule.
        let untagged = decide(&Default::default());
        println!("untagged decision={:?}", untagged.decision);
        assert_eq!(untagged.decision, Decision::Allow);
    }

    #[test]
    fn phase5a2_self_referential_write_keeps_operation_projection() {
        use crate::classifier::classify_mysql_sql;
        use crate::policy_bridge::{MysqlDecisionPhase, MysqlPolicyEngine, MysqlPolicyOptions};
        let sql = "DELETE FROM node WHERE id = 1";
        let catalog = snapshot(
            true,
            vec![row("node", Absent, visible(&["node"]), Introspection)],
        );
        let refined = catalog.refine(extract_effects(sql, "db"));
        assert!(refined.unknown().is_empty());
        let referential = catalog.referential_writes(&refined);
        assert_eq!(referential, [("db".to_owned(), "node".to_owned())].into());
        let policy = serde_json::json!({
            "schema_version": "1.0",
            "policy_version": "self-reference",
            "defaults": {"read": "ALLOW", "write": "ALLOW", "ddl": "ALLOW"},
            "write_rules": [{
                "id": "node-no-update",
                "match": {"target": {"db": ["db"], "table": ["node"]}, "operation": ["UPDATE"]},
                "decision": "BLOCK",
                "reason_code": "self_reference_update_denied"
            }]
        });
        let policy = MysqlPolicyEngine::from_bytes(&serde_json::to_vec(&policy).unwrap()).unwrap();
        let result = policy.evaluate_effects_referential(
            &classify_mysql_sql(sql, "db").unwrap(),
            sql,
            MysqlDecisionPhase::ComQuery,
            &MysqlPolicyOptions::default(),
            refined,
            &referential,
        );
        println!(
            "self_reference decision={:?} reason={}",
            result.decision, result.reason_code
        );
        assert_eq!(result.decision, Decision::Block);
        assert_eq!(result.reason_code, "self_reference_update_denied");
    }

    #[test]
    fn phase5a2_opaque_engine_keeps_write_closure_unknown() {
        for engine in [None, Some("FEDERATED"), Some("unrecognized")] {
            let mut rows = vec![row("t", Absent, visible(&[]), Introspection)];
            rows[0].1.engine = engine.map(str::to_owned);
            let refined =
                snapshot(true, rows).refine(extract_effects("INSERT INTO t VALUES (1)", "db"));
            report("opaque_engine", &refined);
            assert_eq!(
                reasons(&refined),
                [UnknownReason::DependencyClosureNotQueried]
            );
            assert_eq!(refined.decision_floor(), Decision::RequireApproval);
        }
    }

    #[test]
    fn phase5a2_alias_delete_keeps_its_own_reason() {
        let effects = extract_effects("DELETE a FROM t AS a WHERE a.id = 1", "db");
        let refined =
            snapshot(true, vec![row("t", Absent, visible(&[]), Introspection)]).refine(effects);
        report("alias_delete", &refined);
        assert_eq!(reasons(&refined), [UnknownReason::DeleteTargetAlias]);
        assert_eq!(refined.decision_floor(), Decision::RequireApproval);
    }

    #[test]
    fn phase5a2_constraint_rows_parse_fail_closed() {
        use crate::engine_metadata::foreign_key_evidence;
        assert_eq!(foreign_key_evidence(true, None), visible(&[]));
        assert_eq!(
            foreign_key_evidence(true, Some(r#"[["db", "b"], ["db", "a"], ["db", "b"]]"#)),
            visible(&["a", "b"])
        );
        for (proven, list) in [(false, None), (false, Some("[]")), (true, Some("[1]"))] {
            assert_eq!(
                foreign_key_evidence(proven, list),
                ForeignKeyEvidence::VisibilityUnproven
            );
        }
    }
}
