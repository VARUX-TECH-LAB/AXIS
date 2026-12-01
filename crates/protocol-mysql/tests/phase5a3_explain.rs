//! Engine plans are corroborating evidence, never the syntactic soundness oracle.
use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use axis_contract::Effect;
use protocol_mysql::effects::extract_effects;
use serde_json::{json, Value};
use sqlparser::ast::{ObjectName, TableFactor, Visit, Visitor};
use sqlparser::{dialect::MySqlDialect, parser::Parser};

#[derive(Default)]
struct Aliases(BTreeMap<String, String>);

impl Visitor for Aliases {
    type Break = ();
    fn pre_visit_relation(&mut self, name: &ObjectName) -> ControlFlow<()> {
        let base = name.0.last().unwrap().value.clone();
        self.0.entry(base.clone()).or_insert(base);
        ControlFlow::Continue(())
    }
    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<()> {
        if let TableFactor::Table {
            name,
            alias,
            args: None,
            ..
        } = factor
        {
            let base = name.0.last().unwrap().value.clone();
            for alias in
                std::iter::once(base.clone()).chain(alias.iter().map(|a| a.name.value.clone()))
            {
                if let Some(previous) = self.0.insert(alias.clone(), base.clone()) {
                    // The fixture contains no alias collision between scopes.
                    // Never guess a mapping if it is expanded in the future.
                    assert_eq!(previous, base, "ambiguous alias {alias}");
                }
            }
        }
        ControlFlow::Continue(())
    }
}

fn plan_tables(value: &Value, names: &mut BTreeSet<String>) {
    match value {
        Value::Object(object) => {
            if let Some(Value::String(name)) = object.get("table_name") {
                if !name.starts_with('<') {
                    names.insert(name.clone());
                }
            }
            for value in object.values() {
                plan_tables(value, names);
            }
        }
        Value::Array(array) => {
            for value in array {
                plan_tables(value, names);
            }
        }
        _ => {}
    }
}

#[test]
fn phase5a3_explain_resolves_aliases_and_counts_no_evidence() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../demo/evidence/phase5a3/05-mysql-explain.stdout");
    let raw = std::fs::read_to_string(path).unwrap();
    let (version, mut remaining) = raw.split_once('\n').unwrap();
    assert_eq!(version, "8.4.11");
    let mut constrained = 0;
    let mut optimized_away = 0;
    let mut opaque_view = 0;
    let mut alias_resolutions = 0;
    let mut cases = 0;
    while let Some((sql, tail)) = remaining.split_once('\n') {
        if !tail.starts_with('{') {
            break;
        }
        let mut stream = serde_json::Deserializer::from_str(tail).into_iter::<Value>();
        let plan = stream.next().unwrap().unwrap();
        remaining = tail[stream.byte_offset()..].trim_start_matches('\n');
        cases += 1;
        let parsed = Parser::parse_sql(&MySqlDialect {}, sql).unwrap();
        let mut aliases = Aliases::default();
        for statement in parsed {
            let _ = statement.visit(&mut aliases);
        }
        let mut physical = BTreeSet::new();
        plan_tables(&plan, &mut physical);
        let effects = extract_effects(sql, "axis_oracle");
        let extracted: BTreeSet<_> = effects
            .effects()
            .iter()
            .filter(|p| matches!(p.effect, Effect::Read | Effect::Write))
            .filter_map(|p| p.target.name.clone())
            .collect();
        if physical.is_empty() {
            optimized_away += 1;
            println!(
                "EXPLAIN {}",
                json!({"sql":sql,"status":"NO_EVIDENCE_OPTIMIZED_AWAY","plan":plan,"extracted":extracted})
            );
            continue;
        }
        let unknown: Vec<_> = physical
            .iter()
            .filter(|name| !aliases.0.contains_key(*name))
            .collect();
        if !unknown.is_empty() {
            // A view's physical base table cannot corroborate its opaque IR
            // target without resolving the view, which is outside this phase.
            assert_eq!(sql, "SELECT id FROM v");
            assert!(raw.contains("v\tVIEW"));
            opaque_view += 1;
            println!(
                "EXPLAIN {}",
                json!({"sql":sql,"status":"NO_COMPARISON_OPAQUE_VIEW","plan_tables":physical,"extracted":extracted})
            );
            continue;
        }
        let base: BTreeSet<_> = physical
            .iter()
            .map(|name| {
                let mapped = aliases.0.get(name).unwrap();
                alias_resolutions += usize::from(mapped != name);
                mapped.clone()
            })
            .collect();
        let missing: Vec<_> = base.difference(&extracted).collect();
        assert!(missing.is_empty(), "{sql}: missing base tables {missing:?}");
        constrained += 1;
        println!(
            "EXPLAIN {}",
            json!({"sql":sql,"status":"CONSTRAINING","aliases":aliases.0,"plan_tables":physical,"base_tables":base,"extracted":extracted,"missing":missing})
        );
    }
    assert_eq!(
        (
            cases,
            constrained,
            optimized_away,
            opaque_view,
            alias_resolutions
        ),
        (8, 6, 1, 1, 2)
    );
    println!("EXPLAIN_SUMMARY total_syntactic_cases=19 attempted={cases} constraining={constrained} no_evidence_optimized_away={optimized_away} opaque_view_not_compared={opaque_view} no_explain_attempt=11 alias_resolutions={alias_resolutions} subset_violations=0");
}
