//! Phase 7B: PostgreSQL adapter against the shared masking conformance suite,
//! plus byte-equivalence of `PgSqlMasker` with the pre-7B evidence normalizer.
use std::fs;
use std::path::PathBuf;

use axis_contract::masking::{conformance, MaskContext, SqlDialect, SqlMasker};
use serde_json::Value;
use varux_db_guard::gate::classifier::normalize_sql_with_status;
use varux_db_guard::gate::masking::{mask_pg_sql, PG_SQL_MASKER};

fn fixture(path: &str) -> String {
    fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap()
}

fn corpus() -> Vec<conformance::Case> {
    conformance::parse_corpus(&fixture("tests/fixtures/masking-conformance/corpus.jsonl")).unwrap()
}

#[test]
fn pg_masker_passes_shared_conformance_suite() {
    assert_eq!(PG_SQL_MASKER.dialect(), SqlDialect::Postgres);
    let report = conformance::run(&PG_SQL_MASKER, &corpus());
    for line in &report.lines {
        println!("{line}");
    }
    println!(
        "MASKING_CONFORMANCE_SUMMARY dialect=pg cases={} failures={}",
        report.cases_run,
        report.failures.len()
    );
    assert!(
        report.cases_run >= 35,
        "too few PG cases: {}",
        report.cases_run
    );
    assert!(report.failures.is_empty(), "{:#?}", report.failures);
}

/// 7B2 acceptance gate: routing evidence sinks through the trait must not change
/// a single byte of PostgreSQL masking output (golden corpus + every corpus SQL,
/// including MySQL-dialect inputs, which document the cross-dialect hazard).
#[test]
fn pg_masker_is_byte_identical_to_pre_7b_normalizer() {
    let mut inputs: Vec<String> = corpus().into_iter().map(|case| case.sql).collect();
    for case in conformance::builtin_cases(SqlDialect::Postgres) {
        inputs.push(case.sql);
    }
    for line in fixture("tests/fixtures/golden-decision-corpus/decisions.jsonl").lines() {
        if line.trim().is_empty() {
            continue;
        }
        let case: Value = serde_json::from_str(line).unwrap();
        if let Some(sql) = case["input"]["raw_input"].as_str() {
            inputs.push(sql.to_string());
        }
    }
    assert!(inputs.len() > 100, "{}", inputs.len());
    for sql in &inputs {
        let before = normalize_sql_with_status(sql);
        let after = mask_pg_sql(sql);
        assert_eq!(after.as_str(), before.sql_normalized, "{sql:?}");
        assert_eq!(after.failed(), before.normalization_failed, "{sql:?}");
        let ctx_variant = PG_SQL_MASKER.mask(sql, &MaskContext::with_sql_mode("ANSI_QUOTES"));
        assert_eq!(
            ctx_variant, after,
            "PG masking must ignore MySQL session context"
        );
    }
    println!("PG_MASKER_EQUIVALENCE inputs={}", inputs.len());
}

/// Documents the 7A finding as a regression fact: the PG masker is not a MySQL
/// masker. These MySQL-dialect inputs keep literal text under PG rules, which is
/// exactly why the MySQL adapter must not use it.
#[test]
fn pg_masker_on_mysql_dialect_is_unsafe_by_design() {
    let hash = mask_pg_sql("SELECT 1 # LEAK_HASHCOMMENT_7A");
    let dq = mask_pg_sql("SELECT * FROM t7a WHERE secret = \"LEAK_DQ_7A\"");
    println!("PG_ON_MYSQL hash={:?} dq={:?}", hash.as_str(), dq.as_str());
    assert!(hash.as_str().contains("leak_hashcomment_7a"));
    assert!(dq.as_str().contains("leak_dq_7a"));
}
