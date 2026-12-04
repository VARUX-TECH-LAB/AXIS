//! Phase 7B: MySQL adapter against the shared masking conformance suite.
use std::fs;
use std::path::PathBuf;

use axis_contract::masking::{conformance, SqlDialect, SqlMasker};
use protocol_mysql::masking::MYSQL_SQL_MASKER;

#[test]
fn mysql_masker_passes_shared_conformance_suite() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/masking-conformance/corpus.jsonl");
    let corpus = conformance::parse_corpus(&fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(MYSQL_SQL_MASKER.dialect(), SqlDialect::Mysql);
    let report = conformance::run(&MYSQL_SQL_MASKER, &corpus);
    for line in &report.lines {
        println!("{line}");
    }
    println!(
        "MASKING_CONFORMANCE_SUMMARY dialect=mysql cases={} failures={}",
        report.cases_run,
        report.failures.len()
    );
    assert!(
        report.cases_run >= 45,
        "too few MySQL cases: {}",
        report.cases_run
    );
    assert!(report.failures.is_empty(), "{:#?}", report.failures);
}
