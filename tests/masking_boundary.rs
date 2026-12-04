//! Phase 7B4: architecture gate for the masking boundary.
//!
//! Evidence sinks (`src/audit/**`, `src/approval/**`) must mask SQL only through
//! an adapter `SqlMasker` (`gate::masking::mask_pg_sql`, `PG_SQL_MASKER`,
//! `create_audit_event_with_masker`). They must not call the PostgreSQL parser
//! or the normalizer directly. Test modules (`#[cfg(test)] mod ...`, placed at
//! the end of each file) are excluded: tests may compare against the normalizer.
//! The MySQL adapter and the shared contract must not depend on pg_query.
use std::fs;
use std::path::{Path, PathBuf};

const FORBIDDEN_IN_EVIDENCE_SINKS: &[&str] = &[
    "pg_query",
    "normalize_sql(",
    "normalize_sql_with_status",
    "normalize_and_parse",
    "classifier::normalize_sql",
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Production part of a file: everything before the first `#[cfg(test)]`
/// attribute that is immediately followed by a module declaration.
fn production_part(source: &str) -> String {
    let lines: Vec<&str> = source.lines().collect();
    let mut end = lines.len();
    for (index, line) in lines.iter().enumerate() {
        if line.trim() == "#[cfg(test)]" {
            let next = lines.get(index + 1).map(|l| l.trim_start()).unwrap_or("");
            if next.starts_with("mod ") || next.starts_with("pub(crate) mod ") {
                end = index;
                break;
            }
        }
    }
    lines[..end].join("\n")
}

#[test]
fn evidence_sinks_mask_only_through_adapter_maskers() {
    let mut files = Vec::new();
    rust_files(&root().join("src/audit"), &mut files);
    rust_files(&root().join("src/approval"), &mut files);
    files.sort();
    assert!(files.len() >= 10, "{files:?}");
    let mut violations = Vec::new();
    for file in &files {
        let source = fs::read_to_string(file).unwrap();
        let production = production_part(&source);
        for (number, line) in production.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for needle in FORBIDDEN_IN_EVIDENCE_SINKS {
                if code.contains(needle) {
                    violations.push(format!(
                        "{}:{}: {}",
                        file.strip_prefix(root()).unwrap().display(),
                        number + 1,
                        line.trim()
                    ));
                    break;
                }
            }
        }
    }
    println!(
        "MASKING_BOUNDARY files_scanned={} violations={}",
        files.len(),
        violations.len()
    );
    assert!(violations.is_empty(), "{violations:#?}");
}

fn dependency_section(manifest: &str) -> String {
    let mut in_deps = false;
    let mut out = String::new();
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_deps = trimmed == "[dependencies]";
            continue;
        }
        if in_deps && !trimmed.starts_with('#') {
            out.push_str(trimmed);
            out.push('\n');
        }
    }
    out
}

#[test]
fn mysql_adapter_and_contract_do_not_depend_on_pg_parser() {
    for crate_dir in ["crates/protocol-mysql", "crates/axis-contract"] {
        let manifest = fs::read_to_string(root().join(crate_dir).join("Cargo.toml")).unwrap();
        let deps = dependency_section(&manifest);
        assert!(
            !deps.contains("pg_query"),
            "{crate_dir} depends on pg_query"
        );
        assert!(
            !deps.contains("varux-db-guard"),
            "{crate_dir} depends on the root crate"
        );
    }
    for file in [
        "crates/protocol-mysql/src/masking.rs",
        "crates/axis-contract/src/masking.rs",
    ] {
        let source = fs::read_to_string(root().join(file)).unwrap();
        assert!(!source.contains("pg_query"), "{file}");
        assert!(!source.contains("varux_db_guard"), "{file}");
    }
    println!("MASKING_BOUNDARY mysql_adapter_pg_free=true contract_pg_free=true");
}
