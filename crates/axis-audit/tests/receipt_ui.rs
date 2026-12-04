#[test]
fn sealed_fields_do_not_solve_ack_provenance() {
    let cases = trybuild::TestCases::new();
    for fixture in [
        "clone",
        "copy",
        "default",
        "deserialize",
        "fields",
        "literal",
        "flush_literal",
    ] {
        cases.compile_fail(format!("tests/ui/{fixture}.rs"));
    }
    // Rust 1.95 and stable use different wording for E0599 ("function or
    // associated item" vs "associated function or constant"). Keep the exact
    // same probe with a compiler-specific diagnostic snapshot.
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let version = std::process::Command::new(rustc)
        .arg("--version")
        .output()
        .unwrap();
    assert!(version.status.success());
    let version = String::from_utf8(version.stdout).unwrap();
    let minor: u32 = version.split('.').nth(1).unwrap().parse().unwrap();
    cases.compile_fail(if minor <= 95 {
        "tests/ui/rust195/constructor.rs"
    } else {
        "tests/ui/constructor.rs"
    });
}
