#[test]
fn adapter_cannot_forge_or_reuse_gate_capabilities() {
    // trybuild compiles each fixture as a separate crate depending on axis-policy,
    // giving it the same visibility as a protocol adapter (not core unit tests).
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/gate/*.rs");
    cases.pass("tests/ui/gate_pass/*.rs");
}
