#[test]
fn upstream_transport_and_typestate_are_sealed() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/channel/*.rs");
    cases.pass("tests/ui/channel_pass/*.rs");
}
