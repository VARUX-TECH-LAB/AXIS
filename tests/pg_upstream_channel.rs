//! Compile-fail proof that the PostgreSQL backend socket has no write surface
//! outside `UpstreamChannel::send`, and a compile-pass proof that the read and
//! teardown paths are still intact (the seals are targeted, not blanket).
#[test]
fn pg_upstream_transport_is_sealed() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui_pg/channel/*.rs");
    cases.pass("tests/ui_pg/channel_pass/*.rs");
}
