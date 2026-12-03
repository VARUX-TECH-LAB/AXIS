#[test]
fn forged_ack_must_not_produce_receipt() {
    // The original security assertion is retained in the external-crate probe.
    // A fake sink cannot even enter the concrete receipt-producing method.
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/approval_receipt/forged_sink.rs");
}
