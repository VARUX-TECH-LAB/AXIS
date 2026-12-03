use axis_audit::ApprovalReceipt;
fn main() {
    let _ = ApprovalReceipt::new("event".into(), "wire".into(), "session".into());
}
