use axis_audit::ApprovalReceipt;
fn main() {
    let _ = ApprovalReceipt { event_hash: "event".into(), wire_hash: "wire".into(), session_id: "session".into() };
}
