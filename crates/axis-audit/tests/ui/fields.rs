use axis_audit::ApprovalReceipt;
fn main() {
    let receipt = ApprovalReceipt { event_hash: String::new(), wire_hash: String::new(), session_id: String::new() };
    let _ = receipt.event_hash;
    let _ = receipt.wire_hash;
    let _ = receipt.session_id;
}
