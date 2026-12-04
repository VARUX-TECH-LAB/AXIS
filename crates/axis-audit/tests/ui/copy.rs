use axis_audit::ApprovalReceipt;
fn needs_copy<T: Copy>() {}
fn main() { needs_copy::<ApprovalReceipt>(); }
