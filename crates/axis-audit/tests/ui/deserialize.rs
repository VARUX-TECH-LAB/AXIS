use axis_audit::ApprovalReceipt;
fn needs_deserialize<T: for<'de> serde::Deserialize<'de>>() {}
fn main() { needs_deserialize::<ApprovalReceipt>(); }
