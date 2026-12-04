use axis_audit::RunFlushReceipt;
fn main() {
    let _ = RunFlushReceipt { writer_id: uuid::Uuid::nil(), run_id: "unflushed".into() };
}
