use super::signing::{timestamp_unix_nanos, AuditSigner};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
pub const CHECKPOINT_SCHEMA: &str = "axis.audit.checkpoint.v1";
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub schema: String,
    pub sequence_number: u64,
    pub event_hash: String,
    pub key_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub signature: String,
}

pub fn sign_checkpoint(
    signer: &AuditSigner,
    sequence_number: u64,
    event_hash: &str,
    timestamp: DateTime<Utc>,
) -> anyhow::Result<SignedCheckpoint> {
    let timestamp_string = timestamp.to_rfc3339();
    let timestamp_unix_nanos = timestamp_unix_nanos(&timestamp_string)?;
    Ok(SignedCheckpoint {
        schema: CHECKPOINT_SCHEMA.to_string(),
        sequence_number,
        event_hash: event_hash.to_string(),
        key_id: signer.key_id(),
        timestamp,
        signature: signer.sign_checkpoint(sequence_number, event_hash, timestamp_unix_nanos)?,
    })
}
