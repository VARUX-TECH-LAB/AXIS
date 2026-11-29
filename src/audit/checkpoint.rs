use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, Utc};
use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::logger::{checkpoint_anchor_failed_event, AuditLogger};
use super::signing::{timestamp_unix_nanos, verify_checkpoint_signature, AuditSigner, KeyEpoch};

pub const CHECKPOINT_SCHEMA: &str = "axis.audit.checkpoint.v1";
pub const CHECKPOINT_RECEIPT_SCHEMA: &str = "axis.audit.anchor_receipt.v1";
#[allow(
    dead_code,
    reason = "standalone checkpoint configurations use the documented bounded retry default; production runtime supplies the same value through validated config"
)]
pub const DEFAULT_CHECKPOINT_MAX_BACKOFF_SECONDS: u64 = 60;

#[derive(Debug, Clone)]
pub struct CheckpointConfig {
    pub interval_events: u64,
    pub interval_minutes: u64,
    pub failure_alert_threshold: u64,
    pub max_backoff_seconds: u64,
    pub file_replica_path: Option<PathBuf>,
    pub webhook_url: Option<String>,
    pub webhook_bearer_token: Option<String>,
}

impl CheckpointConfig {
    pub fn enabled(&self) -> bool {
        self.file_replica_path.is_some() || self.webhook_url.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub schema: String,
    pub sequence_number: u64,
    pub event_hash: String,
    pub key_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnchorReceipt {
    pub schema: String,
    pub sink: String,
    pub checkpoint_id: String,
    pub anchored_at: DateTime<Utc>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointRecord {
    #[serde(flatten)]
    pub checkpoint: SignedCheckpoint,
    pub receipt: AnchorReceipt,
}

#[derive(Debug, Clone)]
pub struct AnchorError {
    pub category: String,
    pub message: String,
}

impl std::fmt::Display for AnchorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.category, self.message)
    }
}

impl std::error::Error for AnchorError {}

pub trait CheckpointAnchor: Send + Sync {
    fn sink_id(&self) -> &str;
    fn anchor(&self, checkpoint: &SignedCheckpoint) -> Result<AnchorReceipt, AnchorError>;
}

pub struct FileReplicaAnchor {
    path: PathBuf,
}

impl FileReplicaAnchor {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl CheckpointAnchor for FileReplicaAnchor {
    fn sink_id(&self) -> &str {
        "file_replica"
    }

    fn anchor(&self, checkpoint: &SignedCheckpoint) -> Result<AnchorReceipt, AnchorError> {
        append_checkpoint_record(&self.path, checkpoint, self.sink_id()).map_err(|error| {
            AnchorError {
                category: "file_replica_unavailable".to_string(),
                message: error.to_string(),
            }
        })
    }
}

pub struct WebhookAnchor {
    url: String,
    bearer_token: Option<String>,
    client: Client,
}

impl WebhookAnchor {
    pub fn new(
        url: String,
        bearer_token: Option<String>,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        let parsed = reqwest::Url::parse(&url).context("checkpoint_webhook_url_invalid")?;
        if parsed.scheme() != "https" && parsed.scheme() != "http" {
            bail!("checkpoint_webhook_url_invalid: scheme must be https or test http");
        }
        let client = Client::builder()
            .timeout(timeout)
            .redirect(Policy::none())
            .build()
            .context("checkpoint_webhook_client_invalid")?;
        Ok(Self {
            url,
            bearer_token,
            client,
        })
    }
}

impl CheckpointAnchor for WebhookAnchor {
    fn sink_id(&self) -> &str {
        "webhook"
    }

    fn anchor(&self, checkpoint: &SignedCheckpoint) -> Result<AnchorReceipt, AnchorError> {
        let mut request = self
            .client
            .post(&self.url)
            .header("Idempotency-Key", checkpoint_id(checkpoint))
            .json(checkpoint);
        if let Some(token) = self.bearer_token.as_deref() {
            request = request.bearer_auth(token);
        }
        let response = request.send().map_err(|error| AnchorError {
            category: "webhook_unavailable".to_string(),
            message: error.to_string(),
        })?;
        if !response.status().is_success() {
            return Err(AnchorError {
                category: "webhook_status".to_string(),
                message: format!("status {}", response.status().as_u16()),
            });
        }
        let receipt = response
            .json::<AnchorReceipt>()
            .map_err(|error| AnchorError {
                category: "webhook_receipt_invalid".to_string(),
                message: error.to_string(),
            })?;
        validate_receipt(&receipt, checkpoint, self.sink_id()).map_err(|error| AnchorError {
            category: "webhook_receipt_invalid".to_string(),
            message: error.to_string(),
        })?;
        Ok(receipt)
    }
}

#[derive(Debug)]
pub struct CheckpointRuntime {
    sender: Sender<CheckpointCommand>,
    worker: Option<JoinHandle<()>>,
    state: Mutex<CheckpointScheduleState>,
}

#[derive(Debug)]
enum CheckpointCommand {
    Anchor(SignedCheckpoint),
    Shutdown,
}

#[derive(Debug)]
struct CheckpointScheduleState {
    interval_events: u64,
    interval_minutes: u64,
    last_checkpointed: Option<(u64, String)>,
    last_checkpoint_at: DateTime<Utc>,
    events_since_checkpoint: u64,
}

impl CheckpointRuntime {
    pub fn start(config: CheckpointConfig, audit_logger: Arc<AuditLogger>) -> anyhow::Result<Self> {
        let anchors = build_anchors(&config)?;
        let recovered_last_checkpointed = recover_last_checkpointed(&config)?;
        let (sender, receiver) = mpsc::channel::<CheckpointCommand>();
        let failure_threshold = config.failure_alert_threshold.max(1);
        let max_backoff = Duration::from_secs(config.max_backoff_seconds.max(1));
        let audit_logger = Arc::downgrade(&audit_logger);

        let worker = thread::Builder::new()
            .name("axis-audit-checkpoint-anchor".to_string())
            .spawn(move || {
                let mut consecutive_failures = 0u64;
                let mut hard_alert_emitted_for: Option<String> = None;
                let mut pending = VecDeque::new();
                loop {
                    let checkpoint = if let Some(checkpoint) = pending.pop_front() {
                        checkpoint
                    } else {
                        match receiver.recv() {
                            Ok(CheckpointCommand::Anchor(checkpoint)) => checkpoint,
                            Ok(CheckpointCommand::Shutdown) | Err(_) => return,
                        }
                    };
                    loop {
                        let mut failed = false;
                        for anchor in &anchors {
                            match anchor.anchor(&checkpoint) {
                                Ok(_) => {}
                                Err(error) => {
                                    failed = true;
                                    consecutive_failures = consecutive_failures.saturating_add(1);
                                    let checkpoint_id = checkpoint_id(&checkpoint);
                                    let hard_alert =
                                        consecutive_failures >= failure_threshold
                                            && hard_alert_emitted_for.as_deref()
                                                != Some(checkpoint_id.as_str());
                                    if hard_alert {
                                        hard_alert_emitted_for = Some(checkpoint_id.clone());
                                        tracing::error!(
                                            sink = anchor.sink_id(),
                                            checkpoint_sequence = checkpoint.sequence_number,
                                            attempt_count = consecutive_failures,
                                            error_category = %error.category,
                                            "audit checkpoint anchoring failure threshold reached"
                                        );
                                    } else {
                                        tracing::warn!(
                                            sink = anchor.sink_id(),
                                            checkpoint_sequence = checkpoint.sequence_number,
                                            attempt_count = consecutive_failures,
                                            error_category = %error.category,
                                            "audit checkpoint anchoring failed"
                                        );
                                    }
                                    let event = checkpoint_anchor_failed_event(
                                        &checkpoint,
                                        anchor.sink_id(),
                                        &error.category,
                                        consecutive_failures,
                                        hard_alert,
                                    );
                                    let Some(audit_logger) = audit_logger.upgrade() else {
                                        return;
                                    };
                                    if let Err(audit_error) = audit_logger.log(event) {
                                        tracing::error!(
                                            error = %audit_error,
                                            "failed to write mandatory checkpoint-anchor warning audit event"
                                        );
                                    }
                                }
                            }
                        }
                        if failed {
                            let shift = consecutive_failures.saturating_sub(1).min(6);
                            let delay_seconds = 1u64.checked_shl(shift as u32).unwrap_or(64);
                            match receiver
                                .recv_timeout(Duration::from_secs(delay_seconds).min(max_backoff))
                            {
                                Ok(CheckpointCommand::Anchor(next)) => {
                                    pending.push_back(next);
                                }
                                Ok(CheckpointCommand::Shutdown)
                                | Err(RecvTimeoutError::Disconnected) => return,
                                Err(RecvTimeoutError::Timeout) => {}
                            }
                            continue;
                        }
                        consecutive_failures = 0;
                        hard_alert_emitted_for = None;
                        break;
                    }
                }
            })
            .context("checkpoint_worker_unavailable: failed to spawn worker")?;

        Ok(Self {
            sender,
            worker: Some(worker),
            state: Mutex::new(CheckpointScheduleState {
                interval_events: config.interval_events.max(1),
                interval_minutes: config.interval_minutes.max(1),
                last_checkpointed: recovered_last_checkpointed,
                last_checkpoint_at: Utc::now(),
                events_since_checkpoint: 0,
            }),
        })
    }

    pub fn observe_event(
        &self,
        sequence_number: u64,
        event_hash: &str,
        signer: &AuditSigner,
        eligible: bool,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        if !eligible {
            return Ok(false);
        }
        let checkpoint = {
            let mut state = self.state.lock().unwrap();
            state.events_since_checkpoint = state.events_since_checkpoint.saturating_add(1);
            if state
                .last_checkpointed
                .as_ref()
                .is_some_and(|(sequence, hash)| *sequence == sequence_number && hash == event_hash)
            {
                return Ok(false);
            }
            let events_due = state.events_since_checkpoint >= state.interval_events;
            let time_due = now
                .signed_duration_since(state.last_checkpoint_at)
                .num_minutes()
                >= state.interval_minutes as i64;
            if !events_due && !time_due {
                return Ok(false);
            }
            let checkpoint = sign_checkpoint(signer, sequence_number, event_hash, now)?;
            state.last_checkpointed = Some((sequence_number, event_hash.to_string()));
            state.events_since_checkpoint = 0;
            state.last_checkpoint_at = now;
            checkpoint
        };
        self.sender
            .send(CheckpointCommand::Anchor(checkpoint))
            .map_err(|_| anyhow!("checkpoint_worker_unavailable: queue closed"))?;
        Ok(true)
    }
}

impl Drop for CheckpointRuntime {
    fn drop(&mut self) {
        let _ = self.sender.send(CheckpointCommand::Shutdown);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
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

pub fn append_checkpoint_record(
    path: &Path,
    checkpoint: &SignedCheckpoint,
    sink: &str,
) -> anyhow::Result<AnchorReceipt> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let receipt = AnchorReceipt {
        schema: CHECKPOINT_RECEIPT_SCHEMA.to_string(),
        sink: sink.to_string(),
        checkpoint_id: checkpoint_id(checkpoint),
        anchored_at: Utc::now(),
        status: "accepted".to_string(),
    };
    let record = CheckpointRecord {
        checkpoint: checkpoint.clone(),
        receipt: receipt.clone(),
    };
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open checkpoint replica {}", path.display()))?;
    writeln!(file, "{}", serde_json::to_string(&record)?)
        .context("failed to append checkpoint replica record")?;
    file.flush()
        .context("failed to flush checkpoint replica record")?;
    file.sync_all()
        .context("failed to fsync checkpoint replica record")?;
    #[cfg(feature = "crash-test-hooks")]
    super::crash_test_hooks::pause_if_armed(super::crash_test_hooks::CrashBoundary::C06)
        .context("crash_test_hook_c06_failed")?;
    Ok(receipt)
}

pub fn load_checkpoint_records(path: &Path) -> anyhow::Result<Vec<CheckpointRecord>> {
    let file = File::open(path)
        .with_context(|| format!("checkpoint_source_unavailable: {}", path.display()))?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    for (line_index, line) in reader.lines().enumerate() {
        let line_number = line_index + 1;
        let line = line.with_context(|| {
            format!("checkpoint_source_unavailable: failed to read line {line_number}")
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let record: CheckpointRecord = serde_json::from_str(&line).with_context(|| {
            format!("checkpoint_source_corrupt: invalid JSON at line {line_number}")
        })?;
        validate_checkpoint_record(&record).with_context(|| {
            format!("checkpoint_source_corrupt: invalid record at line {line_number}")
        })?;
        records.push(record);
    }
    Ok(records)
}

pub fn verify_checkpoint_record_signature(
    checkpoint: &SignedCheckpoint,
    epochs: &[KeyEpoch],
) -> anyhow::Result<()> {
    let timestamp_unix_nanos = checkpoint
        .timestamp
        .timestamp_nanos_opt()
        .ok_or_else(|| anyhow!("checkpoint_timestamp_out_of_range"))?;
    verify_checkpoint_signature(
        checkpoint.key_id,
        &checkpoint.signature,
        checkpoint.sequence_number,
        &checkpoint.event_hash,
        timestamp_unix_nanos,
        epochs,
    )
}

pub fn checkpoint_id(checkpoint: &SignedCheckpoint) -> String {
    format!("{}:{}", checkpoint.sequence_number, checkpoint.event_hash)
}

fn build_anchors(config: &CheckpointConfig) -> anyhow::Result<Vec<Box<dyn CheckpointAnchor>>> {
    let mut anchors: Vec<Box<dyn CheckpointAnchor>> = Vec::new();
    if let Some(url) = config.webhook_url.as_ref() {
        anchors.push(Box::new(WebhookAnchor::new(
            url.clone(),
            config.webhook_bearer_token.clone(),
            Duration::from_secs(10),
        )?));
    }
    if let Some(path) = config.file_replica_path.as_ref() {
        anchors.push(Box::new(FileReplicaAnchor::new(path.clone())));
    }
    if anchors.is_empty() {
        bail!("checkpoint_anchor_unavailable: configure a webhook or file replica sink");
    }
    Ok(anchors)
}

fn recover_last_checkpointed(config: &CheckpointConfig) -> anyhow::Result<Option<(u64, String)>> {
    let Some(path) = config.file_replica_path.as_ref() else {
        return Ok(None);
    };
    if !path.exists() {
        return Ok(None);
    }
    let records = load_checkpoint_records(path)
        .with_context(|| format!("checkpoint_recovery_failed: {}", path.display()))?;
    Ok(records.last().map(|record| {
        (
            record.checkpoint.sequence_number,
            record.checkpoint.event_hash.clone(),
        )
    }))
}

fn validate_checkpoint_record(record: &CheckpointRecord) -> anyhow::Result<()> {
    if record.checkpoint.schema != CHECKPOINT_SCHEMA {
        bail!("invalid checkpoint schema");
    }
    if record.receipt.schema != CHECKPOINT_RECEIPT_SCHEMA {
        bail!("invalid receipt schema");
    }
    validate_receipt(&record.receipt, &record.checkpoint, &record.receipt.sink)
}

fn validate_receipt(
    receipt: &AnchorReceipt,
    checkpoint: &SignedCheckpoint,
    expected_sink: &str,
) -> anyhow::Result<()> {
    if receipt.sink != expected_sink {
        bail!("receipt sink mismatch");
    }
    if receipt.checkpoint_id != checkpoint_id(checkpoint) {
        bail!("receipt checkpoint_id mismatch");
    }
    if receipt.status != "accepted" {
        bail!("receipt status was not accepted");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::signing::AuditSigner;
    use super::*;

    #[test]
    fn checkpoint_signature_round_trips() {
        let dir = std::env::temp_dir().join(format!("axis-checkpoint-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("dir");
        let wal = dir.join("audit.wal");
        let signer = AuditSigner::ephemeral_for_tests(&wal).expect("signer");
        let checkpoint = sign_checkpoint(
            &signer,
            7,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            Utc::now(),
        )
        .expect("checkpoint");
        let epochs = super::super::signing::load_epoch_log(
            &super::super::signing::epoch_log_path_for_wal(&wal),
        )
        .expect("epochs");
        verify_checkpoint_record_signature(&checkpoint, &epochs).expect("verify");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_replica_append_and_load_detects_truncated_records() {
        let dir = std::env::temp_dir().join(format!("axis-checkpoint-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("dir");
        let wal = dir.join("audit.wal");
        let replica = dir.join("checkpoints.log");
        let signer = AuditSigner::ephemeral_for_tests(&wal).expect("signer");
        let checkpoint = sign_checkpoint(
            &signer,
            1,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            Utc::now(),
        )
        .expect("checkpoint");
        append_checkpoint_record(&replica, &checkpoint, "file_replica").expect("append");
        assert_eq!(load_checkpoint_records(&replica).expect("load").len(), 1);
        std::fs::write(&replica, "{\"schema\":\"bad\"").expect("truncate");
        assert!(load_checkpoint_records(&replica).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
