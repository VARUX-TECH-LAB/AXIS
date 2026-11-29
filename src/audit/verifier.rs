use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{value::RawValue, Value};
use thiserror::Error;

use crate::audit::checkpoint::{load_checkpoint_records, verify_checkpoint_record_signature};
use crate::audit::logger::{compute_audit_event_hash, AuditEvent};
use crate::audit::signing::{
    epoch_log_path_for_wal, load_epoch_log, timestamp_unix_nanos, verify_audit_event_signature,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditVerificationReport {
    pub ok: bool,
    pub total_events: usize,
    pub verified_events: usize,
    pub first_event_hash: Option<String>,
    pub last_event_hash: Option<String>,
    pub broken_at_line: Option<usize>,
    pub error_code: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceVerificationReport {
    pub ok: bool,
    pub valid: bool,
    pub verification_depth: String,
    pub checked_events: usize,
    pub malformed_count: usize,
    pub first_invalid_index: Option<usize>,
    pub first_invalid_line: Option<usize>,
    pub first_invalid_reason: Option<String>,
    pub first_event_hash: Option<String>,
    pub last_event_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSignatureVerificationReport {
    pub signature_verified: bool,
    pub signatures_checked: usize,
    pub key_ids: Vec<String>,
    pub first_invalid_signature_sequence_number: Option<u64>,
    pub signature_error_code: Option<String>,
    pub signature_error: Option<String>,
}

impl AuditSignatureVerificationReport {
    fn verified() -> Self {
        Self {
            signature_verified: true,
            signatures_checked: 0,
            key_ids: Vec::new(),
            first_invalid_signature_sequence_number: None,
            signature_error_code: None,
            signature_error: None,
        }
    }

    fn failed(
        mut self,
        sequence_number: Option<u64>,
        error_code: &str,
        error: impl Into<String>,
    ) -> Self {
        self.signature_verified = false;
        self.first_invalid_signature_sequence_number = sequence_number;
        self.signature_error_code = Some(error_code.to_string());
        self.signature_error = Some(error.into());
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvidenceExplorerVerification {
    pub status: String,
    pub verification_scope: String,
    pub events_checked: usize,
    pub first_event_id: Option<String>,
    pub last_event_id: Option<String>,
    pub last_event_hash: Option<String>,
    pub broken_at: Option<String>,
    pub reason: Option<String>,
    pub verified_at: String,
}

impl AuditEvidenceExplorerVerification {
    fn verified_empty() -> Self {
        Self {
            status: "verified".to_string(),
            verification_scope: "chain_continuity_and_event_hash".to_string(),
            events_checked: 0,
            first_event_id: None,
            last_event_id: None,
            last_event_hash: None,
            broken_at: None,
            reason: None,
            verified_at: Utc::now().to_rfc3339(),
        }
    }

    fn tampered(
        events_checked: usize,
        first_event_id: Option<String>,
        last_event_id: Option<String>,
        last_event_hash: Option<String>,
        broken_at: Option<String>,
        reason: &str,
    ) -> Self {
        Self {
            status: "tampered".to_string(),
            verification_scope: "chain_continuity_and_event_hash".to_string(),
            events_checked,
            first_event_id,
            last_event_id,
            last_event_hash,
            broken_at,
            reason: Some(reason.to_string()),
            verified_at: Utc::now().to_rfc3339(),
        }
    }

    fn unverifiable(
        events_checked: usize,
        first_event_id: Option<String>,
        last_event_id: Option<String>,
        last_event_hash: Option<String>,
        broken_at: Option<String>,
        reason: &str,
    ) -> Self {
        Self {
            status: "unverifiable".to_string(),
            verification_scope: "chain_continuity_and_event_hash".to_string(),
            events_checked,
            first_event_id,
            last_event_id,
            last_event_hash,
            broken_at,
            reason: Some(reason.to_string()),
            verified_at: Utc::now().to_rfc3339(),
        }
    }

    fn error(reason: &str) -> Self {
        Self {
            status: "error".to_string(),
            verification_scope: "chain_continuity_and_event_hash".to_string(),
            events_checked: 0,
            first_event_id: None,
            last_event_id: None,
            last_event_hash: None,
            broken_at: None,
            reason: Some(reason.to_string()),
            verified_at: Utc::now().to_rfc3339(),
        }
    }
}

impl EvidenceVerificationReport {
    pub fn valid_empty() -> Self {
        Self {
            ok: true,
            valid: true,
            verification_depth: "full_hash".to_string(),
            checked_events: 0,
            malformed_count: 0,
            first_invalid_index: None,
            first_invalid_line: None,
            first_invalid_reason: None,
            first_event_hash: None,
            last_event_hash: None,
        }
    }

    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn io_error(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            valid: false,
            verification_depth: "full_hash".to_string(),
            checked_events: 0,
            malformed_count: 0,
            first_invalid_index: None,
            first_invalid_line: None,
            first_invalid_reason: Some(error.into()),
            first_event_hash: None,
            last_event_hash: None,
        }
    }

    fn invalid(
        &mut self,
        event_index: usize,
        line_number: usize,
        reason: impl Into<String>,
        malformed: bool,
    ) {
        if self.valid {
            self.valid = false;
            self.first_invalid_index = Some(event_index);
            self.first_invalid_line = Some(line_number);
            self.first_invalid_reason = Some(reason.into());
        }
        if malformed {
            self.malformed_count += 1;
        }
    }
}

pub fn verify_audit_signatures(
    path: impl AsRef<Path>,
) -> Result<AuditSignatureVerificationReport, AuditVerifyIoError> {
    let path = path.as_ref();
    let file = File::open(path).map_err(|source| AuditVerifyIoError::Open {
        path: path.to_path_buf(),
        source,
    })?;
    let reader = BufReader::new(file);
    let epochs = match load_epoch_log(&epoch_log_path_for_wal(path)) {
        Ok(epochs) => epochs,
        Err(error) => {
            return Ok(AuditSignatureVerificationReport::verified().failed(
                None,
                "epoch_log_invalid",
                error.to_string(),
            ));
        }
    };
    let mut report = AuditSignatureVerificationReport::verified();
    let mut key_ids = BTreeSet::new();

    for (line_index, line) in reader.lines().enumerate() {
        let line_number = line_index + 1;
        let line = line.map_err(|source| AuditVerifyIoError::Read {
            path: path.to_path_buf(),
            line: line_number,
            source,
        })?;
        if line.trim().is_empty() {
            continue;
        }

        let event = match serde_json::from_str::<AuditEvent>(&line) {
            Ok(event) => event,
            Err(error) => {
                report.key_ids = key_ids.into_iter().collect();
                return Ok(report.failed(
                    None,
                    "invalid_audit_event",
                    format!("invalid audit event at line {line_number}: {error}"),
                ));
            }
        };
        let Some(sequence_number) = event.sequence_number else {
            report.key_ids = key_ids.into_iter().collect();
            return Ok(report.failed(
                None,
                "missing_sequence_number",
                format!("missing sequence_number at line {line_number}"),
            ));
        };
        let Some(key_id) = event.key_id else {
            report.key_ids = key_ids.into_iter().collect();
            return Ok(report.failed(
                Some(sequence_number),
                "missing_key_id",
                format!("missing key_id at line {line_number}"),
            ));
        };
        key_ids.insert(key_id.to_string());
        let Some(signature) = event.signature.as_deref().filter(|value| !value.is_empty()) else {
            report.key_ids = key_ids.into_iter().collect();
            return Ok(report.failed(
                Some(sequence_number),
                "missing_signature",
                format!("missing signature at line {line_number}"),
            ));
        };
        let Some(event_hash) = event.event_hash.as_deref() else {
            report.key_ids = key_ids.into_iter().collect();
            return Ok(report.failed(
                Some(sequence_number),
                "missing_event_hash",
                format!("missing event_hash at line {line_number}"),
            ));
        };
        let timestamp_nanos = match timestamp_unix_nanos(&event.recorded_at) {
            Ok(timestamp) => timestamp,
            Err(error) => {
                report.key_ids = key_ids.into_iter().collect();
                return Ok(report.failed(
                    Some(sequence_number),
                    "invalid_signature_timestamp",
                    format!("invalid signing timestamp at line {line_number}: {error}"),
                ));
            }
        };

        report.signatures_checked += 1;
        if let Err(error) = verify_audit_event_signature(
            key_id,
            signature,
            event_hash,
            event.previous_hash.as_deref(),
            sequence_number,
            timestamp_nanos,
            &epochs,
        ) {
            report.key_ids = key_ids.into_iter().collect();
            return Ok(report.failed(
                Some(sequence_number),
                "signature_verification_failed",
                format!("signature verification failed at line {line_number}: {error}"),
            ));
        }
    }

    report.key_ids = key_ids.into_iter().collect();
    Ok(report)
}

#[allow(
    dead_code,
    reason = "the legacy report constructor is retained for offline API compatibility; verification entrypoints still recompute all integrity fields"
)]
impl AuditVerificationReport {
    pub fn ok() -> Self {
        Self {
            ok: true,
            total_events: 0,
            verified_events: 0,
            first_event_hash: None,
            last_event_hash: None,
            broken_at_line: None,
            error_code: None,
            error: None,
        }
    }

    pub fn io_error(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            total_events: 0,
            verified_events: 0,
            first_event_hash: None,
            last_event_hash: None,
            broken_at_line: None,
            error_code: Some("io_error".to_string()),
            error: Some(error.into()),
        }
    }

    fn failed(mut self, line_number: usize, error_code: &str, error: String) -> Self {
        self.ok = false;
        self.broken_at_line = Some(line_number);
        self.error_code = Some(error_code.to_string());
        self.error = Some(error);
        self
    }
}

#[derive(Debug, Error)]
pub enum AuditVerifyIoError {
    #[error("failed to open audit log for verification at {path}: {source}")]
    Open {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to read audit log for verification at {path} near line {line}: {source}")]
    Read {
        path: PathBuf,
        line: usize,
        #[source]
        source: std::io::Error,
    },
}

#[allow(
    dead_code,
    reason = "the legacy unsigned-log verifier remains an explicit offline compatibility API and never marks signed evidence verified"
)]
pub fn verify_audit_log(
    path: impl AsRef<Path>,
) -> Result<AuditVerificationReport, AuditVerifyIoError> {
    let path = path.as_ref();
    let epochs_path = epoch_log_path_for_wal(path);
    verify_audit_log_with_epochs(path, epochs_path)
}

pub fn verify_audit_log_with_epochs(
    path: impl AsRef<Path>,
    epochs_path: impl AsRef<Path>,
) -> Result<AuditVerificationReport, AuditVerifyIoError> {
    let path = path.as_ref();
    let file = File::open(path).map_err(|source| AuditVerifyIoError::Open {
        path: path.to_path_buf(),
        source,
    })?;
    let reader = BufReader::new(file);
    let epochs = match load_epoch_log(epochs_path.as_ref()) {
        Ok(epochs) => epochs,
        Err(error) => {
            return Ok(AuditVerificationReport::ok().failed(
                0,
                "epoch_log_invalid",
                error.to_string(),
            ));
        }
    };
    let mut report = AuditVerificationReport::ok();
    let mut previous_event_hash: Option<String> = None;
    let mut expected_sequence_number = 0u64;

    for (line_index, line) in reader.lines().enumerate() {
        let line_number = line_index + 1;
        let line = line.map_err(|source| AuditVerifyIoError::Read {
            path: path.to_path_buf(),
            line: line_number,
            source,
        })?;

        if line.trim().is_empty() {
            continue;
        }

        report.total_events += 1;

        let value = match serde_json::from_str::<Value>(&line) {
            Ok(value) => value,
            Err(error) => {
                return Ok(report.failed(
                    line_number,
                    "invalid_json",
                    format!("invalid JSON at line {line_number}: {error}"),
                ));
            }
        };

        let Some(object) = value.as_object() else {
            return Ok(report.failed(
                line_number,
                "invalid_json",
                format!("audit event at line {line_number} is not a JSON object"),
            ));
        };

        let event_hash = match extract_event_hash(object, line_number, &report) {
            Ok(event_hash) => event_hash,
            Err(report) => return Ok(report),
        };

        let actual_previous_hash = match extract_previous_hash(object, line_number, &report) {
            Ok(previous_hash) => previous_hash,
            Err(report) => return Ok(report),
        };
        let actual_previous_hash_owned = actual_previous_hash.map(ToString::to_string);

        if let Err(failed_report) = verify_previous_hash(
            &report,
            line_number,
            previous_event_hash.as_deref(),
            actual_previous_hash_owned.as_deref(),
        ) {
            return Ok(failed_report);
        }

        // The legacy envelope fixes field order. Hash the payload bytes
        // verbatim, even if their schema evolves independently.
        let audit_event = match serde_json::from_str::<AuditEvent<&RawValue>>(&line) {
            Ok(event) => event,
            Err(error) => {
                return Ok(report.failed(
                    line_number,
                    "canonicalization_error",
                    format!("canonicalization error at line {line_number}: {error}"),
                ));
            }
        };
        let computed_hash = match compute_audit_event_hash(&audit_event) {
            Ok(hash) => hash,
            Err(error) => {
                return Ok(report.failed(
                    line_number,
                    "canonicalization_error",
                    format!("canonicalization error at line {line_number}: {error}"),
                ));
            }
        };

        if computed_hash != event_hash {
            return Ok(report.failed(
                line_number,
                "event_hash_mismatch",
                format!(
                    "event_hash mismatch at line {line_number}: expected {}, actual {}",
                    short_hash(&computed_hash),
                    short_hash(&event_hash),
                ),
            ));
        }

        let sequence_number = match audit_event.sequence_number {
            Some(sequence_number) => sequence_number,
            None => {
                return Ok(report.failed(
                    line_number,
                    "missing_sequence_number",
                    format!("missing sequence_number at line {line_number}"),
                ));
            }
        };
        if sequence_number != expected_sequence_number {
            return Ok(report.failed(
                line_number,
                "sequence_number_mismatch",
                format!(
                    "sequence_number mismatch at line {line_number}: expected {}, actual {}",
                    expected_sequence_number, sequence_number
                ),
            ));
        }
        let key_id = match audit_event.key_id {
            Some(key_id) => key_id,
            None => {
                return Ok(report.failed(
                    line_number,
                    "missing_key_id",
                    format!("missing key_id at line {line_number}"),
                ));
            }
        };
        let signature = match audit_event.signature.as_deref() {
            Some(signature) if !signature.is_empty() => signature,
            _ => {
                return Ok(report.failed(
                    line_number,
                    "missing_signature",
                    format!("missing signature at line {line_number}"),
                ));
            }
        };
        let timestamp_nanos = match timestamp_unix_nanos(&audit_event.recorded_at) {
            Ok(timestamp_nanos) => timestamp_nanos,
            Err(error) => {
                return Ok(report.failed(
                    line_number,
                    "invalid_signature_timestamp",
                    format!("invalid signing timestamp at line {line_number}: {error}"),
                ));
            }
        };
        if let Err(error) = verify_audit_event_signature(
            key_id,
            signature,
            &event_hash,
            actual_previous_hash_owned.as_deref(),
            sequence_number,
            timestamp_nanos,
            &epochs,
        ) {
            return Ok(report.failed(
                line_number,
                "signature_verification_failed",
                format!("signature verification failed at line {line_number}: {error}"),
            ));
        }

        if report.first_event_hash.is_none() {
            report.first_event_hash = Some(event_hash.clone());
        }
        report.last_event_hash = Some(event_hash.clone());
        report.verified_events += 1;
        previous_event_hash = Some(event_hash);
        expected_sequence_number = expected_sequence_number.saturating_add(1);
    }

    Ok(report)
}

#[allow(
    dead_code,
    reason = "the combined offline verifier is consumed by standalone verification workflows and retains signature and checkpoint checks"
)]
pub fn verify_audit_log_with_epochs_and_checkpoints(
    path: impl AsRef<Path>,
    epochs_path: impl AsRef<Path>,
    checkpoints_path: impl AsRef<Path>,
) -> Result<AuditVerificationReport, AuditVerifyIoError> {
    let path = path.as_ref();
    let epochs_path = epochs_path.as_ref();
    let checkpoints_path = checkpoints_path.as_ref();
    let report = verify_audit_log_with_epochs(path, epochs_path)?;
    if !report.ok {
        return Ok(report);
    }
    let epochs = match load_epoch_log(epochs_path) {
        Ok(epochs) => epochs,
        Err(error) => {
            return Ok(report.failed(0, "epoch_log_invalid", error.to_string()));
        }
    };
    let sequence_hashes = audit_sequence_hashes(path)?;
    let records = match load_checkpoint_records(checkpoints_path) {
        Ok(records) => records,
        Err(error) => {
            return Ok(report.failed(0, "checkpoint_source_invalid", error.to_string()));
        }
    };
    let mut previous_sequence = None;
    let mut seen: HashMap<u64, String> = HashMap::new();
    for record in records {
        let checkpoint = &record.checkpoint;
        if let Some(previous) = previous_sequence {
            if checkpoint.sequence_number <= previous {
                return Ok(report.failed(
                    0,
                    "checkpoint_sequence_non_monotonic",
                    format!(
                        "checkpoint sequence {} is not greater than previous {}",
                        checkpoint.sequence_number, previous
                    ),
                ));
            }
        }
        previous_sequence = Some(checkpoint.sequence_number);
        if let Some(existing_hash) =
            seen.insert(checkpoint.sequence_number, checkpoint.event_hash.clone())
        {
            if existing_hash != checkpoint.event_hash {
                return Ok(report.failed(
                    0,
                    "checkpoint_duplicate_conflict",
                    format!(
                        "conflicting checkpoints for sequence {}",
                        checkpoint.sequence_number
                    ),
                ));
            }
        }
        if let Err(error) = verify_checkpoint_record_signature(checkpoint, &epochs) {
            return Ok(report.failed(
                0,
                "checkpoint_signature_invalid",
                format!(
                    "checkpoint signature failed for sequence {}: {error}",
                    checkpoint.sequence_number
                ),
            ));
        }
        let Some(wal_hash) = sequence_hashes.get(&checkpoint.sequence_number) else {
            return Ok(report.failed(
                0,
                "checkpoint_sequence_missing",
                format!(
                    "checkpoint sequence {} is absent from WAL",
                    checkpoint.sequence_number
                ),
            ));
        };
        if wal_hash != &checkpoint.event_hash {
            return Ok(report.failed(
                0,
                "checkpoint_hash_mismatch",
                format!(
                    "checkpoint sequence {} expected event_hash {} but WAL has {}",
                    checkpoint.sequence_number, checkpoint.event_hash, wal_hash
                ),
            ));
        }
    }
    Ok(report)
}

#[allow(
    dead_code,
    reason = "checkpoint comparison uses this WAL-derived sequence map in standalone verifier builds; stored hashes are not trusted"
)]
fn audit_sequence_hashes(path: &Path) -> Result<HashMap<u64, String>, AuditVerifyIoError> {
    let file = File::open(path).map_err(|source| AuditVerifyIoError::Open {
        path: path.to_path_buf(),
        source,
    })?;
    let reader = BufReader::new(file);
    let mut hashes = HashMap::new();
    for (line_index, line) in reader.lines().enumerate() {
        let line_number = line_index + 1;
        let line = line.map_err(|source| AuditVerifyIoError::Read {
            path: path.to_path_buf(),
            line: line_number,
            source,
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let event: AuditEvent<&RawValue> = match serde_json::from_str(&line) {
            Ok(event) => event,
            Err(_) => continue,
        };
        let Some(sequence_number) = event.sequence_number else {
            continue;
        };
        if let Ok(event_hash) = compute_audit_event_hash(&event) {
            hashes.insert(sequence_number, event_hash);
        }
    }
    Ok(hashes)
}

pub fn verify_evidence_log(
    path: impl AsRef<Path>,
) -> Result<EvidenceVerificationReport, AuditVerifyIoError> {
    let path = path.as_ref();
    if !path.exists() {
        return Ok(EvidenceVerificationReport::valid_empty());
    }

    let file = File::open(path).map_err(|source| AuditVerifyIoError::Open {
        path: path.to_path_buf(),
        source,
    })?;
    let reader = BufReader::new(file);
    let mut report = EvidenceVerificationReport::valid_empty();
    let mut previous_event_hash: Option<String> = None;
    let mut event_index = 0usize;

    for (line_index, line) in reader.lines().enumerate() {
        let line_number = line_index + 1;
        let line = line.map_err(|source| AuditVerifyIoError::Read {
            path: path.to_path_buf(),
            line: line_number,
            source,
        })?;

        if line.trim().is_empty() {
            continue;
        }

        if !report.valid {
            if serde_json::from_str::<Value>(&line)
                .ok()
                .and_then(|value| value.as_object().cloned())
                .is_none()
            {
                report.malformed_count += 1;
            }
            event_index += 1;
            continue;
        }

        let value = match serde_json::from_str::<Value>(&line) {
            Ok(value) => value,
            Err(error) => {
                report.invalid(
                    event_index,
                    line_number,
                    format!("invalid JSON at line {line_number}: {error}"),
                    true,
                );
                event_index += 1;
                continue;
            }
        };

        let Some(object) = value.as_object() else {
            report.invalid(
                event_index,
                line_number,
                format!("audit event at line {line_number} is not a JSON object"),
                true,
            );
            event_index += 1;
            continue;
        };

        let event_hash = match object.get("event_hash").and_then(Value::as_str) {
            Some(event_hash) if !event_hash.is_empty() => event_hash.to_string(),
            _ => {
                report.invalid(
                    event_index,
                    line_number,
                    format!("missing event_hash at line {line_number}"),
                    true,
                );
                event_index += 1;
                continue;
            }
        };

        let actual_previous_hash = match object.get("previous_hash") {
            Some(Value::Null) => None,
            Some(Value::String(previous_hash)) => Some(previous_hash.as_str()),
            Some(_) => {
                report.invalid(
                    event_index,
                    line_number,
                    format!("previous_hash at line {line_number} must be a string or null"),
                    true,
                );
                event_index += 1;
                continue;
            }
            None => {
                report.invalid(
                    event_index,
                    line_number,
                    format!("missing previous_hash at line {line_number}"),
                    true,
                );
                event_index += 1;
                continue;
            }
        };

        if let Err(failed_report) = verify_previous_hash(
            &AuditVerificationReport {
                ok: report.valid,
                total_events: event_index + 1,
                verified_events: report.checked_events,
                first_event_hash: None,
                last_event_hash: report.last_event_hash.clone(),
                broken_at_line: None,
                error_code: None,
                error: None,
            },
            line_number,
            previous_event_hash.as_deref(),
            actual_previous_hash,
        ) {
            report.invalid(
                event_index,
                line_number,
                failed_report
                    .error
                    .unwrap_or_else(|| "previous_hash mismatch".to_string()),
                false,
            );
            event_index += 1;
            continue;
        }

        let audit_event = match serde_json::from_str::<AuditEvent<&RawValue>>(&line) {
            Ok(event) => event,
            Err(error) => {
                report.invalid(
                    event_index,
                    line_number,
                    format!("canonicalization error at line {line_number}: {error}"),
                    true,
                );
                event_index += 1;
                continue;
            }
        };
        let computed_hash = match compute_audit_event_hash(&audit_event) {
            Ok(hash) => hash,
            Err(error) => {
                report.invalid(
                    event_index,
                    line_number,
                    format!("canonicalization error at line {line_number}: {error}"),
                    true,
                );
                event_index += 1;
                continue;
            }
        };

        if computed_hash != event_hash {
            report.invalid(
                event_index,
                line_number,
                format!(
                    "event_hash mismatch at line {line_number}: expected {}, actual {}",
                    short_hash(&computed_hash),
                    short_hash(&event_hash),
                ),
                false,
            );
            event_index += 1;
            continue;
        }

        if report.first_event_hash.is_none() {
            report.first_event_hash = Some(event_hash.clone());
        }
        report.checked_events += 1;
        report.last_event_hash = Some(event_hash.clone());
        previous_event_hash = Some(event_hash);
        event_index += 1;
    }

    report.ok = report.valid;
    Ok(report)
}

pub fn verify_audit_evidence_explorer_log(
    path: impl AsRef<Path>,
) -> AuditEvidenceExplorerVerification {
    let path = path.as_ref();
    if !path.exists() {
        return AuditEvidenceExplorerVerification::verified_empty();
    }

    let file = match File::open(path) {
        Ok(file) => file,
        Err(_) => return AuditEvidenceExplorerVerification::error("audit_read_failed"),
    };
    let reader = BufReader::new(file);

    let mut previous_event_hash: Option<String> = None;
    let mut first_event_id: Option<String> = None;
    let mut last_event_id: Option<String> = None;
    let mut last_event_hash: Option<String> = None;
    let mut events_checked = 0usize;

    for line in reader.lines() {
        let line = match line {
            Ok(line) => line,
            Err(_) => return AuditEvidenceExplorerVerification::error("audit_read_failed"),
        };

        if line.trim().is_empty() {
            continue;
        }

        let value = match serde_json::from_str::<Value>(&line) {
            Ok(value) => value,
            Err(_) => {
                return AuditEvidenceExplorerVerification::unverifiable(
                    events_checked,
                    first_event_id,
                    last_event_id,
                    last_event_hash,
                    None,
                    "audit_parse_failed",
                );
            }
        };

        let Some(object) = value.as_object() else {
            return AuditEvidenceExplorerVerification::unverifiable(
                events_checked,
                first_event_id,
                last_event_id,
                last_event_hash,
                None,
                "audit_parse_failed",
            );
        };

        let event_id = object
            .get("event_id")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(ToString::to_string);

        let Some(event_hash) = object
            .get("event_hash")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(ToString::to_string)
        else {
            return AuditEvidenceExplorerVerification::unverifiable(
                events_checked,
                first_event_id,
                last_event_id,
                last_event_hash,
                event_id,
                "missing_event_hash",
            );
        };

        let actual_previous_hash = match object.get("previous_hash") {
            Some(Value::Null) => None,
            Some(Value::String(previous_hash)) if !previous_hash.is_empty() => {
                Some(previous_hash.as_str())
            }
            Some(Value::String(_)) | Some(_) => {
                return AuditEvidenceExplorerVerification::unverifiable(
                    events_checked,
                    first_event_id,
                    last_event_id,
                    last_event_hash,
                    event_id,
                    "invalid_previous_hash",
                );
            }
            None => {
                return AuditEvidenceExplorerVerification::unverifiable(
                    events_checked,
                    first_event_id,
                    last_event_id,
                    last_event_hash,
                    event_id,
                    "missing_previous_hash",
                );
            }
        };

        let previous_matches = match (previous_event_hash.as_deref(), actual_previous_hash) {
            (None, None) => true,
            (Some(expected), Some(actual)) => expected == actual,
            _ => false,
        };
        if !previous_matches {
            return AuditEvidenceExplorerVerification::tampered(
                events_checked,
                first_event_id,
                last_event_id,
                last_event_hash,
                event_id,
                "previous_hash_mismatch",
            );
        }

        let audit_event = match serde_json::from_str::<AuditEvent<&RawValue>>(&line) {
            Ok(event) => event,
            Err(_) => {
                return AuditEvidenceExplorerVerification::unverifiable(
                    events_checked,
                    first_event_id,
                    last_event_id,
                    last_event_hash,
                    event_id,
                    "canonicalization_error",
                );
            }
        };
        let computed_hash = match compute_audit_event_hash(&audit_event) {
            Ok(hash) => hash,
            Err(_) => {
                return AuditEvidenceExplorerVerification::unverifiable(
                    events_checked,
                    first_event_id,
                    last_event_id,
                    last_event_hash,
                    event_id,
                    "canonicalization_error",
                );
            }
        };

        if computed_hash != event_hash {
            return AuditEvidenceExplorerVerification::tampered(
                events_checked,
                first_event_id,
                last_event_id,
                last_event_hash,
                event_id,
                "event_hash_mismatch",
            );
        }

        if first_event_id.is_none() {
            first_event_id = event_id.clone();
        }
        last_event_id = event_id;
        last_event_hash = Some(event_hash.clone());
        previous_event_hash = Some(event_hash);
        events_checked += 1;
    }

    AuditEvidenceExplorerVerification {
        status: "verified".to_string(),
        verification_scope: "chain_continuity_and_event_hash".to_string(),
        events_checked,
        first_event_id,
        last_event_id,
        last_event_hash,
        broken_at: None,
        reason: None,
        verified_at: Utc::now().to_rfc3339(),
    }
}

#[allow(
    dead_code,
    reason = "the legacy report parser remains for offline compatibility and validates, rather than trusts, the stored event hash"
)]
#[expect(
    clippy::result_large_err,
    reason = "existing API returns structured failure context; boxing/refactor deferred to avoid changing error semantics during Round 6"
)]
fn extract_event_hash(
    object: &serde_json::Map<String, Value>,
    line_number: usize,
    report: &AuditVerificationReport,
) -> Result<String, AuditVerificationReport> {
    let Some(value) = object.get("event_hash") else {
        return Err(report.clone().failed(
            line_number,
            "missing_event_hash",
            format!("missing event_hash at line {line_number}"),
        ));
    };

    let Some(event_hash) = value.as_str() else {
        return Err(report.clone().failed(
            line_number,
            "invalid_event_hash_type",
            format!("event_hash at line {line_number} must be a string"),
        ));
    };

    Ok(event_hash.to_string())
}

#[allow(
    dead_code,
    reason = "the legacy report parser remains for offline compatibility and enforces previous-hash chain continuity"
)]
#[expect(
    clippy::result_large_err,
    reason = "existing API returns structured failure context; boxing/refactor deferred to avoid changing error semantics during Round 6"
)]
fn extract_previous_hash<'a>(
    object: &'a serde_json::Map<String, Value>,
    line_number: usize,
    report: &AuditVerificationReport,
) -> Result<Option<&'a str>, AuditVerificationReport> {
    let Some(value) = object.get("previous_hash") else {
        return Err(report.clone().failed(
            line_number,
            "missing_previous_hash",
            format!("missing previous_hash at line {line_number}"),
        ));
    };

    match value {
        Value::Null => Ok(None),
        Value::String(previous_hash) => Ok(Some(previous_hash)),
        _ => Err(report.clone().failed(
            line_number,
            "invalid_previous_hash_type",
            format!("previous_hash at line {line_number} must be a string or null"),
        )),
    }
}

#[expect(
    clippy::result_large_err,
    reason = "existing API returns structured failure context; boxing/refactor deferred to avoid changing error semantics during Round 6"
)]
fn verify_previous_hash(
    report: &AuditVerificationReport,
    line_number: usize,
    expected_previous_hash: Option<&str>,
    actual_previous_hash: Option<&str>,
) -> Result<(), AuditVerificationReport> {
    match (expected_previous_hash, actual_previous_hash) {
        // The current logger genesis convention is a present previous_hash field with null value.
        (None, None) => Ok(()),
        (None, Some(actual)) => Err(report.clone().failed(
            line_number,
            "previous_hash_mismatch",
            format!(
                "previous_hash mismatch at line {line_number}: expected genesis null, actual {}",
                short_hash(actual),
            ),
        )),
        (Some(expected), Some(actual)) if expected == actual => Ok(()),
        (Some(expected), Some(actual)) => Err(report.clone().failed(
            line_number,
            "previous_hash_mismatch",
            format!(
                "previous_hash mismatch at line {line_number}: expected {}, actual {}",
                short_hash(expected),
                short_hash(actual),
            ),
        )),
        (Some(expected), None) => Err(report.clone().failed(
            line_number,
            "previous_hash_mismatch",
            format!(
                "previous_hash mismatch at line {line_number}: expected {}, actual null",
                short_hash(expected),
            ),
        )),
    }
}

fn short_hash(hash: &str) -> String {
    hash.chars().take(12).collect()
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::fs;
    use std::path::{Path, PathBuf};

    use serde_json::{json, Value};
    use uuid::Uuid;

    use crate::audit::logger::{request_received_event, AuditLogger};
    use crate::gate::classifier::{
        fingerprint_sql, normalize_sql, Operation, QueryType, ScopeEstimate, SqlTarget,
    };
    use crate::gate::types::{ActorType, RequestContext};

    pub(crate) struct TempAuditLog {
        pub(crate) path: PathBuf,
        dir: PathBuf,
    }

    impl Drop for TempAuditLog {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    pub(crate) fn temp_audit_log() -> TempAuditLog {
        let dir = std::env::temp_dir().join(format!("axis-audit-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp audit dir");
        TempAuditLog {
            path: dir.join("audit.log"),
            dir,
        }
    }

    pub(crate) fn valid_audit_log(event_count: usize) -> TempAuditLog {
        let audit_log = temp_audit_log();
        {
            let logger = AuditLogger::new(&audit_log.path).expect("create audit logger");
            for index in 0..event_count {
                logger
                    .log(request_received_event(&request_context(index)))
                    .expect("write audit event");
            }
        }
        audit_log
    }

    pub(crate) fn read_events(path: &Path) -> Vec<Value> {
        fs::read_to_string(path)
            .expect("read audit log")
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("parse audit event"))
            .collect()
    }

    pub(crate) fn write_events(path: &Path, events: &[Value]) {
        let mut contents = String::new();
        for event in events {
            contents.push_str(&serde_json::to_string(event).expect("serialize audit event"));
            contents.push('\n');
        }
        fs::write(path, contents).expect("write audit log");
    }

    pub(crate) fn request_context(index: usize) -> RequestContext {
        let sql = format!("INSERT INTO accounts(id, name) VALUES ({index}, 'alice')");
        let normalized = normalize_sql(&sql);
        RequestContext {
            request_id: Uuid::new_v4(),
            actor: format!("actor-{index}"),
            actor_type: Some(ActorType::Human),
            app: "unit-test".to_string(),
            tenant: "tenant-a".to_string(),
            role: "dba".to_string(),
            host: "localhost".to_string(),
            env: "prod".to_string(),
            session_id: None,
            prepared_statement: None,
            sql,
            sql_normalized: normalized.clone(),
            sql_fingerprint: fingerprint_sql(&normalized),
            query_type: QueryType::Write,
            operation: Operation::Insert,
            target: SqlTarget {
                db: Some("prod_main".to_string()),
                schema: Some("public".to_string()),
                table: Some("accounts".to_string()),
            },
            scope: ScopeEstimate::Single,
            risk_signals: vec!["prod_write".to_string()],
            params: Some(json!({ "index": index })),
            trusted_context: None,
            identity_conflicts: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use base64::Engine;
    use serde_json::{json, Value};
    use uuid::Uuid;

    use super::test_support::{read_events, temp_audit_log, valid_audit_log, write_events};
    use super::{verify_audit_log, verify_evidence_log};
    use crate::audit::signing::{
        epoch_log_path_for_wal, load_epoch_log, timestamp_unix_nanos, verify_audit_event_signature,
    };

    #[test]
    fn empty_audit_file_verifies() {
        let audit_log = temp_audit_log();
        fs::write(&audit_log.path, "").expect("create empty audit log");

        let report = verify_audit_log(&audit_log.path).expect("verify audit log");

        assert!(report.ok);
        assert_eq!(report.total_events, 0);
        assert_eq!(report.verified_events, 0);
        assert!(report.error_code.is_none());
        assert!(report.error.is_none());
    }

    #[test]
    fn valid_audit_chain_verifies() {
        let audit_log = valid_audit_log(3);

        let report = verify_audit_log(&audit_log.path).expect("verify audit log");

        assert!(report.ok);
        assert_eq!(report.total_events, 3);
        assert_eq!(report.verified_events, 3);
        assert!(report.first_event_hash.is_some());
        assert!(report.last_event_hash.is_some());
    }

    #[test]
    fn signed_audit_events_include_sequence_key_and_signature() {
        let audit_log = valid_audit_log(2);
        let events = read_events(&audit_log.path);

        assert_eq!(events[0]["sequence_number"], json!(0));
        assert_eq!(events[1]["sequence_number"], json!(1));
        assert!(events[0]["key_id"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
        assert!(events[0]["signature"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));

        let report = verify_audit_log(&audit_log.path).expect("verify audit log");
        assert!(report.ok);
        assert_eq!(report.verified_events, 2);
    }

    #[test]
    fn malformed_signature_fails_verification_without_rehashing_event() {
        let audit_log = valid_audit_log(2);
        let mut events = read_events(&audit_log.path);
        events[1]["signature"] = json!(base64::engine::general_purpose::STANDARD.encode([0u8; 64]));

        let epochs = load_epoch_log(&epoch_log_path_for_wal(&audit_log.path)).expect("epochs");
        let direct = verify_audit_event_signature(
            events[1]["key_id"].as_str().unwrap().parse().unwrap(),
            events[1]["signature"].as_str().unwrap(),
            events[1]["event_hash"].as_str().unwrap(),
            events[1]["previous_hash"].as_str(),
            events[1]["sequence_number"].as_u64().unwrap(),
            timestamp_unix_nanos(events[1]["recorded_at"].as_str().unwrap()).unwrap(),
            &epochs,
        );
        assert!(
            direct.is_err(),
            "the verifier's signature primitive must reject corruption"
        );

        write_events(&audit_log.path, &events);

        let report = verify_audit_log(&audit_log.path).expect("verify audit log");

        assert!(!report.ok);
        assert_eq!(
            report.error_code.as_deref(),
            Some("signature_verification_failed")
        );
        assert_eq!(report.broken_at_line, Some(2));
        assert_eq!(report.verified_events, 1);
    }

    #[test]
    fn unknown_key_id_fails_verification() {
        let audit_log = valid_audit_log(1);
        let mut events = read_events(&audit_log.path);
        events[0]["key_id"] = json!(Uuid::new_v4());
        write_events(&audit_log.path, &events);

        let report = verify_audit_log(&audit_log.path).expect("verify audit log");

        assert!(!report.ok);
        assert_eq!(
            report.error_code.as_deref(),
            Some("signature_verification_failed")
        );
        assert_eq!(report.broken_at_line, Some(1));
    }

    #[test]
    fn sequence_number_mismatch_fails_before_signature_check() {
        let audit_log = valid_audit_log(2);
        let mut events = read_events(&audit_log.path);
        events[1]["sequence_number"] = json!(7);
        write_events(&audit_log.path, &events);

        let report = verify_audit_log(&audit_log.path).expect("verify audit log");

        assert!(!report.ok);
        assert_eq!(report.error_code.as_deref(), Some("event_hash_mismatch"));
        assert_eq!(report.broken_at_line, Some(2));
    }

    #[test]
    fn corrupt_json_line_fails() {
        let audit_log = temp_audit_log();
        fs::write(&audit_log.path, "{ invalid json\n").expect("write corrupt audit log");

        let report = verify_audit_log(&audit_log.path).expect("verify audit log");

        assert!(!report.ok);
        assert_eq!(report.error_code.as_deref(), Some("invalid_json"));
        assert_eq!(report.broken_at_line, Some(1));
        assert_eq!(report.total_events, 1);
        assert_eq!(report.verified_events, 0);
    }

    #[test]
    fn missing_event_hash_fails() {
        let audit_log = valid_audit_log(2);
        let mut events = read_events(&audit_log.path);
        events[1].as_object_mut().unwrap().remove("event_hash");
        write_events(&audit_log.path, &events);

        let report = verify_audit_log(&audit_log.path).expect("verify audit log");

        assert!(!report.ok);
        assert_eq!(report.error_code.as_deref(), Some("missing_event_hash"));
        assert_eq!(report.broken_at_line, Some(2));
        assert_eq!(report.verified_events, 1);
    }

    #[test]
    fn missing_previous_hash_fails() {
        let audit_log = valid_audit_log(2);
        let mut events = read_events(&audit_log.path);
        events[1].as_object_mut().unwrap().remove("previous_hash");
        write_events(&audit_log.path, &events);

        let report = verify_audit_log(&audit_log.path).expect("verify audit log");

        assert!(!report.ok);
        assert_eq!(report.error_code.as_deref(), Some("missing_previous_hash"));
        assert_eq!(report.broken_at_line, Some(2));
        assert_eq!(report.verified_events, 1);
    }

    #[test]
    fn modified_event_body_fails_hash_check() {
        let audit_log = valid_audit_log(2);
        let mut events = read_events(&audit_log.path);
        events[1]["actor"] = Value::String("tampered-actor".to_string());
        write_events(&audit_log.path, &events);

        let report = verify_audit_log(&audit_log.path).expect("verify audit log");

        assert!(!report.ok);
        assert_eq!(report.error_code.as_deref(), Some("event_hash_mismatch"));
        assert_eq!(report.broken_at_line, Some(2));
        assert_eq!(report.verified_events, 1);
    }

    #[test]
    fn broken_hash_chain_fails_previous_hash_check() {
        let audit_log = valid_audit_log(3);
        let mut events = read_events(&audit_log.path);
        events[2]["previous_hash"] = Value::String("0".repeat(64));
        write_events(&audit_log.path, &events);

        let report = verify_audit_log(&audit_log.path).expect("verify audit log");

        assert!(!report.ok);
        assert_eq!(report.error_code.as_deref(), Some("previous_hash_mismatch"));
        assert_eq!(report.broken_at_line, Some(3));
        assert_eq!(report.verified_events, 2);
    }

    #[test]
    fn whitespace_lines_are_ignored_and_physical_failure_line_is_preserved() {
        let audit_log = valid_audit_log(3);
        let events = read_events(&audit_log.path);
        let valid_with_blanks = format!(
            "{}\n\n   \n{}\n{}\n",
            serde_json::to_string(&events[0]).unwrap(),
            serde_json::to_string(&events[1]).unwrap(),
            serde_json::to_string(&events[2]).unwrap()
        );
        fs::write(&audit_log.path, valid_with_blanks).expect("write audit log with blanks");

        let report = verify_audit_log(&audit_log.path).expect("verify audit log");

        assert!(report.ok);
        assert_eq!(report.total_events, 3);
        assert_eq!(report.verified_events, 3);

        let mut tampered_events = events;
        tampered_events[2]
            .as_object_mut()
            .unwrap()
            .remove("event_hash");
        let invalid_with_blanks = format!(
            "{}\n\n   \n{}\n{}\n",
            serde_json::to_string(&tampered_events[0]).unwrap(),
            serde_json::to_string(&tampered_events[1]).unwrap(),
            serde_json::to_string(&tampered_events[2]).unwrap()
        );
        fs::write(&audit_log.path, invalid_with_blanks).expect("write tampered audit log");

        let report = verify_audit_log(&audit_log.path).expect("verify audit log");

        assert!(!report.ok);
        assert_eq!(report.error_code.as_deref(), Some("missing_event_hash"));
        assert_eq!(report.broken_at_line, Some(5));
    }

    #[test]
    fn first_event_must_use_null_genesis_previous_hash() {
        let audit_log = valid_audit_log(1);
        let mut events = read_events(&audit_log.path);
        events[0]["previous_hash"] = json!("GENESIS");
        write_events(&audit_log.path, &events);

        let report = verify_audit_log(&audit_log.path).expect("verify audit log");

        assert!(!report.ok);
        assert_eq!(report.error_code.as_deref(), Some("previous_hash_mismatch"));
        assert_eq!(report.broken_at_line, Some(1));
    }

    #[test]
    fn evidence_verify_returns_v04_shape_for_valid_chain() {
        let audit_log = valid_audit_log(2);

        let report = verify_evidence_log(&audit_log.path).expect("verify evidence log");

        assert!(report.ok);
        assert!(report.valid);
        assert_eq!(report.verification_depth, "full_hash");
        assert_eq!(report.checked_events, 2);
        assert_eq!(report.malformed_count, 0);
        assert!(report.first_invalid_index.is_none());
        assert!(report.last_event_hash.is_some());
    }

    #[test]
    fn evidence_verify_returns_invalid_for_broken_chain() {
        let audit_log = valid_audit_log(3);
        let mut events = read_events(&audit_log.path);
        events[2]["previous_hash"] = Value::String("0".repeat(64));
        write_events(&audit_log.path, &events);

        let report = verify_evidence_log(&audit_log.path).expect("verify evidence log");

        assert!(!report.valid);
        assert_eq!(report.checked_events, 2);
        assert_eq!(report.first_invalid_index, Some(2));
        assert_eq!(report.first_invalid_line, Some(3));
        assert!(report
            .first_invalid_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("previous_hash mismatch")));
    }

    #[test]
    fn evidence_verify_treats_missing_file_as_empty_valid_chain() {
        let audit_log = temp_audit_log();

        let report = verify_evidence_log(&audit_log.path).expect("verify missing evidence log");

        assert!(report.valid);
        assert_eq!(report.checked_events, 0);
        assert_eq!(report.malformed_count, 0);
    }
}
