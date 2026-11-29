use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::audit::evidence_bundle::canonical_json_bytes;
use crate::audit::reader::{
    encode_audit_cursor, export_audit_event_details_limited, find_audit_event_detail,
    matches_evidence_filters, parse_audit_event_line, read_audit_event_page, AuditEventDetail,
    AuditEventSummary, AuditEventView, AuditEventsPage, AuditEvidenceFilters,
    AuditEvidenceReadError, AuditPagination, MAX_AUDIT_LIMIT,
};
use crate::audit::verifier::verify_audit_log;

pub const AUDIT_INDEX_TYPE: &str = "axis.audit_derived_index";
pub const AUDIT_INDEX_VERSION: &str = "1";
const AUDIT_INDEX_SOURCE: &str = "audit_wal";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditIndexStatus {
    Ready,
    Missing,
    Rebuilding,
    Stale,
    Corrupt,
    FallbackWalScan,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditIndexStatusSummary {
    pub status: AuditIndexStatus,
    pub version: String,
    pub events_indexed: usize,
    pub last_indexed_event_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditIndexMetadata {
    pub index_type: String,
    pub index_version: String,
    pub built_at: String,
    pub source: String,
    pub events_indexed: usize,
    pub first_event_id: Option<String>,
    pub last_event_id: Option<String>,
    pub last_event_hash: Option<String>,
    pub wal_last_event_hash: Option<String>,
    pub index_checksum: Option<String>,
    pub wal_byte_len: u64,
    pub wal_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditIndexEntry {
    pub event_id: String,
    pub timestamp: Option<String>,
    pub event_type: Option<String>,
    pub decision: Option<String>,
    pub risk: Option<String>,
    pub actor: Option<String>,
    pub tenant: Option<String>,
    pub env: Option<String>,
    pub policy_id: Option<String>,
    pub approval_id: Option<String>,
    pub event_hash: Option<String>,
    pub previous_hash: Option<String>,
    pub wal_offset: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditDerivedIndex {
    pub metadata: AuditIndexMetadata,
    pub entries: Vec<AuditIndexEntry>,
}

#[derive(Debug, Error)]
pub enum AuditIndexError {
    #[error("audit index is missing")]
    Missing,
    #[error("audit index is stale")]
    Stale,
    #[error("audit index is corrupt: {reason}")]
    Corrupt { reason: &'static str },
    #[error("audit index is unavailable: {reason}")]
    Unavailable { reason: &'static str },
    #[error("audit WAL is invalid")]
    WalInvalid { reason: String },
    #[error("audit WAL read failed")]
    WalRead(#[from] AuditEvidenceReadError),
    #[error("audit index and WAL disagree: {reason}")]
    WalMismatch { reason: &'static str },
    #[error("audit index serialization failed")]
    Serialization(#[from] serde_json::Error),
    #[error("audit index I/O failed")]
    Io(#[source] std::io::Error),
}

#[derive(Debug, Clone)]
struct AuditIndexRuntimeState {
    cached: Option<Arc<AuditDerivedIndex>>,
    status: AuditIndexStatusSummary,
}

pub struct AuditIndexManager {
    index_path: PathBuf,
    state: Mutex<AuditIndexRuntimeState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WalSnapshot {
    byte_len: u64,
    sha256: String,
    last_event_hash: Option<String>,
}

impl AuditIndexStatusSummary {
    pub fn ready(index: &AuditDerivedIndex) -> Self {
        Self {
            status: AuditIndexStatus::Ready,
            version: index.metadata.index_version.clone(),
            events_indexed: index.metadata.events_indexed,
            last_indexed_event_hash: index.metadata.last_event_hash.clone(),
        }
    }

    pub fn empty(status: AuditIndexStatus) -> Self {
        Self {
            status,
            version: AUDIT_INDEX_VERSION.to_string(),
            events_indexed: 0,
            last_indexed_event_hash: None,
        }
    }

    fn with_status(index: Option<&AuditDerivedIndex>, status: AuditIndexStatus) -> Self {
        index
            .map(Self::ready)
            .map(|mut summary| {
                summary.status = status;
                summary
            })
            .unwrap_or_else(|| Self::empty(status))
    }
}

impl Default for AuditIndexRuntimeState {
    fn default() -> Self {
        Self {
            cached: None,
            status: AuditIndexStatusSummary::empty(AuditIndexStatus::Missing),
        }
    }
}

impl AuditIndexManager {
    pub fn new(index_path: impl Into<PathBuf>) -> Self {
        Self {
            index_path: index_path.into(),
            state: Mutex::new(AuditIndexRuntimeState::default()),
        }
    }

    #[allow(
        dead_code,
        reason = "the index path accessor supports standalone diagnostics and exposes no mutation operation"
    )]
    pub fn index_path(&self) -> &Path {
        &self.index_path
    }

    pub fn status(&self, wal_path: impl AsRef<Path>) -> AuditIndexStatusSummary {
        match self.ensure_ready(wal_path.as_ref()) {
            Ok((_, status)) => status,
            Err(error) => {
                let status = status_for_error(&error);
                self.set_status(AuditIndexStatusSummary::empty(status));
                self.snapshot_status()
            }
        }
    }

    pub fn fallback_status(&self) -> AuditIndexStatusSummary {
        let state = self.state.lock().unwrap();
        AuditIndexStatusSummary {
            status: AuditIndexStatus::FallbackWalScan,
            version: state.status.version.clone(),
            events_indexed: state.status.events_indexed,
            last_indexed_event_hash: state.status.last_indexed_event_hash.clone(),
        }
    }

    pub fn query_audit_index(
        &self,
        wal_path: impl AsRef<Path>,
        filters: &AuditEvidenceFilters,
        limit: usize,
        cursor_offset: usize,
    ) -> Result<AuditEventsPage, AuditIndexError> {
        let wal_path = wal_path.as_ref();
        let (index, status) = self.ensure_ready(wal_path)?;
        match query_ready_index(wal_path, &index, filters, limit, cursor_offset) {
            Ok(mut page) => {
                page.index = Some(status);
                Ok(page)
            }
            Err(AuditIndexError::WalMismatch { .. }) => {
                self.mark_corrupt();
                let (rebuilt, status) = self.force_rebuild(wal_path)?;
                let mut page =
                    query_ready_index(wal_path, &rebuilt, filters, limit, cursor_offset)?;
                page.index = Some(status);
                Ok(page)
            }
            Err(error) => Err(error),
        }
    }

    pub fn lookup_event_by_id(
        &self,
        wal_path: impl AsRef<Path>,
        event_id: &str,
    ) -> Result<Option<AuditEventDetail>, AuditIndexError> {
        let wal_path = wal_path.as_ref();
        let (index, _) = self.ensure_ready(wal_path)?;
        match lookup_ready_index(wal_path, &index, event_id) {
            Ok(result) => Ok(result),
            Err(AuditIndexError::WalMismatch { .. }) => {
                self.mark_corrupt();
                let (rebuilt, _) = self.force_rebuild(wal_path)?;
                lookup_ready_index(wal_path, &rebuilt, event_id)
            }
            Err(error) => Err(error),
        }
    }

    pub fn export_candidates_from_index(
        &self,
        wal_path: impl AsRef<Path>,
        filters: &AuditEvidenceFilters,
        limit: usize,
    ) -> Result<Vec<AuditEventDetail>, AuditIndexError> {
        let wal_path = wal_path.as_ref();
        let (index, _) = self.ensure_ready(wal_path)?;
        match export_ready_index(wal_path, &index, filters, limit) {
            Ok(events) => Ok(events),
            Err(AuditIndexError::WalMismatch { .. }) => {
                self.mark_corrupt();
                let (rebuilt, _) = self.force_rebuild(wal_path)?;
                export_ready_index(wal_path, &rebuilt, filters, limit)
            }
            Err(error) => Err(error),
        }
    }

    fn ensure_ready(
        &self,
        wal_path: &Path,
    ) -> Result<(Arc<AuditDerivedIndex>, AuditIndexStatusSummary), AuditIndexError> {
        if let Some(index) = self.current_cached_if_fresh(wal_path)? {
            let status = AuditIndexStatusSummary::ready(&index);
            self.set_status(status.clone());
            return Ok((index, status));
        }

        self.set_status(AuditIndexStatusSummary::empty(AuditIndexStatus::Rebuilding));
        match rebuild_audit_index_if_needed(wal_path, &self.index_path) {
            Ok(index) => {
                let index = Arc::new(index);
                let status = AuditIndexStatusSummary::ready(&index);
                let mut state = self.state.lock().unwrap();
                state.cached = Some(index.clone());
                state.status = status.clone();
                Ok((index, status))
            }
            Err(error) => {
                let status = AuditIndexStatusSummary::empty(status_for_error(&error));
                let mut state = self.state.lock().unwrap();
                state.cached = None;
                state.status = status;
                Err(error)
            }
        }
    }

    fn force_rebuild(
        &self,
        wal_path: &Path,
    ) -> Result<(Arc<AuditDerivedIndex>, AuditIndexStatusSummary), AuditIndexError> {
        self.set_status(AuditIndexStatusSummary::empty(AuditIndexStatus::Rebuilding));
        let index = Arc::new(build_audit_index_from_wal(wal_path, &self.index_path)?);
        let status = AuditIndexStatusSummary::ready(&index);
        let mut state = self.state.lock().unwrap();
        state.cached = Some(index.clone());
        state.status = status.clone();
        Ok((index, status))
    }

    fn current_cached_if_fresh(
        &self,
        wal_path: &Path,
    ) -> Result<Option<Arc<AuditDerivedIndex>>, AuditIndexError> {
        let cached = {
            let state = self.state.lock().unwrap();
            state.cached.clone()
        };
        let Some(index) = cached else {
            return Ok(None);
        };

        let snapshot = wal_snapshot_full(wal_path)?;
        if index.metadata.wal_byte_len == snapshot.byte_len
            && index.metadata.wal_sha256 == snapshot.sha256
            && index.metadata.wal_last_event_hash == snapshot.last_event_hash
        {
            Ok(Some(index))
        } else {
            self.set_status(AuditIndexStatusSummary::with_status(
                Some(&index),
                AuditIndexStatus::Stale,
            ));
            Ok(None)
        }
    }

    fn mark_corrupt(&self) {
        let cached = {
            let mut state = self.state.lock().unwrap();
            let cached = state.cached.take();
            state.status =
                AuditIndexStatusSummary::with_status(cached.as_deref(), AuditIndexStatus::Corrupt);
            cached
        };
        drop(cached);
    }

    fn set_status(&self, status: AuditIndexStatusSummary) {
        self.state.lock().unwrap().status = status;
    }

    fn snapshot_status(&self) -> AuditIndexStatusSummary {
        self.state.lock().unwrap().status.clone()
    }
}

pub fn build_audit_index_from_wal(
    wal_path: impl AsRef<Path>,
    index_path: impl AsRef<Path>,
) -> Result<AuditDerivedIndex, AuditIndexError> {
    let wal_path = wal_path.as_ref();
    if wal_path.exists() {
        let report = verify_audit_log(wal_path).map_err(|_| AuditIndexError::Unavailable {
            reason: "wal_verify_io_failed",
        })?;
        if !report.ok {
            return Err(AuditIndexError::WalInvalid {
                reason: report
                    .error_code
                    .unwrap_or_else(|| "wal_verification_failed".to_string()),
            });
        }
    }

    let mut index = build_index_payload_from_wal(wal_path)?;
    let checksum = compute_audit_index_checksum(&index)?;
    index.metadata.index_checksum = Some(checksum);
    persist_audit_index(index_path.as_ref(), &index)?;
    Ok(index)
}

pub fn load_audit_index(
    index_path: impl AsRef<Path>,
) -> Result<AuditDerivedIndex, AuditIndexError> {
    let index_path = index_path.as_ref();
    if !index_path.exists() {
        return Err(AuditIndexError::Missing);
    }

    let file = File::open(index_path).map_err(AuditIndexError::Io)?;
    serde_json::from_reader(file).map_err(|_| AuditIndexError::Corrupt {
        reason: "invalid_json",
    })
}

pub fn validate_audit_index(
    wal_path: impl AsRef<Path>,
    index: &AuditDerivedIndex,
) -> Result<(), AuditIndexError> {
    if index.metadata.index_type != AUDIT_INDEX_TYPE {
        return Err(AuditIndexError::Corrupt {
            reason: "invalid_index_type",
        });
    }
    if index.metadata.index_version != AUDIT_INDEX_VERSION {
        return Err(AuditIndexError::Corrupt {
            reason: "unsupported_index_version",
        });
    }
    if index.metadata.source != AUDIT_INDEX_SOURCE {
        return Err(AuditIndexError::Corrupt {
            reason: "invalid_source",
        });
    }
    if index.metadata.events_indexed != index.entries.len() {
        return Err(AuditIndexError::Corrupt {
            reason: "event_count_mismatch",
        });
    }
    if index.metadata.first_event_id != index.entries.first().map(|entry| entry.event_id.clone()) {
        return Err(AuditIndexError::Corrupt {
            reason: "first_event_mismatch",
        });
    }
    if index.metadata.last_event_id != index.entries.last().map(|entry| entry.event_id.clone()) {
        return Err(AuditIndexError::Corrupt {
            reason: "last_event_mismatch",
        });
    }
    if index.metadata.last_event_hash
        != index
            .entries
            .last()
            .and_then(|entry| entry.event_hash.clone())
    {
        return Err(AuditIndexError::Corrupt {
            reason: "last_event_hash_mismatch",
        });
    }
    if index.metadata.last_event_hash != index.metadata.wal_last_event_hash {
        return Err(AuditIndexError::Corrupt {
            reason: "wal_last_event_hash_mismatch",
        });
    }

    let expected = index
        .metadata
        .index_checksum
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or(AuditIndexError::Corrupt {
            reason: "missing_checksum",
        })?;
    let actual = compute_audit_index_checksum(index)?;
    if actual != expected {
        return Err(AuditIndexError::Corrupt {
            reason: "checksum_mismatch",
        });
    }

    let snapshot = wal_snapshot_full(wal_path.as_ref())?;
    if index.metadata.wal_byte_len != snapshot.byte_len
        || index.metadata.wal_sha256 != snapshot.sha256
        || index.metadata.wal_last_event_hash != snapshot.last_event_hash
    {
        return Err(AuditIndexError::Stale);
    }

    Ok(())
}

pub fn rebuild_audit_index_if_needed(
    wal_path: impl AsRef<Path>,
    index_path: impl AsRef<Path>,
) -> Result<AuditDerivedIndex, AuditIndexError> {
    let wal_path = wal_path.as_ref();
    let index_path = index_path.as_ref();

    match load_audit_index(index_path).and_then(|index| {
        validate_audit_index(wal_path, &index)?;
        Ok(index)
    }) {
        Ok(index) => Ok(index),
        Err(
            AuditIndexError::Missing | AuditIndexError::Stale | AuditIndexError::Corrupt { .. },
        ) => build_audit_index_from_wal(wal_path, index_path),
        Err(error) => Err(error),
    }
}

#[allow(
    dead_code,
    reason = "offline index query is retained for standalone evidence tools and verifies indexed records against the WAL"
)]
pub fn query_audit_index(
    manager: &AuditIndexManager,
    wal_path: impl AsRef<Path>,
    filters: &AuditEvidenceFilters,
    limit: usize,
    cursor_offset: usize,
) -> Result<AuditEventsPage, AuditIndexError> {
    manager.query_audit_index(wal_path, filters, limit, cursor_offset)
}

#[allow(
    dead_code,
    reason = "offline event lookup is retained for standalone evidence tools and verifies indexed records against the WAL"
)]
pub fn lookup_event_by_id(
    manager: &AuditIndexManager,
    wal_path: impl AsRef<Path>,
    event_id: &str,
) -> Result<Option<AuditEventDetail>, AuditIndexError> {
    manager.lookup_event_by_id(wal_path, event_id)
}

pub fn compute_audit_index_checksum(
    index: &AuditDerivedIndex,
) -> Result<String, serde_json::Error> {
    let mut payload = index.clone();
    payload.metadata.index_checksum = None;
    let value = serde_json::to_value(&payload)?;
    canonical_json_bytes(&value).map(|bytes: Vec<u8>| sha256_hex(&bytes))
}

fn build_index_payload_from_wal(wal_path: &Path) -> Result<AuditDerivedIndex, AuditIndexError> {
    let mut entries = Vec::new();
    let mut hasher = Sha256::new();
    let mut offset = 0u64;

    if wal_path.exists() {
        let file = File::open(wal_path).map_err(AuditIndexError::Io)?;
        let mut reader = BufReader::new(file);
        let mut line = String::new();

        loop {
            line.clear();
            let bytes_read = reader.read_line(&mut line).map_err(AuditIndexError::Io)?;
            if bytes_read == 0 {
                break;
            }
            hasher.update(line.as_bytes());

            if !line.trim().is_empty() {
                let event =
                    parse_audit_event_line(&line).map_err(|error| AuditIndexError::WalInvalid {
                        reason: format!("audit_parse_failed:{error}"),
                    })?;
                entries.push(AuditIndexEntry::from_event(&event, offset));
            }

            offset = offset.saturating_add(bytes_read as u64);
        }
    }

    let wal_sha256 = format!("{:x}", hasher.finalize());
    let first_event_id = entries.first().map(|entry| entry.event_id.clone());
    let last_event_id = entries.last().map(|entry| entry.event_id.clone());
    let last_event_hash = entries.last().and_then(|entry| entry.event_hash.clone());

    Ok(AuditDerivedIndex {
        metadata: AuditIndexMetadata {
            index_type: AUDIT_INDEX_TYPE.to_string(),
            index_version: AUDIT_INDEX_VERSION.to_string(),
            built_at: Utc::now().to_rfc3339(),
            source: AUDIT_INDEX_SOURCE.to_string(),
            events_indexed: entries.len(),
            first_event_id,
            last_event_id,
            last_event_hash: last_event_hash.clone(),
            wal_last_event_hash: last_event_hash,
            index_checksum: None,
            wal_byte_len: offset,
            wal_sha256,
        },
        entries,
    })
}

fn persist_audit_index(
    index_path: &Path,
    index: &AuditDerivedIndex,
) -> Result<(), AuditIndexError> {
    if let Some(parent) = index_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(AuditIndexError::Io)?;
    }

    let tmp_path = index_path.with_extension(format!("tmp-{}", Uuid::new_v4()));
    {
        let mut file = File::create(&tmp_path).map_err(AuditIndexError::Io)?;
        let bytes = serde_json::to_vec_pretty(index)?;
        file.write_all(&bytes).map_err(AuditIndexError::Io)?;
        file.write_all(b"\n").map_err(AuditIndexError::Io)?;
        file.flush().map_err(AuditIndexError::Io)?;
        file.sync_all().map_err(AuditIndexError::Io)?;
    }

    if index_path.exists() {
        fs::remove_file(index_path).map_err(AuditIndexError::Io)?;
    }
    fs::rename(&tmp_path, index_path).map_err(AuditIndexError::Io)?;
    Ok(())
}

fn query_ready_index(
    wal_path: &Path,
    index: &AuditDerivedIndex,
    filters: &AuditEvidenceFilters,
    limit: usize,
    cursor_offset: usize,
) -> Result<AuditEventsPage, AuditIndexError> {
    let limit = limit.clamp(1, MAX_AUDIT_LIMIT);
    let mut candidates = Vec::with_capacity(limit.saturating_add(1));
    for entry in index
        .entries
        .iter()
        .rev()
        .filter(|entry| index_entry_matches_filters(entry, filters))
        .skip(cursor_offset)
        .take(limit.saturating_add(1))
    {
        candidates.push(entry);
    }

    let has_more = candidates.len() > limit;
    if has_more {
        candidates.truncate(limit);
    }

    let mut events = Vec::with_capacity(candidates.len());
    for entry in candidates {
        let event = read_event_view_at_offset(wal_path, entry)?;
        validate_entry_against_wal_event(entry, &event)?;
        if !matches_evidence_filters(&event, filters)? {
            return Err(AuditIndexError::WalMismatch {
                reason: "filter_mismatch",
            });
        }
        events.push(event.to_summary());
    }

    Ok(AuditEventsPage {
        events,
        pagination: AuditPagination {
            limit,
            next_cursor: has_more.then(|| encode_audit_cursor(cursor_offset + limit)),
            has_more,
        },
        index: None,
    })
}

fn lookup_ready_index(
    wal_path: &Path,
    index: &AuditDerivedIndex,
    event_id: &str,
) -> Result<Option<AuditEventDetail>, AuditIndexError> {
    let candidate = index
        .entries
        .iter()
        .find(|entry| entry.event_id == event_id || entry.event_hash.as_deref() == Some(event_id));

    let Some(entry) = candidate else {
        return find_audit_event_detail(wal_path, event_id).map_err(AuditIndexError::WalRead);
    };

    let event = read_event_view_at_offset(wal_path, entry)?;
    validate_entry_against_wal_event(entry, &event)?;
    let id_matches = event.identity() == event_id
        || event.event_hash.as_deref() == Some(event_id)
        || event.request_id.as_deref() == Some(event_id);
    if !id_matches {
        return Err(AuditIndexError::WalMismatch {
            reason: "lookup_mismatch",
        });
    }
    Ok(Some(event.to_detail()))
}

fn export_ready_index(
    wal_path: &Path,
    index: &AuditDerivedIndex,
    filters: &AuditEvidenceFilters,
    limit: usize,
) -> Result<Vec<AuditEventDetail>, AuditIndexError> {
    let limit = limit.clamp(1, MAX_AUDIT_LIMIT);
    let mut events = Vec::with_capacity(limit);
    for entry in index
        .entries
        .iter()
        .rev()
        .filter(|entry| index_entry_matches_filters(entry, filters))
        .take(limit)
    {
        let event = read_event_view_at_offset(wal_path, entry)?;
        validate_entry_against_wal_event(entry, &event)?;
        if !matches_evidence_filters(&event, filters)? {
            return Err(AuditIndexError::WalMismatch {
                reason: "export_filter_mismatch",
            });
        }
        events.push(event.to_detail());
    }
    Ok(events)
}

fn read_event_view_at_offset(
    wal_path: &Path,
    entry: &AuditIndexEntry,
) -> Result<AuditEventView, AuditIndexError> {
    let offset = entry.wal_offset.ok_or(AuditIndexError::WalMismatch {
        reason: "missing_wal_offset",
    })?;
    let mut file = File::open(wal_path).map_err(AuditIndexError::Io)?;
    file.seek(SeekFrom::Start(offset))
        .map_err(AuditIndexError::Io)?;
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let bytes_read = reader.read_line(&mut line).map_err(AuditIndexError::Io)?;
    if bytes_read == 0 || line.trim().is_empty() {
        return Err(AuditIndexError::WalMismatch {
            reason: "missing_wal_record",
        });
    }
    parse_audit_event_line(&line).map_err(|error| {
        AuditIndexError::WalRead(AuditEvidenceReadError::Parse {
            line: 0,
            message: error.to_string(),
        })
    })
}

fn validate_entry_against_wal_event(
    entry: &AuditIndexEntry,
    event: &AuditEventView,
) -> Result<(), AuditIndexError> {
    if entry.event_id != event.identity() {
        return Err(AuditIndexError::WalMismatch {
            reason: "event_id_mismatch",
        });
    }
    if entry.event_hash != event.event_hash {
        return Err(AuditIndexError::WalMismatch {
            reason: "event_hash_mismatch",
        });
    }
    if entry.previous_hash != event.previous_hash {
        return Err(AuditIndexError::WalMismatch {
            reason: "previous_hash_mismatch",
        });
    }
    Ok(())
}

fn index_entry_matches_filters(entry: &AuditIndexEntry, filters: &AuditEvidenceFilters) -> bool {
    if !matches_optional_exact(entry.actor.as_deref(), filters.actor.as_deref()) {
        return false;
    }
    if !matches_optional_exact(entry.tenant.as_deref(), filters.tenant.as_deref()) {
        return false;
    }
    if !matches_optional_exact(entry.env.as_deref(), filters.env.as_deref()) {
        return false;
    }
    if !matches_optional_exact(entry.policy_id.as_deref(), filters.policy_id.as_deref()) {
        return false;
    }
    if !matches_optional_exact(entry.approval_id.as_deref(), filters.approval_id.as_deref()) {
        return false;
    }
    if !matches_optional_exact(entry.event_type.as_deref(), filters.event_type.as_deref()) {
        return false;
    }
    if filters.event_id.is_some()
        && entry.event_id.as_str() != filters.event_id.as_deref().unwrap_or_default()
        && entry.event_hash.as_deref() != filters.event_id.as_deref()
    {
        return false;
    }
    if !matches_optional_token(
        entry.decision.as_deref().unwrap_or(""),
        filters.decision.as_deref(),
    ) {
        return false;
    }
    if !matches_optional_token(entry.risk.as_deref().unwrap_or(""), filters.risk.as_deref()) {
        return false;
    }
    if filters.from.is_some() || filters.to.is_some() {
        let Some(timestamp) = entry.timestamp.as_deref().and_then(parse_rfc3339_utc) else {
            return false;
        };
        if filters.from.as_ref().is_some_and(|from| timestamp < *from) {
            return false;
        }
        if filters.to.as_ref().is_some_and(|to| timestamp > *to) {
            return false;
        }
    }
    true
}

fn matches_optional_exact(value: Option<&str>, filter: Option<&str>) -> bool {
    match filter {
        Some(filter) => value == Some(filter),
        None => true,
    }
}

fn matches_optional_token(value: &str, filter: Option<&str>) -> bool {
    match filter {
        Some(filter) => normalized_compare(value) == normalized_compare(filter),
        None => true,
    }
}

fn normalized_compare(value: &str) -> String {
    value
        .chars()
        .filter(|ch| *ch != '_' && *ch != '-' && !ch.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

fn parse_rfc3339_utc(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|timestamp| timestamp.with_timezone(&Utc))
}

fn wal_snapshot_full(wal_path: &Path) -> Result<WalSnapshot, AuditIndexError> {
    if !wal_path.exists() {
        return Ok(WalSnapshot {
            byte_len: 0,
            sha256: sha256_hex(&[]),
            last_event_hash: None,
        });
    }

    let mut file = File::open(wal_path).map_err(AuditIndexError::Io)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(AuditIndexError::Io)?;
    let sha256 = sha256_hex(&bytes);
    let byte_len = bytes.len() as u64;
    let last_event_hash = last_event_hash_from_wal_bytes(&bytes)?;

    Ok(WalSnapshot {
        byte_len,
        sha256,
        last_event_hash,
    })
}

fn last_event_hash_from_wal_bytes(bytes: &[u8]) -> Result<Option<String>, AuditIndexError> {
    let text = std::str::from_utf8(bytes).map_err(|_| AuditIndexError::WalInvalid {
        reason: "wal_not_utf8".to_string(),
    })?;
    let Some(line) = text.lines().rev().find(|line| !line.trim().is_empty()) else {
        return Ok(None);
    };
    let value: Value = serde_json::from_str(line).map_err(|_| AuditIndexError::WalInvalid {
        reason: "wal_tail_invalid_json".to_string(),
    })?;
    Ok(value
        .get("event_hash")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string))
}

fn status_for_error(error: &AuditIndexError) -> AuditIndexStatus {
    match error {
        AuditIndexError::Missing => AuditIndexStatus::Missing,
        AuditIndexError::Stale => AuditIndexStatus::Stale,
        AuditIndexError::Corrupt { .. } | AuditIndexError::WalMismatch { .. } => {
            AuditIndexStatus::Corrupt
        }
        AuditIndexError::WalInvalid { .. } => AuditIndexStatus::Unavailable,
        AuditIndexError::Unavailable { .. }
        | AuditIndexError::WalRead(_)
        | AuditIndexError::Serialization(_)
        | AuditIndexError::Io(_) => AuditIndexStatus::Unavailable,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

impl AuditIndexEntry {
    fn from_event(event: &AuditEventView, wal_offset: u64) -> Self {
        let summary: AuditEventSummary = event.to_summary();
        Self {
            event_id: summary.event_id,
            timestamp: Some(summary.timestamp).filter(|value| !value.is_empty()),
            event_type: Some(summary.event_type).filter(|value| !value.is_empty()),
            decision: Some(summary.decision).filter(|value| !value.is_empty()),
            risk: summary.risk,
            actor: summary.actor,
            tenant: summary.tenant,
            env: summary.env,
            policy_id: summary.policy.policy_id,
            approval_id: summary.approval_id,
            event_hash: summary.event_hash,
            previous_hash: summary.previous_hash,
            wal_offset: Some(wal_offset),
        }
    }
}

pub fn fallback_export_from_wal(
    wal_path: impl AsRef<Path>,
    filters: &AuditEvidenceFilters,
    limit: usize,
) -> Result<Vec<AuditEventDetail>, AuditEvidenceReadError> {
    export_audit_event_details_limited(wal_path, filters, limit)
}

pub fn fallback_page_from_wal(
    wal_path: impl AsRef<Path>,
    filters: &AuditEvidenceFilters,
    limit: usize,
    cursor_offset: usize,
    status: AuditIndexStatusSummary,
) -> Result<AuditEventsPage, AuditEvidenceReadError> {
    let mut page = read_audit_event_page(wal_path, filters, limit, cursor_offset)?;
    page.index = Some(status);
    Ok(page)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::{json, Value};

    use super::{
        build_audit_index_from_wal, compute_audit_index_checksum, query_audit_index,
        rebuild_audit_index_if_needed, validate_audit_index, AuditIndexError, AuditIndexManager,
        AuditIndexStatus, AUDIT_INDEX_TYPE, AUDIT_INDEX_VERSION,
    };
    use crate::audit::reader::{decode_audit_cursor, AuditEvidenceFilters};
    use crate::audit::verifier::{
        test_support::{read_events, valid_audit_log, write_events},
        verify_audit_log,
    };

    #[test]
    fn index_builds_from_valid_wal() {
        let audit_log = valid_audit_log(3);
        let index_path = audit_log.path.with_extension("index.json");

        let index = build_audit_index_from_wal(&audit_log.path, &index_path).expect("build index");

        assert_eq!(index.metadata.index_type, AUDIT_INDEX_TYPE);
        assert_eq!(index.metadata.index_version, AUDIT_INDEX_VERSION);
        assert_eq!(index.metadata.events_indexed, 3);
        assert_eq!(index.entries.len(), 3);
        assert!(index.entries.iter().all(|entry| entry.wal_offset.is_some()));
        assert!(index.metadata.index_checksum.is_some());
        validate_audit_index(&audit_log.path, &index).expect("valid index");
    }

    #[test]
    fn index_checksum_excludes_its_own_checksum_field() {
        let audit_log = valid_audit_log(1);
        let index_path = audit_log.path.with_extension("index.json");
        let mut index =
            build_audit_index_from_wal(&audit_log.path, &index_path).expect("build index");

        index.metadata.index_checksum = Some("first".to_string());
        let first = compute_audit_index_checksum(&index).expect("checksum");
        index.metadata.index_checksum = Some("second".to_string());
        let second = compute_audit_index_checksum(&index).expect("checksum");

        assert_eq!(first, second);
    }

    #[test]
    fn missing_index_is_rebuilt_from_wal() {
        let audit_log = valid_audit_log(2);
        let index_path = audit_log.path.with_extension("index.json");

        assert!(!index_path.exists());
        let index =
            rebuild_audit_index_if_needed(&audit_log.path, &index_path).expect("rebuild index");

        assert!(index_path.exists());
        assert_eq!(index.metadata.events_indexed, 2);
    }

    #[test]
    fn stale_index_is_detected_when_wal_changes() {
        let audit_log = valid_audit_log(1);
        let index_path = audit_log.path.with_extension("index.json");
        let index = build_audit_index_from_wal(&audit_log.path, &index_path).expect("build index");

        let extra_log = valid_audit_log(2);
        let events = read_events(&extra_log.path);
        let mut contents = fs::read_to_string(&audit_log.path).expect("read WAL");
        contents.push_str(&serde_json::to_string(&events[1]).expect("serialize event"));
        contents.push('\n');
        fs::write(&audit_log.path, contents).expect("append changed WAL");

        let error = validate_audit_index(&audit_log.path, &index).expect_err("stale index");
        assert!(matches!(error, AuditIndexError::Stale));
    }

    #[test]
    fn corrupt_index_is_detected_by_checksum() {
        let audit_log = valid_audit_log(1);
        let index_path = audit_log.path.with_extension("index.json");
        let mut index =
            build_audit_index_from_wal(&audit_log.path, &index_path).expect("build index");
        index.entries[0].actor = Some("mallory".to_string());

        let error = validate_audit_index(&audit_log.path, &index).expect_err("corrupt index");
        assert!(matches!(error, AuditIndexError::Corrupt { .. }));
    }

    #[test]
    fn corrupt_index_does_not_corrupt_wal() {
        let audit_log = valid_audit_log(2);
        let index_path = audit_log.path.with_extension("index.json");
        let mut index =
            build_audit_index_from_wal(&audit_log.path, &index_path).expect("build index");
        index.entries[0].decision = Some("BLOCK".to_string());
        fs::write(
            &index_path,
            serde_json::to_string_pretty(&index).expect("serialize corrupt index"),
        )
        .expect("write corrupt index");

        let report = verify_audit_log(&audit_log.path).expect("verify WAL");

        assert!(report.ok);
        assert_eq!(report.verified_events, 2);
    }

    #[test]
    fn query_uses_index_for_filters_and_pagination() {
        let audit_log = valid_audit_log(4);
        let index_path = audit_log.path.with_extension("index.json");
        let manager = AuditIndexManager::new(&index_path);
        let filters = AuditEvidenceFilters {
            tenant: Some("tenant-a".to_string()),
            ..AuditEvidenceFilters::default()
        };

        let page = query_audit_index(&manager, &audit_log.path, &filters, 2, 0).expect("page 1");
        let next = page.pagination.next_cursor.clone().expect("next cursor");
        let offset = decode_audit_cursor(&next).expect("decode cursor");
        let repeat = query_audit_index(&manager, &audit_log.path, &filters, 2, 0).expect("repeat");
        let page_2 =
            query_audit_index(&manager, &audit_log.path, &filters, 2, offset).expect("page 2");

        assert_eq!(page.events.len(), 2);
        assert!(page
            .events
            .iter()
            .all(|event| event.tenant.as_deref() == Some("tenant-a")));
        assert!(page.pagination.has_more);
        assert_eq!(repeat.pagination.next_cursor, Some(next));
        assert_eq!(page_2.events.len(), 2);
        assert_eq!(page.index.unwrap().status, AuditIndexStatus::Ready);
    }

    #[test]
    fn detail_lookup_uses_index_but_returns_wal_body() {
        let audit_log = valid_audit_log(2);
        let events = read_events(&audit_log.path);
        let event_id = events[1]["event_id"].as_str().unwrap();
        let index_path = audit_log.path.with_extension("index.json");
        let manager = AuditIndexManager::new(&index_path);

        let detail = manager
            .lookup_event_by_id(&audit_log.path, event_id)
            .expect("lookup")
            .expect("event");

        assert_eq!(detail.event_id, event_id);
        assert_eq!(detail.actor.as_deref(), Some("actor-1"));
        assert!(detail.raw.is_object());
    }

    #[test]
    fn index_wal_mismatch_rebuilds_and_returns_wal_data() {
        let audit_log = valid_audit_log(1);
        let index_path = audit_log.path.with_extension("index.json");
        let mut index =
            build_audit_index_from_wal(&audit_log.path, &index_path).expect("build index");
        let event_id = index.entries[0].event_id.clone();
        index.entries[0].event_hash = Some("wrong-hash".to_string());
        index.metadata.index_checksum =
            Some(compute_audit_index_checksum(&index).expect("checksum"));
        fs::write(
            &index_path,
            serde_json::to_string_pretty(&index).expect("serialize index"),
        )
        .expect("write mismatched index");
        let manager = AuditIndexManager::new(&index_path);

        let detail = manager
            .lookup_event_by_id(&audit_log.path, &event_id)
            .expect("lookup")
            .expect("event");

        assert_eq!(detail.event_id, event_id);
        assert_ne!(detail.event_hash.as_deref(), Some("wrong-hash"));
    }

    #[test]
    fn malformed_wal_is_not_hidden_by_existing_index() {
        let audit_log = valid_audit_log(1);
        let index_path = audit_log.path.with_extension("index.json");
        build_audit_index_from_wal(&audit_log.path, &index_path).expect("build index");
        let mut contents = fs::read_to_string(&audit_log.path).expect("read WAL");
        contents.push_str("{not-json\n");
        fs::write(&audit_log.path, contents).expect("append malformed WAL");
        let manager = AuditIndexManager::new(&index_path);

        let error = manager
            .query_audit_index(&audit_log.path, &AuditEvidenceFilters::default(), 10, 0)
            .expect_err("malformed WAL must not be hidden");

        assert!(matches!(error, AuditIndexError::WalInvalid { .. }));
    }

    #[test]
    fn index_file_does_not_store_raw_sql() {
        let audit_log = valid_audit_log(1);
        let index_path = audit_log.path.with_extension("index.json");
        build_audit_index_from_wal(&audit_log.path, &index_path).expect("build index");

        let value: Value =
            serde_json::from_str(&fs::read_to_string(index_path).expect("read index")).unwrap();
        let serialized = serde_json::to_string(&value).expect("serialize");

        assert!(!serialized.contains("INSERT INTO accounts"));
        assert!(!serialized.contains("\"raw\""));
        assert!(!serialized.contains("\"sql\""));
        assert!(serialized.contains("\"event_id\""));
    }

    #[test]
    fn validation_rejects_self_consistent_wrong_index_metadata() {
        let audit_log = valid_audit_log(1);
        let index_path = audit_log.path.with_extension("index.json");
        let mut index =
            build_audit_index_from_wal(&audit_log.path, &index_path).expect("build index");
        index.metadata.index_type = "wrong".to_string();
        index.metadata.index_checksum =
            Some(compute_audit_index_checksum(&index).expect("checksum"));

        let error = validate_audit_index(&audit_log.path, &index).expect_err("invalid metadata");

        assert!(matches!(error, AuditIndexError::Corrupt { .. }));
    }

    #[test]
    fn export_candidates_are_loaded_from_wal_not_index_body() {
        let audit_log = valid_audit_log(2);
        let index_path = audit_log.path.with_extension("index.json");
        let mut index =
            build_audit_index_from_wal(&audit_log.path, &index_path).expect("build index");
        index.entries[1].actor = Some("index-only-actor".to_string());
        index.metadata.index_checksum =
            Some(compute_audit_index_checksum(&index).expect("checksum"));
        fs::write(
            &index_path,
            serde_json::to_string_pretty(&index).expect("serialize index"),
        )
        .expect("write index");
        let manager = AuditIndexManager::new(&index_path);

        let events = manager
            .export_candidates_from_index(&audit_log.path, &AuditEvidenceFilters::default(), 2)
            .expect("export");

        assert!(events
            .iter()
            .all(|event| event.actor.as_deref() != Some("index-only-actor")));
    }

    #[test]
    fn corrupt_wal_prevents_index_rebuild() {
        let audit_log = valid_audit_log(1);
        let index_path = audit_log.path.with_extension("index.json");
        let mut events = read_events(&audit_log.path);
        events[0]["event_hash"] = json!("bad");
        write_events(&audit_log.path, &events);

        let error = build_audit_index_from_wal(&audit_log.path, &index_path)
            .expect_err("corrupt WAL must reject index build");

        assert!(matches!(error, AuditIndexError::WalInvalid { .. }));
    }
}
