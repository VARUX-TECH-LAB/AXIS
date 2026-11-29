use std::{
    fs::{self, File, OpenOptions},
    io::{BufReader, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::policy::loader::Policy;
use crate::policy::validator::{validate_policy, validate_policy_value, PolicyValidationResult};

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyVersionStatus {
    Active,
    Candidate,
    Archived,
    Rejected,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyVersionSource {
    FileUpload,
    LocalFile,
    Generated,
    Test,
    ExistingConfig,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct PolicyVersionRecord {
    pub id: String,
    pub version: String,
    pub hash: String,
    pub created_at: DateTime<Utc>,
    pub activated_at: Option<DateTime<Utc>>,
    pub status: PolicyVersionStatus,
    pub rules_count: usize,
    pub validation_valid: bool,
    pub source: PolicyVersionSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub file: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct PolicyManifest {
    pub active_id: Option<String>,
    pub versions: Vec<PolicyVersionRecord>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PolicyVersionDocument {
    pub record: PolicyVersionRecord,
    pub policy: Policy,
    pub validation: PolicyValidationResult,
}

#[derive(Debug, Clone)]
pub struct StoredPolicyVersion {
    pub record: PolicyVersionRecord,
    pub policy: Policy,
    pub validation: PolicyValidationResult,
}

#[derive(Debug, Clone)]
pub struct PolicyActivationOutcome {
    pub previous: Option<PolicyVersionRecord>,
    pub active: PolicyVersionRecord,
    pub policy: Policy,
    pub validation: PolicyValidationResult,
}

#[derive(Debug, Error)]
pub enum PolicyStoreError {
    #[error("policy store IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("policy store JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("candidate policy is invalid")]
    InvalidCandidate(Box<PolicyValidationResult>),
    #[error("stored policy is invalid")]
    InvalidStoredPolicy(Box<PolicyValidationResult>),
    #[error("policy version not found: {0}")]
    NotFound(String),
    #[error("policy hash mismatch")]
    HashMismatch,
    #[error("policy version has status {actual:?}; expected {expected}")]
    InvalidStatus {
        expected: &'static str,
        actual: PolicyVersionStatus,
    },
    #[error("policy store lock is poisoned")]
    LockPoisoned,
}

#[derive(Debug, Clone)]
pub struct PolicyStore {
    root: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl PolicyStore {
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, PolicyStoreError> {
        let store = Self {
            root: path.into(),
            lock: Arc::new(Mutex::new(())),
        };
        fs::create_dir_all(store.versions_dir())?;
        Ok(store)
    }

    pub fn root_path(&self) -> &Path {
        &self.root
    }

    pub fn active_path(&self) -> PathBuf {
        self.root.join("active.json")
    }

    pub fn versions_count(&self) -> Result<usize, PolicyStoreError> {
        let _guard = self.lock_store()?;
        Ok(self.load_manifest()?.versions.len())
    }

    pub fn candidate_count(&self) -> Result<usize, PolicyStoreError> {
        let _guard = self.lock_store()?;
        Ok(self
            .load_manifest()?
            .versions
            .iter()
            .filter(|record| record.status == PolicyVersionStatus::Candidate)
            .count())
    }

    pub fn active_record(&self) -> Result<Option<PolicyVersionRecord>, PolicyStoreError> {
        let _guard = self.lock_store()?;
        let manifest = self.load_manifest()?;
        Ok(manifest
            .active_id
            .as_deref()
            .and_then(|active_id| {
                manifest
                    .versions
                    .iter()
                    .find(|record| record.id == active_id)
            })
            .cloned())
    }

    pub fn load_active_policy(&self) -> Result<Option<Policy>, PolicyStoreError> {
        let _guard = self.lock_store()?;
        let active_path = self.active_path();
        if !active_path.exists() {
            return Ok(None);
        }

        let policy = read_json::<Policy>(&active_path)?;
        let validation = validate_policy(&policy);
        if validation.valid {
            Ok(Some(policy))
        } else {
            Err(PolicyStoreError::InvalidStoredPolicy(Box::new(validation)))
        }
    }

    pub fn initialize_active(
        &self,
        policy: &Policy,
        source: PolicyVersionSource,
    ) -> Result<PolicyVersionRecord, PolicyStoreError> {
        let _guard = self.lock_store()?;
        let mut manifest = self.load_manifest()?;
        if let Some(active_record) = manifest
            .active_id
            .as_deref()
            .and_then(|active_id| {
                manifest
                    .versions
                    .iter()
                    .find(|record| record.id == active_id)
            })
            .cloned()
        {
            return Ok(active_record);
        }

        let validation = validate_policy(policy);
        if !validation.valid {
            return Err(PolicyStoreError::InvalidStoredPolicy(Box::new(validation)));
        }

        let now = Utc::now();
        let record = self.new_record(
            policy,
            validation.valid,
            PolicyVersionStatus::Active,
            source,
            None,
            now,
            Some(now),
        )?;
        self.write_version_document(&record, policy, &validation)?;
        write_json_atomic(&self.active_path(), policy)?;
        manifest.active_id = Some(record.id.clone());
        manifest.versions.push(record.clone());
        self.save_manifest(&manifest)?;
        Ok(record)
    }

    pub fn create_candidate(
        &self,
        policy_value: &serde_json::Value,
        note: Option<String>,
        source: PolicyVersionSource,
    ) -> Result<(PolicyVersionRecord, PolicyValidationResult), PolicyStoreError> {
        let _guard = self.lock_store()?;
        let validation = validate_policy_value(policy_value);
        if !validation.valid {
            return Err(PolicyStoreError::InvalidCandidate(Box::new(validation)));
        }

        let policy: Policy = serde_json::from_value(policy_value.clone())?;
        let now = Utc::now();
        let record = self.new_record(
            &policy,
            validation.valid,
            PolicyVersionStatus::Candidate,
            source,
            note,
            now,
            None,
        )?;

        self.write_version_document(&record, &policy, &validation)?;
        let mut manifest = self.load_manifest()?;
        manifest.versions.push(record.clone());
        self.save_manifest(&manifest)?;
        Ok((record, validation))
    }

    pub fn list_versions(&self) -> Result<Vec<PolicyVersionRecord>, PolicyStoreError> {
        let _guard = self.lock_store()?;
        let mut versions = self.load_manifest()?.versions;
        versions.sort_by_key(|version| std::cmp::Reverse(version.created_at));
        Ok(versions)
    }

    pub fn read_version(&self, identifier: &str) -> Result<StoredPolicyVersion, PolicyStoreError> {
        let _guard = self.lock_store()?;
        let manifest = self.load_manifest()?;
        let record = self
            .find_record(&manifest, identifier)
            .ok_or_else(|| PolicyStoreError::NotFound(identifier.to_string()))?
            .clone();
        let document = self.read_version_document(&record)?;
        Ok(StoredPolicyVersion {
            record,
            policy: document.policy,
            validation: document.validation,
        })
    }

    pub fn activate_candidate(
        &self,
        candidate_id: &str,
        expected_hash: &str,
        note: Option<String>,
    ) -> Result<PolicyActivationOutcome, PolicyStoreError> {
        let _guard = self.lock_store()?;
        let mut manifest = self.load_manifest()?;
        let candidate = self
            .find_record(&manifest, candidate_id)
            .ok_or_else(|| PolicyStoreError::NotFound(candidate_id.to_string()))?
            .clone();

        if candidate.status != PolicyVersionStatus::Candidate {
            return Err(PolicyStoreError::InvalidStatus {
                expected: "candidate",
                actual: candidate.status,
            });
        }

        self.activate_record(&mut manifest, candidate, expected_hash, note)
    }

    pub fn rollback(
        &self,
        identifier: &str,
        expected_hash: &str,
        note: Option<String>,
    ) -> Result<PolicyActivationOutcome, PolicyStoreError> {
        let _guard = self.lock_store()?;
        let mut manifest = self.load_manifest()?;
        let target = self
            .find_record(&manifest, identifier)
            .ok_or_else(|| PolicyStoreError::NotFound(identifier.to_string()))?
            .clone();

        if target.status == PolicyVersionStatus::Rejected {
            return Err(PolicyStoreError::InvalidStatus {
                expected: "active, candidate, or archived",
                actual: target.status,
            });
        }

        self.activate_record(&mut manifest, target, expected_hash, note)
    }

    fn activate_record(
        &self,
        manifest: &mut PolicyManifest,
        target: PolicyVersionRecord,
        expected_hash: &str,
        note: Option<String>,
    ) -> Result<PolicyActivationOutcome, PolicyStoreError> {
        if !constant_time_eq(target.hash.as_bytes(), expected_hash.as_bytes()) {
            return Err(PolicyStoreError::HashMismatch);
        }

        let document = self.read_version_document(&target)?;
        let computed_hash = hash_policy(&document.policy)?;
        if !constant_time_eq(computed_hash.as_bytes(), target.hash.as_bytes()) {
            return Err(PolicyStoreError::HashMismatch);
        }

        let validation = validate_policy(&document.policy);
        if !validation.valid {
            return Err(PolicyStoreError::InvalidStoredPolicy(Box::new(validation)));
        }

        let previous = manifest
            .active_id
            .as_deref()
            .and_then(|active_id| {
                manifest
                    .versions
                    .iter()
                    .find(|record| record.id == active_id)
            })
            .cloned();

        write_json_atomic(&self.active_path(), &document.policy)?;

        let now = Utc::now();
        for record in &mut manifest.versions {
            if Some(record.id.as_str()) == manifest.active_id.as_deref() && record.id != target.id {
                record.status = PolicyVersionStatus::Archived;
            }
            if record.id == target.id {
                record.status = PolicyVersionStatus::Active;
                record.activated_at = Some(now);
                if note.is_some() {
                    record.note = note.clone();
                }
            }
        }
        manifest.active_id = Some(target.id.clone());
        self.save_manifest(manifest)?;

        let active = manifest
            .versions
            .iter()
            .find(|record| record.id == target.id)
            .cloned()
            .ok_or_else(|| PolicyStoreError::NotFound(target.id.clone()))?;

        Ok(PolicyActivationOutcome {
            previous,
            active,
            policy: document.policy,
            validation,
        })
    }

    fn find_record<'a>(
        &self,
        manifest: &'a PolicyManifest,
        identifier: &str,
    ) -> Option<&'a PolicyVersionRecord> {
        manifest
            .versions
            .iter()
            .find(|record| record.id == identifier || record.version == identifier)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
    )]
    fn new_record(
        &self,
        policy: &Policy,
        validation_valid: bool,
        status: PolicyVersionStatus,
        source: PolicyVersionSource,
        note: Option<String>,
        created_at: DateTime<Utc>,
        activated_at: Option<DateTime<Utc>>,
    ) -> Result<PolicyVersionRecord, PolicyStoreError> {
        let id = unique_policy_id();
        let file = format!("versions/{id}.json");
        Ok(PolicyVersionRecord {
            id,
            version: policy.version().to_string(),
            hash: hash_policy(policy)?,
            created_at,
            activated_at,
            status,
            rules_count: policy.write_rules.len(),
            validation_valid,
            source,
            note,
            file,
        })
    }

    fn versions_dir(&self) -> PathBuf {
        self.root.join("versions")
    }

    fn manifest_path(&self) -> PathBuf {
        self.root.join("manifest.json")
    }

    fn load_manifest(&self) -> Result<PolicyManifest, PolicyStoreError> {
        let path = self.manifest_path();
        if !path.exists() {
            return Ok(PolicyManifest::default());
        }
        read_json(&path)
    }

    fn save_manifest(&self, manifest: &PolicyManifest) -> Result<(), PolicyStoreError> {
        write_json_atomic(&self.manifest_path(), manifest)?;
        Ok(())
    }

    fn version_path(&self, record: &PolicyVersionRecord) -> PathBuf {
        self.root.join(&record.file)
    }

    fn write_version_document(
        &self,
        record: &PolicyVersionRecord,
        policy: &Policy,
        validation: &PolicyValidationResult,
    ) -> Result<(), PolicyStoreError> {
        let path = self.version_path(record);
        if path.exists() {
            return Err(PolicyStoreError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("policy version file already exists: {}", path.display()),
            )));
        }

        let document = PolicyVersionDocument {
            record: record.clone(),
            policy: policy.clone(),
            validation: validation.clone(),
        };
        write_json_create_new(&path, &document)?;
        Ok(())
    }

    fn read_version_document(
        &self,
        record: &PolicyVersionRecord,
    ) -> Result<PolicyVersionDocument, PolicyStoreError> {
        read_json(&self.version_path(record))
    }

    fn lock_store(&self) -> Result<MutexGuard<'_, ()>, PolicyStoreError> {
        self.lock.lock().map_err(|_| PolicyStoreError::LockPoisoned)
    }
}

pub fn hash_policy(policy: &Policy) -> Result<String, PolicyStoreError> {
    let bytes = serde_json::to_vec(policy)?;
    let digest = Sha256::digest(bytes);
    Ok(format!("{:x}", digest))
}

fn unique_policy_id() -> String {
    let suffix = Uuid::new_v4().to_string().replace('-', "");
    format!(
        "policy-v{}-{}",
        Utc::now().format("%Y%m%d-%H%M%S"),
        &suffix[..8]
    )
}

fn read_json<T>(path: &Path) -> Result<T, PolicyStoreError>
where
    T: for<'de> Deserialize<'de>,
{
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    Ok(serde_json::from_reader(reader)?)
}

fn write_json_create_new<T>(path: &Path, value: &T) -> Result<(), PolicyStoreError>
where
    T: Serialize,
{
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn write_json_atomic<T>(path: &Path, value: &T) -> Result<(), PolicyStoreError>
where
    T: Serialize,
{
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let tmp_path = path.with_extension(format!(
        "tmp-{}",
        Uuid::new_v4().to_string().replace('-', "")
    ));
    {
        let mut file = File::create(&tmp_path)?;
        serde_json::to_writer_pretty(&mut file, value)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
    }

    if fs::rename(&tmp_path, path).is_ok() {
        return Ok(());
    }

    replace_existing_with_backup(&tmp_path, path)
}

fn replace_existing_with_backup(tmp_path: &Path, path: &Path) -> Result<(), PolicyStoreError> {
    if !path.exists() {
        fs::rename(tmp_path, path)?;
        return Ok(());
    }

    let backup_path = path.with_extension(format!(
        "bak-{}",
        Uuid::new_v4().to_string().replace('-', "")
    ));
    fs::rename(path, &backup_path)?;

    match fs::rename(tmp_path, path) {
        Ok(()) => {
            let _ = fs::remove_file(backup_path);
            Ok(())
        }
        Err(error) => {
            let _ = fs::rename(&backup_path, path);
            Err(PolicyStoreError::Io(error))
        }
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }

    left.iter()
        .zip(right)
        .fold(0u8, |acc, (left, right)| acc | (left ^ right))
        == 0
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{PolicyStore, PolicyStoreError, PolicyVersionSource, PolicyVersionStatus};

    fn temp_store() -> PolicyStore {
        let path = std::env::temp_dir().join(format!("axis-policy-store-{}", uuid::Uuid::new_v4()));
        PolicyStore::new(path).expect("policy store")
    }

    fn valid_policy(version: &str) -> serde_json::Value {
        json!({
            "schema_version": "1.0",
            "policy_version": version,
            "defaults": {"read": "ALLOW", "write": "BLOCK", "ddl": "REQUIRE_APPROVAL"},
            "write_rules": [
                {
                    "id": "prod_delete_without_where_block",
                    "enabled": true,
                    "match": {
                        "env": ["prod"],
                        "operation": ["DELETE"],
                        "risk_signals": ["delete_without_where"]
                    },
                    "decision": "BLOCK",
                    "reason_code": "delete_without_where_blocked"
                },
                {
                    "id": "prod_bulk_update_requires_approval",
                    "enabled": true,
                    "match": {"env": ["prod"], "operation": ["UPDATE"], "scope": ["batch"]},
                    "decision": "REQUIRE_APPROVAL",
                    "reason_code": "bulk_update_requires_approval"
                },
                {
                    "id": "prod_bulk_delete_requires_approval",
                    "enabled": true,
                    "match": {"env": ["prod"], "operation": ["DELETE"], "scope": ["batch"]},
                    "decision": "REQUIRE_APPROVAL",
                    "reason_code": "bulk_delete_requires_approval"
                }
            ]
        })
    }

    #[test]
    fn candidate_creation_validates_first() {
        let store = temp_store();
        let invalid = json!({
            "schema_version": "1.0",
            "defaults": {"write": "BLOCK", "ddl": "REQUIRE_APPROVAL"},
            "write_rules": []
        });

        let err = store
            .create_candidate(&invalid, None, PolicyVersionSource::Test)
            .expect_err("invalid candidate");

        assert!(matches!(err, PolicyStoreError::InvalidCandidate(_)));
        assert!(store.list_versions().unwrap().is_empty());
    }

    #[test]
    fn activation_switches_active_version_and_wrong_hash_fails() {
        let store = temp_store();
        let active: crate::policy::loader::Policy =
            serde_json::from_value(valid_policy("v1")).unwrap();
        store
            .initialize_active(&active, PolicyVersionSource::Test)
            .unwrap();
        let (candidate, _) = store
            .create_candidate(&valid_policy("v2"), None, PolicyVersionSource::Test)
            .unwrap();

        let wrong_hash = store.activate_candidate(&candidate.id, "not-the-hash", None);
        assert!(matches!(wrong_hash, Err(PolicyStoreError::HashMismatch)));
        assert_eq!(store.active_record().unwrap().unwrap().version, "v1");

        let outcome = store
            .activate_candidate(
                &candidate.id,
                &candidate.hash,
                Some("activate v2".to_string()),
            )
            .unwrap();

        assert_eq!(outcome.previous.unwrap().version, "v1");
        assert_eq!(outcome.active.version, "v2");
        assert_eq!(store.active_record().unwrap().unwrap().version, "v2");
    }

    #[test]
    fn rollback_switches_back_to_previous_valid_version() {
        let store = temp_store();
        let active: crate::policy::loader::Policy =
            serde_json::from_value(valid_policy("v1")).unwrap();
        let v1 = store
            .initialize_active(&active, PolicyVersionSource::Test)
            .unwrap();
        let (candidate, _) = store
            .create_candidate(&valid_policy("v2"), None, PolicyVersionSource::Test)
            .unwrap();
        store
            .activate_candidate(&candidate.id, &candidate.hash, None)
            .unwrap();

        let wrong_hash = store.rollback(&v1.id, "bad-hash", None);
        assert!(matches!(wrong_hash, Err(PolicyStoreError::HashMismatch)));

        let rollback = store
            .rollback(&v1.id, &v1.hash, Some("rollback".to_string()))
            .unwrap();

        assert_eq!(rollback.active.version, "v1");
        assert_eq!(
            store.active_record().unwrap().unwrap().status,
            PolicyVersionStatus::Active
        );
        assert_eq!(store.list_versions().unwrap().len(), 2);
    }
}
