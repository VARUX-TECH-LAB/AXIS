use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
#[cfg(any(test, feature = "test-support"))]
use std::sync::{Mutex, OnceLock};

use anyhow::{anyhow, bail, Context};
use base64::engine::general_purpose;
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const AUDIT_EPOCH_SCHEMA: &str = "axis.audit.signing_epoch.v1";
pub const AUDIT_SIGNATURE_ALGORITHM: &str = "ed25519";
pub const EPOCH_LOG_FILE_NAME: &str = "epochs.log";
const PRIVATE_KEY_SCHEMA: &str = "axis.evidence.ed25519.private_key.v1";

#[cfg(any(test, feature = "test-support"))]
static FAIL_EPOCH_SYNCS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

#[cfg(any(test, feature = "test-support"))]
pub fn fail_next_epoch_sync_for_wal_path_for_tests(wal_path: &Path) {
    let epochs_path = epoch_log_path_for_wal(wal_path);
    FAIL_EPOCH_SYNCS
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .unwrap()
        .insert(epochs_path);
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EvidencePrivateKeyFile {
    schema: String,
    algorithm: String,
    key_id: String,
    private_key_seed_b64: String,
    public_key_b64: String,
    created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEpoch {
    pub key_id: Uuid,
    pub public_key: [u8; 32],
    pub activated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct AuditSigner {
    key_id: Uuid,
    signing_key: SigningKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EpochRecord {
    schema: String,
    algorithm: String,
    key_id: Uuid,
    public_key_b64: String,
    activated_at: DateTime<Utc>,
}

impl AuditSigner {
    pub fn from_key_path(wal_path: &Path, key_path: &Path) -> anyhow::Result<Self> {
        validate_private_key_permissions(key_path)?;
        let signing_key = load_private_signing_key(key_path)?;
        Self::from_signing_key(wal_path, signing_key)
    }

    pub fn ephemeral_for_tests(wal_path: &Path) -> anyhow::Result<Self> {
        Self::from_signing_key(wal_path, SigningKey::from_bytes(&[42u8; 32]))
    }

    pub fn from_signing_key(wal_path: &Path, signing_key: SigningKey) -> anyhow::Result<Self> {
        let public_key = signing_key.verifying_key().to_bytes();
        let epochs_path = epoch_log_path_for_wal(wal_path);
        let mut epochs = load_epoch_log(&epochs_path)?;
        let key_id = if let Some(epoch) = epochs.iter().find(|epoch| epoch.public_key == public_key)
        {
            epoch.key_id
        } else {
            let epoch = KeyEpoch {
                key_id: Uuid::new_v4(),
                public_key,
                activated_at: Utc::now(),
            };
            append_epoch_record(&epochs_path, &epoch)?;
            #[cfg(feature = "crash-test-hooks")]
            super::crash_test_hooks::pause_if_armed(super::crash_test_hooks::CrashBoundary::C02)
                .context("crash_test_hook_c02_failed")?;
            epochs.push(epoch.clone());
            epoch.key_id
        };

        Ok(Self {
            key_id,
            signing_key,
        })
    }

    pub fn key_id(&self) -> Uuid {
        self.key_id
    }

    pub fn sign(
        &self,
        event_hash: &str,
        previous_hash: Option<&str>,
        sequence_number: u64,
        timestamp_unix_nanos: i64,
    ) -> anyhow::Result<String> {
        let payload = canonical_audit_signature_payload(
            event_hash,
            previous_hash,
            sequence_number,
            timestamp_unix_nanos,
        )?;
        let signature = self.signing_key.sign(&payload);
        Ok(general_purpose::STANDARD.encode(signature.to_bytes()))
    }

    pub fn sign_checkpoint(
        &self,
        sequence_number: u64,
        event_hash: &str,
        timestamp_unix_nanos: i64,
    ) -> anyhow::Result<String> {
        let payload = canonical_checkpoint_signature_payload(
            sequence_number,
            event_hash,
            self.key_id,
            timestamp_unix_nanos,
        )?;
        let signature = self.signing_key.sign(&payload);
        Ok(general_purpose::STANDARD.encode(signature.to_bytes()))
    }
}

pub fn epoch_log_path_for_wal(wal_path: &Path) -> PathBuf {
    wal_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(EPOCH_LOG_FILE_NAME)
}

pub fn load_epoch_log(path: &Path) -> anyhow::Result<Vec<KeyEpoch>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(path).with_context(|| {
        format!(
            "audit_epoch_log_unavailable: failed to open {}",
            path.display()
        )
    })?;
    let reader = BufReader::new(file);
    let mut epochs = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut previous_activated_at: Option<DateTime<Utc>> = None;

    for (line_index, line) in reader.lines().enumerate() {
        let line_number = line_index + 1;
        let line = line.with_context(|| {
            format!(
                "audit_epoch_log_unavailable: failed to read {} at line {}",
                path.display(),
                line_number
            )
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let record: EpochRecord = serde_json::from_str(&line).with_context(|| {
            format!("audit_epoch_log_corrupt: invalid JSON at line {line_number}")
        })?;
        if record.schema != AUDIT_EPOCH_SCHEMA {
            bail!("audit_epoch_log_corrupt: invalid schema at line {line_number}");
        }
        if record.algorithm != AUDIT_SIGNATURE_ALGORITHM {
            bail!("audit_epoch_log_corrupt: invalid algorithm at line {line_number}");
        }
        if !seen_ids.insert(record.key_id) {
            bail!("audit_epoch_log_corrupt: duplicate key_id at line {line_number}");
        }
        if previous_activated_at.is_some_and(|previous| record.activated_at <= previous) {
            bail!("audit_epoch_log_corrupt: reordered epoch at line {line_number}");
        }
        let public_key = decode_b64_32(&record.public_key_b64, "audit_epoch_log_corrupt")?;
        VerifyingKey::from_bytes(&public_key).with_context(|| {
            format!("audit_epoch_log_corrupt: invalid public key at line {line_number}")
        })?;
        previous_activated_at = Some(record.activated_at);
        epochs.push(KeyEpoch {
            key_id: record.key_id,
            public_key,
            activated_at: record.activated_at,
        });
    }

    Ok(epochs)
}

pub fn verify_audit_event_signature(
    key_id: Uuid,
    signature_b64: &str,
    event_hash: &str,
    previous_hash: Option<&str>,
    sequence_number: u64,
    timestamp_unix_nanos: i64,
    epochs: &[KeyEpoch],
) -> anyhow::Result<()> {
    let epoch = epochs
        .iter()
        .find(|epoch| epoch.key_id == key_id)
        .ok_or_else(|| anyhow!("unknown_key_id"))?;
    let verifying_key =
        VerifyingKey::from_bytes(&epoch.public_key).context("invalid_epoch_public_key")?;
    let signature = general_purpose::STANDARD
        .decode(signature_b64.trim())
        .context("invalid_signature_base64")?;
    let signature =
        Signature::from_slice(&signature).map_err(|_| anyhow!("invalid_signature_length"))?;
    let payload = canonical_audit_signature_payload(
        event_hash,
        previous_hash,
        sequence_number,
        timestamp_unix_nanos,
    )?;
    verifying_key
        .verify(&payload, &signature)
        .map_err(|_| anyhow!("signature_verification_failed"))
}

pub fn verify_checkpoint_signature(
    key_id: Uuid,
    signature_b64: &str,
    sequence_number: u64,
    event_hash: &str,
    timestamp_unix_nanos: i64,
    epochs: &[KeyEpoch],
) -> anyhow::Result<()> {
    let epoch = epochs
        .iter()
        .find(|epoch| epoch.key_id == key_id)
        .ok_or_else(|| anyhow!("unknown_key_id"))?;
    let verifying_key =
        VerifyingKey::from_bytes(&epoch.public_key).context("invalid_epoch_public_key")?;
    let signature = general_purpose::STANDARD
        .decode(signature_b64.trim())
        .context("invalid_signature_base64")?;
    let signature =
        Signature::from_slice(&signature).map_err(|_| anyhow!("invalid_signature_length"))?;
    let payload = canonical_checkpoint_signature_payload(
        sequence_number,
        event_hash,
        key_id,
        timestamp_unix_nanos,
    )?;
    verifying_key
        .verify(&payload, &signature)
        .map_err(|_| anyhow!("checkpoint_signature_verification_failed"))
}

pub fn canonical_audit_signature_payload(
    event_hash: &str,
    previous_hash: Option<&str>,
    sequence_number: u64,
    timestamp_unix_nanos: i64,
) -> anyhow::Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(32 + 32 + 8 + 8);
    payload.extend_from_slice(&decode_hex_32(event_hash, "invalid_event_hash")?);
    match previous_hash {
        Some(previous_hash) => {
            payload.extend_from_slice(&decode_hex_32(previous_hash, "invalid_previous_hash")?);
        }
        None => payload.extend_from_slice(&[0u8; 32]),
    }
    payload.extend_from_slice(&sequence_number.to_be_bytes());
    payload.extend_from_slice(&timestamp_unix_nanos.to_be_bytes());
    Ok(payload)
}

pub fn canonical_checkpoint_signature_payload(
    sequence_number: u64,
    event_hash: &str,
    key_id: Uuid,
    timestamp_unix_nanos: i64,
) -> anyhow::Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(8 + 32 + 16 + 8);
    payload.extend_from_slice(&sequence_number.to_be_bytes());
    payload.extend_from_slice(&decode_hex_32(event_hash, "invalid_event_hash")?);
    payload.extend_from_slice(key_id.as_bytes());
    payload.extend_from_slice(&timestamp_unix_nanos.to_be_bytes());
    Ok(payload)
}

pub fn timestamp_unix_nanos(timestamp: &str) -> anyhow::Result<i64> {
    DateTime::parse_from_rfc3339(timestamp)
        .map(|timestamp| timestamp.with_timezone(&Utc))
        .context("invalid_recorded_at_timestamp")?
        .timestamp_nanos_opt()
        .ok_or_else(|| anyhow!("timestamp_out_of_range"))
}

fn append_epoch_record(path: &Path, epoch: &KeyEpoch) -> anyhow::Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "audit_epoch_log_unavailable: failed to create {}",
                parent.display()
            )
        })?;
    }
    let record = EpochRecord {
        schema: AUDIT_EPOCH_SCHEMA.to_string(),
        algorithm: AUDIT_SIGNATURE_ALGORITHM.to_string(),
        key_id: epoch.key_id,
        public_key_b64: general_purpose::STANDARD.encode(epoch.public_key),
        activated_at: epoch.activated_at,
    };
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| {
            format!(
                "audit_epoch_log_unavailable: failed to open {}",
                path.display()
            )
        })?;
    writeln!(file, "{}", serde_json::to_string(&record)?)
        .context("audit_epoch_log_unavailable: failed to append epoch")?;
    file.flush()
        .context("audit_epoch_log_unavailable: failed to flush epoch")?;
    #[cfg(feature = "crash-test-hooks")]
    super::crash_test_hooks::pause_if_armed(super::crash_test_hooks::CrashBoundary::C01)
        .context("crash_test_hook_c01_failed")?;
    sync_epoch_record(&file, path)?;
    Ok(())
}

fn sync_epoch_record(file: &File, _path: &Path) -> anyhow::Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    if FAIL_EPOCH_SYNCS
        .get()
        .is_some_and(|failures| failures.lock().unwrap().remove(_path))
    {
        bail!(
            "audit_epoch_log_unavailable: forced epoch fsync failure for {}",
            _path.display()
        );
    }

    file.sync_all()
        .context("audit_epoch_log_unavailable: failed to fsync epoch")
}

fn load_private_signing_key(path: &Path) -> anyhow::Result<SigningKey> {
    let bytes = std::fs::read(path)
        .with_context(|| "audit_signing_key_unavailable: failed to read signing key")?;
    let mut key_file: EvidencePrivateKeyFile = serde_json::from_slice(&bytes)
        .context("audit_signing_key_invalid: expected JSON private key file")?;
    if key_file.schema != PRIVATE_KEY_SCHEMA {
        bail!("audit_signing_key_invalid: invalid schema");
    }
    if key_file.algorithm != AUDIT_SIGNATURE_ALGORITHM {
        bail!("audit_signing_key_invalid: algorithm must be ed25519");
    }
    let seed = Zeroizing::new(decode_b64_32(
        &key_file.private_key_seed_b64,
        "audit_signing_key_invalid",
    )?);
    let public_key = decode_b64_32(&key_file.public_key_b64, "audit_signing_key_invalid")?;
    let signing_key = SigningKey::from_bytes(&seed);
    if signing_key.verifying_key().to_bytes() != public_key {
        bail!("audit_signing_key_invalid: private seed does not match public key");
    }
    key_file.private_key_seed_b64.clear();
    Ok(signing_key)
}

fn decode_b64_32(value: &str, reason: &'static str) -> anyhow::Result<[u8; 32]> {
    let bytes = general_purpose::STANDARD
        .decode(value.trim())
        .with_context(|| format!("{reason}: invalid base64"))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("{reason}: expected 32 bytes"))
}

fn decode_hex_32(value: &str, reason: &'static str) -> anyhow::Result<[u8; 32]> {
    let value = value.trim();
    if value.len() != 64 || !value.chars().all(|ch| ch.is_ascii_hexdigit()) {
        bail!("{reason}");
    }
    let mut output = [0u8; 32];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| anyhow!(reason))?;
    }
    Ok(output)
}

#[cfg(unix)]
fn validate_private_key_permissions(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = std::fs::metadata(path)
        .with_context(|| "audit_signing_key_unavailable: failed to stat signing key")?;
    if metadata.permissions().mode() & 0o077 != 0 {
        bail!("audit_signing_key_insecure_permissions: mode must not grant group/other access");
    }
    Ok(())
}

#[cfg(windows)]
fn validate_private_key_permissions(path: &Path) -> anyhow::Result<()> {
    let _ = std::fs::metadata(path)
        .with_context(|| "audit_signing_key_unavailable: failed to stat signing key")?;
    tracing::warn!(
        signing_key_path = %path.display(),
        "AXIS_AUDIT_SIGNING_KEY_PATH ACL validation is not implemented on Windows; protect this private key with restrictive NTFS ACLs"
    );
    Ok(())
}

#[cfg(all(not(unix), not(windows)))]
fn validate_private_key_permissions(path: &Path) -> anyhow::Result<()> {
    let _ = std::fs::metadata(path)
        .with_context(|| "audit_signing_key_unavailable: failed to stat signing key")?;
    Ok(())
}
