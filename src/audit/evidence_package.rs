use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context};
use base64::{engine::general_purpose, Engine as _};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{
    json,
    value::{to_raw_value, RawValue},
    Value,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::approval::store::{ApprovalRecord, ApprovalStatus, ApprovalStore};
use crate::audit::evidence_bundle::canonical_json_bytes;
use crate::audit::evidence_summary_pdf::{generate_evidence_summary_pdf, SUMMARY_PDF_FILE};
use crate::audit::logger::{compute_audit_event_hash, redact_sql_for_evidence, AuditEvent};
use crate::policy::manifest::load_validated_active_policy;
use crate::security::redaction;

pub const EVIDENCE_PACKAGE_SCHEMA: &str = "axis.evidence.package.v1";
pub const EVIDENCE_PACKAGE_ROOT: &str = "AXIS_EVIDENCE_PACKAGE_V1";
pub const MANIFEST_FILE: &str = "axis-evidence-manifest.v1.json";
pub const MANIFEST_SIG_FILE: &str = "axis-evidence-manifest.v1.sig";
pub const PRIVATE_KEY_SCHEMA: &str = "axis.evidence.ed25519.private_key.v1";
pub const PUBLIC_KEY_SCHEMA: &str = "axis.evidence.ed25519.public_key.v1";
pub const PRIVATE_KEY_FILE_NAME: &str = "axis-evidence-ed25519.private.json";
pub const PUBLIC_KEY_FILE_NAME: &str = "axis-evidence-ed25519.public.json";

#[derive(Debug, Clone)]
pub struct EvidenceExportConfig {
    pub audit_log_path: PathBuf,
    pub approval_db_path: PathBuf,
    pub policy_dir: PathBuf,
    pub policy_manifest_path: PathBuf,
    pub output_dir: PathBuf,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub tenant: String,
    pub env: String,
    pub exported_by: Option<String>,
    pub export_command: Option<String>,
    pub export_raw_sql: bool,
    pub allow_unsigned_export: bool,
    pub allow_broken_chain_export: bool,
    pub signing_key_path: Option<PathBuf>,
    pub verify_key_path: Option<PathBuf>,
    pub instance_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceExportOutcome {
    pub package_id: String,
    pub package_path: PathBuf,
    pub package_sha256: String,
    pub signature_mode: String,
    pub event_count: usize,
    pub approval_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidencePrivateKeyFile {
    pub schema: String,
    pub algorithm: String,
    pub key_id: String,
    pub private_key_seed_b64: String,
    pub public_key_b64: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidencePublicKeyFile {
    pub schema: String,
    pub algorithm: String,
    pub key_id: String,
    pub public_key_b64: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceKeygenOutcome {
    pub private_key_path: PathBuf,
    pub public_key_path: PathBuf,
    pub key_id: String,
    pub public_key_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceManifest {
    pub schema: String,
    pub package_id: String,
    pub exported_at: String,
    pub axis_version: String,
    pub environment: String,
    pub tenant: String,
    pub redaction_mode: String,
    pub time_range: EvidenceTimeRange,
    pub policy: EvidenceManifestPolicy,
    pub audit_chain: EvidenceManifestAuditChain,
    pub approvals: EvidenceManifestApprovals,
    pub artifacts: Vec<EvidenceArtifact>,
    pub signature: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceTimeRange {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceManifestPolicy {
    pub policy_id: String,
    pub policy_version: String,
    pub policy_sha256: String,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceManifestAuditChain {
    pub first_event_hash: Option<String>,
    pub last_event_hash: Option<String>,
    pub event_count: usize,
    pub chain_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EvidenceManifestApprovals {
    pub approval_count: usize,
    pub executed_count: usize,
    pub rejected_count: usize,
    pub expired_count: usize,
    pub manual_review_count: usize,
    pub replay_detected_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceArtifact {
    pub path: String,
    pub sha256: String,
    #[serde(rename = "type")]
    pub artifact_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainVerificationReport {
    pub schema: String,
    pub verified_at: String,
    pub time_range: EvidenceTimeRange,
    pub event_count: usize,
    pub chain_verified: bool,
    pub first_event_id: Option<String>,
    pub last_event_id: Option<String>,
    pub first_event_hash: Option<String>,
    pub last_event_hash: Option<String>,
    pub failures: Vec<VerificationFailure>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalVerificationReport {
    pub schema: String,
    pub verified_at: String,
    pub approval_count: usize,
    pub executed_count: usize,
    pub rejected_count: usize,
    pub expired_count: usize,
    pub manual_review_count: usize,
    pub replay_detected_count: usize,
    pub at_most_once_verified: bool,
    pub concurrent_retry_prevention_evidence: Option<String>,
    pub failures: Vec<VerificationFailure>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerificationFailure {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
}

#[derive(Debug, Clone)]
struct ExportAuditRecord {
    event_type: String,
    event: AuditEvent,
    jsonl_value: Value,
    hash_preimage: Box<RawValue>,
}

#[derive(Debug)]
struct SigningMaterial {
    key_id: String,
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    public_key_b64: String,
}

pub fn export_evidence_package(
    config: EvidenceExportConfig,
) -> anyhow::Result<EvidenceExportOutcome> {
    validate_export_config(&config)?;
    fs::create_dir_all(&config.output_dir).with_context(|| {
        format!(
            "evidence_output_unwritable: failed to create {}",
            config.output_dir.display()
        )
    })?;

    if !config.audit_log_path.exists() {
        bail!(
            "audit_log_unreadable: audit log does not exist at {}",
            config.audit_log_path.display()
        );
    }
    if !config.approval_db_path.exists() {
        bail!(
            "approval_store_unreadable: approval store does not exist at {}",
            config.approval_db_path.display()
        );
    }

    let package_id = format!("axis-ep-{}", Uuid::new_v4());
    let temp_base = config
        .output_dir
        .join(format!(".axis-evidence-export-{package_id}"));
    let package_root = temp_base.join(EVIDENCE_PACKAGE_ROOT);
    let temp_zip = config.output_dir.join(format!(".{package_id}.zip.tmp"));
    let mut guard = TempExportGuard::new(temp_base.clone(), temp_zip.clone());

    fs::create_dir_all(package_root.join("policy"))?;
    fs::create_dir_all(package_root.join("verification"))?;

    let signing = signing_material_from_config(&config)?;
    let exported_at = Utc::now().to_rfc3339();
    let redaction_mode = if config.export_raw_sql {
        "raw_sql_enabled"
    } else {
        "redacted"
    }
    .to_string();
    let signed_at = signing.as_ref().map(|_| Utc::now().to_rfc3339());

    let active_policy = load_validated_active_policy(
        &config.policy_dir,
        &config.policy_manifest_path,
        &env::var("DB_NAME").unwrap_or_else(|_| "prod_main".to_string()),
    )
    .context("policy_snapshot_invalid")?;
    let policy_file_name = active_policy
        .metadata
        .policy_path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| anyhow!("policy_snapshot_missing: active policy file name is invalid"))?
        .to_string();
    let exported_policy_path = format!("policy/{policy_file_name}");

    fs::copy(
        &config.policy_manifest_path,
        package_root.join("policy").join("policy_manifest.json"),
    )
    .context("policy_snapshot_missing: failed to copy policy_manifest.json")?;
    fs::copy(
        &active_policy.metadata.policy_path,
        package_root.join("policy").join(&policy_file_name),
    )
    .with_context(|| {
        format!(
            "policy_snapshot_missing: failed to copy {}",
            active_policy.metadata.policy_path.display()
        )
    })?;

    let policy_manifest_sha256 = sha256_file(package_root.join("policy/policy_manifest.json"))?;
    let policy_sha256 = sha256_file(package_root.join(&exported_policy_path))?;
    if policy_sha256 != active_policy.metadata.policy_sha256 {
        bail!(
            "policy_sha256_mismatch: manifest/runtime policy hash {} does not match exported policy hash {}",
            active_policy.metadata.policy_sha256,
            policy_sha256
        );
    }

    let audit_records = read_export_audit_records(&config)?;
    let chain_report = verify_audit_chain_for_records(
        &audit_records,
        &config,
        &active_policy.metadata.policy_sha256,
    );
    if !chain_report.chain_verified && !config.allow_broken_chain_export {
        bail!(
            "audit_chain_verification_failed: {}",
            first_failure_code(&chain_report.failures)
        );
    }

    let all_approvals = ApprovalStore::list_existing_readonly(&config.approval_db_path)
        .context("approval_store_unreadable: failed to read approval records")?;
    let approvals = select_relevant_approvals(&all_approvals, &audit_records, &config);
    let approval_report = verify_approvals_for_export(
        &approvals,
        &audit_records,
        &active_policy.metadata.policy_sha256,
    );
    if !approval_report.failures.is_empty() {
        bail!(
            "approval_verification_failed: {}",
            first_failure_code(&approval_report.failures)
        );
    }

    write_jsonl(
        package_root.join("audit-events.jsonl"),
        audit_records.iter().map(|record| {
            let mut fields: std::collections::BTreeMap<String, Box<RawValue>> =
                serde_json::from_str(&record.jsonl_value.to_string())
                    .expect("export record serializes as an object");
            fields.insert("hash_preimage".to_string(), record.hash_preimage.clone());
            fields
        }),
    )?;
    write_jsonl(
        package_root.join("approvals.jsonl"),
        approvals
            .iter()
            .map(|record| approval_export_value(record, config.export_raw_sql)),
    )?;

    write_pretty_json(
        package_root.join("verification/chain-verification-report.json"),
        &chain_report,
    )?;
    write_pretty_json(
        package_root.join("verification/approval-verification-report.json"),
        &approval_report,
    )?;
    let export_metadata = export_metadata_value(
        &config,
        &package_id,
        &exported_at,
        &redaction_mode,
        signing.is_some(),
        None,
        9,
    );
    write_pretty_json(
        package_root.join("verification/export-metadata.json"),
        &export_metadata,
    )?;
    fs::write(
        package_root.join("README_VERIFY.md"),
        readme_verify(signing.as_ref(), signed_at.as_deref()),
    )?;

    let mut artifacts = vec![
        artifact(&package_root, "audit-events.jsonl", "axis.audit.events")?,
        artifact(&package_root, "approvals.jsonl", "axis.approval.records")?,
        artifact(
            &package_root,
            "policy/policy_manifest.json",
            "axis.policy.manifest",
        )?,
        artifact(&package_root, &exported_policy_path, "axis.policy")?,
        artifact(
            &package_root,
            "verification/chain-verification-report.json",
            "axis.verification.audit_chain",
        )?,
        artifact(
            &package_root,
            "verification/approval-verification-report.json",
            "axis.verification.approvals",
        )?,
        artifact(
            &package_root,
            "verification/export-metadata.json",
            "axis.export.metadata",
        )?,
        artifact(&package_root, "README_VERIFY.md", "axis.readme.verify")?,
    ];
    artifacts.sort_by(|left, right| left.path.cmp(&right.path));

    let signature = match signing.as_ref() {
        Some(material) => json!({
            "algorithm": "ed25519",
            "signature_algorithm": "ed25519",
            "signature_status": "signed",
            "signed": true,
            "key_id": material.key_id.clone(),
            "kid": material.key_id.clone(),
            "signed_object": MANIFEST_FILE,
            "signature_file": MANIFEST_SIG_FILE,
            "public_key_b64": material.public_key_b64.clone(),
            "signed_at": signed_at
                .as_deref()
                .expect("signed_at exists when signing material exists"),
            "canonicalization": "axis.canonical_json.v1"
        }),
        None => json!({
            "algorithm": "none",
            "signature_algorithm": "none",
            "signature_status": "disabled",
            "signed": false,
            "key_id": serde_json::Value::Null,
            "kid": serde_json::Value::Null,
            "warning": "unsigned_export",
            "signed_object": MANIFEST_FILE,
            "signature_file": MANIFEST_SIG_FILE,
            "canonicalization": "axis.canonical_json.v1"
        }),
    };

    let manifest_base = EvidenceManifest {
        schema: EVIDENCE_PACKAGE_SCHEMA.to_string(),
        package_id: package_id.clone(),
        exported_at: exported_at.clone(),
        axis_version: env!("CARGO_PKG_VERSION").to_string(),
        environment: config.env.clone(),
        tenant: config.tenant.clone(),
        redaction_mode,
        time_range: EvidenceTimeRange {
            from: config.from.to_rfc3339(),
            to: config.to.to_rfc3339(),
        },
        policy: EvidenceManifestPolicy {
            policy_id: active_policy.metadata.policy_id.clone(),
            policy_version: active_policy.metadata.policy_version.clone(),
            policy_sha256,
            manifest_sha256: policy_manifest_sha256,
        },
        audit_chain: EvidenceManifestAuditChain {
            first_event_hash: chain_report.first_event_hash.clone(),
            last_event_hash: chain_report.last_event_hash.clone(),
            event_count: chain_report.event_count,
            chain_verified: chain_report.chain_verified,
        },
        approvals: EvidenceManifestApprovals {
            approval_count: approval_report.approval_count,
            executed_count: approval_report.executed_count,
            rejected_count: approval_report.rejected_count,
            expired_count: approval_report.expired_count,
            manual_review_count: approval_report.manual_review_count,
            replay_detected_count: approval_report.replay_detected_count,
        },
        artifacts: artifacts.clone(),
        signature,
    };

    let mut summary_artifacts = artifacts.clone();
    summary_artifacts.push(EvidenceArtifact {
        path: SUMMARY_PDF_FILE.to_string(),
        sha256: "recorded_in_final_manifest_after_pdf_render".to_string(),
        artifact_type: "axis.evidence.summary_pdf".to_string(),
    });
    summary_artifacts.sort_by(|left, right| left.path.cmp(&right.path));
    let summary_manifest = EvidenceManifest {
        artifacts: summary_artifacts,
        ..manifest_base.clone()
    };
    #[cfg(test)]
    if config
        .output_dir
        .join(".force-summary-pdf-generation-failure")
        .exists()
    {
        bail!("summary_pdf_generation_failed_for_test");
    }
    generate_evidence_summary_pdf(&package_root, &summary_manifest)
        .context("summary_pdf_generation_failed")?;

    artifacts.push(artifact(
        &package_root,
        SUMMARY_PDF_FILE,
        "axis.evidence.summary_pdf",
    )?);
    artifacts.sort_by(|left, right| left.path.cmp(&right.path));

    let manifest = EvidenceManifest {
        artifacts,
        ..manifest_base
    };

    verify_manifest_artifacts(&package_root, &manifest)?;
    let manifest_bytes = canonical_json_bytes(&serde_json::to_value(&manifest)?)
        .context("manifest_canonicalization_failed")?;
    fs::write(package_root.join(MANIFEST_FILE), &manifest_bytes)
        .context("manifest_write_failed")?;

    if let Some(material) = signing {
        let signature = material.signing_key.sign(&manifest_bytes);
        material
            .verifying_key
            .verify(&manifest_bytes, &signature)
            .context("manifest_signature_verification_failed")?;
        fs::write(
            package_root.join(MANIFEST_SIG_FILE),
            format!(
                "{}\n",
                general_purpose::STANDARD.encode(signature.to_bytes())
            ),
        )
        .context("manifest_signature_write_failed")?;
    } else {
        fs::write(package_root.join(MANIFEST_SIG_FILE), "unsigned_export\n")
            .context("manifest_signature_write_failed")?;
    }

    create_zip_archive(&temp_base, &temp_zip)?;
    let package_sha256 = sha256_file(&temp_zip)?;
    let final_name = format!(
        "axis-evidence-package-v1-{}-{}-{}-{}.zip",
        safe_file_component(&config.tenant),
        safe_file_component(&config.env),
        Utc::now().format("%Y%m%dT%H%M%SZ"),
        &package_id[8..16],
    );
    let final_path = config.output_dir.join(final_name);
    fs::rename(&temp_zip, &final_path).with_context(|| {
        format!(
            "evidence_output_unwritable: failed to move package to {}",
            final_path.display()
        )
    })?;
    guard.commit();
    fs::remove_dir_all(&temp_base).ok();

    Ok(EvidenceExportOutcome {
        package_id,
        package_path: final_path,
        package_sha256,
        signature_mode: if config.signing_key_path.is_some() {
            "signed".to_string()
        } else {
            "unsigned".to_string()
        },
        event_count: chain_report.event_count,
        approval_count: approval_report.approval_count,
    })
}

pub fn verify_manifest_artifacts(root: &Path, manifest: &EvidenceManifest) -> anyhow::Result<()> {
    for artifact in &manifest.artifacts {
        if artifact.path.contains("..") || artifact.path.starts_with('/') {
            bail!("manifest_artifact_path_invalid: {}", artifact.path);
        }
        let actual = sha256_file(root.join(&artifact.path))
            .with_context(|| format!("artifact_hash_failed: {}", artifact.path))?;
        if actual != artifact.sha256 {
            bail!(
                "artifact_hash_mismatch: {} expected {} actual {}",
                artifact.path,
                artifact.sha256,
                actual
            );
        }
    }
    Ok(())
}

pub fn verify_manifest_signature(
    manifest_bytes: &[u8],
    signature_b64: &str,
    verify_key_bytes: &[u8],
) -> anyhow::Result<()> {
    let verify_key = fixed_32(
        &decode_key_bytes(verify_key_bytes)?,
        "invalid_verify_key_length",
    )?;
    let verifying_key = VerifyingKey::from_bytes(&verify_key).context("invalid_verify_key")?;
    let signature_bytes = general_purpose::STANDARD
        .decode(signature_b64.trim())
        .context("invalid_manifest_signature_base64")?;
    let signature = Signature::from_slice(&signature_bytes).context("invalid_signature_length")?;
    verifying_key
        .verify(manifest_bytes, &signature)
        .context("manifest_signature_invalid")
}

fn validate_export_config(config: &EvidenceExportConfig) -> anyhow::Result<()> {
    if config.from > config.to {
        bail!("invalid_time_range: --from must be before or equal to --to");
    }
    if config.tenant.trim().is_empty() {
        bail!("invalid_tenant: tenant is required");
    }
    if config.env.trim().is_empty() {
        bail!("invalid_env: env is required");
    }
    if config.export_raw_sql {
        eprintln!(
            "WARNING: AXIS_EVIDENCE_EXPORT_RAW_SQL=true; raw SQL evidence may be included in the package."
        );
    }
    Ok(())
}

fn read_export_audit_records(
    config: &EvidenceExportConfig,
) -> anyhow::Result<Vec<ExportAuditRecord>> {
    let file = File::open(&config.audit_log_path).with_context(|| {
        format!(
            "audit_log_unreadable: failed to open {}",
            config.audit_log_path.display()
        )
    })?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();

    for (line_index, line) in reader.lines().enumerate() {
        let line_number = line_index + 1;
        let line = line.with_context(|| {
            format!(
                "audit_log_unreadable: failed to read {} at line {}",
                config.audit_log_path.display(),
                line_number
            )
        })?;
        if line.trim().is_empty() {
            continue;
        }

        let raw: Value = serde_json::from_str(&line)
            .with_context(|| format!("audit_log_parse_failed: line {line_number}"))?;
        let object = raw.as_object().ok_or_else(|| {
            anyhow!("audit_log_parse_failed: line {line_number} is not an object")
        })?;
        if !object.contains_key("event_hash") {
            bail!("missing_event_hash: line {line_number}");
        }
        if !object.contains_key("previous_hash") {
            bail!("missing_previous_hash: line {line_number}");
        }

        let original_event: AuditEvent = serde_json::from_value(raw)
            .with_context(|| format!("audit_event_schema_invalid: line {line_number}"))?;
        let timestamp = audit_event_timestamp(&original_event)
            .with_context(|| format!("invalid_event_timestamp: line {line_number}"))?;
        if timestamp < config.from || timestamp > config.to {
            continue;
        }
        if original_event.tenant != config.tenant || original_event.env != config.env {
            continue;
        }

        let mut event = original_event.clone();
        if !config.export_raw_sql {
            event.sql.raw = redact_sql_for_evidence(&event.sql.raw);
            event.sql.params = None;
        }
        let event_hash = event
            .event_hash
            .as_deref()
            .filter(|hash| !hash.is_empty())
            .ok_or_else(|| anyhow!("missing_event_hash: line {line_number}"))?;
        let mut preimage: AuditEvent<&RawValue> = serde_json::from_str(&line)
            .with_context(|| format!("audit_event_schema_invalid: line {line_number}"))?;
        preimage.sql = event.sql.clone();
        let computed = compute_audit_event_hash(&preimage)
            .with_context(|| format!("event_hash_canonicalization_failed: line {line_number}"))?;
        if computed != event_hash {
            if config.export_raw_sql {
                bail!("event_hash_mismatch: line {line_number}");
            }
            bail!("event_hash_requires_raw_sql_export: line {line_number}");
        }

        let event_type = event_type_string(&event);
        let jsonl_value = audit_event_export_value(&event, &event_type, config.export_raw_sql)?;
        records.push(ExportAuditRecord {
            event_type,
            event,
            jsonl_value,
            hash_preimage: to_raw_value(&preimage)?,
        });
    }

    Ok(records)
}

fn audit_event_export_value(
    event: &AuditEvent,
    event_type: &str,
    export_raw_sql: bool,
) -> anyhow::Result<Value> {
    let decision = event
        .decision
        .as_ref()
        .or(event.policy_decision.as_ref())
        .map(serde_json::to_value)
        .transpose()?
        .and_then(|value| value.as_str().map(ToString::to_string))
        .unwrap_or_else(|| "UNKNOWN".to_string());
    let classification = event
        .classification
        .as_ref()
        .map(serde_json::to_value)
        .transpose()?
        .unwrap_or(Value::Null);
    let actor_type = event
        .actor_type
        .as_ref()
        .map(serde_json::to_value)
        .transpose()?
        .unwrap_or(Value::Null);
    let mut value = json!({
        "event_id": &event.event_id,
        "timestamp": if event.timestamp.is_empty() { &event.occurred_at } else { &event.timestamp },
        "event_type": event_type,
        "actor": &event.actor,
        "actor_type": actor_type,
        "app": &event.app,
        "tenant": &event.tenant,
        "env": &event.env,
        "sql_fingerprint": event.sql_fingerprint.as_deref().unwrap_or(&event.sql.fingerprint),
        "classification": classification,
        "decision": decision,
        "execution_status": &event.execution_status,
        "reason": event.reason.as_ref().or(event.reason_code.as_ref()),
        "matched_rule": &event.matched_rule,
        "approval_id": &event.approval_id,
        "policy_id": &event.policy_id,
        "policy_version": &event.policy_version,
        "policy_sha256": &event.policy_sha256,
        "previous_hash": &event.previous_hash,
        "event_hash": &event.event_hash,
        "raw_sql_redacted": redact_sql_for_evidence(&event.sql.raw),
        "hash_preimage": event,
    });
    if export_raw_sql {
        value["raw_sql"] = Value::String(event.sql.raw.clone());
    }
    Ok(value)
}

fn verify_audit_chain_for_records(
    records: &[ExportAuditRecord],
    config: &EvidenceExportConfig,
    active_policy_sha256: &str,
) -> ChainVerificationReport {
    let mut failures = Vec::new();
    let mut previous_hash: Option<String> = None;
    let mut policy_hashes = BTreeSet::new();

    for (index, record) in records.iter().enumerate() {
        let event_id = Some(record.event.event_id.clone());
        let event_hash = match record.event.event_hash.as_deref() {
            Some(hash) if !hash.is_empty() => hash.to_string(),
            _ => {
                failures.push(failure(
                    "missing_event_hash",
                    format!("audit event at exported index {index} is missing event_hash"),
                    event_id.clone(),
                    record.event.approval_id.clone(),
                ));
                continue;
            }
        };

        let computed = serde_json::from_str::<AuditEvent<&RawValue>>(record.hash_preimage.get())
            .and_then(|preimage| compute_audit_event_hash(&preimage));
        match computed {
            Ok(computed) if computed == event_hash => {}
            Ok(_) => failures.push(failure(
                "event_hash_mismatch",
                format!(
                    "audit event {} hash does not match exported hash_preimage",
                    record.event.event_id
                ),
                event_id.clone(),
                record.event.approval_id.clone(),
            )),
            Err(_) => failures.push(failure(
                "event_hash_canonicalization_failed",
                format!(
                    "audit event {} could not be canonicalized",
                    record.event.event_id
                ),
                event_id.clone(),
                record.event.approval_id.clone(),
            )),
        }

        if let Some(expected_previous) = previous_hash.as_deref() {
            if record.event.previous_hash.as_deref() != Some(expected_previous) {
                failures.push(failure(
                    "previous_hash_mismatch",
                    format!(
                        "audit event {} previous_hash does not point to the prior exported event",
                        record.event.event_id
                    ),
                    event_id.clone(),
                    record.event.approval_id.clone(),
                ));
            }
        }
        previous_hash = Some(event_hash);

        if let Some(policy_sha256) = record
            .event
            .policy_sha256
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            if is_decision_event(&record.event) {
                policy_hashes.insert(policy_sha256.to_string());
                if policy_sha256 != active_policy_sha256 {
                    failures.push(failure(
                        "policy_sha256_mismatch",
                        format!(
                            "audit event {} policy_sha256 does not match exported policy",
                            record.event.event_id
                        ),
                        event_id.clone(),
                        record.event.approval_id.clone(),
                    ));
                }
            }
        } else if is_decision_event(&record.event) {
            failures.push(failure(
                "missing_policy_sha256",
                format!(
                    "decision event {} is missing policy_sha256",
                    record.event.event_id
                ),
                event_id.clone(),
                record.event.approval_id.clone(),
            ));
        }

        if index > 0 {
            let previous = &records[index - 1].jsonl_value;
            let current = &record.jsonl_value;
            if let (Some(previous_sequence), Some(current_sequence)) =
                (sequence_number(previous), sequence_number(current))
            {
                if current_sequence != previous_sequence + 1 {
                    failures.push(failure(
                        "missing_sequence",
                        format!(
                            "sequence jumped from {} to {}",
                            previous_sequence, current_sequence
                        ),
                        event_id.clone(),
                        record.event.approval_id.clone(),
                    ));
                }
            }
        }
    }

    if policy_hashes.len() > 1 {
        failures.push(failure(
            "multiple_policy_versions_in_range_not_supported",
            "multiple policy_sha256 values appear in the exported decision window",
            None,
            None,
        ));
    }

    ChainVerificationReport {
        schema: "axis.verification.audit_chain.v1".to_string(),
        verified_at: Utc::now().to_rfc3339(),
        time_range: EvidenceTimeRange {
            from: config.from.to_rfc3339(),
            to: config.to.to_rfc3339(),
        },
        event_count: records.len(),
        chain_verified: failures.is_empty(),
        first_event_id: records.first().map(|record| record.event.event_id.clone()),
        last_event_id: records.last().map(|record| record.event.event_id.clone()),
        first_event_hash: records
            .first()
            .and_then(|record| record.event.event_hash.clone()),
        last_event_hash: records
            .last()
            .and_then(|record| record.event.event_hash.clone()),
        failures,
    }
}

fn select_relevant_approvals(
    approvals: &[ApprovalRecord],
    audit_records: &[ExportAuditRecord],
    config: &EvidenceExportConfig,
) -> Vec<ApprovalRecord> {
    let audit_approval_ids: HashSet<_> = audit_records
        .iter()
        .filter_map(|record| record.event.approval_id.clone())
        .collect();

    approvals
        .iter()
        .filter(|record| record.tenant == config.tenant && record.env == config.env)
        .filter(|record| {
            audit_approval_ids.contains(&record.approval_id)
                || timestamp_in_range(&record.created_at, config)
                || record
                    .resolved_at
                    .as_deref()
                    .is_some_and(|value| timestamp_in_range(value, config))
                || record
                    .execution_started_at
                    .as_deref()
                    .is_some_and(|value| timestamp_in_range(value, config))
                || record
                    .executed_at
                    .as_deref()
                    .is_some_and(|value| timestamp_in_range(value, config))
        })
        .cloned()
        .collect()
}

fn verify_approvals_for_export(
    approvals: &[ApprovalRecord],
    audit_records: &[ExportAuditRecord],
    active_policy_sha256: &str,
) -> ApprovalVerificationReport {
    let mut failures = Vec::new();
    let mut records_by_id = HashMap::new();
    for record in approvals {
        records_by_id.insert(record.approval_id.clone(), record);
    }

    let mut events_by_id = HashMap::new();
    let mut created_events = HashMap::new();
    let mut approved_events = HashSet::new();
    let mut rejected_events = HashSet::new();
    let mut executing_events = HashSet::new();
    let mut executed_events: HashMap<String, usize> = HashMap::new();
    let mut retry_blocked_count = 0usize;

    for audit in audit_records {
        events_by_id.insert(audit.event.event_id.clone(), audit);
        let Some(approval_id) = audit.event.approval_id.clone() else {
            continue;
        };
        match audit.event_type.as_str() {
            "approval_created" => {
                created_events.insert(approval_id, audit.event.event_id.clone());
            }
            "approval_resolved_approved" | "approval_resolved" => {
                if audit_event_approved(&audit.event) == Some(true) {
                    approved_events.insert(approval_id);
                } else if audit_event_approved(&audit.event) == Some(false) {
                    rejected_events.insert(approval_id);
                }
            }
            "approval_resolved_rejected" => {
                rejected_events.insert(approval_id);
            }
            "approval_execution_attempted" => {
                executing_events.insert(approval_id);
            }
            "approval_execution_succeeded" => {
                *executed_events.entry(approval_id).or_insert(0) += 1;
            }
            "approval_retry_blocked" | "approval_stale_execution_detected" => {
                retry_blocked_count += 1;
            }
            _ => {}
        }
    }

    for (approval_id, event_id) in &created_events {
        if !records_by_id.contains_key(approval_id) {
            failures.push(failure(
                "approval_created_without_record",
                format!("approval_created event {event_id} has no durable approval record"),
                Some(event_id.clone()),
                Some(approval_id.clone()),
            ));
        }
    }

    for record in approvals {
        if let Some(created_event_id) = record.created_audit_event_id.as_deref() {
            if !events_by_id.contains_key(created_event_id) {
                failures.push(failure(
                    "created_audit_event_missing",
                    "approval record references missing created_audit_event_id",
                    Some(created_event_id.to_string()),
                    Some(record.approval_id.clone()),
                ));
            }
        }
        if let Some(resolved_event_id) = record.resolved_audit_event_id.as_deref() {
            if !events_by_id.contains_key(resolved_event_id) {
                failures.push(failure(
                    "resolved_audit_event_missing",
                    "approval record references missing resolved_audit_event_id",
                    Some(resolved_event_id.to_string()),
                    Some(record.approval_id.clone()),
                ));
            }
        }

        let execution_count = executed_events
            .get(&record.approval_id)
            .copied()
            .unwrap_or_default();
        if execution_count > 1 {
            failures.push(failure(
                "approval_executed_more_than_once",
                "approval has more than one execution success event",
                None,
                Some(record.approval_id.clone()),
            ));
        }

        let durable_executed =
            record.status == ApprovalStatus::Executed || record.executed_at.is_some();
        if durable_executed {
            if !approved_events.contains(&record.approval_id) && record.resolved_at.is_none() {
                failures.push(failure(
                    "executed_without_prior_approved",
                    "executed approval lacks prior approved state evidence",
                    None,
                    Some(record.approval_id.clone()),
                ));
            }
            if !executing_events.contains(&record.approval_id)
                && record.execution_started_at.is_none()
            {
                failures.push(failure(
                    "executed_without_executing_state",
                    "executed approval lacks prior executing state evidence",
                    None,
                    Some(record.approval_id.clone()),
                ));
            }
            if record.execution_audit_event_id.is_none() {
                failures.push(failure(
                    "execution_audit_event_id_missing",
                    "executed approval is missing execution_audit_event_id",
                    None,
                    Some(record.approval_id.clone()),
                ));
            }
            if let Some(event_id) = record.execution_audit_event_id.as_deref() {
                if !events_by_id.contains_key(event_id) {
                    failures.push(failure(
                        "execution_audit_evidence_missing",
                        "execution_audit_event_id is not present in exported audit evidence",
                        Some(event_id.to_string()),
                        Some(record.approval_id.clone()),
                    ));
                }
            }
            if record.policy_sha256.as_deref() != Some(active_policy_sha256) {
                failures.push(failure(
                    "approval_policy_sha256_mismatch",
                    "executed approval policy_sha256 does not match exported policy",
                    None,
                    Some(record.approval_id.clone()),
                ));
            }
            if let Some(executed_at) = record.executed_at.as_deref() {
                if executed_at > record.expires_at.as_str() {
                    failures.push(failure(
                        "expired_approval_executed",
                        "approval executed after expires_at",
                        None,
                        Some(record.approval_id.clone()),
                    ));
                }
            }
        }

        if record.status == ApprovalStatus::Rejected
            && (durable_executed
                || execution_count > 0
                || executed_events.contains_key(&record.approval_id))
        {
            failures.push(failure(
                "rejected_approval_executed",
                "rejected approval has execution evidence",
                None,
                Some(record.approval_id.clone()),
            ));
        }
        if record.status == ApprovalStatus::Expired && (durable_executed || execution_count > 0) {
            failures.push(failure(
                "expired_approval_executed",
                "expired approval has execution evidence",
                None,
                Some(record.approval_id.clone()),
            ));
        }
        if rejected_events.contains(&record.approval_id) && durable_executed {
            failures.push(failure(
                "rejected_approval_executed",
                "approval has rejected audit evidence and durable execution state",
                None,
                Some(record.approval_id.clone()),
            ));
        }
    }

    let counts = approval_counts(approvals, retry_blocked_count);
    ApprovalVerificationReport {
        schema: "axis.verification.approvals.v1".to_string(),
        verified_at: Utc::now().to_rfc3339(),
        approval_count: counts.approval_count,
        executed_count: counts.executed_count,
        rejected_count: counts.rejected_count,
        expired_count: counts.expired_count,
        manual_review_count: counts.manual_review_count,
        replay_detected_count: counts.replay_detected_count,
        at_most_once_verified: failures.is_empty(),
        concurrent_retry_prevention_evidence: Some(
            "approval_store_sqlite_conditional_status_transition".to_string(),
        ),
        failures,
    }
}

fn approval_counts(
    approvals: &[ApprovalRecord],
    replay_detected_count: usize,
) -> EvidenceManifestApprovals {
    let mut counts = EvidenceManifestApprovals {
        approval_count: approvals.len(),
        replay_detected_count,
        ..EvidenceManifestApprovals::default()
    };
    for record in approvals {
        match record.status {
            ApprovalStatus::Executed => counts.executed_count += 1,
            ApprovalStatus::Rejected => counts.rejected_count += 1,
            ApprovalStatus::Expired => counts.expired_count += 1,
            ApprovalStatus::RequireManualReview => counts.manual_review_count += 1,
            _ => {}
        }
    }
    counts
}

fn approval_export_value(record: &ApprovalRecord, export_raw_sql: bool) -> Value {
    let mut value = json!({
        "approval_id": &record.approval_id,
        "status": record.status,
        "actor": &record.actor,
        "actor_type": &record.actor_type,
        "app": &record.app,
        "tenant": &record.tenant,
        "env": &record.env,
        "sql_fingerprint": &record.sql_fingerprint,
        "raw_sql_redacted": &record.raw_sql_redacted,
        "classification": &record.classification,
        "risk_level": record.risk_level,
        "reason": &record.reason,
        "matched_rule": &record.matched_rule,
        "policy_id": &record.policy_id,
        "policy_version": &record.policy_version,
        "policy_sha256": &record.policy_sha256,
        "created_at": &record.created_at,
        "expires_at": &record.expires_at,
        "resolved_at": &record.resolved_at,
        "resolved_by": &record.resolved_by,
        "resolution_reason": &record.resolution_reason,
        "execution_status": &record.execution_status,
        "execution_started_at": &record.execution_started_at,
        "executed_at": &record.executed_at,
        "execution_audit_event_id": &record.execution_audit_event_id,
        "created_audit_event_id": &record.created_audit_event_id,
        "resolved_audit_event_id": &record.resolved_audit_event_id,
        "execution_failure_reason": &record.execution_failure_reason,
    });
    if export_raw_sql {
        value["raw_sql"] = Value::String(record.context.sql.clone());
    }
    value
}

fn export_metadata_value(
    config: &EvidenceExportConfig,
    package_id: &str,
    exported_at: &str,
    redaction_mode: &str,
    signed: bool,
    package_sha256: Option<String>,
    total_artifacts: usize,
) -> Value {
    json!({
        "schema": "axis.export.metadata.v1",
        "package_id": package_id,
        "exporter_version": "axis-evidence-export-v1",
        "axis_version": env!("CARGO_PKG_VERSION"),
        "hostname": config.instance_id.clone().or_else(detect_hostname),
        "export_command": config.export_command.as_deref().map(redaction::redact_string),
        "exported_by": &config.exported_by,
        "exported_at": exported_at,
        "time_range": {
            "from": config.from.to_rfc3339(),
            "to": config.to.to_rfc3339(),
        },
        "tenant": &config.tenant,
        "env": &config.env,
        "redaction_mode": redaction_mode,
        "signature_mode": if signed { "signed" } else { "unsigned" },
        "signature_status": if signed { "signed" } else { "disabled" },
        "signature_algorithm": if signed { "ed25519" } else { "none" },
        "total_artifacts": total_artifacts,
        "package_sha256": package_sha256,
    })
}

fn artifact(root: &Path, path: &str, artifact_type: &str) -> anyhow::Result<EvidenceArtifact> {
    Ok(EvidenceArtifact {
        path: path.replace('\\', "/"),
        sha256: sha256_file(root.join(path))?,
        artifact_type: artifact_type.to_string(),
    })
}

fn write_jsonl<I>(path: PathBuf, values: I) -> anyhow::Result<()>
where
    I: IntoIterator,
    I::Item: Serialize,
{
    let mut file = File::create(&path)
        .with_context(|| format!("artifact_write_failed: {}", path.display()))?;
    for value in values {
        serde_json::to_writer(&mut file, &value)?;
        file.write_all(b"\n")?;
    }
    file.flush()?;
    Ok(())
}

fn write_pretty_json<T: Serialize>(path: PathBuf, value: &T) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    fs::write(&path, bytes).with_context(|| format!("artifact_write_failed: {}", path.display()))
}

fn create_zip_archive(source_dir: &Path, archive_path: &Path) -> anyhow::Result<()> {
    let file = File::create(archive_path)
        .with_context(|| format!("package_archive_write_failed: {}", archive_path.display()))?;
    let mut zip = ZipWriter::new(file);
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(0o644);

    let mut files = Vec::new();
    collect_files(source_dir, source_dir, &mut files)?;
    files.sort();
    for (relative, absolute) in files {
        let name = relative.replace('\\', "/");
        zip.start_file(name, options)?;
        let mut input = File::open(&absolute)?;
        std::io::copy(&mut input, &mut zip)?;
    }
    zip.finish()?;
    Ok(())
}

fn collect_files(
    root: &Path,
    current: &Path,
    files: &mut Vec<(String, PathBuf)>,
) -> anyhow::Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, files)?;
        } else if path.is_file() {
            let relative = path
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            files.push((relative, path));
        }
    }
    Ok(())
}

fn signing_material_from_config(
    config: &EvidenceExportConfig,
) -> anyhow::Result<Option<SigningMaterial>> {
    let Some(signing_key_path) = config.signing_key_path.as_ref() else {
        if config.allow_unsigned_export {
            return Ok(None);
        }
        bail!("evidence_signing_key_missing: AXIS_EVIDENCE_SIGNING_KEY_PATH is required unless AXIS_EVIDENCE_ALLOW_UNSIGNED_EXPORT=true");
    };

    let material = load_private_signing_key_file(signing_key_path)?;

    if let Some(verify_key_path) = config.verify_key_path.as_ref() {
        let public_key_file = load_public_verify_key_file(verify_key_path)?;
        let verify_bytes = decode_public_key_b64(&public_key_file.public_key_b64)?;
        if verify_bytes != material.verifying_key.to_bytes() {
            bail!("evidence_signing_key_mismatch: signing and verify keys do not match");
        }
        if public_key_file.key_id != material.key_id {
            bail!("evidence_signing_key_mismatch: signing and verify key ids do not match");
        }
    }

    Ok(Some(material))
}

pub fn generate_evidence_keypair() -> anyhow::Result<(EvidencePrivateKeyFile, EvidencePublicKeyFile)>
{
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|error| anyhow!("evidence_key_generation_failed: {error:?}"))?;
    Ok(evidence_keypair_from_seed(seed, Utc::now().to_rfc3339()))
}

pub fn evidence_keypair_from_seed(
    seed: [u8; 32],
    created_at: String,
) -> (EvidencePrivateKeyFile, EvidencePublicKeyFile) {
    let signing_key = SigningKey::from_bytes(&seed);
    let public_key = signing_key.verifying_key().to_bytes();
    let key_id = evidence_key_id_from_public_key(&public_key);
    let public_key_b64 = general_purpose::STANDARD.encode(public_key);
    let private_key = EvidencePrivateKeyFile {
        schema: PRIVATE_KEY_SCHEMA.to_string(),
        algorithm: "ed25519".to_string(),
        key_id: key_id.clone(),
        private_key_seed_b64: general_purpose::STANDARD.encode(seed),
        public_key_b64: public_key_b64.clone(),
        created_at: created_at.clone(),
    };
    let public_key = EvidencePublicKeyFile {
        schema: PUBLIC_KEY_SCHEMA.to_string(),
        algorithm: "ed25519".to_string(),
        key_id,
        public_key_b64,
        created_at,
    };
    (private_key, public_key)
}

pub fn write_evidence_keypair_files(
    out_dir: &Path,
    force: bool,
) -> anyhow::Result<EvidenceKeygenOutcome> {
    fs::create_dir_all(out_dir).with_context(|| {
        format!(
            "key_output_unwritable: failed to create {}",
            out_dir.display()
        )
    })?;
    let private_key_path = out_dir.join(PRIVATE_KEY_FILE_NAME);
    let public_key_path = out_dir.join(PUBLIC_KEY_FILE_NAME);

    if !force {
        if private_key_path.exists() {
            bail!(
                "key_file_exists: {} already exists; pass --force to overwrite",
                private_key_path.display()
            );
        }
        if public_key_path.exists() {
            bail!(
                "key_file_exists: {} already exists; pass --force to overwrite",
                public_key_path.display()
            );
        }
    }

    let (private_key, public_key) = generate_evidence_keypair()?;
    write_pretty_json(private_key_path.clone(), &private_key)?;
    restrict_private_key_file(&private_key_path)?;
    write_pretty_json(public_key_path.clone(), &public_key)?;

    Ok(EvidenceKeygenOutcome {
        private_key_path,
        public_key_path,
        key_id: public_key.key_id,
        public_key_b64: public_key.public_key_b64,
    })
}

fn load_private_signing_key_file(path: &Path) -> anyhow::Result<SigningMaterial> {
    let bytes = fs::read(path)
        .with_context(|| "evidence_signing_key_unreadable: failed to read signing key")?;
    let mut key_file: EvidencePrivateKeyFile = serde_json::from_slice(&bytes)
        .context("evidence_private_key_file_invalid: expected JSON private key file")?;
    if key_file.schema != PRIVATE_KEY_SCHEMA {
        bail!("evidence_private_key_file_invalid: schema must be {PRIVATE_KEY_SCHEMA}");
    }
    if key_file.algorithm != "ed25519" {
        bail!("evidence_private_key_file_invalid: algorithm must be ed25519");
    }

    let seed = decode_private_seed_b64(&key_file.private_key_seed_b64)?;
    let public_key = decode_public_key_b64(&key_file.public_key_b64)?;
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    if verifying_key.to_bytes() != public_key {
        bail!("evidence_private_key_file_invalid: private seed does not match public key");
    }
    key_file.key_id = normalize_key_id(&key_file.key_id, &public_key);

    Ok(SigningMaterial {
        key_id: key_file.key_id,
        signing_key,
        verifying_key,
        public_key_b64: key_file.public_key_b64,
    })
}

pub fn load_public_verify_key_file(path: &Path) -> anyhow::Result<EvidencePublicKeyFile> {
    let bytes = fs::read(path)
        .with_context(|| "evidence_verify_key_unreadable: failed to read verify key")?;
    let mut key_file: EvidencePublicKeyFile = serde_json::from_slice(&bytes)
        .context("evidence_public_key_file_invalid: expected JSON public key file")?;
    if key_file.schema != PUBLIC_KEY_SCHEMA {
        bail!("evidence_public_key_file_invalid: schema must be {PUBLIC_KEY_SCHEMA}");
    }
    if key_file.algorithm != "ed25519" {
        bail!("evidence_public_key_file_invalid: algorithm must be ed25519");
    }
    let public_key = decode_public_key_b64(&key_file.public_key_b64)?;
    VerifyingKey::from_bytes(&public_key).context("evidence_public_key_file_invalid")?;
    key_file.key_id = normalize_key_id(&key_file.key_id, &public_key);
    Ok(key_file)
}

pub fn evidence_key_id_from_public_key(public_key: &[u8; 32]) -> String {
    let digest = format!("{:x}", Sha256::digest(public_key));
    format!("axis-ed25519-{}", &digest[..16])
}

fn normalize_key_id(configured: &str, public_key: &[u8; 32]) -> String {
    let trimmed = configured.trim();
    if trimmed.is_empty() {
        evidence_key_id_from_public_key(public_key)
    } else {
        trimmed.to_string()
    }
}

fn decode_private_seed_b64(value: &str) -> anyhow::Result<[u8; 32]> {
    fixed_32(
        &general_purpose::STANDARD.decode(value.trim()).context(
            "evidence_private_key_file_invalid: private_key_seed_b64 is not valid base64",
        )?,
        "evidence_private_key_file_invalid: private_key_seed_b64 must decode to 32 bytes",
    )
}

fn decode_public_key_b64(value: &str) -> anyhow::Result<[u8; 32]> {
    fixed_32(
        &general_purpose::STANDARD
            .decode(value.trim())
            .context("evidence_public_key_file_invalid: public_key_b64 is not valid base64")?,
        "evidence_public_key_file_invalid: public_key_b64 must decode to 32 bytes",
    )
}

fn fixed_32(bytes: &[u8], reason: &'static str) -> anyhow::Result<[u8; 32]> {
    bytes.try_into().map_err(|_| anyhow!(reason))
}

fn decode_key_bytes(bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
    if matches!(bytes.len(), 32 | 64) && bytes.iter().any(|byte| *byte == 0 || *byte > 0x7f) {
        return Ok(bytes.to_vec());
    }

    let text = std::str::from_utf8(bytes)
        .map(str::trim)
        .unwrap_or_default()
        .trim_matches('"')
        .trim();
    if text.is_empty() {
        bail!("empty_key_material");
    }
    if text.len().is_multiple_of(2) && text.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return decode_hex(text);
    }
    if let Ok(decoded) = general_purpose::STANDARD.decode(text) {
        return Ok(decoded);
    }
    if matches!(bytes.len(), 32 | 64) {
        return Ok(bytes.to_vec());
    }
    bail!("unsupported_key_material_format")
}

fn decode_hex(text: &str) -> anyhow::Result<Vec<u8>> {
    let mut output = Vec::with_capacity(text.len() / 2);
    for index in (0..text.len()).step_by(2) {
        let byte = u8::from_str_radix(&text[index..index + 2], 16).context("invalid_hex_key")?;
        output.push(byte);
    }
    Ok(output)
}

#[cfg(unix)]
fn restrict_private_key_file(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(path, permissions)?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_private_key_file(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

fn sha256_file(path: impl AsRef<Path>) -> anyhow::Result<String> {
    let mut file = File::open(path.as_ref())?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn audit_event_timestamp(event: &AuditEvent) -> anyhow::Result<DateTime<Utc>> {
    let raw = if !event.timestamp.trim().is_empty() {
        event.timestamp.as_str()
    } else if !event.occurred_at.trim().is_empty() {
        event.occurred_at.as_str()
    } else {
        event.recorded_at.as_str()
    };
    Ok(DateTime::parse_from_rfc3339(raw)?.with_timezone(&Utc))
}

fn event_type_string(event: &AuditEvent) -> String {
    serde_json::to_value(event.event_type)
        .ok()
        .and_then(|value| value.as_str().map(ToString::to_string))
        .unwrap_or_else(|| "audit_event".to_string())
}

fn is_decision_event(event: &AuditEvent) -> bool {
    event.decision.is_some() || event.policy_decision.is_some()
}

fn audit_event_approved(event: &AuditEvent) -> Option<bool> {
    event.payload.get("approved").and_then(Value::as_bool)
}

fn timestamp_in_range(value: &str, config: &EvidenceExportConfig) -> bool {
    DateTime::parse_from_rfc3339(value)
        .map(|timestamp| {
            let timestamp = timestamp.with_timezone(&Utc);
            timestamp >= config.from && timestamp <= config.to
        })
        .unwrap_or(false)
}

fn sequence_number(value: &Value) -> Option<i64> {
    value
        .get("sequence_number")
        .or_else(|| value.get("sequence"))
        .and_then(Value::as_i64)
}

fn failure(
    code: impl Into<String>,
    message: impl Into<String>,
    event_id: Option<String>,
    approval_id: Option<String>,
) -> VerificationFailure {
    VerificationFailure {
        code: code.into(),
        message: message.into(),
        event_id,
        approval_id,
    }
}

fn first_failure_code(failures: &[VerificationFailure]) -> String {
    failures
        .first()
        .map(|failure| failure.code.clone())
        .unwrap_or_else(|| "unknown".to_string())
}

fn safe_file_component(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
                ch
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

fn detect_hostname() -> Option<String> {
    env::var("AXIS_INSTANCE_ID")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| env::var("HOSTNAME").ok())
        .or_else(|| env::var("COMPUTERNAME").ok())
        .filter(|value| !value.trim().is_empty())
}

fn readme_verify(signing: Option<&SigningMaterial>, signed_at: Option<&str>) -> String {
    let signature_section = if let Some(material) = signing {
        format!(
            r#"## Signature Status

This package is signed.

- Signature Mode: Ed25519 Signed
- Key ID: {key_id}
- Signed At: {signed_at}
- Signed Object: `{manifest_file}`
- Detached Signature: `{sig_file}`

The signature authenticates the canonical manifest JSON bytes. The manifest then verifies package integrity through SHA-256 hashes for every artifact. The signature does not certify the business meaning of the PDF; the PDF is explanatory only.

Verify with a public key file:

```powershell
python scripts\axis_evidence_bundle_verify.py --bundle <package.zip> --require-signature --public-key-file <public_key.json>
```

Verify with direct public key base64:

```powershell
python scripts\axis_evidence_bundle_verify.py --bundle <package.zip> --require-signature --public-key-b64 <PUBLIC_KEY>
```

Private signing keys must never be shared, copied into tickets, included in evidence packages, or pasted into logs.
"#,
            key_id = material.key_id,
            signed_at = signed_at.unwrap_or("n/a"),
            manifest_file = MANIFEST_FILE,
            sig_file = MANIFEST_SIG_FILE
        )
    } else {
        r#"## Signature Status

This package is unsigned.

Unsigned packages are for local development/test only. They can verify artifact hashes but cannot prove package origin. Do not use unsigned packages as final auditor/customer evidence.

Verify artifact hashes without requiring a signature:

```powershell
python scripts\axis_evidence_bundle_verify.py --bundle <package.zip>
```
"#
        .to_string()
    };

    format!(
        r#"# AXIS Evidence Package v1 Verification

This package contains audit events, approval records, the active policy snapshot, verification reports, a manifest, and `AXIS_EVIDENCE_SUMMARY.pdf`.

ZIP proves.
PDF explains.
Manifest verifies.
Signature authenticates.

The PDF is a human-readable summary only. It explains the package but does not replace manifest hash verification or manifest signature verification.

{signature_section}

Start with `axis-evidence-manifest.v1.json`. Recompute SHA-256 for each artifact path and compare it with the manifest `artifacts` list. Then verify `axis-evidence-manifest.v1.sig` against the canonical manifest JSON bytes with the AXIS Ed25519 public verification key.

Canonicalization rule: the exporter builds the final manifest with signature metadata, excluding the detached signature bytes themselves. It canonicalizes that final manifest as JSON with sorted object keys and compact separators, signs those bytes, and writes the base64 Ed25519 signature to `axis-evidence-manifest.v1.sig`. The verifier parses the manifest and applies the same canonical JSON rule before signature verification.

Audit events are in `audit-events.jsonl`. Each line contains inspectable fields plus `hash_preimage`, the redacted audit object whose SHA-256 hash is recorded as `event_hash`. `previous_hash` links each exported event to the prior exported event hash.

Approval evidence is in `approvals.jsonl`. Check `verification/approval-verification-report.json` first: it verifies durable approval records, approval resolution state, execution audit evidence, and at-most-once execution.

`policy/policy_manifest.json` identifies the active policy file. `policy_sha256` is the SHA-256 of the exported policy snapshot; decision and approval evidence must reference the same hash.

Recommended order:

1. Verify manifest signature.
2. Verify every artifact SHA-256 from the manifest.
3. Review `verification/chain-verification-report.json`.
4. Review `verification/approval-verification-report.json`.
5. Confirm the exported policy hash matches decision and approval records.
"#
    )
}

struct TempExportGuard {
    temp_dir: PathBuf,
    temp_zip: PathBuf,
    committed: bool,
}

impl TempExportGuard {
    fn new(temp_dir: PathBuf, temp_zip: PathBuf) -> Self {
        Self {
            temp_dir,
            temp_zip,
            committed: false,
        }
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for TempExportGuard {
    fn drop(&mut self) {
        if !self.committed {
            fs::remove_dir_all(&self.temp_dir).ok();
            fs::remove_file(&self.temp_zip).ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Read;

    use base64::engine::general_purpose;
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use zip::ZipArchive;

    use super::*;
    use crate::approval::store::{ApprovalDecision, ApprovalRetryProof};
    use crate::audit::logger::{
        approval_execution_attempted_event, approval_execution_succeeded_event,
        approval_resolved_state_event, decision_made_event, request_received_event, AuditLogger,
    };
    use crate::audit::verifier::test_support::request_context;
    use crate::policy::loader::ApprovalPolicy;
    use crate::policy::types::{Decision, DecisionExplain, RiskLevel};

    #[test]
    fn manifest_canonicalization_is_stable() {
        let left = json!({"b": 2, "a": {"d": 4, "c": 3}});
        let right = json!({"a": {"c": 3, "d": 4}, "b": 2});

        assert_eq!(
            canonical_json_bytes(&left).expect("left"),
            canonical_json_bytes(&right).expect("right")
        );
    }

    #[test]
    fn manifest_artifact_hash_detects_modified_artifact() {
        let dir = temp_dir("axis-manifest-artifact");
        fs::write(dir.join("audit-events.jsonl"), "{}\n").expect("write artifact");
        let mut manifest = minimal_manifest();
        manifest.artifacts =
            vec![artifact(&dir, "audit-events.jsonl", "axis.audit.events").expect("artifact")];

        verify_manifest_artifacts(&dir, &manifest).expect("valid artifact");
        fs::write(dir.join("audit-events.jsonl"), "{\"tampered\":true}\n")
            .expect("tamper artifact");

        assert!(verify_manifest_artifacts(&dir, &manifest).is_err());
    }

    #[test]
    fn manifest_signature_verifies_and_detects_tampering() {
        let secret = [9u8; 32];
        let signing_key = SigningKey::from_bytes(&secret);
        let manifest = minimal_manifest();
        let bytes = canonical_json_bytes(&serde_json::to_value(&manifest).unwrap()).unwrap();
        let signature = signing_key.sign(&bytes);
        let signature_b64 = general_purpose::STANDARD.encode(signature.to_bytes());

        verify_manifest_signature(
            &bytes,
            &signature_b64,
            &signing_key.verifying_key().to_bytes(),
        )
        .expect("signature valid");

        let mut tampered = bytes.clone();
        tampered.push(b'\n');
        assert!(verify_manifest_signature(
            &tampered,
            &signature_b64,
            &signing_key.verifying_key().to_bytes(),
        )
        .is_err());
    }

    #[test]
    fn audit_chain_valid_chain_passes_and_broken_previous_hash_fails() {
        let fixture = package_fixture();
        let logger = AuditLogger::new(&fixture.audit_log).expect("audit logger");
        logger
            .log(request_received_event(&request_context(1)))
            .expect("event 1");
        logger
            .log(request_received_event(&request_context(2)))
            .expect("event 2");
        let mut config = fixture.config();

        let records = read_export_audit_records(&config).expect("read audit records");
        let report = verify_audit_chain_for_records(&records, &config, &fixture.policy_sha);
        assert!(report.chain_verified);

        let mut lines: Vec<Value> = fs::read_to_string(&fixture.audit_log)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        lines[1]["previous_hash"] = json!("0".repeat(64));
        fs::write(
            &fixture.audit_log,
            lines
                .iter()
                .map(|value| serde_json::to_string(value).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .unwrap();
        config.allow_broken_chain_export = true;
        assert!(read_export_audit_records(&config).is_err());
    }

    #[test]
    fn missing_policy_sha256_on_decision_event_fails_chain_report() {
        let fixture = package_fixture();
        let logger = AuditLogger::new(&fixture.audit_log).expect("audit logger");
        let context = request_context(1);
        let explain = DecisionExplain::new(
            Decision::Allow,
            "unit_allow",
            "unit.rule",
            "1.0.0",
            RiskLevel::Low,
            "unit test",
            context.classification_summary(),
        );
        logger
            .log(decision_made_event(
                &context,
                &crate::policy::evaluator::EvaluationResult {
                    decision: Decision::Allow,
                    policy_decision: Decision::Allow,
                    reason_code: explain.reason_code.clone(),
                    policy_version: explain.policy_version.clone(),
                    matched_rule: explain.matched_rule.clone(),
                    matched_rule_id: Some(explain.matched_rule.clone()),
                    risk_level: explain.risk_level,
                    risk_tags: vec![],
                    classification: explain.classification.clone(),
                    explanation: explain.explanation.clone(),
                    operating_mode: crate::config::OperatingMode::Enforce,
                    policy_id: None,
                    policy_sha256: None,
                    effective_policy_id: None,
                    approval: None,
                },
            ))
            .expect("decision event");
        let config = fixture.config();

        let records = read_export_audit_records(&config).expect("read audit records");
        let report = verify_audit_chain_for_records(&records, &config, &fixture.policy_sha);

        assert!(!report.chain_verified);
        assert!(report
            .failures
            .iter()
            .any(|failure| failure.code == "missing_policy_sha256"));
    }

    #[test]
    fn missing_signing_key_fails_unless_unsigned_allowed() {
        let fixture = package_fixture();
        let mut config = fixture.config();
        config.allow_unsigned_export = false;
        config.signing_key_path = None;

        assert!(signing_material_from_config(&config).is_err());
        config.allow_unsigned_export = true;
        assert!(signing_material_from_config(&config).unwrap().is_none());
    }

    #[test]
    fn keygen_writes_json_key_files_and_refuses_overwrite_without_force() {
        let dir = temp_dir("axis-evidence-keygen");
        let outcome = write_evidence_keypair_files(&dir, false).expect("keygen");

        assert_eq!(outcome.private_key_path, dir.join(PRIVATE_KEY_FILE_NAME));
        assert_eq!(outcome.public_key_path, dir.join(PUBLIC_KEY_FILE_NAME));
        assert!(outcome.private_key_path.exists());
        assert!(outcome.public_key_path.exists());

        let private_key: EvidencePrivateKeyFile =
            serde_json::from_slice(&fs::read(&outcome.private_key_path).unwrap()).unwrap();
        let public_key: EvidencePublicKeyFile =
            serde_json::from_slice(&fs::read(&outcome.public_key_path).unwrap()).unwrap();
        assert_eq!(private_key.schema, PRIVATE_KEY_SCHEMA);
        assert_eq!(public_key.schema, PUBLIC_KEY_SCHEMA);
        assert_eq!(private_key.algorithm, "ed25519");
        assert_eq!(public_key.algorithm, "ed25519");
        assert_eq!(private_key.key_id, public_key.key_id);
        assert_eq!(private_key.public_key_b64, public_key.public_key_b64);
        assert_eq!(outcome.key_id, public_key.key_id);
        assert_eq!(outcome.public_key_b64, public_key.public_key_b64);

        let seed = decode_private_seed_b64(&private_key.private_key_seed_b64).unwrap();
        let derived = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        assert_eq!(
            general_purpose::STANDARD.encode(derived),
            public_key.public_key_b64
        );

        let overwrite_error =
            write_evidence_keypair_files(&dir, false).expect_err("must refuse overwrite");
        assert!(overwrite_error.to_string().contains("key_file_exists"));
        write_evidence_keypair_files(&dir, true).expect("force overwrite");
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn invalid_private_key_json_fails_signing_configuration() {
        let fixture = package_fixture();
        let signing_key_path = fixture.dir.join(PRIVATE_KEY_FILE_NAME);
        fs::write(
            &signing_key_path,
            serde_json::to_vec_pretty(&json!({
                "schema": PRIVATE_KEY_SCHEMA,
                "algorithm": "ed25519",
                "key_id": "bad",
                "private_key_seed_b64": "not-base64",
                "public_key_b64": "not-base64",
                "created_at": "2026-05-18T00:00:00Z"
            }))
            .unwrap(),
        )
        .unwrap();
        let mut config = fixture.config();
        config.allow_unsigned_export = false;
        config.signing_key_path = Some(signing_key_path);

        let error = signing_material_from_config(&config).expect_err("invalid private key");
        assert!(error
            .to_string()
            .contains("evidence_private_key_file_invalid"));
    }

    #[test]
    fn signed_export_zip_contains_verifiable_manifest_and_artifacts() {
        let fixture = package_fixture();
        let logger = AuditLogger::new(&fixture.audit_log).expect("audit logger");
        logger
            .log(request_received_event(&request_context(1)))
            .expect("event");
        let secret = [7u8; 32];
        let signing_key = SigningKey::from_bytes(&secret);
        let (private_key, public_key) =
            evidence_keypair_from_seed(secret, "2026-05-18T00:00:00Z".to_string());
        let signing_key_path = fixture.dir.join(PRIVATE_KEY_FILE_NAME);
        let verify_key_path = fixture.dir.join(PUBLIC_KEY_FILE_NAME);
        write_pretty_json(signing_key_path.clone(), &private_key).unwrap();
        write_pretty_json(verify_key_path.clone(), &public_key).unwrap();
        let mut config = fixture.config();
        config.allow_unsigned_export = false;
        config.signing_key_path = Some(signing_key_path);
        config.verify_key_path = Some(verify_key_path);

        let outcome = export_evidence_package(config).expect("export package");

        assert!(outcome.package_path.exists());
        assert_eq!(outcome.signature_mode, "signed");
        assert!(!outcome.package_sha256.is_empty());
        let file = File::open(&outcome.package_path).unwrap();
        let mut archive = ZipArchive::new(file).unwrap();
        let manifest_bytes = zip_entry_bytes(
            &mut archive,
            &format!("{EVIDENCE_PACKAGE_ROOT}/{MANIFEST_FILE}"),
        );
        let signature = String::from_utf8(zip_entry_bytes(
            &mut archive,
            &format!("{EVIDENCE_PACKAGE_ROOT}/{MANIFEST_SIG_FILE}"),
        ))
        .unwrap();
        verify_manifest_signature(
            &manifest_bytes,
            &signature,
            &signing_key.verifying_key().to_bytes(),
        )
        .expect("manifest signature verifies");
        let manifest: EvidenceManifest = serde_json::from_slice(&manifest_bytes).unwrap();
        assert_eq!(manifest.signature["signed"], json!(true));
        assert_eq!(manifest.signature["algorithm"], json!("ed25519"));
        assert_eq!(manifest.signature["signature_algorithm"], json!("ed25519"));
        assert_eq!(manifest.signature["signature_status"], json!("signed"));
        assert_eq!(manifest.signature["key_id"], json!(public_key.key_id));
        assert_eq!(manifest.signature["kid"], json!(public_key.key_id));
        assert_eq!(
            manifest.signature["public_key_b64"],
            json!(public_key.public_key_b64)
        );
        assert!(manifest.artifacts.iter().any(|artifact| {
            artifact.path == SUMMARY_PDF_FILE
                && artifact.artifact_type == "axis.evidence.summary_pdf"
        }));
        for artifact in manifest.artifacts {
            let bytes = zip_entry_bytes(
                &mut archive,
                &format!("{EVIDENCE_PACKAGE_ROOT}/{}", artifact.path),
            );
            let actual = format!("{:x}", Sha256::digest(&bytes));
            assert_eq!(actual, artifact.sha256, "{}", artifact.path);
        }
    }

    #[test]
    fn unsigned_export_includes_summary_pdf_with_manifest_hash_and_expected_content() {
        let fixture = package_fixture();
        let logger = AuditLogger::new(&fixture.audit_log).expect("audit logger");
        let context = request_context(1);
        logger.log(request_received_event(&context)).expect("event");
        let config = fixture.config();

        let outcome = export_evidence_package(config).expect("export package");

        let file = File::open(&outcome.package_path).unwrap();
        let mut archive = ZipArchive::new(file).unwrap();
        let manifest_bytes = zip_entry_bytes(
            &mut archive,
            &format!("{EVIDENCE_PACKAGE_ROOT}/{MANIFEST_FILE}"),
        );
        let manifest: EvidenceManifest = serde_json::from_slice(&manifest_bytes).unwrap();
        assert_eq!(manifest.signature["algorithm"], json!("none"));
        assert_eq!(manifest.signature["signature_algorithm"], json!("none"));
        assert_eq!(manifest.signature["signature_status"], json!("disabled"));
        assert_eq!(manifest.signature["signed"], json!(false));
        assert_eq!(manifest.signature["kid"], serde_json::Value::Null);
        let pdf_artifact = manifest
            .artifacts
            .iter()
            .find(|artifact| artifact.path == SUMMARY_PDF_FILE)
            .expect("summary pdf artifact");
        assert_eq!(pdf_artifact.artifact_type, "axis.evidence.summary_pdf");

        let pdf_bytes = zip_entry_bytes(
            &mut archive,
            &format!("{EVIDENCE_PACKAGE_ROOT}/{SUMMARY_PDF_FILE}"),
        );
        assert!(pdf_bytes.len() > 1024);
        assert_eq!(
            format!("{:x}", Sha256::digest(&pdf_bytes)),
            pdf_artifact.sha256
        );

        let pdf_text = String::from_utf8_lossy(&pdf_bytes);
        assert!(pdf_text.contains("AXIS Evidence Summary Report"));
        assert!(pdf_text.contains(&manifest.package_id));
        assert!(pdf_text.contains("tenant-a"));
        assert!(pdf_text.contains("prod"));
        assert!(pdf_text.contains("prod-main"));
        assert!(pdf_text.contains(&fixture.policy_sha));
        assert!(pdf_text.contains("Event Count"));
        assert!(pdf_text.contains("Approval Count"));
        assert!(pdf_text.contains("This package is unsigned."));
        assert!(pdf_text.contains(&context.sql_fingerprint));
        assert!(!pdf_text.contains("Raw SQL export was enabled."));
        assert!(!pdf_text.contains("alice"));
    }

    #[test]
    fn raw_sql_export_adds_summary_warning_without_printing_raw_sql() {
        let fixture = package_fixture();
        let context = request_context(42);
        let mut event = request_received_event(&context);
        event.previous_hash = None;
        event.event_hash = None;
        event.sql.raw = context.sql.clone();
        event.sql.params = context.params.clone();
        let hash = compute_audit_event_hash(&event).unwrap();
        event.event_hash = Some(hash);
        fs::write(
            &fixture.audit_log,
            serde_json::to_string(&event).unwrap() + "\n",
        )
        .unwrap();
        let mut config = fixture.config();
        config.export_raw_sql = true;

        let outcome = export_evidence_package(config).expect("export package");

        let file = File::open(&outcome.package_path).unwrap();
        let mut archive = ZipArchive::new(file).unwrap();
        let pdf_bytes = zip_entry_bytes(
            &mut archive,
            &format!("{EVIDENCE_PACKAGE_ROOT}/{SUMMARY_PDF_FILE}"),
        );
        let pdf_text = String::from_utf8_lossy(&pdf_bytes);
        assert!(pdf_text
            .contains("Raw SQL export was enabled. Handle this report as sensitive evidence."));
        assert!(pdf_text.contains(&context.sql_fingerprint));
        assert!(!pdf_text.contains("alice"));
    }

    #[test]
    fn failed_export_does_not_leave_final_signed_package() {
        let fixture = package_fixture();
        let mut config = fixture.config();
        config.allow_unsigned_export = false;
        config.signing_key_path = None;

        assert!(export_evidence_package(config).is_err());
        let zip_count = fs::read_dir(&fixture.output_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().and_then(|ext| ext.to_str()) == Some("zip"))
            .count();
        assert_eq!(zip_count, 0);
    }

    #[test]
    fn summary_pdf_generation_failure_does_not_leave_final_signed_package() {
        let fixture = package_fixture();
        let logger = AuditLogger::new(&fixture.audit_log).expect("audit logger");
        logger
            .log(request_received_event(&request_context(1)))
            .expect("event");
        fs::write(
            fixture
                .output_dir
                .join(".force-summary-pdf-generation-failure"),
            "1",
        )
        .unwrap();
        let secret = [3u8; 32];
        let signing_key = SigningKey::from_bytes(&secret);
        let (private_key, public_key) =
            evidence_keypair_from_seed(secret, "2026-05-18T00:00:00Z".to_string());
        assert_eq!(
            public_key.public_key_b64,
            general_purpose::STANDARD.encode(signing_key.verifying_key().to_bytes())
        );
        let signing_key_path = fixture.dir.join(PRIVATE_KEY_FILE_NAME);
        let verify_key_path = fixture.dir.join(PUBLIC_KEY_FILE_NAME);
        write_pretty_json(signing_key_path.clone(), &private_key).unwrap();
        write_pretty_json(verify_key_path.clone(), &public_key).unwrap();
        let mut config = fixture.config();
        config.allow_unsigned_export = false;
        config.signing_key_path = Some(signing_key_path);
        config.verify_key_path = Some(verify_key_path);

        let error = export_evidence_package(config).expect_err("pdf failure should stop export");

        assert!(error
            .to_string()
            .contains("summary_pdf_generation_failed_for_test"));
        let zip_count = fs::read_dir(&fixture.output_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().and_then(|ext| ext.to_str()) == Some("zip"))
            .count();
        assert_eq!(zip_count, 0);
    }

    #[test]
    fn redaction_preserves_fingerprint_and_requires_raw_flag_for_raw_preimage() {
        let fixture = package_fixture();
        let context = request_context(42);
        let mut event = request_received_event(&context);
        event.previous_hash = None;
        event.event_hash = None;
        event.sql.raw = context.sql.clone();
        event.sql.params = context.params.clone();
        let hash = compute_audit_event_hash(&event).unwrap();
        event.event_hash = Some(hash);
        fs::write(
            &fixture.audit_log,
            serde_json::to_string(&event).unwrap() + "\n",
        )
        .unwrap();

        let mut config = fixture.config();
        let error = read_export_audit_records(&config).expect_err("raw preimage should fail");
        assert!(error
            .to_string()
            .contains("event_hash_requires_raw_sql_export"));

        config.export_raw_sql = true;
        let records = read_export_audit_records(&config).expect("raw export enabled");
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].jsonl_value["sql_fingerprint"],
            json!(context.sql_fingerprint)
        );
        assert!(records[0].jsonl_value["raw_sql_redacted"]
            .as_str()
            .unwrap()
            .contains("$1"));
        assert!(records[0].jsonl_value["raw_sql"]
            .as_str()
            .unwrap()
            .contains("alice"));
    }

    #[test]
    fn executed_approval_with_valid_lifecycle_passes() {
        let fixture = package_fixture();
        let (record, audit_records) = executed_approval_fixture(&fixture.policy_sha);

        let report = verify_approvals_for_export(&[record], &audit_records, &fixture.policy_sha);

        assert!(report.at_most_once_verified);
        assert!(report.failures.is_empty());
        assert_eq!(report.executed_count, 1);
    }

    #[test]
    fn approval_double_execute_rejected_expired_and_policy_mismatch_fail() {
        let fixture = package_fixture();
        let (record, mut audit_records) = executed_approval_fixture(&fixture.policy_sha);
        let duplicate = audit_records
            .iter()
            .find(|record| record.event_type == "approval_execution_succeeded")
            .unwrap()
            .clone();
        audit_records.push(duplicate);

        let report = verify_approvals_for_export(
            std::slice::from_ref(&record),
            &audit_records,
            &fixture.policy_sha,
        );
        assert!(report
            .failures
            .iter()
            .any(|failure| failure.code == "approval_executed_more_than_once"));

        let mut rejected = record.clone();
        rejected.status = ApprovalStatus::Rejected;
        let report =
            verify_approvals_for_export(&[rejected], &audit_records[..3], &fixture.policy_sha);
        assert!(report
            .failures
            .iter()
            .any(|failure| failure.code == "rejected_approval_executed"));

        let mut expired = record.clone();
        expired.status = ApprovalStatus::Expired;
        let report =
            verify_approvals_for_export(&[expired], &audit_records[..3], &fixture.policy_sha);
        assert!(report
            .failures
            .iter()
            .any(|failure| failure.code == "expired_approval_executed"));

        let mut mismatch = record;
        mismatch.policy_sha256 = Some("1".repeat(64));
        let report =
            verify_approvals_for_export(&[mismatch], &audit_records[..3], &fixture.policy_sha);
        assert!(report
            .failures
            .iter()
            .any(|failure| failure.code == "approval_policy_sha256_mismatch"));
    }

    fn minimal_manifest() -> EvidenceManifest {
        EvidenceManifest {
            schema: EVIDENCE_PACKAGE_SCHEMA.to_string(),
            package_id: "pkg".to_string(),
            exported_at: "2026-05-18T00:00:00Z".to_string(),
            axis_version: "test".to_string(),
            environment: "test".to_string(),
            tenant: "tenant-a".to_string(),
            redaction_mode: "redacted".to_string(),
            time_range: EvidenceTimeRange {
                from: "2026-05-18T00:00:00Z".to_string(),
                to: "2026-05-18T01:00:00Z".to_string(),
            },
            policy: EvidenceManifestPolicy {
                policy_id: "policy".to_string(),
                policy_version: "1.0.0".to_string(),
                policy_sha256: "0".repeat(64),
                manifest_sha256: "1".repeat(64),
            },
            audit_chain: EvidenceManifestAuditChain {
                first_event_hash: None,
                last_event_hash: None,
                event_count: 0,
                chain_verified: true,
            },
            approvals: EvidenceManifestApprovals::default(),
            artifacts: vec![],
            signature: json!({
                "algorithm": "ed25519",
                "signed_object": MANIFEST_FILE,
                "signature_file": MANIFEST_SIG_FILE
            }),
        }
    }

    struct PackageFixture {
        dir: PathBuf,
        audit_log: PathBuf,
        approval_db: PathBuf,
        policy_dir: PathBuf,
        policy_manifest: PathBuf,
        output_dir: PathBuf,
        policy_sha: String,
    }

    impl PackageFixture {
        fn config(&self) -> EvidenceExportConfig {
            EvidenceExportConfig {
                audit_log_path: self.audit_log.clone(),
                approval_db_path: self.approval_db.clone(),
                policy_dir: self.policy_dir.clone(),
                policy_manifest_path: self.policy_manifest.clone(),
                output_dir: self.output_dir.clone(),
                from: DateTime::parse_from_rfc3339("2000-01-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc),
                to: DateTime::parse_from_rfc3339("2100-01-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc),
                tenant: "tenant-a".to_string(),
                env: "prod".to_string(),
                exported_by: Some("unit-test".to_string()),
                export_command: Some("unit-test".to_string()),
                export_raw_sql: false,
                allow_unsigned_export: true,
                allow_broken_chain_export: false,
                signing_key_path: None,
                verify_key_path: None,
                instance_id: Some("unit-test".to_string()),
            }
        }
    }

    impl Drop for PackageFixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.dir).ok();
        }
    }

    fn package_fixture() -> PackageFixture {
        let dir = temp_dir("axis-evidence-package");
        let policy_dir = dir.join("policies");
        let output_dir = dir.join("exports");
        fs::create_dir_all(&policy_dir).unwrap();
        fs::create_dir_all(&output_dir).unwrap();
        let policy = policy_value();
        let policy_bytes = serde_json::to_vec_pretty(&policy).unwrap();
        let policy_sha = crate::policy::manifest::compute_sha256_hex(&policy_bytes);
        fs::write(policy_dir.join("prod_main.json"), &policy_bytes).unwrap();
        let policy_manifest = policy_dir.join("policy_manifest.json");
        fs::write(
            &policy_manifest,
            serde_json::to_vec_pretty(&json!({
                "manifest_version": 1,
                "active_policy": "prod_main.json",
                "policy_id": "prod-main",
                "policy_version": "1.0.0",
                "sha256": &policy_sha,
            }))
            .unwrap(),
        )
        .unwrap();
        let approval_db = dir.join("approvals.sqlite");
        ApprovalStore::new(&approval_db).expect("approval db");
        let audit_log = dir.join("audit.wal");
        PackageFixture {
            dir,
            audit_log,
            approval_db,
            policy_dir,
            policy_manifest,
            output_dir,
            policy_sha,
        }
    }

    fn policy_value() -> Value {
        json!({
            "schema_version": "1.0",
            "policy_version": "1.0.0",
            "defaults": {"read": "ALLOW", "write": "BLOCK", "ddl": "REQUIRE_APPROVAL"},
            "write_rules": [
                {
                    "id": "prod.delete_without_where",
                    "enabled": true,
                    "match": {"env": ["prod"], "operation": ["DELETE"], "risk_signals": ["delete_without_where"]},
                    "decision": "BLOCK",
                    "reason_code": "bulk_delete_without_where"
                },
                {
                    "id": "prod.bulk_update",
                    "enabled": true,
                    "match": {"env": ["prod"], "operation": ["UPDATE"], "scope": ["batch"]},
                    "decision": "REQUIRE_APPROVAL",
                    "reason_code": "bulk_update_requires_approval"
                },
                {
                    "id": "prod.bulk_delete",
                    "enabled": true,
                    "match": {"env": ["prod"], "operation": ["DELETE"], "scope": ["batch"]},
                    "decision": "REQUIRE_APPROVAL",
                    "reason_code": "bulk_delete_requires_approval"
                },
                {
                    "id": "prod.allow_single_order_update",
                    "enabled": true,
                    "match": {
                        "env": ["prod"],
                        "app": ["webapp"],
                        "tenant": ["acme"],
                        "role": ["admin"],
                        "operation": ["UPDATE"],
                        "scope": ["single"],
                        "target": {"db": ["prod_main"], "schema": ["public"], "table": ["orders"]}
                    },
                    "decision": "ALLOW",
                    "reason_code": "write_allowed"
                }
            ],
            "risk_tags": []
        })
    }

    fn temp_dir(prefix: &str) -> PathBuf {
        let path = env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn approval_explain(
        context: &crate::gate::types::RequestContext,
        policy_sha: &str,
    ) -> DecisionExplain {
        DecisionExplain::new(
            Decision::RequireApproval,
            "write_requires_approval",
            "prod.approval_required_write",
            "1.0.0",
            RiskLevel::High,
            "Production write requires explicit approval.",
            context.classification_summary(),
        )
        .with_policy_integrity("prod-main", policy_sha)
    }

    fn executed_approval_fixture(policy_sha: &str) -> (ApprovalRecord, Vec<ExportAuditRecord>) {
        let dir = temp_dir("axis-approval-evidence");
        let store = ApprovalStore::new(&dir.join("approvals.sqlite")).unwrap();
        let context = request_context(7);
        let explain = approval_explain(&context, policy_sha);
        let pending = store
            .create(&context, &explain, ApprovalPolicy::default())
            .unwrap();
        let approval_id = pending.approval_id.clone();
        store
            .resolve(&approval_id, "approver", ApprovalDecision::Approve, None)
            .unwrap();
        store
            .reserve_for_execution(
                &approval_id,
                ApprovalRetryProof {
                    context: &context,
                    policy_id: "prod-main",
                    policy_version: "1.0.0",
                    policy_sha256: policy_sha,
                },
            )
            .unwrap();

        let mut resolved_event = approval_resolved_state_event(
            &context,
            &approval_id,
            true,
            "approver",
            &explain,
            &explain,
        );
        resolved_event.event_id = "resolved-event".to_string();
        let mut executing_event =
            approval_execution_attempted_event(&context, &approval_id, &explain);
        executing_event.event_id = "executing-event".to_string();
        let mut executed_event =
            approval_execution_succeeded_event(&context, &approval_id, &explain, 1);
        executed_event.event_id = "exec-event".to_string();

        let record = store.mark_executed(&approval_id, "exec-event").unwrap();
        let audit_records = vec![
            approval_audit_record(resolved_event),
            approval_audit_record(executing_event),
            approval_audit_record(executed_event),
        ];
        fs::remove_dir_all(dir).ok();
        (record, audit_records)
    }

    fn approval_audit_record(event: AuditEvent) -> ExportAuditRecord {
        let event_type = event_type_string(&event);
        let jsonl_value = audit_event_export_value(&event, &event_type, false).unwrap();
        let hash_preimage = to_raw_value(&event).unwrap();
        ExportAuditRecord {
            event_type,
            event,
            jsonl_value,
            hash_preimage,
        }
    }

    fn zip_entry_bytes(archive: &mut ZipArchive<File>, name: &str) -> Vec<u8> {
        let mut entry = archive.by_name(name).unwrap();
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes).unwrap();
        bytes
    }
}
