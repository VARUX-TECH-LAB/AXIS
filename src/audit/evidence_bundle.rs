use std::collections::{BTreeMap, BTreeSet};
use std::env;

use base64::{engine::general_purpose, Engine as _};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::audit::reader::{AuditEventDetail, AuditPolicyEvidence};
use crate::audit::verifier::AuditEvidenceExplorerVerification;
use crate::security::redaction::SecretString;

pub const EVIDENCE_BUNDLE_TYPE: &str = "axis.evidence_bundle.v1";
pub const EVIDENCE_SCHEMA_NAME: &str = "axis.evidence_bundle";
pub const EVIDENCE_SCHEMA_VERSION: &str = "1.0";
pub const EVIDENCE_CANONICALIZATION: &str = "axis.canonical_json.v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceBundleSchema {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvidenceBundleV1 {
    pub bundle_type: String,
    pub schema: EvidenceBundleSchema,
    pub bundle: EvidenceBundleMetadata,
    pub verification: AuditEvidenceExplorerVerification,
    pub policy: EvidenceBundlePolicy,
    pub events: Vec<EvidenceBundleEvent>,
    pub integrity: EvidenceBundleIntegrity,
    pub redaction: EvidenceBundleRedaction,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvidenceBundleMetadata {
    pub bundle_id: String,
    pub generated_at: String,
    pub generated_by: EvidenceBundleGeneratedBy,
    pub filters: Value,
    pub summary: EvidenceBundleSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceBundleGeneratedBy {
    pub product: String,
    pub component: String,
    pub axis_version: Option<String>,
    pub environment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceBundleSummary {
    pub event_count: usize,
    pub from: Option<String>,
    pub to: Option<String>,
    pub decisions: BTreeMap<String, usize>,
    pub risks: BTreeMap<String, usize>,
    pub actors: Vec<String>,
    pub tenants: Vec<String>,
    pub environments: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceBundlePolicy {
    pub policy_id: Option<String>,
    pub policy_version: Option<String>,
    pub policy_sha256: Option<String>,
    pub manifest_loaded: bool,
    pub integrity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvidenceBundleEvent {
    pub event_id: String,
    pub timestamp: String,
    pub event_type: String,
    pub decision: String,
    pub risk: Option<String>,
    pub reason: Option<String>,
    pub matched_rule: Option<String>,
    pub actor: Option<String>,
    pub app: Option<String>,
    pub tenant: Option<String>,
    pub role: Option<String>,
    pub host: Option<String>,
    pub env: Option<String>,
    pub sql_fingerprint: Option<String>,
    pub approval_id: Option<String>,
    pub policy: AuditPolicyEvidence,
    pub event_hash: Option<String>,
    pub previous_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceBundleIntegrity {
    pub canonicalization: String,
    pub payload_sha256: String,
    pub event_hashes_sha256: Option<String>,
    pub signature_algorithm: String,
    pub signature_status: String,
    pub kid: Option<String>,
    pub signature_key_id: Option<String>,
    pub signature: Option<String>,
    pub signed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceBundleRedaction {
    pub secrets_redacted: bool,
    pub filesystem_paths_redacted: bool,
    pub raw_fields_included: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceSigningConfig {
    pub enabled: bool,
    pub key_id: Option<String>,
    pub private_key_b64: Option<SecretString>,
    pub public_key_b64: Option<String>,
}

#[derive(Debug)]
struct SigningMaterial {
    key_id: String,
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
}

#[derive(Debug, Error)]
pub enum EvidenceBundleError {
    #[error("evidence bundle serialization failed")]
    Serialization(#[from] serde_json::Error),
    #[error("evidence bundle signing configuration is invalid: {0}")]
    SigningConfig(&'static str),
    #[error("evidence bundle signature verification failed")]
    SignatureVerification,
}

impl EvidenceBundleError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::SigningConfig(_) | Self::SignatureVerification => {
                "evidence_signing_config_invalid"
            }
            Self::Serialization(_) => "evidence_bundle_generation_failed",
        }
    }

    pub fn safe_message(&self) -> &'static str {
        match self {
            Self::SigningConfig(_) | Self::SignatureVerification => {
                "Evidence bundle signing is enabled but signing configuration is invalid."
            }
            Self::Serialization(_) => "Evidence bundle could not be generated.",
        }
    }

    pub fn details(&self) -> Value {
        match self {
            Self::SigningConfig(reason) => json!({ "reason": reason }),
            Self::SignatureVerification => json!({ "reason": "signature_verification_failed" }),
            Self::Serialization(_) => json!({}),
        }
    }
}

impl EvidenceSigningConfig {
    #[allow(
        dead_code,
        reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
    )]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            key_id: None,
            private_key_b64: None,
            public_key_b64: None,
        }
    }

    pub fn from_env() -> Self {
        Self {
            enabled: parse_env_bool("AXIS_EVIDENCE_SIGNING_ENABLED"),
            key_id: env::var("AXIS_EVIDENCE_SIGNING_KEY_ID")
                .ok()
                .and_then(non_empty),
            private_key_b64: env::var("AXIS_EVIDENCE_SIGNING_PRIVATE_KEY_B64")
                .ok()
                .and_then(non_empty)
                .map(SecretString::new),
            public_key_b64: env::var("AXIS_EVIDENCE_SIGNING_PUBLIC_KEY_B64")
                .ok()
                .and_then(non_empty),
        }
    }

    fn signing_material(&self) -> Result<Option<SigningMaterial>, EvidenceBundleError> {
        if !self.enabled {
            return Ok(None);
        }

        let key_id = self
            .key_id
            .as_deref()
            .and_then(non_empty_str)
            .ok_or(EvidenceBundleError::SigningConfig("missing_key_id"))?
            .to_string();
        let private_key_b64 = self
            .private_key_b64
            .as_ref()
            .map(SecretString::expose_secret)
            .and_then(non_empty_str)
            .ok_or(EvidenceBundleError::SigningConfig("missing_private_key"))?;
        let public_key_b64 = self
            .public_key_b64
            .as_deref()
            .and_then(non_empty_str)
            .ok_or(EvidenceBundleError::SigningConfig("missing_public_key"))?;

        let private_key = decode_b64(private_key_b64, "invalid_private_key_base64")?;
        let public_key = decode_b64(public_key_b64, "invalid_public_key_base64")?;
        let private_key = private_signing_bytes(&private_key)?;
        let public_key = fixed_32(&public_key, "invalid_public_key_length")?;

        let signing_key = SigningKey::from_bytes(&private_key);
        let verifying_key = VerifyingKey::from_bytes(&public_key)
            .map_err(|_| EvidenceBundleError::SigningConfig("invalid_public_key"))?;
        if signing_key.verifying_key().to_bytes() != verifying_key.to_bytes() {
            return Err(EvidenceBundleError::SigningConfig(
                "public_private_key_mismatch",
            ));
        }

        Ok(Some(SigningMaterial {
            key_id,
            signing_key,
            verifying_key,
        }))
    }
}

pub fn build_evidence_bundle_v1(
    events: Vec<AuditEventDetail>,
    filters: Value,
    verification: AuditEvidenceExplorerVerification,
    policy: EvidenceBundlePolicy,
    environment: Option<String>,
    signing: &EvidenceSigningConfig,
) -> Result<EvidenceBundleV1, EvidenceBundleError> {
    let signing_material = signing.signing_material()?;
    let generated_at = Utc::now().to_rfc3339();
    let signed_at = signing_material.as_ref().map(|_| Utc::now().to_rfc3339());
    let events: Vec<_> = events.into_iter().map(EvidenceBundleEvent::from).collect();
    let event_hashes_sha256 = event_hashes_sha256_for_events(&events)?;

    let mut bundle = EvidenceBundleV1 {
        bundle_type: EVIDENCE_BUNDLE_TYPE.to_string(),
        schema: EvidenceBundleSchema {
            name: EVIDENCE_SCHEMA_NAME.to_string(),
            version: EVIDENCE_SCHEMA_VERSION.to_string(),
        },
        bundle: EvidenceBundleMetadata {
            bundle_id: format!("axis-eb-{}", Uuid::new_v4()),
            generated_at,
            generated_by: EvidenceBundleGeneratedBy {
                product: "AXIS".to_string(),
                component: "audit_export".to_string(),
                axis_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                environment,
            },
            filters,
            summary: EvidenceBundleSummary::from_events(&events),
        },
        verification,
        policy,
        events,
        integrity: EvidenceBundleIntegrity {
            canonicalization: EVIDENCE_CANONICALIZATION.to_string(),
            payload_sha256: String::new(),
            event_hashes_sha256,
            signature_algorithm: signing_material
                .as_ref()
                .map(|_| "ed25519")
                .unwrap_or("none")
                .to_string(),
            signature_status: signing_material
                .as_ref()
                .map(|_| "signed")
                .unwrap_or("disabled")
                .to_string(),
            kid: signing_material
                .as_ref()
                .map(|material| material.key_id.clone()),
            signature_key_id: signing_material
                .as_ref()
                .map(|material| material.key_id.clone()),
            signature: None,
            signed_at,
        },
        redaction: EvidenceBundleRedaction {
            secrets_redacted: true,
            filesystem_paths_redacted: true,
            raw_fields_included: false,
        },
    };

    let unsigned_payload = canonical_unsigned_bundle_bytes(&serde_json::to_value(&bundle)?)?;
    bundle.integrity.payload_sha256 = sha256_hex(&unsigned_payload);

    if let Some(material) = signing_material {
        let signature = material.signing_key.sign(&unsigned_payload);
        material
            .verifying_key
            .verify(&unsigned_payload, &signature)
            .map_err(|_| EvidenceBundleError::SignatureVerification)?;
        bundle.integrity.signature = Some(general_purpose::STANDARD.encode(signature.to_bytes()));
    }

    Ok(bundle)
}

pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, serde_json::Error> {
    let mut output = Vec::new();
    write_canonical_json(value, &mut output)?;
    Ok(output)
}

pub fn canonical_unsigned_bundle_bytes(value: &Value) -> Result<Vec<u8>, serde_json::Error> {
    let mut unsigned = value.clone();
    if let Some(integrity) = unsigned.get_mut("integrity").and_then(Value::as_object_mut) {
        // axis.canonical_json.v1 signs and hashes the stable unsigned payload:
        // the self-referential payload_sha256 and the signature bytes are not
        // part of the canonical payload. All other fields, including signed_at,
        // signature_algorithm, signature_status, kid, and signature_key_id are
        // bound by the hash.
        integrity.remove("payload_sha256");
        integrity.remove("signature");
    }
    canonical_json_bytes(&unsigned)
}

#[allow(
    dead_code,
    reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
)]
pub fn payload_sha256_for_bundle_value(value: &Value) -> Result<String, serde_json::Error> {
    canonical_unsigned_bundle_bytes(value).map(|bytes| sha256_hex(&bytes))
}

#[allow(
    dead_code,
    reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
)]
pub fn event_hashes_sha256_for_bundle_value(
    value: &Value,
) -> Result<Option<String>, serde_json::Error> {
    let hashes = value
        .get("events")
        .and_then(Value::as_array)
        .map(|events| {
            events
                .iter()
                .filter_map(|event| {
                    event
                        .get("event_hash")
                        .and_then(Value::as_str)
                        .filter(|hash| !hash.is_empty())
                        .map(|hash| Value::String(hash.to_string()))
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    if hashes.is_empty() {
        return Ok(None);
    }
    canonical_json_bytes(&Value::Array(hashes)).map(|bytes| Some(sha256_hex(&bytes)))
}

#[allow(
    dead_code,
    reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
)]
pub fn verify_signature_for_bundle_value(
    value: &Value,
    public_key_b64: &str,
) -> Result<(), EvidenceBundleError> {
    let public_key = decode_b64(public_key_b64, "invalid_public_key_base64")?;
    let public_key = fixed_32(&public_key, "invalid_public_key_length")?;
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .map_err(|_| EvidenceBundleError::SigningConfig("invalid_public_key"))?;
    let signature_b64 = value
        .get("integrity")
        .and_then(|integrity| integrity.get("signature"))
        .and_then(Value::as_str)
        .ok_or(EvidenceBundleError::SigningConfig("missing_signature"))?;
    let signature = decode_b64(signature_b64, "invalid_signature_base64")?;
    let signature = Signature::from_slice(&signature)
        .map_err(|_| EvidenceBundleError::SigningConfig("invalid_signature_length"))?;
    let payload = canonical_unsigned_bundle_bytes(value)?;
    verifying_key
        .verify(&payload, &signature)
        .map_err(|_| EvidenceBundleError::SignatureVerification)
}

impl From<AuditEventDetail> for EvidenceBundleEvent {
    fn from(event: AuditEventDetail) -> Self {
        Self {
            event_id: event.event_id,
            timestamp: event.timestamp,
            event_type: event.event_type,
            decision: event.decision,
            risk: event.risk,
            reason: event.reason,
            matched_rule: event.matched_rule,
            actor: event.actor,
            app: event.app,
            tenant: event.tenant,
            role: event.role,
            host: event.host,
            env: event.env,
            sql_fingerprint: event.sql_fingerprint,
            approval_id: event.approval_id,
            policy: event.policy,
            event_hash: event.event_hash,
            previous_hash: event.previous_hash,
        }
    }
}

impl EvidenceBundleSummary {
    fn from_events(events: &[EvidenceBundleEvent]) -> Self {
        let mut decisions = BTreeMap::new();
        let mut risks = BTreeMap::new();
        let mut actors = BTreeSet::new();
        let mut tenants = BTreeSet::new();
        let mut environments = BTreeSet::new();
        let mut from: Option<DateTime<Utc>> = None;
        let mut to: Option<DateTime<Utc>> = None;

        for event in events {
            *decisions.entry(event.decision.clone()).or_insert(0) += 1;
            if let Some(risk) = event.risk.as_ref().filter(|risk| !risk.is_empty()) {
                *risks.entry(risk.clone()).or_insert(0) += 1;
            }
            insert_non_empty(&mut actors, event.actor.as_deref());
            insert_non_empty(&mut tenants, event.tenant.as_deref());
            insert_non_empty(&mut environments, event.env.as_deref());
            if let Ok(timestamp) = DateTime::parse_from_rfc3339(&event.timestamp) {
                let timestamp = timestamp.with_timezone(&Utc);
                if from.is_none_or(|current| timestamp < current) {
                    from = Some(timestamp);
                }
                if to.is_none_or(|current| timestamp > current) {
                    to = Some(timestamp);
                }
            }
        }

        Self {
            event_count: events.len(),
            from: from.map(|timestamp| timestamp.to_rfc3339()),
            to: to.map(|timestamp| timestamp.to_rfc3339()),
            decisions,
            risks,
            actors: actors.into_iter().collect(),
            tenants: tenants.into_iter().collect(),
            environments: environments.into_iter().collect(),
        }
    }
}

fn event_hashes_sha256_for_events(
    events: &[EvidenceBundleEvent],
) -> Result<Option<String>, serde_json::Error> {
    let hashes: Vec<_> = events
        .iter()
        .filter_map(|event| {
            event
                .event_hash
                .as_ref()
                .filter(|hash| !hash.is_empty())
                .map(|hash| Value::String(hash.clone()))
        })
        .collect();
    if hashes.is_empty() {
        return Ok(None);
    }
    canonical_json_bytes(&Value::Array(hashes)).map(|bytes| Some(sha256_hex(&bytes)))
}

fn write_canonical_json(value: &Value, output: &mut Vec<u8>) -> Result<(), serde_json::Error> {
    match value {
        Value::Null => output.extend_from_slice(b"null"),
        Value::Bool(true) => output.extend_from_slice(b"true"),
        Value::Bool(false) => output.extend_from_slice(b"false"),
        Value::Number(number) => output.extend_from_slice(number.to_string().as_bytes()),
        Value::String(value) => {
            serde_json::to_writer(output, value)?;
        }
        Value::Array(values) => {
            output.push(b'[');
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    output.push(b',');
                }
                write_canonical_json(value, output)?;
            }
            output.push(b']');
        }
        Value::Object(object) => {
            output.push(b'{');
            let mut entries: Vec<_> = object.iter().collect();
            entries.sort_by_key(|(left, _)| *left);
            for (index, (key, value)) in entries.into_iter().enumerate() {
                if index > 0 {
                    output.push(b',');
                }
                serde_json::to_writer(&mut *output, key)?;
                output.push(b':');
                write_canonical_json(value, output)?;
            }
            output.push(b'}');
        }
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn parse_env_bool(key: &str) -> bool {
    env::var(key)
        .ok()
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

fn non_empty(value: String) -> Option<String> {
    if value.trim().is_empty() {
        None
    } else {
        Some(value)
    }
}

fn non_empty_str(value: &str) -> Option<&str> {
    if value.trim().is_empty() {
        None
    } else {
        Some(value)
    }
}

fn insert_non_empty(set: &mut BTreeSet<String>, value: Option<&str>) {
    if let Some(value) = value.filter(|value| !value.is_empty()) {
        set.insert(value.to_string());
    }
}

fn decode_b64(value: &str, reason: &'static str) -> Result<Vec<u8>, EvidenceBundleError> {
    general_purpose::STANDARD
        .decode(value.trim())
        .map_err(|_| EvidenceBundleError::SigningConfig(reason))
}

fn private_signing_bytes(bytes: &[u8]) -> Result<[u8; 32], EvidenceBundleError> {
    match bytes.len() {
        32 => fixed_32(bytes, "invalid_private_key_length"),
        64 => fixed_32(&bytes[..32], "invalid_private_key_length"),
        _ => Err(EvidenceBundleError::SigningConfig(
            "invalid_private_key_length",
        )),
    }
}

fn fixed_32(bytes: &[u8], reason: &'static str) -> Result<[u8; 32], EvidenceBundleError> {
    bytes
        .try_into()
        .map_err(|_| EvidenceBundleError::SigningConfig(reason))
}

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose, Engine as _};
    use ed25519_dalek::SigningKey;
    use serde_json::{json, Value};

    use super::{
        build_evidence_bundle_v1, event_hashes_sha256_for_bundle_value,
        payload_sha256_for_bundle_value, verify_signature_for_bundle_value, EvidenceBundlePolicy,
        EvidenceSigningConfig, EVIDENCE_BUNDLE_TYPE, EVIDENCE_SCHEMA_VERSION,
    };
    use crate::audit::reader::{AuditEventDetail, AuditPolicyEvidence};
    use crate::audit::verifier::AuditEvidenceExplorerVerification;
    use crate::security::redaction::SecretString;

    #[test]
    fn unsigned_bundle_has_v1_schema_and_deterministic_hashes() {
        let bundle = build_evidence_bundle_v1(
            vec![test_event("evt-1", "hash-1", None)],
            json!({ "limit": 1 }),
            verified_report(),
            test_policy(),
            Some("test".to_string()),
            &EvidenceSigningConfig::disabled(),
        )
        .expect("bundle");
        let value = serde_json::to_value(&bundle).expect("value");

        assert_eq!(bundle.bundle_type, EVIDENCE_BUNDLE_TYPE);
        assert_eq!(bundle.schema.version, EVIDENCE_SCHEMA_VERSION);
        assert_eq!(bundle.integrity.signature_algorithm, "none");
        assert_eq!(bundle.integrity.signature_status, "disabled");
        assert!(bundle.integrity.kid.is_none());
        assert!(bundle.integrity.signature.is_none());
        assert_eq!(
            bundle.integrity.payload_sha256,
            payload_sha256_for_bundle_value(&value).expect("payload hash")
        );
        assert_eq!(
            bundle.integrity.event_hashes_sha256,
            event_hashes_sha256_for_bundle_value(&value).expect("event hashes")
        );
    }

    #[test]
    fn payload_hash_detects_mutation() {
        let bundle = build_evidence_bundle_v1(
            vec![test_event("evt-1", "hash-1", None)],
            json!({}),
            verified_report(),
            test_policy(),
            None,
            &EvidenceSigningConfig::disabled(),
        )
        .expect("bundle");
        let mut value = serde_json::to_value(&bundle).expect("value");
        value["events"][0]["actor"] = Value::String("mallory".to_string());

        assert_ne!(
            bundle.integrity.payload_sha256,
            payload_sha256_for_bundle_value(&value).expect("payload hash")
        );
    }

    #[test]
    fn event_hashes_hash_detects_event_hash_mutation() {
        let bundle = build_evidence_bundle_v1(
            vec![test_event("evt-1", "hash-1", None)],
            json!({}),
            verified_report(),
            test_policy(),
            None,
            &EvidenceSigningConfig::disabled(),
        )
        .expect("bundle");
        let mut value = serde_json::to_value(&bundle).expect("value");
        value["events"][0]["event_hash"] = Value::String("hash-2".to_string());

        assert_ne!(
            bundle.integrity.event_hashes_sha256,
            event_hashes_sha256_for_bundle_value(&value).expect("event hashes")
        );
    }

    #[test]
    fn signed_bundle_verifies_and_detects_tampering() {
        let signing = signing_config();
        let public_key_b64 = signing.public_key_b64.clone().expect("public key");
        let bundle = build_evidence_bundle_v1(
            vec![test_event("evt-1", "hash-1", None)],
            json!({}),
            verified_report(),
            test_policy(),
            None,
            &signing,
        )
        .expect("bundle");
        let mut value = serde_json::to_value(&bundle).expect("value");

        assert_eq!(bundle.integrity.signature_algorithm, "ed25519");
        assert_eq!(bundle.integrity.signature_status, "signed");
        assert_eq!(bundle.integrity.kid.as_deref(), Some("unit-test-key"));
        assert_eq!(
            bundle.integrity.signature_key_id.as_deref(),
            Some("unit-test-key")
        );
        assert!(bundle.integrity.signature.is_some());
        verify_signature_for_bundle_value(&value, &public_key_b64).expect("signature verifies");

        value["events"][0]["decision"] = Value::String("BLOCK".to_string());
        assert!(verify_signature_for_bundle_value(&value, &public_key_b64).is_err());
    }

    #[test]
    fn invalid_signing_config_fails_without_key_material() {
        let error = build_evidence_bundle_v1(
            vec![test_event("evt-1", "hash-1", None)],
            json!({}),
            verified_report(),
            test_policy(),
            None,
            &EvidenceSigningConfig {
                enabled: true,
                key_id: Some("test-key".to_string()),
                private_key_b64: Some(SecretString::new("not-base64-private-secret")),
                public_key_b64: Some("not-base64-public".to_string()),
            },
        )
        .expect_err("invalid config");

        let serialized = serde_json::to_string(&error.details()).expect("details");
        assert_eq!(error.code(), "evidence_signing_config_invalid");
        assert!(!serialized.contains("not-base64-private-secret"));
        assert!(!serialized.contains("not-base64-public"));
    }

    fn test_event(
        event_id: &str,
        event_hash: &str,
        previous_hash: Option<&str>,
    ) -> AuditEventDetail {
        AuditEventDetail {
            event_id: event_id.to_string(),
            timestamp: "2026-05-17T10:00:00+00:00".to_string(),
            event_type: "request_received".to_string(),
            decision: "ALLOW".to_string(),
            risk: Some("LOW".to_string()),
            reason: Some("read_default_allow".to_string()),
            matched_rule: Some("defaults.read".to_string()),
            actor: Some("alice".to_string()),
            app: Some("unit-test".to_string()),
            tenant: Some("tenant-a".to_string()),
            role: Some("reader".to_string()),
            host: Some("host-a".to_string()),
            env: Some("test".to_string()),
            sql: Some("select 1".to_string()),
            sql_fingerprint: Some("fingerprint".to_string()),
            approval_id: None,
            policy: AuditPolicyEvidence {
                policy_id: Some("policy".to_string()),
                policy_version: Some("v1".to_string()),
                policy_sha256: Some("sha".to_string()),
            },
            event_hash: Some(event_hash.to_string()),
            previous_hash: previous_hash.map(ToString::to_string),
            raw: json!({ "secret": "redacted" }),
        }
    }

    fn test_policy() -> EvidenceBundlePolicy {
        EvidenceBundlePolicy {
            policy_id: Some("policy".to_string()),
            policy_version: Some("v1".to_string()),
            policy_sha256: Some("sha".to_string()),
            manifest_loaded: true,
            integrity: "valid".to_string(),
        }
    }

    fn verified_report() -> AuditEvidenceExplorerVerification {
        AuditEvidenceExplorerVerification {
            status: "verified".to_string(),
            verification_scope: "chain_continuity_and_event_hash".to_string(),
            events_checked: 1,
            first_event_id: Some("evt-1".to_string()),
            last_event_id: Some("evt-1".to_string()),
            last_event_hash: Some("hash-1".to_string()),
            broken_at: None,
            reason: None,
            verified_at: "2026-05-17T10:00:01+00:00".to_string(),
        }
    }

    fn signing_config() -> EvidenceSigningConfig {
        let secret = [7u8; 32];
        let signing_key = SigningKey::from_bytes(&secret);
        EvidenceSigningConfig {
            enabled: true,
            key_id: Some("unit-test-key".to_string()),
            private_key_b64: Some(SecretString::new(general_purpose::STANDARD.encode(secret))),
            public_key_b64: Some(
                general_purpose::STANDARD.encode(signing_key.verifying_key().to_bytes()),
            ),
        }
    }
}
