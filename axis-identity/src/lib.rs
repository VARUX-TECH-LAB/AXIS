use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};

const MAX_PROOF_BYTES: usize = 2048;
const MAX_CLOCK_SKEW_SECONDS: i64 = 5;
const MAX_FUTURE_LIFETIME_SECONDS: i64 = 120;
const MAX_REPLAY_CACHE_ENTRIES: usize = 10_000;

static USED_PROOF_IDS: OnceLock<Mutex<ReplayCache>> = OnceLock::new();

#[derive(Debug, Default)]
struct ReplayCache {
    expires_at: HashMap<String, i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorIdentityProofError {
    Missing,
    Malformed,
    InvalidSignature,
    Expired,
    LifetimeInvalid,
    InvalidIdentity,
    InvalidAudience,
    InvalidProofId,
    Replayed,
    ReplayCacheFull,
    SecretUnavailable,
}

impl OperatorIdentityProofError {
    pub fn audit_reason(&self) -> &'static str {
        match self {
            Self::Missing => "identity_proof_missing",
            Self::Malformed => "identity_proof_malformed",
            Self::InvalidSignature => "identity_proof_signature_invalid",
            Self::Expired => "identity_proof_expired",
            Self::LifetimeInvalid => "identity_proof_lifetime_invalid",
            Self::InvalidIdentity => "identity_proof_subject_invalid",
            Self::InvalidAudience => "identity_proof_audience_mismatch",
            Self::InvalidProofId => "identity_proof_jti_invalid",
            Self::Replayed => "identity_proof_replayed",
            Self::ReplayCacheFull => "identity_proof_replay_cache_full",
            Self::SecretUnavailable => "identity_proof_secret_unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct OperatorIdentityClaims {
    sub: String,
    aud: String,
    jti: String,
    exp: i64,
}

/// Claims from the existing verifier, not caller-asserted identity data.
/// No public constructor or Deserialize implementation is provided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOperatorIdentity {
    claims: OperatorIdentityClaims,
}

impl VerifiedOperatorIdentity {
    pub fn identity(&self) -> &str {
        &self.claims.sub
    }
    pub fn jti(&self) -> &str {
        &self.claims.jti
    }
    pub fn approval_id(&self) -> &str {
        &self.claims.aud
    }
    pub fn matches(&self, identity: &str, approval_id: &str, now_unix: i64) -> bool {
        self.claims.sub == identity
            && self.claims.aud == approval_id
            && self.claims.exp >= now_unix - MAX_CLOCK_SKEW_SECONDS
    }
}

pub fn verify_operator_identity_proof(
    proof: Option<&str>,
    secret: Option<&str>,
    expected_approval_id: &str,
    now_unix: i64,
) -> Result<VerifiedOperatorIdentity, OperatorIdentityProofError> {
    let secret = secret
        .filter(|value| !value.is_empty())
        .ok_or(OperatorIdentityProofError::SecretUnavailable)?;
    let proof = proof
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or(OperatorIdentityProofError::Missing)?;
    if proof.len() > MAX_PROOF_BYTES {
        return Err(OperatorIdentityProofError::Malformed);
    }

    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = false;
    validation.validate_aud = false;
    validation.set_required_spec_claims(&["exp", "sub", "aud", "jti"]);
    let claims = decode::<OperatorIdentityClaims>(
        proof,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .map_err(|error| match error.kind() {
        jsonwebtoken::errors::ErrorKind::InvalidSignature => {
            OperatorIdentityProofError::InvalidSignature
        }
        _ => OperatorIdentityProofError::Malformed,
    })?
    .claims;
    if !valid_operator_identity(&claims.sub) {
        return Err(OperatorIdentityProofError::InvalidIdentity);
    }
    if claims.aud != expected_approval_id {
        return Err(OperatorIdentityProofError::InvalidAudience);
    }
    if !valid_proof_id(&claims.jti) {
        return Err(OperatorIdentityProofError::InvalidProofId);
    }
    if claims.exp < now_unix - MAX_CLOCK_SKEW_SECONDS {
        return Err(OperatorIdentityProofError::Expired);
    }
    if claims.exp > now_unix + MAX_FUTURE_LIFETIME_SECONDS {
        return Err(OperatorIdentityProofError::LifetimeInvalid);
    }
    mark_proof_id_used(&claims.jti, claims.exp, now_unix)?;
    Ok(VerifiedOperatorIdentity { claims })
}

fn valid_operator_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '@' | '.' | '_' | '-'))
}

fn valid_proof_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn mark_proof_id_used(
    jti: &str,
    proof_expiry: i64,
    now_unix: i64,
) -> Result<(), OperatorIdentityProofError> {
    let cache = USED_PROOF_IDS.get_or_init(|| Mutex::new(ReplayCache::default()));
    let mut cache = cache
        .lock()
        .map_err(|_| OperatorIdentityProofError::ReplayCacheFull)?;
    cache
        .expires_at
        .retain(|_, expires_at| *expires_at >= now_unix);
    if cache.expires_at.contains_key(jti) {
        return Err(OperatorIdentityProofError::Replayed);
    }
    if cache.expires_at.len() >= MAX_REPLAY_CACHE_ENTRIES {
        return Err(OperatorIdentityProofError::ReplayCacheFull);
    }
    cache
        .expires_at
        .insert(jti.to_string(), proof_expiry + MAX_CLOCK_SKEW_SECONDS);
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub fn mint_operator_identity_proof_for_test(
    subject: &str,
    audience: &str,
    exp: i64,
    secret: &str,
) -> String {
    jsonwebtoken::encode(
        &jsonwebtoken::Header::new(Algorithm::HS256),
        &OperatorIdentityClaims {
            sub: subject.to_string(),
            aud: audience.to_string(),
            jti: uuid::Uuid::new_v4().to_string(),
            exp,
        },
        &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()),
    )
    .expect("mint operator identity proof")
}

#[cfg(test)]
mod tests {
    use super::{
        mint_operator_identity_proof_for_test, verify_operator_identity_proof,
        OperatorIdentityProofError,
    };

    #[test]
    fn proof_verification_rejects_tampering_and_expiry() {
        let secret = "unit-test-identity-secret";
        let proof =
            mint_operator_identity_proof_for_test("alice.operator", "approval-a", 1_100, secret);
        assert_eq!(
            verify_operator_identity_proof(Some(&proof), Some(secret), "approval-a", 1_000)
                .unwrap()
                .identity(),
            "alice.operator"
        );
        let tampered = format!("{}x", proof);
        assert!(
            verify_operator_identity_proof(Some(&tampered), Some(secret), "approval-a", 1_000)
                .is_err()
        );
        let expired =
            mint_operator_identity_proof_for_test("alice.operator", "approval-a", 1_100, secret);
        assert!(
            verify_operator_identity_proof(Some(&expired), Some(secret), "approval-a", 1_200)
                .is_err()
        );
    }

    #[test]
    fn proof_is_bound_to_one_approval_and_one_use() {
        let secret = "unit-test-identity-secret";
        let proof =
            mint_operator_identity_proof_for_test("alice.operator", "approval-a", 1_030, secret);
        assert_eq!(
            verify_operator_identity_proof(Some(&proof), Some(secret), "approval-b", 1_000),
            Err(OperatorIdentityProofError::InvalidAudience)
        );
        assert_eq!(
            verify_operator_identity_proof(Some(&proof), Some(secret), "approval-a", 1_000)
                .map(|proof| proof.identity().to_owned()),
            Ok("alice.operator".to_string())
        );
        assert_eq!(
            verify_operator_identity_proof(Some(&proof), Some(secret), "approval-a", 1_000),
            Err(OperatorIdentityProofError::Replayed)
        );
    }
}
