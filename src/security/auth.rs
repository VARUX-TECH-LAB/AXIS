use axum::http::HeaderMap;
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::Deserialize;

use crate::config::{AuthConfig, AuthMode};
use crate::gate::types::ActorType;

pub use axis_contract::{TrustedIdentityConflict, TrustedRequestContext};

const MAX_AUTH_IDENTITY_BYTES: usize = 256;
const MAX_AUTH_HOST_BYTES: usize = 512;
const MAX_AUTH_ENV_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthErrorKind {
    Required,
    Invalid,
}

#[derive(Debug, Clone)]
pub struct AuthError {
    pub kind: AuthErrorKind,
    pub reason: &'static str,
}

impl AuthError {
    pub fn required(reason: &'static str) -> Self {
        Self {
            kind: AuthErrorKind::Required,
            reason,
        }
    }

    pub fn invalid(reason: &'static str) -> Self {
        Self {
            kind: AuthErrorKind::Invalid,
            reason,
        }
    }
}

#[derive(Debug, Deserialize)]
struct JwtHs256Claims {
    exp: u64,
    #[serde(default)]
    iss: Option<String>,
    #[serde(default)]
    sub: Option<String>,
    actor: String,
    #[serde(default)]
    actor_type: Option<ActorType>,
    #[serde(default)]
    app: Option<String>,
    tenant: String,
    role: String,
    #[serde(default)]
    environment: Option<String>,
    #[serde(default)]
    env: Option<String>,
    #[serde(default)]
    host: Option<String>,
}

pub fn authenticate_query_request(
    config: &AuthConfig,
    headers: &HeaderMap,
) -> Result<Option<TrustedRequestContext>, AuthError> {
    match config.mode {
        AuthMode::Disabled => Ok(None),
        AuthMode::JwtHs256 => authenticate_hs256(config, headers).map(Some),
    }
}

fn authenticate_hs256(
    config: &AuthConfig,
    headers: &HeaderMap,
) -> Result<TrustedRequestContext, AuthError> {
    let token = bearer_token(headers).ok_or_else(|| AuthError::required("missing_bearer_token"))?;
    let secret = config
        .jwt_hs256_secret
        .as_ref()
        .map(|secret| secret.expose_secret())
        .filter(|secret| !secret.trim().is_empty())
        .ok_or_else(|| AuthError::invalid("jwt_secret_not_configured"))?;

    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = true;
    let token = decode::<JwtHs256Claims>(
        &token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .map_err(|_| AuthError::invalid("invalid_or_expired_token"))?;

    trusted_context_from_claims(token.claims)
}

fn trusted_context_from_claims(claims: JwtHs256Claims) -> Result<TrustedRequestContext, AuthError> {
    let environment = claims
        .environment
        .or(claims.env)
        .ok_or_else(|| AuthError::invalid("missing_environment_claim"))?;
    let app = claims
        .app
        .or_else(|| claims.sub.clone())
        .unwrap_or_else(|| "authenticated-client".to_string());
    let host = claims
        .host
        .or_else(|| claims.sub.clone())
        .unwrap_or_else(|| "authenticated-client".to_string());

    require_claim("actor", &claims.actor, MAX_AUTH_IDENTITY_BYTES)?;
    require_claim("tenant", &claims.tenant, MAX_AUTH_IDENTITY_BYTES)?;
    require_claim("role", &claims.role, MAX_AUTH_IDENTITY_BYTES)?;
    require_claim("environment", &environment, MAX_AUTH_ENV_BYTES)?;
    require_claim("app", &app, MAX_AUTH_IDENTITY_BYTES)?;
    require_claim("host", &host, MAX_AUTH_HOST_BYTES)?;
    if let Some(issuer) = claims.iss.as_deref() {
        require_claim("issuer", issuer, MAX_AUTH_IDENTITY_BYTES)?;
    }
    if let Some(subject) = claims.sub.as_deref() {
        require_claim("subject", subject, MAX_AUTH_IDENTITY_BYTES)?;
    }

    Ok(TrustedRequestContext {
        source: "jwt_hs256".to_string(),
        actor: claims.actor,
        actor_type: claims.actor_type,
        app,
        tenant: claims.tenant,
        role: claims.role,
        environment,
        host,
        issuer: claims.iss,
        subject: claims.sub,
        expiry: claims.exp,
    })
}

fn require_claim(field: &'static str, value: &str, max_bytes: usize) -> Result<(), AuthError> {
    if value.trim().is_empty() {
        return Err(AuthError::invalid(match field {
            "actor" => "missing_actor_claim",
            "tenant" => "missing_tenant_claim",
            "role" => "missing_role_claim",
            "environment" => "missing_environment_claim",
            "app" => "missing_app_claim",
            "host" => "missing_host_claim",
            "issuer" => "invalid_issuer_claim",
            "subject" => "invalid_subject_claim",
            _ => "invalid_claim",
        }));
    }
    if value.len() > max_bytes {
        return Err(AuthError::invalid("claim_too_large"));
    }
    Ok(())
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .and_then(|value| {
            value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

pub fn detect_identity_conflicts(
    body: &crate::gate::types::QueryRequest,
    trusted: &TrustedRequestContext,
) -> Vec<TrustedIdentityConflict> {
    let mut conflicts = Vec::new();
    push_conflict(&mut conflicts, "actor", &body.actor, &trusted.actor);
    push_conflict(&mut conflicts, "app", &body.app, &trusted.app);
    push_conflict(&mut conflicts, "tenant", &body.tenant, &trusted.tenant);
    push_conflict(&mut conflicts, "role", &body.role, &trusted.role);
    push_conflict(&mut conflicts, "host", &body.host, &trusted.host);
    if let Some(env) = body.env.as_deref() {
        push_conflict(&mut conflicts, "env", env, &trusted.environment);
    }
    if let Some(actor_type) = body.actor_type {
        let trusted_actor_type = trusted.actor_type.map(actor_type_label).unwrap_or("none");
        push_conflict(
            &mut conflicts,
            "actor_type",
            actor_type_label(actor_type),
            trusted_actor_type,
        );
    }
    conflicts
}

fn push_conflict(
    conflicts: &mut Vec<TrustedIdentityConflict>,
    field: &str,
    body_value: &str,
    trusted_value: &str,
) {
    if body_value.trim().is_empty() || body_value.eq_ignore_ascii_case(trusted_value) {
        return;
    }
    conflicts.push(TrustedIdentityConflict {
        field: field.to_string(),
        body_value: bounded(body_value),
        trusted_value: bounded(trusted_value),
    });
}

fn actor_type_label(actor_type: ActorType) -> &'static str {
    match actor_type {
        ActorType::Human => "human",
        ActorType::Service => "service",
        ActorType::CiCd => "ci_cd",
        ActorType::AiAgent => "ai_agent",
    }
}

fn bounded(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        if out.len() + ch.len_utf8() > MAX_AUTH_IDENTITY_BYTES {
            break;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use axum::http::HeaderValue;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde::Serialize;
    use serde_json::json;

    use super::*;
    use crate::security::redaction::SecretString;

    #[derive(Serialize)]
    struct TestClaims<'a> {
        exp: u64,
        iss: &'a str,
        sub: &'a str,
        actor: &'a str,
        actor_type: &'a str,
        app: &'a str,
        tenant: &'a str,
        role: &'a str,
        environment: &'a str,
        host: &'a str,
    }

    #[test]
    fn hs256_token_produces_trusted_context() {
        let secret = "unit-test-secret";
        let token = test_token(secret, now() + 60);
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        let config = AuthConfig {
            mode: AuthMode::JwtHs256,
            jwt_hs256_secret: Some(SecretString::new(secret)),
            jwt_required: true,
        };

        let context = authenticate_query_request(&config, &headers)
            .expect("auth")
            .expect("trusted context");

        assert_eq!(context.actor, "readonly_app");
        assert_eq!(context.tenant, "acme");
        assert_eq!(context.role, "reader");
        assert_eq!(context.environment, "prod");
        assert_eq!(context.issuer.as_deref(), Some("axis-enterprise-demo"));
        assert_eq!(context.subject.as_deref(), Some("readonly_app"));
    }

    #[test]
    fn hs256_token_rejects_expired_token() {
        let secret = "unit-test-secret";
        let token = test_token(secret, now() - 3_600);
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        let config = AuthConfig {
            mode: AuthMode::JwtHs256,
            jwt_hs256_secret: Some(SecretString::new(secret)),
            jwt_required: true,
        };

        let error = authenticate_query_request(&config, &headers).expect_err("expired token");

        assert_eq!(error.kind, AuthErrorKind::Invalid);
    }

    fn test_token(secret: &str, exp: u64) -> String {
        let claims = TestClaims {
            exp,
            iss: "axis-enterprise-demo",
            sub: "readonly_app",
            actor: "readonly_app",
            actor_type: "service",
            app: "enterprise-demo",
            tenant: "acme",
            role: "reader",
            environment: "prod",
            host: "enterprise-client",
        };
        encode(
            &Header::new(Algorithm::HS256),
            &json!(claims),
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .expect("encode token")
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_secs()
    }
}
