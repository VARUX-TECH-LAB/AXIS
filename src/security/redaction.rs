use serde_json::Value;
use zeroize::Zeroize;

pub const REDACTED: &str = "<REDACTED>";

#[derive(Default, Eq, PartialEq)]
pub struct SecretString {
    value: String,
}

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
        }
    }

    pub fn expose_secret(&self) -> &str {
        &self.value
    }

    pub fn is_empty_trimmed(&self) -> bool {
        self.value.trim().is_empty()
    }
}

impl Clone for SecretString {
    fn clone(&self) -> Self {
        Self::new(self.value.clone())
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REDACTED)
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

pub fn redact_value(value: Value) -> Value {
    redact_value_with_key(value, None)
}

fn redact_value_with_key(value: Value, key: Option<&str>) -> Value {
    if key.is_some_and(is_sensitive_key) {
        return Value::String(REDACTED.to_string());
    }

    match value {
        Value::Object(object) => Value::Object(
            object
                .into_iter()
                .map(|(key, value)| {
                    let redacted = redact_value_with_key(value, Some(&key));
                    (key, redacted)
                })
                .collect(),
        ),
        Value::Array(values) => Value::Array(values.into_iter().map(redact_value).collect()),
        Value::String(value) => Value::String(redact_string(&value)),
        _ => value,
    }
}

pub fn redact_string(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    if looks_like_private_key_material(value) {
        return REDACTED.to_string();
    }

    let redacted = redact_postgres_url_passwords(value);
    let redacted = redact_bearer_tokens(&redacted);
    let redacted = redact_key_values(&redacted);
    let redacted = redact_cli_sensitive_flags(&redacted);
    let redacted = redact_named_secret_mentions(&redacted);
    redact_jwt_like_tokens(&redacted)
}

pub fn is_sensitive_key(value: &str) -> bool {
    let key = normalize_key(value);
    matches!(
        key.as_str(),
        "authorization"
            | "proxy_authorization"
            | "axis_operator_token"
            | "operator_token"
            | "axis_operator_identity_secret"
            | "operator_identity_secret"
            | "axis_jwt_hs256_secret"
            | "jwt_hs256_secret"
            | "jwt_secret"
            | "database_url"
            | "db_url"
            | "db_pass"
            | "db_password"
            | "password"
            | "passwd"
            | "pwd"
            | "secret"
            | "token"
            | "access_token"
            | "refresh_token"
            | "signing_key"
            | "private_key"
            | "private_key_b64"
            | "private_key_seed_b64"
    ) || key.ends_with("_token")
        || key.ends_with("_secret")
        || key.ends_with("_password")
        || key.ends_with("_private_key")
}

pub fn contains_sensitive_marker(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("authorization")
        || lower.contains("bearer ")
        || lower.contains("axis_operator_token")
        || lower.contains("axis_operator_identity_secret")
        || lower.contains("axis_jwt_hs256_secret")
        || lower.contains("database_url")
        || lower.contains("db_pass")
        || lower.contains("password=")
        || lower.contains("password:")
        || lower.contains("token=")
        || lower.contains("secret=")
        || lower.contains("signing_key")
        || lower.contains("private_key")
        || looks_like_private_key_material(value)
}

fn normalize_key(value: &str) -> String {
    value
        .trim()
        .trim_matches(|ch: char| ch == '"' || ch == '\'' || ch == '-' || ch == '_')
        .chars()
        .map(|ch| {
            if ch == '-' {
                '_'
            } else {
                ch.to_ascii_lowercase()
            }
        })
        .collect()
}

fn redact_named_secret_mentions(input: &str) -> String {
    let mut out = input.to_string();
    for name in [
        "AXIS_OPERATOR_TOKEN",
        "AXIS_OPERATOR_IDENTITY_SECRET",
        "AXIS_JWT_HS256_SECRET",
    ] {
        out = replace_ascii_case_insensitive(&out, name, REDACTED);
    }
    out
}

fn replace_ascii_case_insensitive(input: &str, needle: &str, replacement: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut index = 0usize;
    while let Some(pos) = lower[index..].find(&needle_lower) {
        let start = index + pos;
        out.push_str(&input[index..start]);
        out.push_str(replacement);
        index = start + needle.len();
    }
    out.push_str(&input[index..]);
    out
}

fn redact_postgres_url_passwords(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let mut index = 0usize;

    while let Some((scheme_pos, scheme_len)) = find_next_postgres_scheme(&lower[index..]) {
        let scheme_start = index + scheme_pos;
        let userinfo_start = scheme_start + scheme_len;
        out.push_str(&input[index..userinfo_start]);

        let token_end = input[userinfo_start..]
            .find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | ')' | ']' | '}'))
            .map(|pos| userinfo_start + pos)
            .unwrap_or(input.len());
        let token = &input[userinfo_start..token_end];

        if let Some(at_pos) = token.find('@') {
            let userinfo = &token[..at_pos];
            if let Some(colon_pos) = userinfo.rfind(':') {
                out.push_str(&token[..colon_pos + 1]);
                out.push_str(REDACTED);
                out.push_str(&token[at_pos..]);
            } else {
                out.push_str(token);
            }
        } else {
            out.push_str(token);
        }

        index = token_end;
    }

    out.push_str(&input[index..]);
    out
}

fn find_next_postgres_scheme(input: &str) -> Option<(usize, usize)> {
    let postgres = input.find("postgres://");
    let postgresql = input.find("postgresql://");
    match (postgres, postgresql) {
        (Some(left), Some(right)) if left <= right => Some((left, "postgres://".len())),
        (Some(_), Some(right)) => Some((right, "postgresql://".len())),
        (Some(left), None) => Some((left, "postgres://".len())),
        (None, Some(right)) => Some((right, "postgresql://".len())),
        (None, None) => None,
    }
}

fn redact_key_values(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut index = 0usize;

    while index < input.len() {
        if let Some((key_len, value_start, quote, full_value)) =
            sensitive_assignment_at(input, index)
        {
            out.push_str(&input[index..value_start]);
            out.push_str(REDACTED);
            index = skip_assigned_value(input, value_start, quote, full_value);
            if let Some(quote) = quote {
                if input[index..].starts_with(quote) {
                    out.push(quote);
                    index += quote.len_utf8();
                }
            }
            let _ = key_len;
        } else {
            let ch = input[index..].chars().next().expect("valid char boundary");
            out.push(ch);
            index += ch.len_utf8();
        }
    }

    out
}

fn sensitive_assignment_at(
    input: &str,
    start: usize,
) -> Option<(usize, usize, Option<char>, bool)> {
    let rest = &input[start..];
    let key_len = rest
        .char_indices()
        .take_while(|(_, ch)| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
        .map(|(idx, ch)| idx + ch.len_utf8())
        .last()?;
    let key = &rest[..key_len];
    if !is_sensitive_key(key) || !is_key_boundary(input, start) {
        return None;
    }
    let normalized_key = normalize_key(key);

    let mut offset = start + key_len;
    offset = skip_ascii_spaces(input, offset);
    let sep = input[offset..].chars().next()?;
    if !matches!(sep, '=' | ':') {
        return None;
    }
    offset += sep.len_utf8();
    offset = skip_ascii_spaces(input, offset);
    let quote = input[offset..]
        .chars()
        .next()
        .filter(|ch| matches!(ch, '"' | '\''));
    if let Some(quote) = quote {
        offset += quote.len_utf8();
    }
    let full_value = matches!(
        normalized_key.as_str(),
        "authorization" | "proxy_authorization" | "database_url" | "db_url"
    );
    Some((key_len, offset, quote, full_value))
}

fn is_key_boundary(input: &str, start: usize) -> bool {
    if start == 0 {
        return true;
    }
    input[..start]
        .chars()
        .next_back()
        .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_' && ch != '-')
}

fn skip_ascii_spaces(input: &str, mut index: usize) -> usize {
    while let Some(ch) = input[index..].chars().next() {
        if !ch.is_ascii_whitespace() {
            break;
        }
        index += ch.len_utf8();
    }
    index
}

fn skip_assigned_value(
    input: &str,
    mut index: usize,
    quote: Option<char>,
    full_value: bool,
) -> usize {
    while let Some(ch) = input[index..].chars().next() {
        if quote.is_some_and(|quote| ch == quote) {
            break;
        }
        if quote.is_none()
            && (matches!(ch, ',' | ';' | '&' | ')' | ']' | '}')
                || (!full_value && ch.is_ascii_whitespace()))
        {
            break;
        }
        index += ch.len_utf8();
    }
    index
}

fn redact_bearer_tokens(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut index = 0usize;

    while let Some(pos) = lower[index..].find("bearer") {
        let start = index + pos;
        let after = start + "bearer".len();
        if !is_key_boundary(input, start)
            || !input[after..]
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_whitespace())
        {
            out.push_str(&input[index..after]);
            index = after;
            continue;
        }

        out.push_str(&input[index..after]);
        let value_start = skip_ascii_spaces(input, after);
        out.push_str(&input[after..value_start]);
        out.push_str(REDACTED);
        index = skip_bearer_value(input, value_start);
    }

    out.push_str(&input[index..]);
    out
}

fn redact_cli_sensitive_flags(input: &str) -> String {
    if !input.contains("--") {
        return input.to_string();
    }

    let mut changed = false;
    let mut redact_next = false;
    let mut parts = Vec::new();

    for part in input.split_whitespace() {
        if redact_next {
            parts.push(REDACTED.to_string());
            redact_next = false;
            changed = true;
            continue;
        }

        if let Some((flag, _value)) = part.split_once('=') {
            if is_sensitive_cli_flag(flag) {
                parts.push(format!("{flag}={REDACTED}"));
                changed = true;
                continue;
            }
        }

        if is_sensitive_cli_flag(part) {
            parts.push(part.to_string());
            redact_next = true;
            continue;
        }

        parts.push(part.to_string());
    }

    if changed {
        parts.join(" ")
    } else {
        input.to_string()
    }
}

fn is_sensitive_cli_flag(value: &str) -> bool {
    let key = normalize_key(value.trim_start_matches('-'));
    is_sensitive_key(&key)
        || matches!(
            key.as_str(),
            "signing_key" | "private_key" | "database_url" | "db_url"
        )
}

fn skip_bearer_value(input: &str, mut index: usize) -> usize {
    while let Some(ch) = input[index..].chars().next() {
        if ch.is_ascii_whitespace() || matches!(ch, '"' | '\'' | ',' | ';' | ')' | ']' | '}') {
            break;
        }
        index += ch.len_utf8();
    }
    index
}

fn redact_jwt_like_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut token = String::new();

    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            token.push(ch);
            continue;
        }
        flush_token(&mut out, &mut token);
        out.push(ch);
    }
    flush_token(&mut out, &mut token);
    out
}

fn flush_token(out: &mut String, token: &mut String) {
    if token.is_empty() {
        return;
    }
    if looks_like_jwt(token) {
        out.push_str(REDACTED);
    } else {
        out.push_str(token);
    }
    token.clear();
}

fn looks_like_jwt(value: &str) -> bool {
    let parts: Vec<_> = value.split('.').collect();
    parts.len() == 3
        && parts[0].len() >= 8
        && parts[1].len() >= 8
        && parts[2].len() >= 16
        && parts.iter().all(|part| {
            part.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        })
}

fn looks_like_private_key_material(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("-----begin") && lower.contains("private key-----")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{redact_string, redact_value, REDACTED};

    #[test]
    fn redacts_authorization_bearer_token() {
        let value = redact_string("Authorization: Bearer abc.def.ghi");
        assert_eq!(value, format!("Authorization: {REDACTED}"));
    }

    #[test]
    fn redacts_jwt_like_token_without_header_context() {
        let value = redact_string(
            "token eyJhbGciOiJIUzI1NiJ9.eyJhY3RvciI6ImFsaWNlIn0.aaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        assert!(!value.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(value.contains(REDACTED));
    }

    #[test]
    fn redacts_postgres_url_password_and_keyword_password() {
        let url = "postgres://axis_user:super-secret@db.internal/prod";
        assert_eq!(
            redact_string(url),
            format!("postgres://axis_user:{REDACTED}@db.internal/prod")
        );
        assert_eq!(
            redact_string("host=db user=axis password=super-secret dbname=prod"),
            format!("host=db user=axis password={REDACTED} dbname=prod")
        );
    }

    #[test]
    fn redacts_secret_token_and_signing_fields() {
        let value = redact_string("secret=abc token='def' signing_key: ghi private_key=jkl");
        assert!(!value.contains("abc"));
        assert!(!value.contains("def"));
        assert!(!value.contains("ghi"));
        assert!(!value.contains("jkl"));
        assert_eq!(value.matches(REDACTED).count(), 4);
    }

    #[test]
    fn redacts_sensitive_cli_flag_values() {
        let value = redact_string(
            "axis-evidence-export --signing-key ./keys/private.json --token=abc --tenant acme",
        );
        assert!(!value.contains("./keys/private.json"));
        assert!(!value.contains("--token=abc"));
        assert!(value.contains("--signing-key <REDACTED>"));
        assert!(value.contains("--token=<REDACTED>"));
        assert!(value.contains("--tenant acme"));
    }

    #[test]
    fn redacts_structured_sensitive_fields() {
        let value = redact_value(json!({
            "reason": "Authorization: Bearer abc.def.ghi",
            "token": "must-not-leak",
            "nested": {
                "database_url": "postgres://user:pass@host/db",
                "safe": "ok"
            }
        }));
        let serialized = serde_json::to_string(&value).expect("serialize");
        assert!(serialized.contains(REDACTED));
        assert!(serialized.contains("\"safe\":\"ok\""));
        assert!(!serialized.contains("must-not-leak"));
        assert!(!serialized.contains("postgres://user:pass"));
        assert!(!serialized.contains("Bearer abc"));
    }

    #[test]
    fn redacts_private_key_blocks() {
        let value = redact_string("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----");
        assert_eq!(value, REDACTED);
    }
}
