use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::audit::logger::{pg_hba_drift_detected_event, AuditLogger};
use crate::config::RuntimeConfig;
use crate::db::postgres::{execute_query, DbPool};
use crate::runtime::logs::{RuntimeLogCategory, RuntimeLogDraft, RuntimeLogLevel, RuntimeLogStore};

pub const PG_HBA_FILE_RULES_QUERY: &str = "SELECT line_number, type, database, user_name, address, netmask, auth_method, options, error FROM pg_hba_file_rules ORDER BY line_number";
pub const PG_HBA_UNSAFE_RULE: &str = "pg_hba_unsafe_rule";
pub const PG_HBA_DRIFT_DETECTED: &str = "pg_hba_drift_detected";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgHbaRule {
    pub line_number: i32,
    pub rule_type: String,
    pub database: Vec<String>,
    pub user_name: Vec<String>,
    pub address: Option<String>,
    pub netmask: Option<String>,
    pub auth_method: String,
    pub options: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgHbaFinding {
    pub line_number: i32,
    pub reason: String,
    pub rule_identity: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgHbaAnalysis {
    pub target_database: String,
    pub target_user: String,
    pub proxy_cidr: String,
    pub fingerprint: String,
    pub relevant_rules: Vec<String>,
    pub unsafe_findings: Vec<PgHbaFinding>,
}

impl PgHbaAnalysis {
    pub fn is_safe(&self) -> bool {
        self.unsafe_findings.is_empty()
    }
}

pub async fn load_pg_hba_rules(
    pool: &DbPool,
    runtime: &RuntimeConfig,
) -> anyhow::Result<Vec<PgHbaRule>> {
    let (rows, _) = execute_query(
        pool,
        PG_HBA_FILE_RULES_QUERY,
        runtime.db_query_timeout(),
        runtime.db_query_timeout_ms,
        runtime.db_pool_acquire_timeout(),
        runtime.db_pool_acquire_timeout_ms,
    )
    .await
    .map_err(|error| anyhow!("pg_hba_file_rules_unavailable: {error}"))?;

    rows.into_iter().map(rule_from_json_row).collect()
}

pub fn analyze_pg_hba_rules(
    rules: &[PgHbaRule],
    target_database: &str,
    target_user: &str,
    proxy_cidr: &str,
) -> anyhow::Result<PgHbaAnalysis> {
    let proxy: IpNet = proxy_cidr
        .parse()
        .with_context(|| format!("invalid proxy CIDR {proxy_cidr}"))?;
    let mut unsafe_findings = Vec::new();
    let mut relevant_rules = Vec::new();

    for rule in rules {
        if !rule_matches_target(rule, target_database, target_user) {
            continue;
        }
        let identity = canonical_rule_identity(rule);
        relevant_rules.push(identity.clone());

        if let Some(error) = rule.error.as_deref().filter(|value| !value.is_empty()) {
            unsafe_findings.push(PgHbaFinding {
                line_number: rule.line_number,
                reason: format!("pg_hba_rule_error:{error}"),
                rule_identity: identity,
            });
            continue;
        }

        if !matches!(rule.rule_type.as_str(), "host" | "hostssl") {
            continue;
        }

        if !rule.auth_method.eq_ignore_ascii_case("cert") {
            unsafe_findings.push(PgHbaFinding {
                line_number: rule.line_number,
                reason: format!("auth_method_not_cert:{}", rule.auth_method),
                rule_identity: identity,
            });
            continue;
        }

        match rule_network(rule) {
            Ok(Some(network)) if network_broader_than_proxy(network, proxy) => {
                unsafe_findings.push(PgHbaFinding {
                    line_number: rule.line_number,
                    reason: format!("address_range_broader_than_proxy:{network}"),
                    rule_identity: identity,
                });
            }
            Ok(_) => {}
            Err(error) => unsafe_findings.push(PgHbaFinding {
                line_number: rule.line_number,
                reason: format!("rule_address_unparseable:{error}"),
                rule_identity: identity,
            }),
        }
    }

    let fingerprint = fingerprint_rules(&relevant_rules);
    Ok(PgHbaAnalysis {
        target_database: target_database.to_string(),
        target_user: target_user.to_string(),
        proxy_cidr: proxy.to_string(),
        fingerprint,
        relevant_rules,
        unsafe_findings,
    })
}

pub fn generate_pg_hba_recommendation(
    database: &str,
    role: &str,
    proxy_cidr: &str,
) -> anyhow::Result<String> {
    validate_pg_hba_token("database", database)?;
    validate_pg_hba_token("role", role)?;
    let cidr: IpNet = proxy_cidr
        .parse()
        .with_context(|| format!("invalid proxy CIDR {proxy_cidr}"))?;

    Ok(format!(
        "hostssl {database} {role} {cidr} cert clientcert=verify-full\n\
         # Remove or comment any earlier broader host/hostssl rules for this database/user that use trust, md5, scram-sha-256, password, ldap, radius, pam, or any non-cert method.\n\
         # AXIS cannot force pg_hba.conf, firewall, security-group, or routing changes. It enforces its own TLS boundaries and detects/report bypass-permitting external configuration."
    ))
}

pub fn diff_rule_identities(previous: &[String], current: &[String]) -> (Vec<String>, Vec<String>) {
    let previous: BTreeSet<_> = previous.iter().cloned().collect();
    let current: BTreeSet<_> = current.iter().cloned().collect();
    let added = current.difference(&previous).cloned().collect();
    let removed = previous.difference(&current).cloned().collect();
    (added, removed)
}

fn rule_from_json_row(row: Value) -> anyhow::Result<PgHbaRule> {
    let object = row
        .as_object()
        .ok_or_else(|| anyhow!("pg_hba_file_rules_unexpected_shape: row was not an object"))?;
    Ok(PgHbaRule {
        line_number: json_i32(object, "line_number")?,
        rule_type: json_string(object, "type")?.unwrap_or_default(),
        database: parse_pg_array_field(json_string(object, "database")?.as_deref()),
        user_name: parse_pg_array_field(json_string(object, "user_name")?.as_deref()),
        address: json_string(object, "address")?,
        netmask: json_string(object, "netmask")?,
        auth_method: json_string(object, "auth_method")?.unwrap_or_default(),
        options: parse_pg_array_field(json_string(object, "options")?.as_deref()),
        error: json_string(object, "error")?,
    })
}

fn json_i32(object: &serde_json::Map<String, Value>, key: &str) -> anyhow::Result<i32> {
    let value = object
        .get(key)
        .ok_or_else(|| anyhow!("pg_hba_file_rules_missing_column:{key}"))?;
    if let Some(number) = value.as_i64() {
        return i32::try_from(number)
            .with_context(|| format!("pg_hba_file_rules_invalid_i32:{key}"));
    }
    value
        .as_str()
        .ok_or_else(|| anyhow!("pg_hba_file_rules_invalid_i32:{key}"))?
        .parse::<i32>()
        .with_context(|| format!("pg_hba_file_rules_invalid_i32:{key}"))
}

fn json_string(
    object: &serde_json::Map<String, Value>,
    key: &str,
) -> anyhow::Result<Option<String>> {
    let Some(value) = object.get(key) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    value
        .as_str()
        .map(|value| Some(value.to_string()))
        .ok_or_else(|| anyhow!("pg_hba_file_rules_invalid_text:{key}"))
}

fn parse_pg_array_field(value: Option<&str>) -> Vec<String> {
    let Some(raw) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Vec::new();
    };
    if raw.starts_with('{') && raw.ends_with('}') {
        raw[1..raw.len() - 1]
            .split(',')
            .map(|item| item.trim_matches('"').trim().to_string())
            .filter(|item| !item.is_empty())
            .collect()
    } else {
        raw.split(',')
            .map(|item| item.trim_matches('"').trim().to_string())
            .filter(|item| !item.is_empty())
            .collect()
    }
}

fn rule_matches_target(rule: &PgHbaRule, target_database: &str, target_user: &str) -> bool {
    database_matches(&rule.database, target_database, target_user)
        && list_matches(&rule.user_name, target_user)
}

fn database_matches(values: &[String], target_database: &str, target_user: &str) -> bool {
    if values.is_empty() {
        return false;
    }
    values.iter().any(|value| {
        value == "all"
            || value == target_database
            || (value == "sameuser" && target_database == target_user)
    })
}

fn list_matches(values: &[String], target: &str) -> bool {
    if values.is_empty() {
        return false;
    }
    values.iter().any(|value| value == "all" || value == target)
}

fn rule_network(rule: &PgHbaRule) -> anyhow::Result<Option<IpNet>> {
    let Some(address) = rule
        .address
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };

    if address.eq_ignore_ascii_case("all") {
        return IpNet::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0)
            .map(Some)
            .context("invalid all-address network");
    }
    if address.contains('/') {
        return address
            .parse::<IpNet>()
            .map(Some)
            .with_context(|| format!("invalid CIDR {address}"));
    }

    let addr =
        IpAddr::from_str(address).with_context(|| format!("invalid IP address {address}"))?;
    let Some(netmask) = rule
        .netmask
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return IpNet::new(addr, full_prefix_len(addr))
            .map(Some)
            .with_context(|| format!("invalid host network {address}"));
    };
    let mask = IpAddr::from_str(netmask).with_context(|| format!("invalid netmask {netmask}"))?;
    IpNet::with_netmask(addr, mask)
        .map(Some)
        .with_context(|| format!("invalid address/netmask pair {address}/{netmask}"))
}

fn full_prefix_len(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn network_broader_than_proxy(rule: IpNet, proxy: IpNet) -> bool {
    if rule.addr().is_ipv4() != proxy.addr().is_ipv4() {
        return false;
    }
    rule.prefix_len() < proxy.prefix_len() && rule.contains(&proxy.network())
}

fn canonical_rule_identity(rule: &PgHbaRule) -> String {
    let mut identity = BTreeMap::new();
    identity.insert("line_number", rule.line_number.to_string());
    identity.insert("type", rule.rule_type.clone());
    identity.insert("database", rule.database.join(","));
    identity.insert("user_name", rule.user_name.join(","));
    identity.insert("address", rule.address.clone().unwrap_or_default());
    identity.insert("netmask", rule.netmask.clone().unwrap_or_default());
    identity.insert("auth_method", rule.auth_method.clone());
    identity.insert("options", rule.options.join(","));
    identity.insert("error", rule.error.clone().unwrap_or_default());
    serde_json::to_string(&identity).expect("canonical pg_hba identity")
}

fn fingerprint_rules(rules: &[String]) -> String {
    let canonical = serde_json::to_string(rules).expect("canonical pg_hba rules");
    format!("{:x}", Sha256::digest(canonical.as_bytes()))
}

fn validate_pg_hba_token(label: &str, value: &str) -> anyhow::Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        bail!("{label} must not be empty");
    }
    if trimmed != value || trimmed.chars().any(char::is_whitespace) {
        bail!("{label} must be an unquoted PostgreSQL pg_hba token without whitespace");
    }
    if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        bail!("{label} contains unsupported characters for deterministic pg_hba output");
    }
    Ok(())
}

pub fn drift_check_interval(configured_minutes: u64) -> Duration {
    Duration::from_secs(configured_minutes.saturating_mul(60))
}

pub async fn load_and_analyze_pg_hba(
    pool: &DbPool,
    runtime: &RuntimeConfig,
    target_database: &str,
    target_user: &str,
    proxy_cidr: &str,
) -> anyhow::Result<PgHbaAnalysis> {
    let rules = load_pg_hba_rules(pool, runtime).await?;
    analyze_pg_hba_rules(&rules, target_database, target_user, proxy_cidr)
}

#[expect(
    clippy::too_many_arguments,
    reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
)]
pub fn spawn_pg_hba_drift_monitor(
    pool: DbPool,
    runtime: RuntimeConfig,
    target_database: String,
    target_user: String,
    proxy_cidr: String,
    env_label: String,
    check_interval_minutes: u64,
    baseline: PgHbaAnalysis,
    audit_logger: Arc<AuditLogger>,
    runtime_logs: Arc<RuntimeLogStore>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(drift_check_interval(check_interval_minutes));
        let mut last_reported_fingerprint: Option<String> = None;

        loop {
            interval.tick().await;
            let current = match load_and_analyze_pg_hba(
                &pool,
                &runtime,
                &target_database,
                &target_user,
                &proxy_cidr,
            )
            .await
            {
                Ok(analysis) => analysis,
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        "pg_hba drift check failed; ensure AXIS database role can read pg_hba_file_rules"
                    );
                    continue;
                }
            };

            if current.fingerprint == baseline.fingerprint {
                last_reported_fingerprint = None;
                continue;
            }
            if last_reported_fingerprint.as_deref() == Some(current.fingerprint.as_str()) {
                continue;
            }

            let (added, removed) =
                diff_rule_identities(&baseline.relevant_rules, &current.relevant_rules);
            tracing::error!(
                target_database,
                target_user,
                proxy_cidr,
                baseline_fingerprint = %baseline.fingerprint,
                current_fingerprint = %current.fingerprint,
                unsafe_findings = current.unsafe_findings.len(),
                "pg_hba relevant rule drift detected"
            );

            let mut draft = RuntimeLogDraft::new(
                RuntimeLogLevel::Error,
                RuntimeLogCategory::Audit,
                "pg_hba relevant rule drift detected",
            );
            draft.error_code = Some(PG_HBA_DRIFT_DETECTED.to_string());
            draft.severity = Some("security_critical".to_string());
            draft.metadata.insert(
                "baseline_fingerprint".to_string(),
                baseline.fingerprint.clone(),
            );
            draft.metadata.insert(
                "current_fingerprint".to_string(),
                current.fingerprint.clone(),
            );
            draft
                .metadata
                .insert("target_database".to_string(), target_database.clone());
            draft
                .metadata
                .insert("target_user".to_string(), target_user.clone());
            runtime_logs.append(draft);

            let event = pg_hba_drift_detected_event(
                &env_label,
                serde_json::json!({
                    "target_database": target_database.clone(),
                    "target_user": target_user.clone(),
                    "proxy_cidr": proxy_cidr.clone(),
                    "baseline_fingerprint": baseline.fingerprint.clone(),
                    "current_fingerprint": current.fingerprint.clone(),
                    "unsafe_findings": current.unsafe_findings.clone(),
                    "added_rule_identities": added,
                    "removed_rule_identities": removed,
                    "external_enforcement_boundary": "AXIS cannot force pg_hba.conf, firewall, security-group, or routing changes. It enforces its own TLS boundaries and detects/report bypass-permitting external configuration.",
                }),
            );
            if let Err(error) = audit_logger.log(event) {
                tracing::error!(
                    error = %error,
                    "mandatory pg_hba drift audit event failed"
                );
            }
            last_reported_fingerprint = Some(current.fingerprint);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(line: i32, method: &str, address: &str) -> PgHbaRule {
        PgHbaRule {
            line_number: line,
            rule_type: "hostssl".to_string(),
            database: vec!["prod_main".to_string()],
            user_name: vec!["varux".to_string()],
            address: Some(address.to_string()),
            netmask: None,
            auth_method: method.to_string(),
            options: vec!["clientcert=verify-full".to_string()],
            error: None,
        }
    }

    #[test]
    fn generator_emits_deterministic_cert_rule() {
        let output = generate_pg_hba_recommendation("prod_main", "varux", "10.2.0.0/24")
            .expect("recommendation");
        assert!(output.contains("hostssl prod_main varux 10.2.0.0/24 cert clientcert=verify-full"));
        assert!(output.contains("Remove or comment"));
    }

    #[test]
    fn generator_rejects_invalid_inputs() {
        assert!(generate_pg_hba_recommendation("prod main", "varux", "10.2.0.0/24").is_err());
        assert!(generate_pg_hba_recommendation("prod_main", "varux", "not-cidr").is_err());
    }

    #[test]
    fn broad_trust_rule_before_safe_rule_is_unsafe() {
        let rules = vec![
            rule(1, "trust", "0.0.0.0/0"),
            rule(2, "cert", "10.2.0.0/24"),
        ];
        let analysis =
            analyze_pg_hba_rules(&rules, "prod_main", "varux", "10.2.0.0/24").expect("analysis");
        assert_eq!(analysis.unsafe_findings.len(), 1);
        assert_eq!(analysis.unsafe_findings[0].line_number, 1);
        assert!(analysis.unsafe_findings[0]
            .reason
            .contains("auth_method_not_cert"));
    }

    #[test]
    fn broad_cert_rule_is_unsafe_even_when_cert_auth_is_used() {
        let rules = vec![rule(1, "cert", "0.0.0.0/0")];
        let analysis =
            analyze_pg_hba_rules(&rules, "prod_main", "varux", "10.2.0.0/24").expect("analysis");
        assert_eq!(analysis.unsafe_findings.len(), 1);
        assert!(analysis.unsafe_findings[0]
            .reason
            .contains("address_range_broader_than_proxy"));
    }

    #[test]
    fn safe_proxy_only_cert_rule_passes() {
        let rules = vec![rule(1, "cert", "10.2.0.0/24")];
        let analysis =
            analyze_pg_hba_rules(&rules, "prod_main", "varux", "10.2.0.0/24").expect("analysis");
        assert!(analysis.is_safe());
    }

    #[test]
    fn fingerprint_changes_on_relevant_rule_drift() {
        let before = analyze_pg_hba_rules(
            &[rule(1, "cert", "10.2.0.0/24")],
            "prod_main",
            "varux",
            "10.2.0.0/24",
        )
        .expect("before");
        let after = analyze_pg_hba_rules(
            &[rule(1, "cert", "10.2.0.0/25")],
            "prod_main",
            "varux",
            "10.2.0.0/24",
        )
        .expect("after");
        assert_ne!(before.fingerprint, after.fingerprint);
    }
}
