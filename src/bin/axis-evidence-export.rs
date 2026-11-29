use std::collections::{HashMap, HashSet};
use std::env;
use std::path::PathBuf;

use anyhow::{bail, Context};
use chrono::{DateTime, Utc};
use dotenvy::dotenv;
use varux_db_guard::audit::evidence_package::{export_evidence_package, EvidenceExportConfig};

fn main() -> anyhow::Result<()> {
    dotenv().ok();

    let args: Vec<String> = env::args().collect();
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        print_help();
        return Ok(());
    }

    let parsed = parse_args(&args[1..])?;
    let from = required_time(&parsed.values, "from")?;
    let to = required_time(&parsed.values, "to")?;
    let tenant = required_arg(&parsed.values, "tenant")?;
    let env_name = required_arg(&parsed.values, "env")?;
    let output_dir = parsed
        .values
        .get("out")
        .map(PathBuf::from)
        .or_else(|| env_path("AXIS_EVIDENCE_EXPORT_DIR"))
        .unwrap_or_else(|| PathBuf::from("./exports"));

    let config = EvidenceExportConfig {
        audit_log_path: parsed
            .values
            .get("audit-log")
            .map(PathBuf::from)
            .or_else(|| env_path("AUDIT_WAL_PATH"))
            .unwrap_or_else(|| PathBuf::from("./audit.wal")),
        approval_db_path: parsed
            .values
            .get("approvals-db")
            .map(PathBuf::from)
            .or_else(|| env_path("AXIS_APPROVAL_DB_PATH"))
            .or_else(|| env_path("APPROVAL_STORE_PATH"))
            .unwrap_or_else(|| PathBuf::from("./data/approvals.sqlite")),
        policy_dir: parsed
            .values
            .get("policy-dir")
            .map(PathBuf::from)
            .or_else(|| env_path("AXIS_POLICY_DIR"))
            .unwrap_or_else(|| PathBuf::from("./policies")),
        policy_manifest_path: parsed
            .values
            .get("policy-manifest")
            .map(PathBuf::from)
            .or_else(|| env_path("AXIS_POLICY_MANIFEST"))
            .unwrap_or_else(|| PathBuf::from("./policies/policy_manifest.json")),
        output_dir,
        from,
        to,
        tenant,
        env: env_name,
        exported_by: env::var("AXIS_EXPORTED_BY")
            .ok()
            .or_else(|| env::var("USER").ok())
            .or_else(|| env::var("USERNAME").ok()),
        export_command: Some(args.join(" ")),
        export_raw_sql: parsed.flags.contains("raw-sql")
            || env_bool("AXIS_EVIDENCE_EXPORT_RAW_SQL", false),
        allow_unsigned_export: parsed.flags.contains("allow-unsigned")
            || env_bool("AXIS_EVIDENCE_ALLOW_UNSIGNED_EXPORT", false),
        allow_broken_chain_export: env_bool("AXIS_EVIDENCE_ALLOW_BROKEN_CHAIN_EXPORT", false),
        signing_key_path: parsed
            .values
            .get("signing-key")
            .map(PathBuf::from)
            .or_else(|| env_path("AXIS_EVIDENCE_SIGNING_KEY_PATH")),
        verify_key_path: parsed
            .values
            .get("verify-key")
            .map(PathBuf::from)
            .or_else(|| env_path("AXIS_EVIDENCE_VERIFY_KEY_PATH")),
        instance_id: env::var("AXIS_INSTANCE_ID").ok(),
    };

    let outcome = export_evidence_package(config).context("evidence export failed")?;
    println!("package_id={}", outcome.package_id);
    println!("package_path={}", outcome.package_path.display());
    println!("package_sha256={}", outcome.package_sha256);
    println!("signature_mode={}", outcome.signature_mode);
    println!("event_count={}", outcome.event_count);
    println!("approval_count={}", outcome.approval_count);
    Ok(())
}

struct ParsedArgs {
    values: HashMap<String, String>,
    flags: HashSet<String>,
}

fn parse_args(args: &[String]) -> anyhow::Result<ParsedArgs> {
    let mut values = HashMap::new();
    let mut flags = HashSet::new();
    let mut index = 0usize;
    while index < args.len() {
        let arg = &args[index];
        if !arg.starts_with("--") {
            bail!("unexpected argument: {arg}");
        }
        let key = arg.trim_start_matches("--").to_string();
        if key.is_empty() {
            bail!("invalid empty argument");
        }
        if matches!(key.as_str(), "allow-unsigned" | "raw-sql") {
            flags.insert(key);
            index += 1;
            continue;
        }
        let value = args
            .get(index + 1)
            .filter(|value| !value.starts_with("--"))
            .ok_or_else(|| anyhow::anyhow!("missing value for --{key}"))?;
        values.insert(key, value.clone());
        index += 2;
    }
    Ok(ParsedArgs { values, flags })
}

fn required_arg(parsed: &HashMap<String, String>, key: &str) -> anyhow::Result<String> {
    parsed
        .get(key)
        .filter(|value| !value.trim().is_empty())
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("missing required --{key}"))
}

fn required_time(parsed: &HashMap<String, String>, key: &str) -> anyhow::Result<DateTime<Utc>> {
    let value = required_arg(parsed, key)?;
    DateTime::parse_from_rfc3339(&value)
        .map(|timestamp| timestamp.with_timezone(&Utc))
        .with_context(|| format!("invalid --{key}: expected RFC3339 timestamp"))
}

fn env_path(key: &str) -> Option<PathBuf> {
    env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from)
}

fn env_bool(key: &str, default: bool) -> bool {
    env::var(key)
        .ok()
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(default)
}

fn print_help() {
    println!(
        r#"AXIS Evidence Package v1 exporter

Usage:
  cargo run --bin axis-evidence-export -- \
    --from 2026-05-18T12:00:00Z \
    --to 2026-05-18T13:00:00Z \
    --tenant acme_enterprise \
    --env production \
    --out ./exports

Optional paths:
  --audit-log ./audit.wal
  --approvals-db ./data/approvals.sqlite
  --policy-dir ./policies
  --policy-manifest ./policies/policy_manifest.json
  --signing-key ./keys/axis-evidence-ed25519.private.json
  --verify-key ./keys/axis-evidence-ed25519.public.json

Modes:
  Signed export, required for auditor/customer delivery:
    cargo run --bin axis-evidence-export -- \
      --from 2026-01-01T00:00:00Z \
      --to 2030-01-01T00:00:00Z \
      --tenant acme_corp \
      --env production \
      --out ./exports \
      --audit-log ./audit.wal \
      --approvals-db ./approvals.sqlite \
      --signing-key ./keys/axis-evidence-ed25519.private.json

  Unsigned local development/test export:
    cargo run --bin axis-evidence-export -- \
      --from 2026-01-01T00:00:00Z \
      --to 2030-01-01T00:00:00Z \
      --tenant acme_corp \
      --env production \
      --out ./exports \
      --allow-unsigned

Environment:
  AXIS_EVIDENCE_SIGNING_KEY_PATH      required by default
  AXIS_EVIDENCE_VERIFY_KEY_PATH       optional public key consistency check
  AXIS_EVIDENCE_EXPORT_DIR            default output directory
  AXIS_EVIDENCE_ALLOW_UNSIGNED_EXPORT true to permit unsigned export
  AXIS_EVIDENCE_ALLOW_BROKEN_CHAIN_EXPORT true to permit broken-chain debug export
  AXIS_EVIDENCE_EXPORT_RAW_SQL        false by default; unsafe when true
"#
    );
}
