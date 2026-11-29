use std::env;
use std::path::PathBuf;

use varux_db_guard::audit::verifier::{
    verify_audit_log_with_epochs, verify_audit_log_with_epochs_and_checkpoints,
};

fn main() {
    match run() {
        Ok(()) => {}
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    }
}

fn run() -> anyhow::Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        print_help();
        return Ok(());
    }
    let parsed = parse_args(&args)?;
    let mut failed = false;
    for wal_path in parsed.wal_paths {
        let report = if let Some(checkpoints_path) = parsed.checkpoints_path.as_ref() {
            verify_audit_log_with_epochs_and_checkpoints(
                &wal_path,
                &parsed.epochs_path,
                checkpoints_path,
            )?
        } else {
            verify_audit_log_with_epochs(&wal_path, &parsed.epochs_path)?
        };
        if report.ok {
            println!(
                "PASS wal={} verified_events={} last_event_hash={}",
                wal_path.display(),
                report.verified_events,
                report.last_event_hash.unwrap_or_else(|| "none".to_string())
            );
        } else {
            failed = true;
            eprintln!(
                "FAIL wal={} line={} code={} error={}",
                wal_path.display(),
                report
                    .broken_at_line
                    .map(|line| line.to_string())
                    .unwrap_or_else(|| "unknown".to_string()),
                report.error_code.unwrap_or_else(|| "unknown".to_string()),
                report
                    .error
                    .unwrap_or_else(|| "verification failed".to_string())
            );
            break;
        }
    }
    if failed {
        std::process::exit(1);
    }
    Ok(())
}

struct ParsedArgs {
    epochs_path: PathBuf,
    checkpoints_path: Option<PathBuf>,
    wal_paths: Vec<PathBuf>,
}

fn parse_args(args: &[String]) -> anyhow::Result<ParsedArgs> {
    let mut epochs_path = None;
    let mut checkpoints_path = None;
    let mut wal_paths = Vec::new();
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--epochs" => {
                let value = args
                    .get(index + 1)
                    .filter(|value| !value.starts_with("--"))
                    .ok_or_else(|| anyhow::anyhow!("missing value for --epochs"))?;
                epochs_path = Some(PathBuf::from(value));
                index += 2;
            }
            "--wal" => {
                let value = args
                    .get(index + 1)
                    .filter(|value| !value.starts_with("--"))
                    .ok_or_else(|| anyhow::anyhow!("missing value for --wal"))?;
                wal_paths.push(PathBuf::from(value));
                index += 2;
            }
            "--checkpoints" => {
                let value = args
                    .get(index + 1)
                    .filter(|value| !value.starts_with("--"))
                    .ok_or_else(|| anyhow::anyhow!("missing value for --checkpoints"))?;
                checkpoints_path = Some(PathBuf::from(value));
                index += 2;
            }
            value if value.starts_with("--") => {
                anyhow::bail!("unexpected argument: {value}");
            }
            value => {
                wal_paths.push(PathBuf::from(value));
                index += 1;
            }
        }
    }
    let epochs_path = epochs_path.ok_or_else(|| anyhow::anyhow!("--epochs is required"))?;
    if wal_paths.is_empty() {
        anyhow::bail!("at least one WAL path is required");
    }
    Ok(ParsedArgs {
        epochs_path,
        checkpoints_path,
        wal_paths,
    })
}

fn print_help() {
    println!(
        r#"AXIS live audit WAL verifier

Usage:
  axis-audit-verify --epochs ./epochs.log ./audit.wal
  axis-audit-verify --epochs ./epochs.log --checkpoints ./checkpoints.log ./audit.wal
  axis-audit-verify --epochs ./epochs.log --wal ./audit-a.wal --wal ./audit-b.wal

The verifier needs only the trusted public-key epoch log and WAL file(s).
It never reads the private signing key and does not contact a running AXIS process.
"#
    );
}
