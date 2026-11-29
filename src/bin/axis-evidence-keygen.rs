use std::env;
use std::path::{Path, PathBuf};

use anyhow::bail;
use varux_db_guard::audit::evidence_package::{
    write_evidence_keypair_files, PRIVATE_KEY_FILE_NAME, PUBLIC_KEY_FILE_NAME,
};

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        print_help();
        return Ok(());
    }

    let parsed = parse_args(&args[1..])?;
    let out_dir = parsed.out_dir.unwrap_or_else(|| PathBuf::from("./keys"));
    let private_key_path = out_dir.join(PRIVATE_KEY_FILE_NAME);
    let public_key_path = out_dir.join(PUBLIC_KEY_FILE_NAME);

    if parsed.force && (private_key_path.exists() || public_key_path.exists()) {
        eprintln!(
            "WARNING: overwriting existing AXIS evidence key file(s) in {}",
            out_dir.display()
        );
    }

    let outcome = write_evidence_keypair_files(&out_dir, parsed.force)?;
    warn_if_private_key_broadly_readable(&outcome.private_key_path);

    println!("AXIS Evidence Signing Key Generated");
    println!("private_key_path={}", outcome.private_key_path.display());
    println!("public_key_path={}", outcome.public_key_path.display());
    println!("key_id={}", outcome.key_id);
    println!("public_key_b64={}", outcome.public_key_b64);
    Ok(())
}

struct ParsedArgs {
    out_dir: Option<PathBuf>,
    force: bool,
}

fn parse_args(args: &[String]) -> anyhow::Result<ParsedArgs> {
    let mut out_dir = None;
    let mut force = false;
    let mut index = 0usize;
    while index < args.len() {
        let arg = &args[index];
        match arg.as_str() {
            "--force" => {
                force = true;
                index += 1;
            }
            "--out" => {
                let value = args
                    .get(index + 1)
                    .filter(|value| !value.starts_with("--"))
                    .ok_or_else(|| anyhow::anyhow!("missing value for --out"))?;
                out_dir = Some(PathBuf::from(value));
                index += 2;
            }
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            _ => bail!("unexpected argument: {arg}"),
        }
    }
    Ok(ParsedArgs { out_dir, force })
}

#[cfg(unix)]
fn warn_if_private_key_broadly_readable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    if let Ok(metadata) = std::fs::metadata(path) {
        if metadata.permissions().mode() & 0o077 != 0 {
            eprintln!(
                "WARNING: private key file permissions allow group/other access: {}",
                path.display()
            );
        }
    }
}

#[cfg(not(unix))]
fn warn_if_private_key_broadly_readable(_path: &Path) {}

fn print_help() {
    println!(
        r#"AXIS Evidence Ed25519 key generator

Usage:
  cargo run --bin axis-evidence-keygen -- --out ./keys

Options:
  --out <dir>  Output directory. Defaults to ./keys.
  --force      Overwrite existing key files.

Creates:
  axis-evidence-ed25519.private.json
  axis-evidence-ed25519.public.json

The private key seed is written only to the private JSON file and is never printed.
"#
    );
}
