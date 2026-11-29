#!/usr/bin/env python3
"""Update policy_manifest.json with the SHA-256 of the active policy's LF bytes."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def load_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return value


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", default="policies/policy_manifest.json")
    parser.add_argument("--policy-dir", default="policies")
    parser.add_argument("--policy-version")
    args = parser.parse_args()

    manifest_path = Path(args.manifest)
    policy_dir = Path(args.policy_dir)
    manifest = load_json(manifest_path)

    active_policy = manifest.get("active_policy")
    if not isinstance(active_policy, str) or not active_policy:
        raise ValueError("manifest active_policy must be a non-empty string")
    policy_path = policy_dir / active_policy
    policy_bytes = policy_path.read_bytes()
    policy = json.loads(policy_bytes.decode("utf-8"))
    if not isinstance(policy, dict):
        raise ValueError(f"{policy_path} must contain a JSON object")

    policy_version = args.policy_version or policy.get("policy_version") or policy.get("version")
    if not isinstance(policy_version, str) or not policy_version.strip():
        raise ValueError("policy_version is required in policy or --policy-version")

    manifest["policy_version"] = policy_version.strip()
    manifest["sha256"] = hashlib.sha256(policy_bytes.replace(b"\r\n", b"\n")).hexdigest()

    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"updated {manifest_path}: {manifest['sha256']}")


if __name__ == "__main__":
    main()
