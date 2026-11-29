#!/usr/bin/env python3
import argparse
import base64
import copy
import hashlib
import json
import os
import sys
import zipfile
from pathlib import Path


LEGACY_BUNDLE_TYPE = "axis.evidence_bundle.v1"
LEGACY_SCHEMA_NAME = "axis.evidence_bundle"
LEGACY_SCHEMA_VERSION = "1.0"
LEGACY_CANONICALIZATION = "axis.canonical_json.v1"

PACKAGE_SCHEMA = "axis.evidence.package.v1"
PACKAGE_ROOT = "AXIS_EVIDENCE_PACKAGE_V1"
PACKAGE_MANIFEST = "axis-evidence-manifest.v1.json"
PUBLIC_KEY_SCHEMA = "axis.evidence.ed25519.public_key.v1"


class VerificationFailure(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def require(condition, reason):
    if not condition:
        raise VerificationFailure(reason)


def canonical_json_bytes(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def decode_json_bytes(data, reason):
    try:
        value = json.loads(data.decode("utf-8"))
    except UnicodeDecodeError:
        raise VerificationFailure(reason)
    except json.JSONDecodeError:
        raise VerificationFailure(reason)
    require(isinstance(value, dict), "json_not_object")
    return value


def safe_artifact_path(path):
    require(isinstance(path, str) and path, "artifact_path_invalid")
    normalized = path.replace("\\", "/")
    require(not normalized.startswith("/"), "artifact_path_absolute")
    require(".." not in normalized.split("/"), "artifact_path_traversal")
    return normalized


def decode_b64(value, reason):
    try:
        return base64.b64decode(value, validate=True)
    except Exception:
        raise VerificationFailure(reason)


def public_key_b64_from_file(path):
    try:
        raw = Path(path).read_bytes()
    except OSError:
        raise VerificationFailure("public_key_file_invalid")
    try:
        value = json.loads(raw.decode("utf-8"))
    except Exception:
        raise VerificationFailure("public_key_file_invalid")
    if not isinstance(value, dict):
        raise VerificationFailure("public_key_file_invalid")
    if value.get("schema") != PUBLIC_KEY_SCHEMA:
        raise VerificationFailure("public_key_file_invalid")
    if value.get("algorithm") != "ed25519":
        raise VerificationFailure("public_key_file_invalid")
    if not isinstance(value.get("key_id"), str) or not value["key_id"].strip():
        raise VerificationFailure("public_key_file_invalid")
    public_key_b64 = value.get("public_key_b64")
    if not isinstance(public_key_b64, str) or not public_key_b64.strip():
        raise VerificationFailure("public_key_file_invalid")
    public_key = decode_b64(public_key_b64, "public_key_file_invalid")
    if len(public_key) != 32:
        raise VerificationFailure("public_key_file_invalid")
    try:
        decode_point(public_key)
    except VerificationFailure:
        raise VerificationFailure("public_key_file_invalid")
    if "created_at" in value and not isinstance(value.get("created_at"), str):
        raise VerificationFailure("public_key_file_invalid")
    return public_key_b64


def resolve_public_key_b64(public_key_b64, public_key_file):
    if public_key_file:
        file_public_key_b64 = public_key_b64_from_file(public_key_file)
        if public_key_b64:
            direct = decode_b64(public_key_b64, "public_key_invalid")
            from_file = decode_b64(file_public_key_b64, "public_key_file_invalid")
            if direct != from_file:
                raise VerificationFailure("public_key_file_invalid")
        return file_public_key_b64
    return public_key_b64


# Minimal RFC 8032 Ed25519 verification. This keeps the offline verifier independent
# of AXIS services and third-party Python packages.
P = 2**255 - 19
Q = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)


def inv(value):
    return pow(value, P - 2, P)


def xrecover(y):
    xx = (y * y - 1) * inv(D * y * y + 1)
    x = pow(xx % P, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = (x * I) % P
    if x % 2 != 0:
        x = P - x
    return x


BY = (4 * inv(5)) % P
BX = xrecover(BY)
B = (BX, BY)
IDENTITY = (0, 1)


def is_on_curve(point):
    x, y = point
    return (-x * x + y * y - 1 - D * x * x * y * y) % P == 0


def point_add(left, right):
    x1, y1 = left
    x2, y2 = right
    denominator_x = inv(1 + D * x1 * x2 * y1 * y2)
    denominator_y = inv(1 - D * x1 * x2 * y1 * y2)
    x3 = (x1 * y2 + x2 * y1) * denominator_x
    y3 = (y1 * y2 + x1 * x2) * denominator_y
    return (x3 % P, y3 % P)


def point_mul(scalar, point):
    result = IDENTITY
    addend = point
    while scalar > 0:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result


def decode_point(encoded):
    if len(encoded) != 32:
        raise VerificationFailure("public_key_invalid")
    y = int.from_bytes(encoded, "little") & ((1 << 255) - 1)
    sign = encoded[31] >> 7
    if y >= P:
        raise VerificationFailure("public_key_invalid")
    x = xrecover(y)
    if (x & 1) != sign:
        x = P - x
    point = (x, y)
    if not is_on_curve(point):
        raise VerificationFailure("public_key_invalid")
    return point


def ed25519_verify(public_key, signature, message):
    if len(public_key) != 32:
        raise VerificationFailure("public_key_invalid")
    if len(signature) != 64:
        raise VerificationFailure("signature_invalid")
    try:
        public_point = decode_point(public_key)
    except VerificationFailure:
        raise VerificationFailure("public_key_invalid")
    try:
        r_point = decode_point(signature[:32])
    except VerificationFailure:
        raise VerificationFailure("signature_invalid")
    s = int.from_bytes(signature[32:], "little")
    if s >= Q:
        raise VerificationFailure("signature_invalid")
    h = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % Q
    return point_mul(s, B) == point_add(r_point, point_mul(h, public_point))


def parse_signature_bytes(raw):
    stripped = raw.strip()
    if len(raw) == 64:
        return raw
    try:
        decoded = base64.b64decode(stripped, validate=True)
        if len(decoded) == 64:
            return decoded
    except Exception:
        pass
    raise VerificationFailure("signature_invalid")


# ---------------------------------------------------------------------------
# Legacy single-JSON evidence bundle verification
# ---------------------------------------------------------------------------

def legacy_unsigned_payload(bundle):
    payload = copy.deepcopy(bundle)
    integrity = payload.get("integrity")
    if isinstance(integrity, dict):
        integrity.pop("payload_sha256", None)
        integrity.pop("signature", None)
    return payload


def legacy_payload_sha256(bundle):
    return sha256_bytes(canonical_json_bytes(legacy_unsigned_payload(bundle)))


def legacy_event_hashes_sha256(bundle):
    events = bundle.get("events")
    if not isinstance(events, list):
        raise VerificationFailure("events_invalid")
    hashes = []
    for event in events:
        if isinstance(event, dict):
            event_hash = event.get("event_hash")
            if isinstance(event_hash, str) and event_hash:
                hashes.append(event_hash)
    if not hashes:
        return None
    return sha256_bytes(canonical_json_bytes(hashes))


def load_legacy_json_bundle(path):
    try:
        raw = Path(path).read_bytes()
    except OSError:
        raise VerificationFailure("bundle_read_failed")
    try:
        value = json.loads(raw.decode("utf-8"))
    except UnicodeDecodeError:
        raise VerificationFailure("bundle_not_utf8_json")
    except json.JSONDecodeError:
        raise VerificationFailure("bundle_json_invalid")
    if not isinstance(value, dict):
        raise VerificationFailure("bundle_not_object")
    return value


def verify_legacy_schema(bundle):
    require(bundle.get("bundle_type") == LEGACY_BUNDLE_TYPE, "bundle_type_invalid")
    schema = bundle.get("schema")
    require(isinstance(schema, dict), "schema_missing")
    require(schema.get("name") == LEGACY_SCHEMA_NAME, "schema_name_invalid")
    require(schema.get("version") == LEGACY_SCHEMA_VERSION, "schema_version_invalid")
    integrity = bundle.get("integrity")
    require(isinstance(integrity, dict), "integrity_missing")
    require(integrity.get("canonicalization") == LEGACY_CANONICALIZATION, "canonicalization_invalid")
    require(isinstance(bundle.get("bundle"), dict), "bundle_metadata_missing")
    require(isinstance(bundle.get("verification"), dict), "verification_missing")
    require(isinstance(bundle.get("policy"), dict), "policy_missing")
    require(isinstance(bundle.get("redaction"), dict), "redaction_missing")
    require(isinstance(bundle.get("events"), list), "events_invalid")
    return integrity


def verify_legacy_hashes(bundle, integrity):
    expected_event_hashes = integrity.get("event_hashes_sha256")
    actual_event_hashes = legacy_event_hashes_sha256(bundle)
    require(expected_event_hashes == actual_event_hashes, "event_hashes_sha256_mismatch")

    expected_payload = integrity.get("payload_sha256")
    require(isinstance(expected_payload, str) and expected_payload, "payload_sha256_missing")
    actual_payload = legacy_payload_sha256(bundle)
    require(expected_payload == actual_payload, "payload_sha256_mismatch")


def verify_legacy_signature(bundle, integrity, public_key_b64, require_signature):
    algorithm = integrity.get("signature_algorithm")
    status = integrity.get("signature_status")
    if algorithm == "none":
        require(status in (None, "disabled"), "signature_status_invalid")
        require(integrity.get("signature") is None, "unsigned_bundle_has_signature")
        require(integrity.get("signature_key_id") is None, "unsigned_bundle_has_key_id")
        require(integrity.get("kid") is None, "unsigned_bundle_has_key_id")
        require(integrity.get("signed_at") is None, "unsigned_bundle_has_signed_at")
        if require_signature:
            raise VerificationFailure("bundle_unsigned")
        return "bundle_unsigned", None

    require(algorithm == "ed25519", "signature_algorithm_invalid")
    require(status in (None, "signed", "configured"), "signature_status_invalid")
    key_id = integrity.get("kid") or integrity.get("signature_key_id")
    require(isinstance(key_id, str) and key_id, "signature_key_id_missing")
    if integrity.get("kid") is not None and integrity.get("signature_key_id") is not None:
        require(integrity["kid"] == integrity["signature_key_id"], "signature_key_id_mismatch")
    require(isinstance(integrity.get("signature"), str) and integrity["signature"], "signature_missing")
    require(isinstance(integrity.get("signed_at"), str) and integrity["signed_at"], "signed_at_missing")
    require(public_key_b64, "public_key_required")

    public_key = decode_b64(public_key_b64, "public_key_invalid")
    signature = decode_b64(integrity["signature"], "signature_invalid")
    require(
        ed25519_verify(public_key, signature, canonical_json_bytes(legacy_unsigned_payload(bundle))),
        "signature_invalid",
    )
    return None, key_id


def verify_legacy_bundle(path, public_key_b64, require_signature):
    bundle = load_legacy_json_bundle(path)
    integrity = verify_legacy_schema(bundle)
    verify_legacy_hashes(bundle, integrity)
    return verify_legacy_signature(bundle, integrity, public_key_b64, require_signature)


# ---------------------------------------------------------------------------
# AXIS Evidence Package v1 ZIP verification
# ---------------------------------------------------------------------------

def load_zip_entries(bundle_path):
    try:
        with zipfile.ZipFile(bundle_path, "r") as archive:
            entries = {name.replace("\\", "/"): name for name in archive.namelist()}
            return archive, entries
    except zipfile.BadZipFile:
        raise VerificationFailure("zip_invalid")
    except OSError:
        raise VerificationFailure("bundle_read_failed")


def find_manifest_path(entries):
    preferred = f"{PACKAGE_ROOT}/{PACKAGE_MANIFEST}"
    if preferred in entries:
        return preferred

    matches = [name for name in entries if name.endswith("/" + PACKAGE_MANIFEST) or name == PACKAGE_MANIFEST]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise VerificationFailure("manifest_missing")
    raise VerificationFailure("manifest_ambiguous")


def package_prefix_from_manifest_path(manifest_path):
    if "/" not in manifest_path:
        return ""
    return manifest_path.rsplit("/", 1)[0] + "/"


def read_zip_member(archive, entries, normalized_path):
    actual_name = entries.get(normalized_path)
    if not actual_name:
        raise VerificationFailure("artifact_missing")
    try:
        return archive.read(actual_name)
    except KeyError:
        raise VerificationFailure("artifact_missing")
    except RuntimeError:
        raise VerificationFailure("artifact_read_failed")


def verify_package_manifest_shape(manifest):
    require(manifest.get("schema") == PACKAGE_SCHEMA, "package_schema_invalid")
    require(isinstance(manifest.get("package_id"), str) and manifest["package_id"], "package_id_missing")
    require(isinstance(manifest.get("exported_at"), str) and manifest["exported_at"], "exported_at_missing")
    require(isinstance(manifest.get("policy"), dict), "policy_missing")
    require(isinstance(manifest.get("audit_chain"), dict), "audit_chain_missing")
    require(isinstance(manifest.get("approvals"), dict), "approvals_missing")
    require(isinstance(manifest.get("artifacts"), list), "artifacts_invalid")
    require(isinstance(manifest.get("signature"), dict), "signature_missing")


def verify_package_artifacts(archive, entries, prefix, manifest):
    for artifact in manifest["artifacts"]:
        require(isinstance(artifact, dict), "artifact_invalid")
        rel_path = safe_artifact_path(artifact.get("path"))
        expected_hash = artifact.get("sha256")
        require(isinstance(expected_hash, str) and len(expected_hash) == 64, "artifact_sha256_invalid")

        zip_path = prefix + rel_path
        data = read_zip_member(archive, entries, zip_path)
        actual_hash = sha256_bytes(data)
        require(actual_hash == expected_hash, f"artifact_hash_mismatch:{rel_path}")


def verify_package_reports(archive, entries, prefix):
    chain_path = prefix + "verification/chain-verification-report.json"
    approval_path = prefix + "verification/approval-verification-report.json"

    chain_report = decode_json_bytes(read_zip_member(archive, entries, chain_path), "chain_report_json_invalid")
    approval_report = decode_json_bytes(read_zip_member(archive, entries, approval_path), "approval_report_json_invalid")

    if "chain_verified" in chain_report:
        require(chain_report.get("chain_verified") is True, "audit_chain_not_verified")
    if "failures" in chain_report:
        require(chain_report.get("failures") == [], "audit_chain_failures_present")

    if "at_most_once_verified" in approval_report:
        require(approval_report.get("at_most_once_verified") is True, "approval_at_most_once_not_verified")
    if "failures" in approval_report:
        require(approval_report.get("failures") == [], "approval_failures_present")


def verify_package_signature(archive, entries, prefix, manifest, public_key_b64, require_signature):
    signature_info = manifest.get("signature")
    require(isinstance(signature_info, dict), "signature_missing")
    algorithm = signature_info.get("algorithm")
    status = signature_info.get("signature_status")

    if algorithm == "none" or signature_info.get("signed") is False:
        require(algorithm == "none", "signature_algorithm_invalid")
        require(signature_info.get("signature_algorithm") in (None, "none"), "signature_algorithm_invalid")
        require(status in (None, "disabled"), "signature_status_invalid")
        if require_signature:
            raise VerificationFailure("package_unsigned")
        require(signature_info.get("signed") is False, "signature_metadata_invalid")
        require(signature_info.get("kid") is None, "signature_metadata_invalid")
        return "unsigned_package_accepted", None

    require(algorithm == "ed25519", "signature_algorithm_invalid")
    require(signature_info.get("signature_algorithm") in (None, "ed25519"), "signature_algorithm_invalid")
    require(status in (None, "signed", "configured"), "signature_status_invalid")
    require(signature_info.get("signed") is True, "signature_metadata_invalid")
    require(signature_info.get("signed_object") == PACKAGE_MANIFEST, "signature_metadata_invalid")
    key_id = signature_info.get("kid") or signature_info.get("key_id")
    require(isinstance(key_id, str) and key_id, "signature_metadata_invalid")
    if signature_info.get("kid") is not None and signature_info.get("key_id") is not None:
        require(signature_info["kid"] == signature_info["key_id"], "signature_metadata_invalid")
    require(isinstance(signature_info.get("signed_at"), str) and signature_info["signed_at"], "signature_metadata_invalid")
    require(public_key_b64, "public_key_required")

    signature_file_raw = signature_info.get("signature_file")
    require(isinstance(signature_file_raw, str) and signature_file_raw, "signature_missing")
    signature_file = safe_artifact_path(signature_file_raw)
    signature_zip_path = prefix + signature_file
    if signature_zip_path not in entries:
        raise VerificationFailure("signature_missing")
    signature_data = read_zip_member(archive, entries, signature_zip_path)
    signature = parse_signature_bytes(signature_data)
    public_key = decode_b64(public_key_b64, "public_key_invalid")
    require(len(public_key) == 32, "public_key_invalid")

    manifest_public_key_b64 = signature_info.get("public_key_b64")
    require(isinstance(manifest_public_key_b64, str) and manifest_public_key_b64, "signature_metadata_invalid")
    manifest_public_key = decode_b64(manifest_public_key_b64, "signature_metadata_invalid")
    require(len(manifest_public_key) == 32, "signature_metadata_invalid")

    # The exporter signs the final canonical manifest, including signature
    # metadata, but excluding the detached signature bytes stored in .sig.
    message = canonical_json_bytes(manifest)
    require(ed25519_verify(public_key, signature, message), "signature_invalid")
    require(manifest_public_key == public_key, "signature_invalid")
    return None, key_id


def verify_zip_package(path, public_key_b64, require_signature):
    try:
        with zipfile.ZipFile(path, "r") as archive:
            entries = {name.replace("\\", "/"): name for name in archive.namelist()}
            manifest_path = find_manifest_path(entries)
            prefix = package_prefix_from_manifest_path(manifest_path)
            manifest = decode_json_bytes(
                read_zip_member(archive, entries, manifest_path),
                "manifest_json_invalid",
            )

            verify_package_manifest_shape(manifest)
            verify_package_artifacts(archive, entries, prefix, manifest)
            verify_package_reports(archive, entries, prefix)
            warning, key_id = verify_package_signature(
                archive,
                entries,
                prefix,
                manifest,
                public_key_b64,
                require_signature,
            )
            return warning, key_id
    except zipfile.BadZipFile:
        raise VerificationFailure("zip_invalid")
    except OSError:
        raise VerificationFailure("bundle_read_failed")


def is_zip_path(path):
    p = Path(path)
    if p.suffix.lower() == ".zip":
        return True
    try:
        with p.open("rb") as handle:
            return handle.read(4) == b"PK\x03\x04"
    except OSError:
        raise VerificationFailure("bundle_read_failed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--public-key-b64")
    parser.add_argument("--public-key-file", default=os.environ.get("AXIS_EVIDENCE_VERIFY_KEY_PATH"))
    parser.add_argument("--require-signature", action="store_true")
    args = parser.parse_args()

    try:
        public_key_b64 = resolve_public_key_b64(args.public_key_b64, args.public_key_file)
        if is_zip_path(args.bundle):
            print("[INFO] bundle format: zip evidence package")
            warning, key_id = verify_zip_package(args.bundle, public_key_b64, args.require_signature)
            print("[PASS] manifest loaded")
            print("[PASS] artifact hashes verified")
            print("[PASS] verification reports checked")
            if warning:
                print(f"[WARN] {warning}")
            else:
                print(f"[PASS] manifest signature verified key_id={key_id}")
            print("[PASS] evidence bundle verification completed")
        else:
            print("[INFO] bundle format: legacy json evidence bundle")
            warning, key_id = verify_legacy_bundle(args.bundle, public_key_b64, args.require_signature)
            print("[PASS] legacy schema verified")
            print("[PASS] legacy hashes verified")
            if warning:
                print(f"[WARN] {warning}")
            else:
                print(f"[PASS] legacy signature verified key_id={key_id}")
            print("[PASS] evidence bundle verification completed")
    except VerificationFailure as exc:
        print("AXIS Evidence Bundle Verification: FAIL")
        print(f"reason: {exc.reason}")
        return 1

    if warning:
        print("AXIS Evidence Bundle Verification: PASS_WITH_WARNINGS")
    else:
        print("AXIS Evidence Bundle Verification: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
