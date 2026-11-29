import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


FORBIDDEN_TEXT = (
    "AXIS_OPERATOR_TOKEN",
    "authorization",
    "Bearer ",
    "/app/",
    "/var/lib/",
    "C:/",
    "C:\\",
)


class SmokeFailure(Exception):
    pass


class AxisClient:
    def __init__(self, base_url):
        self.base_url = base_url.rstrip("/")

    def request(self, method, path, body=None, timeout=10):
        data = None
        headers = {"accept": "application/json"}
        token = os.environ.get("AXIS_OPERATOR_TOKEN", "").strip()
        if token:
            headers["X-AXIS-Operator-Token"] = token
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["content-type"] = "application/json"

        req = urllib.request.Request(
            self.base_url + path,
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, parse_json(raw), raw
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            return exc.code, parse_json(raw), raw


def parse_json(raw):
    try:
        return json.loads(raw)
    except Exception as exc:
        raise SmokeFailure(f"response was not valid JSON: {exc}: {raw[:240]}")


def require(condition, message):
    if not condition:
        raise SmokeFailure(message)


def get(client, path, label):
    status, body, raw = client.request("GET", path)
    require(status == 200, f"{label}: expected HTTP 200, got {status}: {raw[:240]}")
    assert_no_leaks(body, label)
    print(f"[PASS] {label}")
    return body


def assert_no_leaks(value, label):
    text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    for forbidden in FORBIDDEN_TEXT:
        require(forbidden not in text, f"{label}: leaked forbidden text {forbidden!r}")


def validate_health(body):
    require(body.get("status") == "ok", "health.status must be ok")
    policy = object_at(body, "policy")
    require(policy.get("manifest_loaded") is True, "health.policy.manifest_loaded must be true")
    require(policy.get("integrity") == "valid", "health.policy.integrity must be valid")
    audit_wal = object_at(body, "audit_wal")
    require(audit_wal.get("status") == "healthy", "health.audit_wal.status must be healthy")
    integrity = object_at(body, "audit_integrity")
    require(integrity.get("health") == "healthy", "health.audit_integrity.health must be healthy")


def validate_event_summary(event, label):
    for field in ("event_id", "timestamp", "event_type", "decision"):
        require(non_empty_string(event.get(field)), f"{label}: missing {field}")
    require("previous_hash" in event, f"{label}: previous_hash field missing")
    require(non_empty_string(event.get("event_hash")), f"{label}: missing event_hash")
    require(isinstance(event.get("policy"), dict), f"{label}: policy evidence must be an object")


def validate_events_page(body):
    events = body.get("events")
    pagination = body.get("pagination")
    require(isinstance(events, list), "audit events response must include events array")
    require(isinstance(pagination, dict), "audit events response must include pagination object")
    require(pagination.get("limit") == 5, "audit events pagination.limit must respect limit=5")
    require(len(events) <= 5, "audit events response returned more than requested limit")
    for index, event in enumerate(events):
        validate_event_summary(event, f"audit.events[{index}]")
    return events


def validate_detail(body, expected_event_id):
    event = body.get("event", body)
    require(isinstance(event, dict), "audit event detail must be an object")
    validate_event_summary(event, "audit.event.detail")
    require(event.get("event_id") == expected_event_id, "audit event detail returned wrong event_id")
    require("raw" in event, "audit event detail must include sanitized raw evidence")


def validate_verify(body):
    require(body.get("status") in {"verified", "tampered", "unverifiable", "error"}, "verify.status is invalid")
    require(non_empty_string(body.get("verification_scope")), "verify.verification_scope missing")
    require(isinstance(body.get("events_checked"), int), "verify.events_checked missing")
    require(non_empty_string(body.get("verified_at")), "verify.verified_at missing")
    if body.get("status") == "verified":
        require(body.get("broken_at") is None, "verified chain must not report broken_at")
        require(body.get("last_event_hash"), "verified chain must include last_event_hash when events exist")


def validate_export(body):
    require(body.get("bundle_type") == "axis.evidence_bundle.v1", "export.bundle_type invalid")
    schema = object_at(body, "schema")
    require(schema.get("name") == "axis.evidence_bundle", "export.schema.name invalid")
    require(schema.get("version") == "1.0", "export.schema.version invalid")
    bundle = object_at(body, "bundle")
    require(non_empty_string(bundle.get("bundle_id")), "export.bundle.bundle_id missing")
    require(non_empty_string(bundle.get("generated_at")), "export.bundle.generated_at missing")
    require(isinstance(bundle.get("filters"), dict), "export.bundle.filters missing")
    require(bundle["filters"].get("limit") == 5, "export.bundle.filters.limit must record limit=5")
    summary = object_at(bundle, "summary")
    require(isinstance(summary.get("event_count"), int), "export.bundle.summary.event_count missing")
    verification = object_at(body, "verification")
    require(non_empty_string(verification.get("status")), "export.verification.status missing")
    policy = object_at(body, "policy")
    require(policy.get("manifest_loaded") is True, "export.policy.manifest_loaded must be true")
    integrity = object_at(body, "integrity")
    require(non_empty_string(integrity.get("payload_sha256")), "export.integrity.payload_sha256 missing")
    require(non_empty_string(integrity.get("signature_algorithm")), "export.integrity.signature_algorithm missing")
    redaction = object_at(body, "redaction")
    require(redaction.get("secrets_redacted") is True, "export.redaction.secrets_redacted must be true")
    require(redaction.get("filesystem_paths_redacted") is True, "export.redaction.filesystem_paths_redacted must be true")
    require(redaction.get("raw_fields_included") is False, "export.redaction.raw_fields_included must be false")
    events = body.get("events")
    require(isinstance(events, list), "export.events must be an array")
    require(len(events) <= 5, "export returned more than requested limit")
    for index, event in enumerate(events):
        validate_event_summary(event, f"audit.export.events[{index}]")
        require("raw" not in event, f"audit.export.events[{index}] must not include raw evidence")


def run_offline_verifier(bundle):
    script = Path(__file__).with_name("axis_evidence_bundle_verify.py")
    require(script.exists(), "offline verifier script is missing")
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", delete=False) as handle:
            json.dump(bundle, handle, indent=2, sort_keys=True)
            temp_name = handle.name
        result = subprocess.run(
            [sys.executable, str(script), "--bundle", temp_name],
            capture_output=True,
            text=True,
            timeout=20,
        )
        output = (result.stdout + result.stderr).strip()
        require(result.returncode == 0, f"offline verifier failed: {output}")
        require(
            "AXIS Evidence Bundle Verification: PASS" in output
            or "AXIS Evidence Bundle Verification: PASS_WITH_WARNINGS" in output,
            f"offline verifier returned unexpected output: {output}",
        )
        print("[PASS] offline evidence bundle verifier")
    finally:
        if temp_name:
            try:
                os.remove(temp_name)
            except OSError:
                pass


def ensure_events(client):
    body = get(client, "/audit/events?limit=5", "GET /audit/events?limit=5")
    events = validate_events_page(body)
    if events:
        return events

    query_body = {
        "actor": "audit-api-smoke",
        "actor_type": "human",
        "app": "webapp",
        "tenant": "acme",
        "role": "admin",
        "host": "smoke",
        "env": "prod",
        "sql": "SELECT 1;",
    }
    status, response, raw = client.request("POST", "/query", query_body)
    require(status == 200, f"POST /query safe SELECT expected HTTP 200, got {status}: {raw[:240]}")
    require(response.get("decision") == "ALLOW", "POST /query safe SELECT did not return ALLOW")
    print("[PASS] POST /query safe SELECT generated audit evidence")
    time.sleep(0.2)

    body = get(client, "/audit/events?limit=5", "GET /audit/events?limit=5 after query")
    events = validate_events_page(body)
    require(events, "audit events remained empty after safe SELECT")
    return events


def object_at(body, key):
    value = body.get(key)
    require(isinstance(value, dict), f"{key} must be an object")
    return value


def non_empty_string(value):
    return isinstance(value, str) and bool(value.strip())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://localhost:6543")
    args = parser.parse_args()

    client = AxisClient(args.base)
    try:
        health = get(client, "/health", "GET /health")
        validate_health(health)

        events = ensure_events(client)
        first_event_id = urllib.parse.quote(events[0]["event_id"], safe="")
        detail = get(client, f"/audit/events/{first_event_id}", "GET /audit/events/:event_id")
        validate_detail(detail, events[0]["event_id"])

        verify = get(client, "/audit/verify", "GET /audit/verify")
        validate_verify(verify)

        export = get(client, "/audit/export?limit=5", "GET /audit/export?limit=5")
        validate_export(export)
        run_offline_verifier(export)

        print("[PASS] audit API smoke completed")
    except SmokeFailure as exc:
        print(f"[FAIL] {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
