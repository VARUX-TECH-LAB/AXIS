#!/usr/bin/env python3
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


FORBIDDEN_TEXT = (
    "AXIS_OPERATOR_TOKEN",
    "AXIS_EVIDENCE_SIGNING_PRIVATE_KEY_B64",
    "authorization",
    "Bearer ",
    "/app/",
    "/var/lib/",
    "C:/",
    "C:\\",
)

INDEX_STATUSES = {
    "ready",
    "missing",
    "rebuilding",
    "stale",
    "corrupt",
    "fallback_wal_scan",
    "unavailable",
}


class SmokeFailure(Exception):
    pass


class AxisClient:
    def __init__(self, base_url):
        self.base_url = base_url.rstrip("/")

    def request(self, method, path, body=None, timeout=15):
        data = None
        headers = {"accept": "application/json"}
        token = os.environ.get("AXIS_OPERATOR_TOKEN", "").strip()
        if token:
            headers["X-AXIS-Operator-Token"] = token
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["content-type"] = "application/json"
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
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
        raise SmokeFailure(f"response was not JSON: {exc}: {raw[:240]}")


def require(condition, message):
    if not condition:
        raise SmokeFailure(message)


def assert_no_leaks(value, label):
    text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    for forbidden in FORBIDDEN_TEXT:
        require(forbidden not in text, f"{label}: leaked forbidden text {forbidden!r}")


def request_ok(client, path, label, timeout=15):
    status, body, raw = client.request("GET", path, timeout=timeout)
    require(status == 200, f"{label}: expected HTTP 200, got {status}: {raw[:240]}")
    assert_no_leaks(body, label)
    print(f"[PASS] {label}")
    return body


def validate_index(index, label):
    if index is None:
        return
    require(isinstance(index, dict), f"{label}: index must be an object when present")
    require(index.get("status") in INDEX_STATUSES, f"{label}: invalid index status {index.get('status')!r}")
    require(index.get("version") == "1", f"{label}: index.version must be 1")
    require(isinstance(index.get("events_indexed"), int), f"{label}: index.events_indexed must be an integer")


def validate_event(event, label):
    require(isinstance(event, dict), f"{label}: event must be an object")
    for field in ("event_id", "timestamp", "event_type", "decision"):
        require(isinstance(event.get(field), str) and event[field].strip(), f"{label}: missing {field}")
    require("previous_hash" in event, f"{label}: previous_hash missing")
    require(isinstance(event.get("event_hash"), str) and event["event_hash"].strip(), f"{label}: event_hash missing")


def validate_events_page(body, label, expected_limit):
    events = body.get("events")
    pagination = body.get("pagination")
    require(isinstance(events, list), f"{label}: events must be an array")
    require(isinstance(pagination, dict), f"{label}: pagination must be an object")
    require(pagination.get("limit") == expected_limit, f"{label}: pagination.limit mismatch")
    require(len(events) <= expected_limit, f"{label}: returned more than limit")
    validate_index(body.get("index"), label)
    for index, event in enumerate(events):
        validate_event(event, f"{label}.events[{index}]")
    return events


def ensure_event(client):
    page = request_ok(client, "/audit/events?limit=5", "GET /audit/events?limit=5")
    events = validate_events_page(page, "audit events", 5)
    if events:
        return events[0]

    status, body, raw = client.request(
        "POST",
        "/query",
        {
            "actor": "audit-index-smoke",
            "actor_type": "human",
            "app": "axis-audit-index-smoke",
            "tenant": "acme",
            "role": "admin",
            "host": "smoke",
            "env": "prod",
            "sql": "SELECT 1;",
        },
        timeout=20,
    )
    require(status == 200, f"POST /query expected HTTP 200, got {status}: {raw[:240]}")
    assert_no_leaks(body, "POST /query")
    time.sleep(0.2)
    page = request_ok(client, "/audit/events?limit=5", "GET /audit/events?limit=5 after query")
    events = validate_events_page(page, "audit events after query", 5)
    require(events, "audit events remained empty after generating a query")
    return events[0]


def main():
    parser = argparse.ArgumentParser(description="AXIS Audit Derived Index smoke validation")
    parser.add_argument("--base", default="http://localhost:6543")
    args = parser.parse_args()
    client = AxisClient(args.base)

    try:
        health = request_ok(client, "/health", "GET /health")
        require(health.get("status") == "ok", "health.status must be ok")

        metrics = request_ok(client, "/runtime/metrics", "GET /runtime/metrics")
        require(metrics.get("status") == "ok", "runtime metrics status must be ok")
        validate_index(metrics.get("audit_index"), "runtime metrics")

        first = ensure_event(client)
        filter_key = "actor" if first.get("actor") else "event_type"
        filter_value = urllib.parse.quote(str(first.get(filter_key)), safe="")
        filtered = request_ok(client, f"/audit/events?{filter_key}={filter_value}&limit=5", "GET /audit/events filtered")
        filtered_events = validate_events_page(filtered, "filtered audit events", 5)
        require(filtered_events, "filtered audit query returned no events")

        event_id = urllib.parse.quote(first["event_id"], safe="")
        detail = request_ok(client, f"/audit/events/{event_id}", "GET /audit/events/:event_id")
        event = detail.get("event", detail)
        validate_event(event, "audit event detail")
        require(event.get("event_id") == first["event_id"], "event detail returned wrong event_id")
        require("raw" in event, "event detail must include WAL-backed raw evidence")

        export = request_ok(client, "/audit/export?limit=10", "GET /audit/export?limit=10", timeout=30)
        require(export.get("bundle_type") == "axis.evidence_bundle.v1", "audit export must be Evidence Bundle V1")
        require(isinstance(export.get("events"), list), "audit export events must be an array")
        require(len(export["events"]) <= 10, "audit export exceeded limit")

        verify = request_ok(client, "/audit/verify", "GET /audit/verify", timeout=30)
        require(verify.get("status") == "verified", f"audit verify status must be verified, got {verify.get('status')!r}")

        print("AXIS Audit Index Smoke: PASS")
        return 0
    except SmokeFailure as exc:
        print("AXIS Audit Index Smoke: FAIL")
        print(f"reason: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
