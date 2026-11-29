#!/usr/bin/env python3
"""Run a small AXIS API-level demo against a local backend."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any


DEFAULT_BASE_URL = "http://localhost:6543"


@dataclass
class ApiResult:
    status: int
    body: Any
    raw: str


class DemoFailure(Exception):
    pass


def request_json(
    base_url: str,
    method: str,
    path: str,
    payload: Any | None = None,
    timeout: int = 10,
) -> ApiResult:
    url = base_url.rstrip("/") + path
    data = None
    headers = {"Accept": "application/json"}

    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    request = urllib.request.Request(url, data=data, headers=headers, method=method)

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8", errors="replace")
            return ApiResult(response.status, parse_json(raw), raw)
    except urllib.error.HTTPError as error:
        raw = error.read().decode("utf-8", errors="replace")
        return ApiResult(error.code, parse_json(raw), raw)
    except urllib.error.URLError as error:
        raise DemoFailure(f"{method} {path} failed: {error}") from error
    except TimeoutError as error:
        raise DemoFailure(f"{method} {path} timed out") from error


def parse_json(raw: str) -> Any:
    if not raw.strip():
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"_unparsed": raw}


def query_payload(sql: str) -> dict[str, Any]:
    return {
        "actor": "reviewer",
        "actor_type": "human",
        "app": "demo",
        "tenant": "acme",
        "role": "developer",
        "host": "localhost",
        "env": "prod",
        "sql": sql,
    }


def dry_run_payload(sql: str) -> dict[str, Any]:
    return {
        "mode": "current",
        "request": {
            "actor": "reviewer",
            "actor_type": "human",
            "app": "demo",
            "tenant": "acme",
            "role": "developer",
            "host": "localhost",
            "env": "prod",
            "sql": sql,
        },
    }


def field(body: Any, name: str, default: Any = None) -> Any:
    return body.get(name, default) if isinstance(body, dict) else default


def print_pass(label: str, detail: str) -> None:
    print(f"[PASS] {label}: {detail}")


def print_warn(label: str, detail: str) -> None:
    print(f"[WARN] {label}: {detail}")


def print_info(label: str, detail: str) -> None:
    print(f"[INFO] {label}: {detail}")


def print_fail(label: str, detail: str) -> None:
    print(f"[FAIL] {label}: {detail}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a deterministic AXIS local API demo.")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help="AXIS backend URL")
    args = parser.parse_args()

    failures: list[str] = []

    print(f"AXIS demo target: {args.base_url}")
    print("Expected outcomes: safe SELECT -> ALLOW, DELETE without WHERE -> BLOCK")

    try:
        health = request_json(args.base_url, "GET", "/health")
    except DemoFailure as error:
        print_fail("health", str(error))
        return 1

    if health.status == 200 and field(health.body, "status") == "ok":
        print_pass("health", "HTTP 200 status=ok")
    else:
        failures.append("health")
        print_fail("health", f"HTTP {health.status} body={compact(health.body)}")

    stats = safe_request(args.base_url, "GET", "/runtime/stats", failures, "runtime stats")
    if stats:
        print_pass(
            "runtime stats",
            f"HTTP {stats.status} mode={field(stats.body, 'operating_mode', 'unknown')}",
        )

    safe_query = safe_request(
        args.base_url,
        "POST",
        "/query",
        failures,
        "safe SELECT",
        query_payload("SELECT 1 AS axis_demo"),
    )
    if safe_query:
        decision = field(safe_query.body, "decision")
        if safe_query.status == 200 and decision == "ALLOW":
            print_pass("safe SELECT", "HTTP 200 decision=ALLOW")
        else:
            failures.append("safe SELECT outcome")
            print_fail(
                "safe SELECT",
                f"expected HTTP 200 ALLOW, got HTTP {safe_query.status} decision={decision}",
            )

    risky_query = safe_request(
        args.base_url,
        "POST",
        "/query",
        failures,
        "risky DELETE",
        query_payload("DELETE FROM users"),
    )
    if risky_query:
        decision = field(risky_query.body, "decision")
        reason = field(risky_query.body, "reason_code", "unknown")
        if risky_query.status == 403 and decision == "BLOCK":
            print_pass("risky DELETE", f"HTTP 403 decision=BLOCK reason={reason}")
        else:
            failures.append("risky DELETE outcome")
            print_fail(
                "risky DELETE",
                f"expected HTTP 403 BLOCK, got HTTP {risky_query.status} decision={decision}",
            )

    audit = safe_request(args.base_url, "GET", "/audit?limit=10", failures, "audit")
    if audit:
        print_pass(
            "audit",
            f"HTTP {audit.status} events={field(audit.body, 'count', 'unknown')} malformed={field(audit.body, 'malformed_count', 'unknown')}",
        )

    evidence = safe_request(args.base_url, "GET", "/evidence/verify", failures, "evidence verify")
    if evidence:
        valid = field(evidence.body, "valid", field(evidence.body, "ok"))
        checked = field(evidence.body, "checked_events", field(evidence.body, "verified_events", "unknown"))
        if valid is True:
            print_pass("evidence verify", f"valid=true checked_events={checked}")
        else:
            print_warn("evidence verify", f"valid={valid} checked_events={checked} body={compact(evidence.body)}")

    policy_status = safe_request(args.base_url, "GET", "/policy/status", failures, "policy status")
    if policy_status:
        print_pass(
            "policy status",
            f"HTTP {policy_status.status} version={field(policy_status.body, 'version', 'unknown')}",
        )

    dry_run = safe_request(
        args.base_url,
        "POST",
        "/policy/dry-run",
        failures,
        "policy dry-run",
        dry_run_payload("DELETE FROM users"),
    )
    if dry_run:
        print_pass(
            "policy dry-run",
            "decision={} would_execute={} audit_written={}".format(
                field(dry_run.body, "decision", "unknown"),
                field(dry_run.body, "would_execute", "unknown"),
                field(dry_run.body, "audit_written", "unknown"),
            ),
        )

    if failures:
        print()
        print_fail("demo", f"{len(failures)} failure(s): {', '.join(failures)}")
        return 1

    print()
    print_info("demo", "completed without blocking failures")
    return 0


def safe_request(
    base_url: str,
    method: str,
    path: str,
    failures: list[str],
    label: str,
    payload: Any | None = None,
) -> ApiResult | None:
    try:
        result = request_json(base_url, method, path, payload)
    except DemoFailure as error:
        failures.append(label)
        print_fail(label, str(error))
        return None

    if result.status >= 500:
        failures.append(label)
        print_fail(label, f"HTTP {result.status} body={compact(result.body)}")
        return None

    return result


def compact(value: Any) -> str:
    text = json.dumps(value, separators=(",", ":"), sort_keys=True)
    return text if len(text) <= 240 else text[:237] + "..."


if __name__ == "__main__":
    sys.exit(main())
