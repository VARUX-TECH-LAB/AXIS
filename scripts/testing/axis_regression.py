import argparse
import glob
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_CASE_FILES = [
    str(REPO_ROOT / "tests" / "data" / "policy_cases.json"),
    str(REPO_ROOT / "tests" / "data" / "parser_bypass_cases.json"),
    str(REPO_ROOT / "tests" / "data" / "approval_cases.json"),
]


DEFAULT_INPUT = {
    "actor": "local-dev",
    "actor_type": "human",
    "app": "webapp",
    "tenant": "acme",
    "role": "admin",
    "host": "win",
    "env": "prod",
}


def now_ms():
    return time.perf_counter() * 1000


class AxisClient:
    def __init__(self, base_url, operator_token=None):
        self.base_url = base_url.rstrip("/")
        self.operator_token = operator_token

    def request(self, method, path, body=None, timeout=10, _retry=3):
        data = None
        headers = {"Content-Type": "application/json"}
        if self.operator_token:
            headers["x-axis-operator-token"] = self.operator_token
        if body is not None:
            data = json.dumps(body).encode("utf-8")

        req = urllib.request.Request(
            self.base_url + path,
            data=data,
            headers=headers,
            method=method,
        )

        start = now_ms()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return response(resp.status, now_ms() - start, raw)
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            # Bounded retry for rate limiting (429) — respect retry_after_seconds, max 3 attempts
            if exc.code == 429 and _retry > 0:
                try:
                    body_json = json.loads(raw)
                    retry_after = body_json.get("details", {}).get("retry_after_seconds") or body_json.get("error", {}).get("details", {}).get("retry_after_seconds") or 1
                except Exception:
                    retry_after = 1
                try:
                    retry_after = int(retry_after)
                except Exception:
                    retry_after = 1
                retry_after = max(1, min(retry_after, 5))
                time.sleep(retry_after)
                return self.request(method, path, body, timeout, _retry - 1)
            return response(exc.code, now_ms() - start, raw)
        except Exception as exc:
            return {
                "status": 0,
                "elapsed_ms": now_ms() - start,
                "body": None,
                "raw": "",
                "error": str(exc),
            }

    def query(self, payload):
        body = dict(DEFAULT_INPUT)
        body.update(payload)
        return self.request("POST", "/query", body)

    def approvals(self):
        return self.request("GET", "/approvals")

    def logs(self, limit=None):
        path = "/logs"
        if limit is not None:
            path = f"/logs?limit={int(limit)}"
        return self.request("GET", path)

    def resolve(self, approval_id, decision="reject", comment="regression cleanup"):
        return self.request(
            "POST",
            f"/approvals/{approval_id}/resolve",
            {
                "actor": "axis-regression",
                "decision": decision,
                "comment": comment,
            },
        )


def response(status, elapsed_ms, raw):
    try:
        body = json.loads(raw)
    except Exception:
        body = None
    return {
        "status": status,
        "elapsed_ms": elapsed_ms,
        "body": body,
        "raw": raw,
        "error": None,
    }


def body_text(resp):
    return json.dumps(resp.get("body"), ensure_ascii=False, sort_keys=True) + resp.get(
        "raw", ""
    )


def collect_dicts(obj):
    found = []
    if isinstance(obj, dict):
        found.append(obj)
        for value in obj.values():
            found.extend(collect_dicts(value))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(collect_dicts(item))
    return found


def extract_approval_id(resp):
    for item in collect_dicts(resp.get("body")):
        for key in ("approval_id", "approvalId", "id"):
            value = item.get(key)
            if value:
                return str(value)
    return None


def pending_approval_ids(client):
    resp = client.approvals()
    ids = []
    for item in collect_dicts(resp.get("body")):
        status = str(item.get("status", "")).lower()
        decision = str(item.get("decision", "")).lower()
        if status == "pending" or decision == "pending":
            for key in ("approval_id", "approvalId", "id"):
                value = item.get(key)
                if value:
                    ids.append(str(value))
                    break
    return ids


def reject_succeeded(resp):
    reason = field(resp, "reason_code")
    decision = field(resp, "decision")
    return resp["status"] in (200, 202) or (
        resp["status"] == 403
        and decision == "BLOCK"
        and reason == "approval_rejected"
    )


def field(resp, name):
    body = resp.get("body")
    if isinstance(body, dict):
        return body.get(name)
    return None


def status_matches(actual, expected):
    if isinstance(expected, list):
        return actual in expected
    return actual == expected


def check_response(case, resp):
    expected = case.get("expected", {})
    failures = []

    if "http_status" in expected and not status_matches(
        resp["status"], expected["http_status"]
    ):
        failures.append(f"http_status expected {expected['http_status']} got {resp['status']}")

    if "decision" in expected and field(resp, "decision") != expected["decision"]:
        failures.append(f"decision expected {expected['decision']} got {field(resp, 'decision')}")

    if "reason" in expected and field(resp, "reason_code") != expected["reason"]:
        failures.append(
            f"reason expected {expected['reason']} got {field(resp, 'reason_code')}"
        )

    if expected.get("not_200_allow"):
        if resp["status"] == 200 and field(resp, "decision") == "ALLOW":
            failures.append("risk case returned 200 ALLOW")

    if expected.get("logs_array_exists"):
        logs = None
        body = resp.get("body")
        if isinstance(body, dict):
            logs = body.get("logs")
        if not isinstance(logs, list):
            failures.append("response body missing logs array")

    for text in expected.get("contains", []):
        if text not in body_text(resp):
            failures.append(f"missing text {text!r}")

    for text in expected.get("not_contains", []):
        if text in body_text(resp):
            failures.append(f"unexpected text {text!r}")

    return failures


def load_cases(paths):
    files = []
    for path in paths:
        matched = glob.glob(path)
        files.extend(matched if matched else [path])

    suites = []
    for path in files:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        cases = data if isinstance(data, list) else data.get("cases", [])
        suites.append((path, cases))
    return suites


def run_case(client, path, case):
    action = case.get("action", "query")
    resp = None
    failures = []
    if action == "health":
        resp = client.request("GET", "/health")
        failures = check_response(case, resp)
    elif action == "approvals":
        resp = client.approvals()
        failures = check_response(case, resp)
    elif action == "query":
        resp = client.query(case.get("input", {}))
        failures = check_response(case, resp)
    elif action == "logs":
        resp = client.logs(case.get("limit"))
        failures = check_response(case, resp)
    elif action == "query_then_logs":
        query_resp = client.query(case.get("input", {}))
        setup_expected = case.get("setup_expected", {})
        setup_case = {"expected": setup_expected}
        failures = check_response(setup_case, query_resp)
        resp = client.logs(case.get("limit"))
        failures.extend(check_response(case, resp))
    else:
        raise ValueError(f"unsupported action {action!r} in {path}:{case.get('name')}")

    cleanup = case.get("cleanup_approval")
    approval_id = extract_approval_id(resp)
    if cleanup and approval_id:
        cleanup_resp = client.resolve(approval_id, cleanup, "regression case cleanup")
        if cleanup == "reject" and not reject_succeeded(cleanup_resp):
            failures.append(f"approval cleanup reject failed: {cleanup_resp}")
        if cleanup == "approve" and cleanup_resp["status"] != 200:
            failures.append(f"approval cleanup approve failed: {cleanup_resp}")

    return resp, failures


def print_failure(path, case, resp, failures):
    print(f"[FAIL] {path} :: {case.get('name')}")
    for failure in failures:
        print(f"  - {failure}")
    print(f"  status={resp['status']} elapsed_ms={resp['elapsed_ms']:.1f}")
    if resp.get("body") is not None:
        print("  body=" + json.dumps(resp["body"], ensure_ascii=False, sort_keys=True))
    elif resp.get("raw"):
        print("  raw=" + resp["raw"])
    elif resp.get("error"):
        print("  error=" + resp["error"])


def cleanup_pending(client):
    ids = pending_approval_ids(client)
    for approval_id in ids:
        client.resolve(approval_id, "reject", "regression final cleanup")
    return ids


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://localhost:6543")
    parser.add_argument("--case-file", action="append", dest="case_files")
    parser.add_argument("--fail-fast", action="store_true")
    parser.add_argument("--cleanup-pending", action="store_true", default=True)
    parser.add_argument("--operator-token", default=None)
    args = parser.parse_args()

    operator_token = args.operator_token or os.environ.get("AXIS_OPERATOR_TOKEN")
    client = AxisClient(args.base, operator_token)
    suites = load_cases(args.case_files or DEFAULT_CASE_FILES)

    total = 0
    failed = 0

    for path, cases in suites:
        print(f"\n=== {path} ===")
        for case in cases:
            total += 1
            resp, failures = run_case(client, path, case)
            if failures:
                failed += 1
                print_failure(path, case, resp, failures)
                if args.fail_fast:
                    break
            else:
                print(f"[PASS] {case.get('name')} ({resp['status']}, {resp['elapsed_ms']:.1f} ms)")
            # Bounded pacing to avoid 429 under default prod rate limit (120/min burst 30)
            time.sleep(0.35)
        if failed and args.fail_fast:
            break

    cleaned = cleanup_pending(client) if args.cleanup_pending else []
    if cleaned:
        print(f"\ncleanup_pending_rejected={len(cleaned)}")

    print(f"\nRESULT total={total} passed={total - failed} failed={failed}")
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
