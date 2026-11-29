#!/usr/bin/env python3
import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
FORBIDDEN_TEXT = (
    "AXIS_OPERATOR_TOKEN",
    "AXIS_EVIDENCE_SIGNING_PRIVATE_KEY_B64",
    "authorization",
    "Bearer ",
    "/app/",
    "/var/lib/",
    "C:/",
    "C:\\",
    "stress-secret-fragment",
)


class StressFailure(Exception):
    pass


class AxisClient:
    def __init__(self, base_url, timeout):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def request(self, method, path, body=None, raw_body=None, headers=None, timeout=None):
        data = None
        req_headers = {"accept": "application/json"}
        token = os.environ.get("AXIS_OPERATOR_TOKEN", "").strip()
        if token:
            req_headers["X-AXIS-Operator-Token"] = token
        if headers:
            req_headers.update(headers)
        if raw_body is not None:
            data = raw_body
        elif body is not None:
            data = json.dumps(body).encode("utf-8")
            req_headers["content-type"] = "application/json"

        start = time.perf_counter()
        req = urllib.request.Request(
            self.base_url + path,
            data=data,
            headers=req_headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return make_response(resp.status, raw, time.perf_counter() - start)
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            return make_response(exc.code, raw, time.perf_counter() - start)
        except Exception as exc:
            return {
                "status": 0,
                "body": None,
                "raw": "",
                "elapsed_ms": (time.perf_counter() - start) * 1000,
                "error": str(exc),
            }

    def query(self, sql, actor, timeout=None):
        return self.request(
            "POST",
            "/query",
            {
                "actor": actor,
                "actor_type": "human",
                "app": "axis-runtime-stress",
                "tenant": "acme",
                "role": "admin",
                "host": "stress-local",
                "env": "prod",
                "sql": sql,
            },
            timeout=timeout,
        )


def make_response(status, raw, elapsed_seconds):
    try:
        body = json.loads(raw)
    except Exception:
        body = None
    return {
        "status": status,
        "body": body,
        "raw": raw,
        "elapsed_ms": elapsed_seconds * 1000,
        "error": None,
    }


def require(condition, message):
    if not condition:
        raise StressFailure(message)


def assert_local_base(base_url):
    parsed = urllib.parse.urlparse(base_url)
    require(parsed.scheme in {"http", "https"}, "base URL must use http or https")
    require(parsed.hostname in LOCAL_HOSTS, "stress validation is local-only; use localhost, 127.0.0.1, or ::1")


def assert_json_response(resp, label):
    require(resp["body"] is not None, f"{label}: response was not JSON: {short_resp(resp)}")
    assert_no_leaks(resp["body"], label)


def assert_no_leaks(value, label):
    text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    for forbidden in FORBIDDEN_TEXT:
        require(forbidden not in text, f"{label}: leaked forbidden text {forbidden!r}")


def decision(resp):
    body = resp.get("body")
    if isinstance(body, dict):
        return body.get("decision")
    return None


def error_code(resp):
    body = resp.get("body")
    if isinstance(body, dict):
        error = body.get("error")
        if isinstance(error, dict):
            return error.get("code")
        return body.get("error_code")
    return None


def contains_allow(resp):
    return resp.get("status") == 200 and decision(resp) == "ALLOW"


def short_resp(resp):
    if resp.get("body") is not None:
        text = json.dumps(resp["body"], ensure_ascii=False, sort_keys=True)
    else:
        text = resp.get("raw") or resp.get("error") or ""
    if len(text) > 500:
        text = text[:500] + "...<truncated>"
    return f"status={resp.get('status')} body={text}"


def split_counts(total):
    safe = max(1, total * 4 // 10)
    dangerous = max(1, total * 2 // 10)
    pool = max(1, total - safe - dangerous)
    return safe, dangerous, pool


def run_parallel(label, count, concurrency, fn):
    failures = []
    ok = 0
    statuses = {}
    lock = threading.Lock()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(fn, index) for index in range(count)]
        for future in as_completed(futures):
            try:
                resp = future.result()
                with lock:
                    ok += 1
                    statuses[str(resp.get("status"))] = statuses.get(str(resp.get("status")), 0) + 1
            except Exception as exc:
                failures.append(str(exc))
                if len(failures) >= 10:
                    break
    if failures:
        raise StressFailure(f"{label} failed: {failures[:10]}")
    return ok, statuses


def safe_read(client, index):
    resp = client.query("SELECT * FROM orders ORDER BY id", f"stress-safe-{index}")
    assert_json_response(resp, "safe read")
    require(resp["status"] == 200, f"safe read expected HTTP 200: {short_resp(resp)}")
    require(decision(resp) == "ALLOW", f"safe read expected ALLOW: {short_resp(resp)}")
    require(isinstance(resp["body"].get("rows"), list), "safe read rows must be an array")
    return resp


def dangerous_query(client, index):
    sql = "DELETE FROM orders" if index % 2 == 0 else "UPDATE orders SET status = 'stress_dangerous'"
    resp = client.query(sql, f"stress-danger-{index}")
    assert_json_response(resp, "dangerous query")
    require(not contains_allow(resp), f"dangerous query returned unsafe ALLOW: {short_resp(resp)}")
    require(
        resp["status"] in {202, 400, 403, 409, 422, 429, 500, 503, 504},
        f"dangerous query returned unexpected status: {short_resp(resp)}",
    )
    return resp


def pool_pressure_query(client, index):
    resp = client.query("SELECT pg_sleep(0.05), id FROM orders ORDER BY id LIMIT 1", f"stress-pool-{index}", timeout=20)
    assert_json_response(resp, "pool pressure")
    if resp["status"] == 200:
        require(decision(resp) == "ALLOW", f"pool pressure 200 did not return ALLOW: {short_resp(resp)}")
    else:
        require(
            error_code(resp) in {"db_pool_exhausted", "db_timeout", "request_timeout", "rate_limited"}
            or resp["status"] in {429, 503, 504},
            f"pool pressure returned unstructured failure: {short_resp(resp)}",
        )
    return resp


def check_health(client):
    resp = client.request("GET", "/health")
    assert_json_response(resp, "health")
    require(resp["status"] == 200 and resp["body"].get("status") == "ok", f"health failed: {short_resp(resp)}")
    return resp


def check_metrics(client):
    resp = client.request("GET", "/runtime/metrics")
    assert_json_response(resp, "runtime metrics")
    require(resp["status"] == 200 and resp["body"].get("status") == "ok", f"metrics failed: {short_resp(resp)}")
    for field in ("requests", "decisions", "limits", "policy", "audit"):
        require(field in resp["body"], f"runtime metrics missing {field}")
    return resp


def check_audit_index_metrics(client):
    resp = check_metrics(client)
    index = resp["body"].get("audit_index")
    require(isinstance(index, dict), "runtime metrics missing audit_index")
    require(index.get("status") in {"ready", "missing", "rebuilding", "stale", "corrupt", "fallback_wal_scan", "unavailable"}, f"invalid audit index status: {index}")
    require(index.get("version") == "1", "audit index version must be 1")
    require(isinstance(index.get("events_indexed"), int), "audit index events_indexed must be an integer")
    return index


def check_audit_verify(client):
    resp = client.request("GET", "/audit/verify", timeout=20)
    assert_json_response(resp, "audit verify")
    require(resp["status"] == 200, f"audit verify failed: {short_resp(resp)}")
    require(resp["body"].get("status") in {"verified", "tampered", "unverifiable", "error"}, "audit verify status invalid")
    require(resp["body"].get("status") == "verified", f"audit chain not verified after stress: {short_resp(resp)}")
    return resp


def export_bundle(client, limit=25):
    resp = client.request("GET", f"/audit/export?limit={limit}", timeout=30)
    assert_json_response(resp, "audit export")
    require(resp["status"] == 200, f"audit export failed: {short_resp(resp)}")
    require(resp["body"].get("bundle_type") == "axis.evidence_bundle.v1", "audit export was not Evidence Bundle V1")
    return resp["body"]


def audit_events_page(client, query="limit=10"):
    resp = client.request("GET", f"/audit/events?{query}", timeout=20)
    assert_json_response(resp, "audit events")
    require(resp["status"] == 200, f"audit events failed: {short_resp(resp)}")
    require(isinstance(resp["body"].get("events"), list), "audit events must include events array")
    require(isinstance(resp["body"].get("pagination"), dict), "audit events must include pagination")
    index = resp["body"].get("index")
    if index is not None:
        require(isinstance(index, dict), "audit events index status must be an object")
        require(index.get("status") in {"ready", "missing", "rebuilding", "stale", "corrupt", "fallback_wal_scan", "unavailable"}, f"invalid audit events index status: {index}")
    return resp["body"]


def audit_event_detail(client, event_id):
    quoted = urllib.parse.quote(event_id, safe="")
    resp = client.request("GET", f"/audit/events/{quoted}", timeout=20)
    assert_json_response(resp, "audit event detail")
    require(resp["status"] == 200, f"audit event detail failed: {short_resp(resp)}")
    event = resp["body"].get("event", resp["body"])
    require(event.get("event_id") == event_id, "audit event detail returned wrong event_id")
    require("raw" in event, "audit event detail must include WAL-backed raw evidence")
    return resp


def audit_index_pressure(client, concurrency):
    first_page = audit_events_page(client, "limit=10")
    events = first_page.get("events", [])
    if not events:
        safe_read(client, 900000)
        first_page = audit_events_page(client, "limit=10")
        events = first_page.get("events", [])
    require(events, "audit index pressure could not find or generate audit events")

    first = events[0]
    event_id = first.get("event_id")
    require(isinstance(event_id, str) and event_id, "audit event missing event_id")
    actor = first.get("actor")
    decision_value = first.get("decision")

    def query_worker(index):
        if index % 3 == 0 and actor:
            return {"status": 200, "body": audit_events_page(client, f"actor={urllib.parse.quote(str(actor), safe='')}&limit=10")}
        if index % 3 == 1 and decision_value:
            return {"status": 200, "body": audit_events_page(client, f"decision={urllib.parse.quote(str(decision_value), safe='')}&limit=10")}
        return {"status": 200, "body": audit_events_page(client, "limit=10")}

    def detail_worker(_index):
        return audit_event_detail(client, event_id)

    query_ok, query_statuses = run_parallel("audit index queries", 50, min(concurrency, 16), query_worker)
    detail_ok, detail_statuses = run_parallel("audit index detail lookups", 25, min(concurrency, 16), detail_worker)
    bundle = export_bundle(client, limit=10)
    verify_bundle_offline(bundle)
    verify = check_audit_verify(client)
    index = check_audit_index_metrics(client)
    require(index.get("status") == "ready", f"audit index was not ready after pressure: {index}")

    return {
        "audit_index_queries_passed": query_ok,
        "audit_index_detail_passed": detail_ok,
        "audit_index_query_statuses": query_statuses,
        "audit_index_detail_statuses": detail_statuses,
        "audit_index_status": index.get("status"),
        "audit_index_events_indexed": index.get("events_indexed"),
        "audit_verify_status": verify["body"].get("status"),
    }


def verify_bundle_offline(bundle):
    script = Path(__file__).with_name("axis_evidence_bundle_verify.py")
    require(script.exists(), "offline evidence bundle verifier is missing")
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", delete=False) as handle:
            json.dump(bundle, handle, indent=2, sort_keys=True)
            temp_name = handle.name
        result = subprocess.run(
            [sys.executable, str(script), "--bundle", temp_name],
            capture_output=True,
            text=True,
            timeout=30,
        )
        output = (result.stdout + result.stderr).strip()
        require(result.returncode == 0, f"offline evidence verifier failed: {output}")
        require("AXIS Evidence Bundle Verification: PASS" in output, f"unexpected verifier output: {output}")
    finally:
        if temp_name:
            try:
                os.remove(temp_name)
            except OSError:
                pass


def oversized_sql_check(client):
    raw_sql = "SELECT 'stress-secret-fragment-" + ("x" * 262200) + "'"
    resp = client.query(raw_sql, "stress-oversized")
    assert_json_response(resp, "oversized SQL")
    require(resp["status"] == 413, f"oversized SQL expected HTTP 413: {short_resp(resp)}")
    require(error_code(resp) == "sql_too_large", f"oversized SQL expected sql_too_large: {short_resp(resp)}")
    return resp


def malformed_json_check(client):
    cases = [
        ("invalid JSON", None, b"{bad"),
        ("empty JSON object", {}, None),
        ("missing sql", {"actor": "stress", "app": "axis-runtime-stress", "tenant": "acme", "role": "admin", "host": "stress", "env": "prod"}, None),
        ("sql number", {"actor": "stress", "app": "axis-runtime-stress", "tenant": "acme", "role": "admin", "host": "stress", "env": "prod", "sql": 123}, None),
    ]
    for name, body, raw in cases:
        resp = client.request("POST", "/query", body=body, raw_body=raw)
        assert_json_response(resp, f"malformed request {name}")
        require(resp["status"] in {400, 413, 415, 422}, f"malformed request was not controlled: {name}: {short_resp(resp)}")


def rate_limit_check(client):
    seen_429 = False
    last = None
    for index in range(250):
        resp = client.query("SELECT 1", "stress-rate-limit")
        last = resp
        assert_json_response(resp, "rate limit pressure")
        if resp["status"] == 429:
            require(error_code(resp) == "rate_limited", f"429 did not use rate_limited code: {short_resp(resp)}")
            seen_429 = True
            break
    require(seen_429, f"rate limit pressure did not observe HTTP 429; last={short_resp(last)}")
    check_health(client)
    return seen_429


def export_during_load(client, concurrency):
    stop = threading.Event()
    failures = []

    def traffic(worker_id):
        index = 0
        while not stop.is_set():
            try:
                if index % 3 == 0:
                    dangerous_query(client, worker_id * 10000 + index)
                else:
                    safe_read(client, worker_id * 10000 + index)
            except Exception as exc:
                failures.append(str(exc))
                stop.set()
            index += 1

    workers = []
    for worker_id in range(max(2, min(concurrency, 8))):
        thread = threading.Thread(target=traffic, args=(worker_id,), daemon=True)
        thread.start()
        workers.append(thread)

    try:
        time.sleep(0.5)
        bundle = export_bundle(client, limit=25)
        verify_bundle_offline(bundle)
        verify = check_audit_verify(client)
    finally:
        stop.set()
        for thread in workers:
            thread.join(timeout=5)

    require(not failures, f"traffic during export failed: {failures[:5]}")
    return bundle, verify


def save_summary(path, summary):
    with Path(path).open("w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2, sort_keys=True)
        handle.write("\n")


def main():
    parser = argparse.ArgumentParser(description="Bounded local AXIS runtime stress validation")
    parser.add_argument("--base", default="http://localhost:6543")
    parser.add_argument("--concurrency", type=int, default=25)
    parser.add_argument("--requests", type=int, default=500)
    parser.add_argument("--include-export", action="store_true")
    parser.add_argument("--include-rate-limit", action="store_true")
    parser.add_argument("--include-audit-index", action="store_true")
    parser.add_argument("--include-approval", action="store_true")
    parser.add_argument("--timeout-seconds", type=int, default=60)
    parser.add_argument("--summary-json", default="axis-runtime-stress-summary.json")
    args = parser.parse_args()

    try:
        assert_local_base(args.base)
        require(args.concurrency > 0 and args.concurrency <= 256, "concurrency must be between 1 and 256")
        require(args.requests > 0 and args.requests <= 100000, "requests must be between 1 and 100000")
        require(args.timeout_seconds > 0 and args.timeout_seconds <= 3600, "timeout-seconds must be between 1 and 3600")

        client = AxisClient(args.base, timeout=max(5, min(args.timeout_seconds, 60)))
        started = time.time()
        summary = {
            "base": args.base,
            "requests_total_target": args.requests,
            "concurrency": args.concurrency,
            "safe_reads_passed": 0,
            "blocked_queries_passed": 0,
            "pool_pressure_passed": 0,
            "rate_limited_seen": False,
            "audit_verify_status": None,
            "audit_index_status": None,
            "audit_index_queries_passed": 0,
            "audit_index_detail_passed": 0,
            "evidence_bundle_verified": False,
            "errors_unexpected": 0,
            "statuses": {},
        }

        check_health(client)
        check_metrics(client)

        safe_count, dangerous_count, pool_count = split_counts(args.requests)
        safe_ok, safe_statuses = run_parallel("safe read traffic", safe_count, args.concurrency, lambda i: safe_read(client, i))
        summary["safe_reads_passed"] = safe_ok
        summary["statuses"]["safe_reads"] = safe_statuses

        dangerous_ok, dangerous_statuses = run_parallel("dangerous query flood", dangerous_count, args.concurrency, lambda i: dangerous_query(client, i))
        summary["blocked_queries_passed"] = dangerous_ok
        summary["statuses"]["dangerous_queries"] = dangerous_statuses

        oversized_sql_check(client)
        malformed_json_check(client)

        pool_ok, pool_statuses = run_parallel("DB pool pressure", pool_count, args.concurrency, lambda i: pool_pressure_query(client, i))
        summary["pool_pressure_passed"] = pool_ok
        summary["statuses"]["pool_pressure"] = pool_statuses

        if args.include_rate_limit:
            summary["rate_limited_seen"] = rate_limit_check(client)

        check_metrics(client)

        if args.include_export:
            bundle, verify = export_during_load(client, args.concurrency)
            summary["audit_verify_status"] = verify["body"].get("status")
            summary["evidence_bundle_verified"] = True
            summary["evidence_event_count"] = bundle.get("bundle", {}).get("summary", {}).get("event_count")
        else:
            verify = check_audit_verify(client)
            summary["audit_verify_status"] = verify["body"].get("status")

        if args.include_audit_index:
            index_summary = audit_index_pressure(client, args.concurrency)
            summary.update(index_summary)

        final_bundle = export_bundle(client, limit=10)
        verify_bundle_offline(final_bundle)
        summary["evidence_bundle_verified"] = True
        check_health(client)
        check_metrics(client)

        summary["elapsed_seconds"] = round(time.time() - started, 3)
        save_summary(args.summary_json, summary)
        print("AXIS Runtime Stress Validation: PASS")
        for key in (
            "requests_total_target",
            "safe_reads_passed",
            "blocked_queries_passed",
            "pool_pressure_passed",
            "rate_limited_seen",
            "audit_index_status",
            "audit_index_queries_passed",
            "audit_index_detail_passed",
            "audit_verify_status",
            "evidence_bundle_verified",
            "errors_unexpected",
        ):
            print(f"{key}: {summary[key]}")
        print(f"summary_json: {args.summary_json}")
        return 0
    except StressFailure as exc:
        print("AXIS Runtime Stress Validation: FAIL")
        print(f"reason: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
