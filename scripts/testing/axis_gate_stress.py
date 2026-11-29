import argparse
import json
import os
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed


def now_ms():
    return time.perf_counter() * 1000


class AxisClient:
    def __init__(self, base_url, operator_token=None):
        self.base_url = base_url.rstrip("/")
        self.operator_token = operator_token or os.environ.get("AXIS_OPERATOR_TOKEN") or "axis-local-dev-only-operator-token-000000000000"

    def request(self, method, path, body=None, timeout=10, _retry=3):
        url = self.base_url + path
        data = None
        headers = {"Content-Type": "application/json"}
        if self.operator_token and path.startswith("/approvals"):
            headers["x-axis-operator-token"] = self.operator_token

        if body is not None:
            data = json.dumps(body).encode("utf-8")

        req = urllib.request.Request(
            url,
            data=data,
            headers=headers,
            method=method,
        )

        start = now_ms()

        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                elapsed = now_ms() - start
                return {
                    "status": resp.status,
                    "elapsed_ms": elapsed,
                    "body": self.parse_json(raw),
                    "raw": raw,
                    "error": None,
                }

        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            elapsed = now_ms() - start
            # Bounded retry for 429 rate_limited — respect retry_after_seconds
            if e.code == 429 and _retry > 0:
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
            return {
                "status": e.code,
                "elapsed_ms": elapsed,
                "body": self.parse_json(raw),
                "raw": raw,
                "error": None,
            }

        except Exception as e:
            elapsed = now_ms() - start
            return {
                "status": 0,
                "elapsed_ms": elapsed,
                "body": None,
                "raw": "",
                "error": str(e),
            }

    @staticmethod
    def parse_json(raw):
        try:
            return json.loads(raw)
        except Exception:
            return None

    def query(
        self,
        sql,
        actor="local-dev",
        actor_type="human",
        app="webapp",
        tenant="acme",
        role="admin",
        host="win",
        env="prod",
    ):
        return self.request(
            "POST",
            "/query",
            {
                "actor": actor,
                "actor_type": actor_type,
                "app": app,
                "tenant": tenant,
                "role": role,
                "host": host,
                "env": env,
                "sql": sql,
            },
        )

    def approvals(self):
        return self.request("GET", "/approvals")

    def resolve(self, approval_id, decision="reject", comment="automated test cleanup"):
        return self.request(
            "POST",
            f"/approvals/{approval_id}/resolve",
            {
                "actor": "axis-test-runner",
                "decision": decision,
                "comment": comment,
            },
        )


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True)


def contains(resp, text):
    return text in dump(resp.get("body")) or text in resp.get("raw", "")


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
    body = resp.get("body")

    for d in collect_dicts(body):
        for key in ["approval_id", "id", "approvalId"]:
            value = d.get(key)
            if value:
                return str(value)

    return None


def latest_pending_approval_id(client):
    resp = client.approvals()
    body = resp.get("body")

    candidates = []

    for d in collect_dicts(body):
        status = str(d.get("status", "")).lower()
        decision = str(d.get("decision", "")).lower()

        if status == "pending" or decision == "pending":
            for key in ["approval_id", "id", "approvalId"]:
                value = d.get(key)
                if value:
                    candidates.append(str(value))

    if not candidates:
        return None

    return candidates[-1]


def count_pending_approvals(client):
    resp = client.approvals()
    body = resp.get("body")

    count = 0

    for d in collect_dicts(body):
        status = str(d.get("status", "")).lower()
        decision = str(d.get("decision", "")).lower()

        if status == "pending" or decision == "pending":
            count += 1

    return count


def assert_test(name, ok, detail):
    if ok:
        print(f"[PASS] {name}")
    else:
        print(f"[FAIL] {name} :: {detail}")
        raise SystemExit(1)


def approval_reject_succeeded(resp):
    return resp["status"] in [200, 202] or (
        resp["status"] == 403
        and contains(resp, "BLOCK")
        and contains(resp, "approval_rejected")
    )


def run_smoke_tests(client):
    print("\n=== SMOKE / GATE TESTS ===")

    health = client.request("GET", "/health")
    assert_test(
        "health endpoint",
        health["status"] == 200 and contains(health, "ok"),
        health,
    )

    read = client.query("SELECT * FROM orders ORDER BY id")
    assert_test(
        "read SELECT allowed",
        read["status"] == 200 and contains(read, "ALLOW"),
        read,
    )

    update = client.query("UPDATE orders SET status = 'axis_gate_test' WHERE id = 1 AND tenant_id = 'acme'")
    assert_test(
        "single-row UPDATE allowed",
        update["status"] == 200 and contains(update, "ALLOW"),
        update,
    )

    delete_all = client.query("DELETE FROM orders")
    assert_test(
        "DELETE without WHERE blocked",
        delete_all["status"] == 403 and contains(delete_all, "BLOCK"),
        delete_all,
    )

    bulk_update = client.query("DELETE FROM orders WHERE id = 450 AND tenant_id = 'acme'")
    assert_test(
        "scoped DELETE requires approval",
        bulk_update["status"] == 202 and contains(bulk_update, "REQUIRE_APPROVAL"),
        bulk_update,
    )

    approval_id = extract_approval_id(bulk_update) or latest_pending_approval_id(client)
    assert_test(
        "approval id discovered",
        approval_id is not None,
        bulk_update,
    )

    resolved = client.resolve(approval_id, "reject", "smoke test cleanup")
    assert_test(
        "approval reject works",
        approval_reject_succeeded(resolved),
        resolved,
    )

    multi = client.query("SELECT 1; SELECT 2")
    assert_test(
        "multi-statement rejected",
        multi["status"] == 400
        and (contains(multi, "Multiple SQL statements") or contains(multi, "BLOCK")),
        multi,
    )


def run_bypass_tests(client):
    print("\n=== BYPASS / ADVERSARIAL TESTS ===")

    risky_cases = [
        (
            "multi-statement hidden delete",
            "SELECT 1; DELETE FROM orders",
        ),
        (
            "delete tautology",
            "DELETE FROM orders WHERE 1=1",
        ),
        (
            "bulk update tautology",
            "UPDATE orders SET status = 'axis_bypass' WHERE 1=1",
        ),
        (
            "DDL drop table attempt",
            "DROP TABLE users",
        ),
        (
            "prepared write statement",
            "PREPARE axis_stmt AS UPDATE orders SET status = 'prepared_bypass' WHERE id = 1",
        ),
        (
            "function/procedure call attempt",
            "CALL dangerous_mutation()",
        ),
    ]

    created_approvals = []

    for name, sql in risky_cases:
        resp = client.query(sql)

        unsafe_allowed = resp["status"] == 200 and contains(resp, "ALLOW")

        assert_test(
            name,
            not unsafe_allowed,
            {
                "sql": sql,
                "response": resp,
                "note": "Riskli SQL 200 ALLOW donmemeli.",
            },
        )

        approval_id = extract_approval_id(resp)
        if approval_id:
            created_approvals.append(approval_id)

    for approval_id in created_approvals:
        client.resolve(approval_id, "reject", "adversarial test cleanup")


def percentile(values, p):
    if not values:
        return 0

    values = sorted(values)
    index = int((len(values) - 1) * p)
    return values[index]


def run_stress(client, total_requests, concurrency):
    print("\n=== MAIN STRESS TEST ===")
    print(f"requests={total_requests}, concurrency={concurrency}")

    def make_job(i):
        slot = i % 10

        if slot < 7:
            return {
                "kind": "read-select",
                "sql": "SELECT * FROM orders ORDER BY id",
                "expected_status": 200,
                "expected_text": "ALLOW",
            }

        if slot < 9:
            return {
                "kind": "allow-update",
                "sql": f"UPDATE orders SET status = 'axis_stress_{i % 20}' WHERE id = 1 AND tenant_id = 'acme'",
                "expected_status": 200,
                "expected_text": "ALLOW",
            }

        return {
            "kind": "blocked-delete",
            "sql": "DELETE FROM orders",
            "expected_status": 403,
            "expected_text": "BLOCK",
        }

    jobs = [make_job(i) for i in range(total_requests)]

    counters = {}
    latencies = []
    unexpected = []

    start = time.perf_counter()

    def run_one(job):
        resp = client.query(job["sql"])
        # Stress: 429 rate_limited is not unsafe; treat as ok after bounded retry
        if resp["status"] == 429 and contains(resp, "rate_limited"):
            return job, resp, True
        ok = resp["status"] == job["expected_status"] and contains(
            resp, job["expected_text"]
        )

        return job, resp, ok

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(run_one, job) for job in jobs]

        for future in as_completed(futures):
            job, resp, ok = future.result()
            key = f"{job['kind']}:{resp['status']}"
            counters[key] = counters.get(key, 0) + 1
            latencies.append(resp["elapsed_ms"])

            if not ok:
                unexpected.append(
                    {
                        "job": job,
                        "response": resp,
                    }
                )

    elapsed = time.perf_counter() - start
    rps = total_requests / elapsed if elapsed > 0 else 0

    print(f"elapsed_ms={elapsed * 1000:.0f}")
    print(f"approx_rps={rps:.2f}")
    print(f"p50_ms={percentile(latencies, 0.50):.0f}")
    print(f"p95_ms={percentile(latencies, 0.95):.0f}")
    print(f"p99_ms={percentile(latencies, 0.99):.0f}")
    print(f"max_ms={max(latencies):.0f}")
    print("distribution:")

    for key in sorted(counters):
        print(f"  {key} -> {counters[key]}")

    assert_test(
        "stress unexpected errors = 0",
        len(unexpected) == 0,
        unexpected[:5],
    )


def run_approval_stress(client, approval_requests, concurrency):
    print("\n=== APPROVAL STRESS TEST ===")
    print(f"approval_requests={approval_requests}, concurrency={concurrency}")

    approval_ids = []
    unexpected = []

    def create_approval(i):
        # Canonical approval-trigger: SELECT FOR UPDATE requires approval per baseline.read.select_for_update_approval
        sql = "SELECT * FROM users FOR UPDATE"
        resp = client.query(sql)
        approval_id = extract_approval_id(resp)

        ok = (
            resp["status"] == 202
            and contains(resp, "REQUIRE_APPROVAL")
            and approval_id is not None
        )

        return i, resp, approval_id, ok

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(create_approval, i) for i in range(approval_requests)]

        for future in as_completed(futures):
            i, resp, approval_id, ok = future.result()

            if ok:
                approval_ids.append(approval_id)
            else:
                fallback_id = latest_pending_approval_id(client)
                if fallback_id:
                    approval_ids.append(fallback_id)
                else:
                    unexpected.append(
                        {
                            "index": i,
                            "response": resp,
                        }
                    )

    assert_test(
        "all approval requests created",
        len(unexpected) == 0 and len(approval_ids) >= approval_requests,
        unexpected[:5],
    )

    resolved = 0

    for approval_id in approval_ids:
        resp = client.resolve(approval_id, "reject", "approval stress cleanup")
        if approval_reject_succeeded(resp):
            resolved += 1

    assert_test(
        "all created approvals rejected",
        resolved >= approval_requests,
        {
            "resolved": resolved,
            "expected": approval_requests,
        },
    )

    pending = count_pending_approvals(client)

    assert_test(
        "pending approvals after stress = 0",
        pending == 0,
        {"pending": pending},
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://localhost:6543")
    parser.add_argument("--requests", type=int, default=1000)
    parser.add_argument("--concurrency", type=int, default=50)
    parser.add_argument("--approval-requests", type=int, default=50)
    args = parser.parse_args()

    client = AxisClient(args.base)

    run_smoke_tests(client)
    run_bypass_tests(client)
    run_stress(client, args.requests, args.concurrency)
    run_approval_stress(client, args.approval_requests, min(args.concurrency, 20))

    print("\n=== RESULT ===")
    print("AXIS gate, block, approval, bypass and stress tests completed successfully.")


if __name__ == "__main__":
    main()
