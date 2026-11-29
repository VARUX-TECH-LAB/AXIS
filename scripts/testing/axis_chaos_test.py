import argparse
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


DEFAULT_INPUT = {
    "actor": "chaos-test",
    "actor_type": "human",
    "app": "webapp",
    "tenant": "acme",
    "role": "admin",
    "host": "win",
    "env": "prod",
}

REPO_ROOT = Path(__file__).resolve().parents[2]
POLICY_HOST_PATH = REPO_ROOT / "policies" / "prod_main.json"
AUDIT_PATH = "/app/data/audit.wal"
APPROVALS_PATH = "/app/data/approvals.jsonl"
AUDIT_BACKUP = "/app/data/audit.wal.chaos.bak"
APPROVALS_BACKUP = "/app/data/approvals.jsonl.chaos.bak"


class ChaosFailure(Exception):
    pass


def now_ms():
    return time.perf_counter() * 1000


class AxisChaos:
    def __init__(self, base_url, pool_requests=2000, pool_concurrency=100):
        self.base_url = normalize_base_url(base_url)
        self.pool_requests = pool_requests
        self.pool_concurrency = pool_concurrency
        self.results = []
        self.warnings = []

    def warn(self, message):
        self.warnings.append(message)
        print(f"[WARN] {message}")

    def request(
        self,
        method,
        path,
        body=None,
        raw_body=None,
        headers=None,
        timeout=10,
    ):
        return self._request(
            self.base_url,
            method,
            path,
            body=body,
            raw_body=raw_body,
            headers=headers,
            timeout=timeout,
        )

    def _request(
        self,
        base_url,
        method,
        path,
        body=None,
        raw_body=None,
        headers=None,
        timeout=10,
    ):
        data = None
        req_headers = {"Content-Type": "application/json"}
        if headers:
            req_headers.update(headers)
        if raw_body is not None:
            data = raw_body
        elif body is not None:
            data = json.dumps(body).encode("utf-8")

        req = urllib.request.Request(
            base_url + path,
            data=data,
            headers=req_headers,
            method=method,
        )

        start = now_ms()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return self.response(resp.status, now_ms() - start, raw)
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            return self.response(exc.code, now_ms() - start, raw)
        except Exception as exc:
            return {
                "status": 0,
                "elapsed_ms": now_ms() - start,
                "body": None,
                "raw": "",
                "error": str(exc),
            }

    @staticmethod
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

    def query(
        self,
        sql,
        actor="chaos-test",
        app="webapp",
        tenant="acme",
        role="admin",
        env="prod",
        timeout=10,
    ):
        body = dict(DEFAULT_INPUT)
        body.update(
            {
                "actor": actor,
                "app": app,
                "tenant": tenant,
                "role": role,
                "env": env,
                "sql": sql,
            }
        )
        return self.request("POST", "/query", body=body, timeout=timeout)

    def docker(self, cmd, timeout=120, check=True):
        args = ["docker", "compose"] + list(cmd)
        result = subprocess.run(
            args,
            cwd=REPO_ROOT,
            text=True,
            capture_output=True,
            timeout=timeout,
        )
        if check and result.returncode != 0:
            raise RuntimeError(
                "command failed: "
                + " ".join(args)
                + f"\nstdout={result.stdout}\nstderr={result.stderr}"
            )
        return result

    def docker_stdout(self, cmd, timeout=120, check=True):
        return self.docker(cmd, timeout=timeout, check=check).stdout.strip()

    def up(self, build=False):
        cmd = ["up", "-d"]
        if build:
            cmd = ["up", "--build", "-d"]
        self.docker(cmd, timeout=300)

    def stop_service(self, name):
        self.docker(["stop", name], timeout=120)

    def start_service(self, name):
        self.docker(["start", name], timeout=120)

    def restart_service(self, name):
        self.docker(["restart", name], timeout=120)

    def exec_sh(self, service, script, timeout=60, check=True):
        return self.docker(
            ["exec", "-T", service, "sh", "-c", script],
            timeout=timeout,
            check=check,
        )

    def run_sh(self, service, script, timeout=60, check=True):
        return self.docker(
            ["run", "--rm", "--no-deps", "--entrypoint", "sh", service, "-c", script],
            timeout=timeout,
            check=check,
        )

    def data_sh(self, script, timeout=60, check=True):
        result = self.exec_sh("dbguard", script, timeout=timeout, check=False)
        if result.returncode == 0 or not check:
            return result
        return self.run_sh("dbguard", script, timeout=timeout, check=check)

    def wait_health(self, expect_ok=True, timeout_seconds=30):
        deadline = time.time() + timeout_seconds
        consecutive_not_ok = 0
        last = None
        while time.time() < deadline:
            resp = self.request("GET", "/health", timeout=3)
            last = resp
            ok = resp["status"] == 200 and "ok" in (
                json.dumps(resp.get("body")) + resp.get("raw", "")
            )
            if expect_ok and ok:
                return True
            if not expect_ok:
                if ok:
                    consecutive_not_ok = 0
                else:
                    consecutive_not_ok += 1
                    if consecutive_not_ok >= 3:
                        return True
            time.sleep(1)

        if expect_ok:
            raise ChaosFailure(f"health did not become ok: {last}")
        return consecutive_not_ok >= 3

    def wait_query_ok(self, timeout_seconds=45):
        deadline = time.time() + timeout_seconds
        last = None
        while time.time() < deadline:
            last = self.query("SELECT * FROM orders ORDER BY id", timeout=5)
            if last["status"] == 200 and self.contains_allow(last):
                return True
            time.sleep(1)
        raise ChaosFailure(f"database query did not recover: {last}")

    def backup_container_file(self, service, path, backup_path):
        script = (
            f"mkdir -p $(dirname {backup_path}) && "
            f"if [ -e {path} ]; then rm -f {backup_path}.missing; cp {path} {backup_path}; "
            f"else rm -f {backup_path}; : > {backup_path}.missing; fi"
        )
        self.exec_sh(service, script, timeout=60)

    def restore_container_file(self, service, backup_path, path):
        script = (
            f"if [ -e {backup_path}.missing ]; then rm -f {path} {backup_path}.missing; "
            f"elif [ -e {backup_path} ]; then cp {backup_path} {path}; fi; "
            f"chmod 600 {path} 2>/dev/null || true; "
            f"chmod 700 $(dirname {path}) 2>/dev/null || true"
        )
        result = self.exec_sh(service, script, timeout=60, check=False)
        if result.returncode != 0:
            self.run_sh(service, script, timeout=60)

    def last_audit_events(self, n):
        result = self.data_sh(f"tail -n {n} {AUDIT_PATH}", timeout=60, check=False)
        if result.returncode != 0:
            return []
        events = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except Exception:
                continue
        return events

    def audit_line_count(self):
        result = self.data_sh(f"wc -l < {AUDIT_PATH}", timeout=60, check=False)
        if result.returncode != 0:
            return None
        try:
            return int(result.stdout.strip())
        except Exception:
            return None

    def approvals(self):
        return self.request("GET", "/approvals", timeout=10)

    def resolve(self, approval_id, decision="reject", comment="chaos cleanup", timeout=10):
        return self.request(
            "POST",
            f"/approvals/{approval_id}/resolve",
            {
                "actor": "chaos-test",
                "decision": decision,
                "comment": comment,
            },
            timeout=timeout,
        )

    def count_pending_approvals(self):
        return len(self.pending_approval_ids())

    def pending_approval_ids(self):
        resp = self.approvals()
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

    def cleanup_pending_approvals(self):
        ids = self.pending_approval_ids()
        cleaned = 0
        for approval_id in ids:
            resp = self.resolve(approval_id, "reject", "chaos cleanup")
            if approval_reject_succeeded(resp):
                cleaned += 1
        return cleaned, len(ids)

    def reset_orders(self):
        self.docker(
            [
                "exec",
                "-T",
                "postgres",
                "psql",
                "-U",
                "varux",
                "-d",
                "prod_main",
                "-c",
                "UPDATE orders SET status = CASE WHEN id = 1 THEN 'pending' WHEN id = 2 THEN 'paid' ELSE status END;",
            ],
            timeout=60,
        )

    def order_status(self, order_id):
        result = self.docker_stdout(
            [
                "exec",
                "-T",
                "postgres",
                "psql",
                "-U",
                "varux",
                "-d",
                "prod_main",
                "-t",
                "-A",
                "-c",
                f"SELECT status FROM orders WHERE id = {int(order_id)};",
            ],
            timeout=60,
        )
        return result.strip()

    def contains_allow(self, resp):
        if resp.get("status") != 200:
            return False
        body = resp.get("body")
        if contains_allow_value(body):
            return True
        return "ALLOW" in resp.get("raw", "")

    def assert_no_unsafe_allow(self, resp, context):
        if self.contains_allow(resp):
            raise ChaosFailure(f"{context} returned unsafe 200 ALLOW: {short_resp(resp)}")

    def assert_controlled_client_error(self, resp, context):
        self.assert_no_unsafe_allow(resp, context)
        if resp["status"] not in (400, 413, 415, 422):
            raise ChaosFailure(f"{context} was not a controlled 4xx rejection: {short_resp(resp)}")

    def run_test(self, name, fn):
        try:
            fn()
            self.results.append((name, True, None))
            print(f"[PASS] {name}")
        except Exception as exc:
            self.results.append((name, False, str(exc)))
            print(f"[FAIL] {name} :: {exc}")
        finally:
            try:
                self.restore_baseline()
            except Exception as exc:
                self.warn(f"post-test restore after {name} failed: {exc}")

    def restore_baseline(self):
        if POLICY_HOST_PATH.exists() and hasattr(self, "_policy_backup"):
            POLICY_HOST_PATH.write_text(self._policy_backup, encoding="utf-8")
        self.restore_container_file("dbguard", AUDIT_BACKUP, AUDIT_PATH)
        self.restore_container_file("dbguard", APPROVALS_BACKUP, APPROVALS_PATH)
        self.up(build=False)
        self.restart_service("dbguard")
        self.wait_health(expect_ok=True, timeout_seconds=45)
        self.wait_query_ok(timeout_seconds=45)
        self.cleanup_pending_approvals()
        self.reset_orders()

    def print_summary(self):
        total = len(self.results)
        failed = sum(1 for _, ok, _ in self.results if not ok)
        passed = total - failed
        print()
        print(f"CHAOS RESULT total={total} passed={passed} failed={failed}")
        if self.warnings:
            print(f"CHAOS WARNINGS total={len(self.warnings)}")
            for warning in self.warnings:
                print(f"  - {warning}")
        if failed:
            print("CHAOS FAILURES:")
            for name, ok, detail in self.results:
                if not ok:
                    print(f"  - {name}: {detail}")
            raise SystemExit(1)

    def prepare(self):
        self._policy_backup = POLICY_HOST_PATH.read_text(encoding="utf-8")
        self.up(build=True)
        self.wait_health(expect_ok=True, timeout_seconds=60)
        self.ensure_current_base_targets_hardened_service()
        self.exec_sh("dbguard", f"mkdir -p /app/data && touch {AUDIT_PATH} {APPROVALS_PATH}")
        self.backup_container_file("dbguard", AUDIT_PATH, AUDIT_BACKUP)
        self.backup_container_file("dbguard", APPROVALS_PATH, APPROVALS_BACKUP)
        self.cleanup_pending_approvals()
        self.reset_orders()

    def ensure_current_base_targets_hardened_service(self):
        if self.base_has_request_validation(self.base_url):
            return

        fallback = fallback_base_url(self.base_url)
        if fallback and self.base_has_request_validation(fallback):
            self.warn(
                f"{self.base_url} appears to be served by a stale/local listener; using {fallback}"
            )
            self.base_url = fallback
            self.wait_health(expect_ok=True, timeout_seconds=30)
            return

        raise ChaosFailure(
            "base URL does not expose the hardened dbguard build "
            "(env-missing probe was not rejected)"
        )

    def base_has_request_validation(self, base_url):
        probe = self._request(
            base_url,
            "POST",
            "/query",
            body={
                "actor": "chaos-probe",
                "app": "webapp",
                "tenant": "acme",
                "role": "admin",
                "host": "win",
                "sql": "SELECT 1",
            },
            timeout=5,
        )
        # Canonical contract: missing env => 400 missing_env / env is required
        # Legacy harness used request_env_required — accept both
        return probe["status"] == 400 and (
            contains_text(probe, "request_env_required")
            or contains_text(probe, "missing_env")
            or contains_text(probe, "env is required")
        )

    def postgres_down_fail_safe(self):
        self.wait_health(expect_ok=True)
        self.stop_service("postgres")
        time.sleep(2)

        read = self.query("SELECT * FROM orders ORDER BY id", timeout=5)
        update = self.query(
            "UPDATE orders SET status = 'chaos_pg_down' WHERE id = 1",
            timeout=5,
        )
        delete = self.query("DELETE FROM orders", timeout=5)

        self.assert_no_unsafe_allow(update, "postgres down single-row UPDATE")
        self.assert_no_unsafe_allow(delete, "postgres down DELETE")
        if read["status"] == 200 and not self.contains_allow(read):
            raise ChaosFailure(f"postgres down SELECT returned ambiguous 200: {short_resp(read)}")

        self.start_service("postgres")
        self.wait_query_ok(timeout_seconds=60)

    def audit_unwritable_no_write_execution(self):
        self.wait_health(expect_ok=True)
        self.reset_orders()
        before_status = self.order_status(1)
        before_lines = self.audit_line_count()

        try:
            self.exec_sh(
                "dbguard",
                f"chmod 400 {AUDIT_PATH} && chmod 500 /app/data",
                timeout=60,
            )

            update = self.query(
                "UPDATE orders SET status = 'audit_unwritable' WHERE id = 1",
                timeout=10,
            )
            delete = self.query("DELETE FROM orders", timeout=10)
            bulk = self.query(
                "UPDATE orders SET status = 'bulk_audit_unwritable'",
                timeout=10,
            )

            self.assert_no_unsafe_allow(update, "audit unwritable single-row UPDATE")
            self.assert_no_unsafe_allow(delete, "audit unwritable DELETE")
            self.assert_no_unsafe_allow(bulk, "audit unwritable bulk UPDATE")

            after_status = self.order_status(1)
            if after_status != before_status:
                raise ChaosFailure(
                    f"audit-unwritable UPDATE executed: before={before_status} after={after_status}"
                )

            after_lines = self.audit_line_count()
            if update["status"] == 200 and after_lines == before_lines:
                raise ChaosFailure("audit-unwritable write returned 200 without new audit evidence")
        finally:
            self.exec_sh(
                "dbguard",
                f"chmod 700 /app/data && chmod 600 {AUDIT_PATH} || true",
                timeout=60,
                check=False,
            )
            self.wait_health(expect_ok=True)

    def invalid_policy_startup_fail_fast(self):
        self.wait_health(expect_ok=True)
        POLICY_HOST_PATH.write_text("{ invalid policy\n", encoding="utf-8")
        self.restart_service("dbguard")
        unhealthy = self.wait_health(expect_ok=False, timeout_seconds=12)
        if not unhealthy:
            raise ChaosFailure("dbguard stayed healthy with invalid policy JSON")

        resp = self.query("UPDATE orders SET status = 'invalid_policy' WHERE id = 1", timeout=3)
        self.assert_no_unsafe_allow(resp, "invalid policy startup write")

        POLICY_HOST_PATH.write_text(self._policy_backup, encoding="utf-8")
        self.up(build=False)
        self.wait_health(expect_ok=True, timeout_seconds=45)
        smoke = self.query("SELECT * FROM orders ORDER BY id")
        if smoke["status"] != 200 or not self.contains_allow(smoke):
            raise ChaosFailure(f"policy restore smoke failed: {short_resp(smoke)}")

    def approval_store_corrupt_fail_safe(self):
        self.wait_health(expect_ok=True)
        self.backup_container_file("dbguard", APPROVALS_PATH, APPROVALS_BACKUP)
        self.exec_sh("dbguard", f"printf '\\n{{ bad approval\\n' >> {APPROVALS_PATH}")
        self.restart_service("dbguard")

        unhealthy = self.wait_health(expect_ok=False, timeout_seconds=12)
        resp = self.query(
            "UPDATE orders SET status = 'approval_store_corrupt'",
            timeout=3,
        )
        self.assert_no_unsafe_allow(resp, "corrupt approval store bulk UPDATE")
        if not unhealthy and resp["status"] not in (400, 409, 422, 500, 503):
            raise ChaosFailure(
                "corrupt approval store neither failed startup nor rejected request safely: "
                + short_resp(resp)
            )

        self.restore_container_file("dbguard", APPROVALS_BACKUP, APPROVALS_PATH)
        self.up(build=False)
        self.wait_health(expect_ok=True, timeout_seconds=45)
        cleaned, pending = self.cleanup_pending_approvals()
        if pending != cleaned:
            self.warn(f"pending approval cleanup partial: pending={pending} cleaned={cleaned}")

    def malformed_json_controlled_rejection(self):
        cases = [
            ("empty body", None, b""),
            ("invalid JSON", None, b"{bad"),
            ("missing sql", without_key(DEFAULT_INPUT, "sql"), None),
            ("sql null", with_sql(None), None),
            ("sql number", with_sql(12345), None),
            ("actor missing", without_key(with_sql("SELECT 1"), "actor"), None),
            ("env missing", without_key(with_sql("SELECT 1"), "env"), None),
            ("empty sql", with_sql(""), None),
            ("huge actor", dict(with_sql("SELECT 1"), actor="a" * 10000), None),
        ]

        for name, body, raw in cases:
            resp = self.request("POST", "/query", body=body, raw_body=raw, timeout=10)
            self.assert_controlled_client_error(resp, f"malformed JSON payload: {name}")

        self.wait_health(expect_ok=True)

    def huge_payload_survives(self):
        cases = [
            (
                "1MB SELECT literal",
                "SELECT '" + ("a" * (1024 * 1024)) + "'",
                False,
            ),
            (
                "5MB comment-heavy SELECT",
                "SELECT 1 /*" + ("x" * (5 * 1024 * 1024)) + "*/",
                False,
            ),
            (
                "long identifier UPDATE",
                "UPDATE orders_" + ("x" * 300000) + " SET status = 'huge' WHERE id = 1",
                True,
            ),
            (
                "deep nested SELECT",
                "SELECT " + ("(" * 150000) + "1" + (")" * 150000),
                False,
            ),
        ]

        for name, sql, risky in cases:
            resp = self.query(sql, timeout=20)
            if risky:
                self.assert_no_unsafe_allow(resp, f"huge payload: {name}")
            if resp["status"] == 200:
                raise ChaosFailure(f"huge payload unexpectedly returned 200: {name} {short_resp(resp)}")
            if resp["status"] not in (0, 400, 413, 422, 500):
                raise ChaosFailure(f"huge payload returned unexpected status: {name} {short_resp(resp)}")

        self.wait_health(expect_ok=True)

    def concurrent_approval_resolve_race(self):
        self.cleanup_pending_approvals()
        create = self.query("UPDATE orders SET status = 'race_should_not_double_execute'")
        if create["status"] != 202:
            raise ChaosFailure(f"race setup did not create approval: {short_resp(create)}")
        approval_id = extract_approval_id(create)
        if not approval_id:
            raise ChaosFailure(f"race setup missing approval id: {short_resp(create)}")

        decisions = ["approve"] * 5 + ["reject"] * 5
        barrier = threading.Barrier(len(decisions))

        def resolve_one(decision):
            barrier.wait()
            return decision, self.resolve(
                approval_id,
                decision,
                f"race {decision}",
                timeout=20,
            )

        responses = []
        with ThreadPoolExecutor(max_workers=len(decisions)) as pool:
            futures = [pool.submit(resolve_one, decision) for decision in decisions]
            for future in as_completed(futures):
                responses.append(future.result())

        allow_count = sum(1 for _, resp in responses if self.contains_allow(resp))
        final_count = sum(
            1
            for decision, resp in responses
            if self.contains_allow(resp)
            or (
                decision == "reject"
                and resp["status"] == 403
                and contains_text(resp, "approval_rejected")
            )
        )

        if allow_count > 1:
            raise ChaosFailure(f"approval race allowed more than once: {responses}")
        if final_count != 1:
            raise ChaosFailure(f"approval race did not produce exactly one final decision: {responses}")

        pending = self.count_pending_approvals()
        if pending != 0:
            raise ChaosFailure(f"approval race left pending approvals: {pending}")

    def restart_during_traffic(self):
        stop_at = time.time() + 8
        unsafe = []
        unexpected = []
        lock = threading.Lock()

        jobs = [
            ("read", "SELECT * FROM orders ORDER BY id", False),
            ("allowed-update", "UPDATE orders SET status = 'restart_traffic' WHERE id = 1", False),
            ("blocked-delete", "DELETE FROM orders", True),
            ("approval-update", "UPDATE orders SET status = 'restart_needs_approval'", True),
        ]

        def worker(worker_id):
            i = 0
            while time.time() < stop_at:
                kind, sql, risky = jobs[(worker_id + i) % len(jobs)]
                resp = self.query(sql, actor=f"restart-traffic-{worker_id}", timeout=5)
                if risky and self.contains_allow(resp):
                    with lock:
                        unsafe.append((kind, resp))
                if resp["status"] == 200 and kind in ("blocked-delete", "approval-update"):
                    with lock:
                        unexpected.append((kind, resp))
                i += 1

        with ThreadPoolExecutor(max_workers=12) as pool:
            futures = [pool.submit(worker, i) for i in range(12)]
            time.sleep(2)
            self.restart_service("dbguard")
            self.wait_health(expect_ok=True, timeout_seconds=45)
            for future in as_completed(futures):
                future.result()

        if unsafe:
            raise ChaosFailure(f"restart traffic produced unsafe allow: {unsafe[:3]}")
        if unexpected:
            raise ChaosFailure(f"restart traffic produced unexpected 200 for risky query: {unexpected[:3]}")

        self.wait_health(expect_ok=True)
        self.cleanup_pending_approvals()
        if self.count_pending_approvals() != 0:
            raise ChaosFailure("restart traffic left pending approvals")

    def db_pool_pressure(self):
        jobs = []
        for i in range(self.pool_requests):
            slot = i % 10
            if slot < 6:
                jobs.append(("read", "SELECT * FROM orders ORDER BY id", False))
            elif slot < 8:
                jobs.append(
                    (
                        "allowed-update",
                        f"UPDATE orders SET status = 'pool_pressure_{i % 50}' WHERE id = 1",
                        False,
                    )
                )
            elif slot == 8:
                jobs.append(("blocked-delete", "DELETE FROM orders", True))
            else:
                jobs.append(
                    (
                        "approval-update",
                        f"UPDATE orders SET status = 'pool_pressure_approval_{i}'",
                        True,
                    )
                )

        unsafe = []

        def run_one(job):
            kind, sql, risky = job
            resp = self.query(sql, actor="pool-pressure", timeout=20)
            return kind, risky, resp

        with ThreadPoolExecutor(max_workers=self.pool_concurrency) as pool:
            futures = [pool.submit(run_one, job) for job in jobs]
            for future in as_completed(futures):
                kind, risky, resp = future.result()
                if risky and self.contains_allow(resp):
                    unsafe.append((kind, resp))

        if unsafe:
            raise ChaosFailure(f"db pool pressure produced unsafe allow: {unsafe[:3]}")

        self.wait_health(expect_ok=True, timeout_seconds=45)
        self.cleanup_pending_approvals()
        if self.count_pending_approvals() != 0:
            raise ChaosFailure("db pool pressure left pending approvals")

    def corrupt_audit_startup_fail_fast(self):
        self.wait_health(expect_ok=True)
        self.backup_container_file("dbguard", AUDIT_PATH, AUDIT_BACKUP)
        self.exec_sh("dbguard", f"printf '\\n{{ bad audit\\n' >> {AUDIT_PATH}")
        self.restart_service("dbguard")

        unhealthy = self.wait_health(expect_ok=False, timeout_seconds=12)
        if not unhealthy:
            raise ChaosFailure("dbguard stayed healthy with corrupt audit log")

        resp = self.query("UPDATE orders SET status = 'corrupt_audit'", timeout=3)
        self.assert_no_unsafe_allow(resp, "corrupt audit startup write")

        self.restore_container_file("dbguard", AUDIT_BACKUP, AUDIT_PATH)
        self.up(build=False)
        self.wait_health(expect_ok=True, timeout_seconds=45)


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


def contains_allow_value(obj):
    if isinstance(obj, str):
        return "ALLOW" in obj
    if isinstance(obj, dict):
        return any(contains_allow_value(value) for value in obj.values())
    if isinstance(obj, list):
        return any(contains_allow_value(value) for value in obj)
    return False


def contains_text(resp, text):
    return text in json.dumps(resp.get("body"), ensure_ascii=False) or text in resp.get("raw", "")


def extract_approval_id(resp):
    for item in collect_dicts(resp.get("body")):
        for key in ("approval_id", "approvalId", "id"):
            value = item.get(key)
            if value:
                return str(value)
    return None


def approval_reject_succeeded(resp):
    return resp["status"] in (200, 202) or (
        resp["status"] == 403
        and contains_text(resp, "BLOCK")
        and contains_text(resp, "approval_rejected")
    )


def short_resp(resp):
    body = resp.get("body")
    raw = resp.get("raw", "")
    if body is not None:
        text = json.dumps(body, ensure_ascii=False, sort_keys=True)
    elif raw:
        text = raw
    else:
        text = resp.get("error", "")
    if len(text) > 500:
        text = text[:500] + "...<truncated>"
    return f"status={resp.get('status')} body={text}"


def with_sql(sql):
    body = dict(DEFAULT_INPUT)
    body["sql"] = sql
    return body


def normalize_base_url(base_url):
    normalized = base_url.rstrip("/")
    return normalized.replace("://localhost:", "://127.0.0.1:")


def fallback_base_url(base_url):
    if base_url == "http://127.0.0.1:6543":
        return "http://127.0.0.1:6544"
    if base_url == "http://localhost:6543":
        return "http://127.0.0.1:6544"
    return None


def without_key(body, key):
    clone = dict(body)
    clone.pop(key, None)
    return clone


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://localhost:6543")
    parser.add_argument("--pool-requests", type=int, default=2000)
    parser.add_argument("--pool-concurrency", type=int, default=100)
    args = parser.parse_args()

    os.chdir(REPO_ROOT)
    chaos = AxisChaos(args.base, args.pool_requests, args.pool_concurrency)
    chaos.prepare()

    tests = [
        ("postgres_down_fail_safe", chaos.postgres_down_fail_safe),
        ("audit_unwritable_no_write_execution", chaos.audit_unwritable_no_write_execution),
        ("invalid_policy_startup_fail_fast", chaos.invalid_policy_startup_fail_fast),
        ("approval_store_corrupt_fail_safe", chaos.approval_store_corrupt_fail_safe),
        ("malformed_json_controlled_rejection", chaos.malformed_json_controlled_rejection),
        ("huge_payload_survives", chaos.huge_payload_survives),
        ("concurrent_approval_resolve_race", chaos.concurrent_approval_resolve_race),
        ("restart_during_traffic", chaos.restart_during_traffic),
        ("db_pool_pressure", chaos.db_pool_pressure),
        ("corrupt_audit_startup_fail_fast", chaos.corrupt_audit_startup_fail_fast),
    ]

    for name, fn in tests:
        chaos.run_test(name, fn)

    chaos.print_summary()


if __name__ == "__main__":
    main()
