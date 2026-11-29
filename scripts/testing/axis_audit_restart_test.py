import argparse
import json
import subprocess
import time
import urllib.error
import urllib.request

AUDIT_WAL_PATH = "/app/data/audit.wal"


def request(base, method, path, body=None):
    data = None
    headers = {"Content-Type": "application/json"}

    if body is not None:
        data = json.dumps(body).encode("utf-8")

    req = urllib.request.Request(
        base.rstrip("/") + path,
        data=data,
        headers=headers,
        method=method,
    )

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        return exc.code, raw


def query(base, sql):
    return request(
        base,
        "POST",
        "/query",
        {
            "actor": "audit-restart-test",
            "actor_type": "human",
            "app": "webapp",
            "tenant": "acme",
            "role": "admin",
            "host": "win",
            "env": "prod",
            "sql": sql,
        },
    )


def docker(cmd):
    result = subprocess.run(
        cmd,
        shell=True,
        text=True,
        capture_output=True,
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"command failed: {cmd}\nstdout={result.stdout}\nstderr={result.stderr}"
        )

    return result.stdout.strip()


def wait_health(base):
    for _ in range(30):
        try:
            status, raw = request(base, "GET", "/health")
            if status == 200 and "ok" in raw:
                return
        except Exception:
            pass

        time.sleep(1)

    raise RuntimeError("dbguard did not become healthy after restart")


def audit_line_count():
    raw = docker(f'docker compose exec -T dbguard sh -c "wc -l < {AUDIT_WAL_PATH}"')
    return int(raw.strip())


def audit_line(number):
    raw = docker(
        f'docker compose exec -T dbguard sh -c "tail -n +{number} {AUDIT_WAL_PATH} | head -n 1"'
    )

    if not raw:
        raise RuntimeError(f"audit WAL line {number} is empty or missing")

    return json.loads(raw)


def last_audit_line():
    raw = docker(f'docker compose exec -T dbguard sh -c "tail -n 1 {AUDIT_WAL_PATH}"')

    if not raw:
        raise RuntimeError("audit WAL is empty")

    return json.loads(raw)


def event_hash(event):
    return event.get("event_hash") or event.get("hash")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://localhost:6543")
    args = parser.parse_args()
    base = args.base

    print("=== AUDIT CHAIN RESTART TEST ===")

    wait_health(base)

    status, raw = query(base, "SELECT * FROM orders ORDER BY id")
    if status != 200:
        raise RuntimeError(f"pre-restart query failed: {status} {raw}")

    before = last_audit_line()
    before_hash = event_hash(before)

    if not before_hash:
        raise RuntimeError(f"last audit event has no event_hash/hash: {before}")

    before_count = audit_line_count()

    print(f"pre_restart_hash={before_hash}")
    print(f"pre_restart_audit_lines={before_count}")

    docker("docker compose restart dbguard")
    wait_health(base)

    status, raw = query(base, "SELECT * FROM orders ORDER BY id")
    if status != 200:
        raise RuntimeError(f"post-restart query failed: {status} {raw}")

    first_after_restart = audit_line(before_count + 1)
    first_after_previous_hash = first_after_restart.get("previous_hash")
    first_after_hash = event_hash(first_after_restart)

    print(f"post_restart_first_event_type={first_after_restart.get('event_type')}")
    print(f"post_restart_first_previous_hash={first_after_previous_hash}")
    print(f"post_restart_first_hash={first_after_hash}")

    if first_after_previous_hash != before_hash:
        print()
        print("[FAIL] audit chain broke across restart")
        print(f"expected previous_hash: {before_hash}")
        print(f"actual previous_hash:   {first_after_previous_hash}")
        raise SystemExit(1)

    print()
    print("[PASS] audit chain continued across restart")


if __name__ == "__main__":
    main()
