#!/usr/bin/env python3
"""Loopback-only, synthetic PostgreSQL developer preview. Not production setup."""
import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import time
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]
STATE = Path(os.environ.get("AXIS_PREVIEW_STATE", str(Path.home() / ".cache/axis-preview"))).resolve()
NAME = "axis-oss-developer-preview"
BASE = "http://127.0.0.1:16543"
BIN = ROOT / "target/debug/varux-db-guard"


def command(*args, **kwargs):
    return subprocess.run(args, check=True, cwd=ROOT, **kwargs)


def request(path, body=None, headers=None):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)


def config():
    path = STATE / "local-secrets.json"
    if path.exists():
        return json.loads(path.read_text())
    value = {key: secrets.token_hex(32) for key in ["db", "operator", "identity"]}
    path.write_text(json.dumps(value))
    path.chmod(0o600)
    return value


def stop_axis():
    path = STATE / "axis.pid"
    if path.exists():
        pid = int(path.read_text())
        exe = Path(f"/proc/{pid}/exe")
        if exe.exists():
            if exe.resolve() != BIN.resolve():
                raise RuntimeError("PID was reused; refusing to stop an unrelated process")
            os.kill(pid, signal.SIGTERM)
            for _ in range(50):
                if not exe.exists():
                    break
                time.sleep(0.1)
            if exe.exists():
                raise RuntimeError("AXIS has not stopped; inspect the local preview process")
        path.unlink()


def start_axis():
    secrets_ = config()
    key = STATE / "keys/axis-evidence-ed25519.private.json"
    if not key.exists():
        command(str(BIN.with_name("axis-evidence-keygen")), "--out", str(STATE / "keys"), stdout=subprocess.DEVNULL)
    env = dict(os.environ, AXIS_RUNTIME_PROFILE="local", APP_ENV="prod", OPERATING_MODE="enforce",
               LISTEN_ADDR="127.0.0.1:16543", DB_NAME="prod_main",
               DATABASE_URL=f"host=127.0.0.1 port=15433 user=varux password={secrets_['db']} dbname=prod_main",
               AXIS_PGWIRE_ENABLED="true", AXIS_PGWIRE_LISTEN_ADDR="127.0.0.1:16546",
               AXIS_PGWIRE_BACKEND_ADDR="127.0.0.1:15433", AXIS_PGWIRE_LAB_MODE="true",
               AXIS_PGWIRE_UPSTREAM_TLS_MODE="disable", AXIS_RATE_LIMIT_ENABLED="false",
               AXIS_OPERATOR_TOKEN=secrets_["operator"], AXIS_OPERATOR_IDENTITY_SECRET=secrets_["identity"],
               AXIS_POLICY_DIR=str(ROOT / "policies"), AXIS_POLICY_MANIFEST=str(ROOT / "policies/policy_manifest.json"),
               POLICY_PATH=str(ROOT / "policies/prod_main.json"), AXIS_POLICY_STORE_PATH=str(STATE / "policy-store"),
               AUDIT_WAL_PATH=str(STATE / "audit.wal"), AUDIT_LOG_PATH=str(STATE / "audit.log"),
               AUDIT_INDEX_PATH=str(STATE / "audit-index.json"), AXIS_APPROVAL_DB_PATH=str(STATE / "approvals.sqlite"),
               AXIS_AUDIT_SIGNING_KEY_PATH=str(key))
    with (STATE / "axis.log").open("ab") as log:
        proc = subprocess.Popen([str(BIN)], cwd=STATE, env=env, stdout=log, stderr=log, start_new_session=True)
    (STATE / "axis.pid").write_text(str(proc.pid))
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError(f"AXIS stopped; inspect {STATE / 'axis.log'}")
        try:
            if request("/health")[0] == 200:
                print(f"Preview ready: {BASE}; PostgreSQL wire: 127.0.0.1:16546")
                return
        except OSError:
            pass
        time.sleep(0.2)
    raise RuntimeError("AXIS health timed out")


def up():
    if (STATE / "axis.pid").exists():
        raise RuntimeError("Preview state already has a PID; use down or restart first")
    command("cargo", "build", "--locked", "--bins")
    secrets_ = config()
    env = dict(os.environ, POSTGRES_PASSWORD=secrets_["db"])
    command("docker", "run", "-d", "--name", NAME, "--label", "axis.preview=true",
            "-p", "127.0.0.1:15433:5432", "--tmpfs", "/var/lib/postgresql/data",
            "-e", "POSTGRES_PASSWORD", "-e", "POSTGRES_USER=varux", "-e", "POSTGRES_DB=prod_main",
            "-v", f"{ROOT / 'docker/postgres/init.sql'}:/docker-entrypoint-initdb.d/seed.sql:ro",
            "postgres:16-alpine", env=env, stdout=subprocess.DEVNULL)
    for _ in range(100):
        result = subprocess.run(["docker", "exec", NAME, "pg_isready", "-U", "varux", "-d", "prod_main"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode == 0:
            # Temporary init server may already answer; wait for its final startup.
            time.sleep(2)
            start_axis()
            return
        time.sleep(0.2)
    raise RuntimeError("PostgreSQL startup timed out")


def smoke():
    headers = {"X-AXIS-Operator-Token": config()["operator"]}
    def query(sql, **extra):
        return request("/query", {"actor": "preview-user", "actor_type": "human", "app": "webapp", "tenant": "acme",
                       "role": "admin", "host": "local", "env": "prod", "sql": sql, **extra})
    assert request("/health")[0] == 200
    status, body = query("SELECT 1")
    assert status == 200 and body["decision"] == "ALLOW", (status, body)
    status, body = query("DELETE FROM orders")
    assert body["decision"] == "BLOCK", (status, body)
    table = "preview_" + uuid.uuid4().hex[:12]
    sql = f"CREATE TABLE {table} (id INTEGER)"
    status, body = query(sql)
    assert body["decision"] == "REQUIRE_APPROVAL", (status, body)
    approval = body["approval_id"]
    def b64(value):
        return base64.urlsafe_b64encode(value).decode().rstrip("=")
    unsigned = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()) + "." + b64(json.dumps({
        "sub": "preview-operator", "aud": approval, "jti": str(uuid.uuid4()), "exp": int(time.time()) + 60}).encode())
    proof = unsigned + "." + b64(hmac.new(config()["identity"].encode(), unsigned.encode(), hashlib.sha256).digest())
    status, revealed = request(f"/approvals/{approval}/sql", headers={**headers, "X-AXIS-Operator-Identity-Proof": proof})
    assert status == 200 and revealed["sql"] == sql, (status, revealed)
    status, resolved = request(f"/approvals/{approval}/resolve", {"actor": "preview-operator", "decision": "approve"}, headers)
    assert status == 200 and resolved.get("approval_id") == approval, (status, resolved)
    status, executed = query(sql, approval_id=approval)
    assert status == 200 and executed["decision"] == "ALLOW", (status, executed)
    status, verified = request("/audit/verify", headers=headers)
    # HTTP 200 alone proves nothing here: the endpoint deliberately returns 200
    # with ok=false when the chain does not verify (see
    # audit_verify_endpoint_returns_ok_for_verification_failure). Assert the
    # report itself, not the transport status.
    assert status == 200 and verified["ok"] is True, (status, verified)
    assert verified["verified_events"] > 0, verified
    assert verified["verified_events"] == verified["total_events"], verified
    print(f"PASS: health, allowed read, blocked write, reveal, approval, exact retry, "
          f"audit endpoint (verified_events={verified['verified_events']}/{verified['total_events']})")
    # Offline signed-chain verification is separate from the endpoint response.
    command(str(BIN.with_name("axis-audit-verify")), "--wal", str(STATE / "audit.wal"), "--epochs", str(STATE / "epochs.log"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["up", "down", "restart", "smoke"])
    action = parser.parse_args().action
    os.umask(0o077)
    STATE.mkdir(parents=True, exist_ok=True)
    if action == "up":
        up()
    elif action == "restart":
        stop_axis()
        start_axis()
    elif action == "smoke":
        smoke()
    else:
        stop_axis()
        probe = subprocess.run(["docker", "inspect", "-f", '{{index .Config.Labels "axis.preview"}}', NAME],
                               capture_output=True, text=True)
        if probe.returncode == 0 and probe.stdout.strip() == "true":
            command("docker", "rm", "-f", NAME, stdout=subprocess.DEVNULL)
        print(f"Preview stopped; local audit and secrets retained at {STATE}")
