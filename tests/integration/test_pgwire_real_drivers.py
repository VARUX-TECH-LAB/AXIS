import asyncio
import hashlib
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

import pytest

psycopg = pytest.importorskip("psycopg")
asyncpg = pytest.importorskip("asyncpg")


ROOT = Path(__file__).resolve().parents[2]
AXIS_BIN = ROOT / "target" / "debug" / (
    "varux-db-guard.exe" if os.name == "nt" else "varux-db-guard"
)
PG_IMAGE = os.environ.get("AXIS_TEST_POSTGRES_IMAGE", "postgres:16-alpine")
PG_USER = "axis_real_driver"
PG_PASSWORD = "axis_real_driver_pw"
PG_DB = "axis_real_driver"
PG_CATALOG_USER = "axis_catalog"
PG_CATALOG_PASSWORD = "axis_catalog_test_pw"
APP_NAME = "pgwire-lab-client"
TENANT = "tenant_real_driver"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def unique_id() -> int:
    return 1000 + (uuid.uuid4().int % 100_000_000)


def run(command, *, timeout=60, check=True, **kwargs):
    result = subprocess.run(
        command,
        cwd=ROOT,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=timeout,
        **kwargs,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"command failed: {' '.join(command)}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def wait_for_tcp(host: str, port: int, timeout: float = 30.0):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return
        except OSError as exc:
            last_error = exc
            time.sleep(0.2)
    raise TimeoutError(f"timed out waiting for {host}:{port}: {last_error}")


def wait_for_postgres(dsn: str, timeout: float = 45.0):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            with psycopg.connect(dsn, connect_timeout=2) as conn:
                conn.execute("SELECT 1")
                return
        except Exception as exc:
            last_error = exc
            time.sleep(0.5)
    raise TimeoutError(f"timed out waiting for PostgreSQL: {last_error}")


def write_policy(policy_dir: Path):
    policy = {
        "schema_version": "1.0",
        "policy_version": "pgwire-real-driver-v1",
        "defaults": {"read": "ALLOW", "write": "BLOCK", "ddl": "BLOCK"},
        "write_rules": [
            {
                "id": "allow_activation_corpus_scoped_order_update",
                "enabled": True,
                "match": {
                    "env": ["prod"],
                    "app": ["webapp"],
                    "tenant": ["acme"],
                    "role": ["admin"],
                    "operation": ["UPDATE"],
                    "scope": ["single"],
                    "target": {
                        "db": [PG_DB],
                        "schema": ["public"],
                        "table": ["orders"],
                    },
                },
                "decision": "ALLOW",
                "reason_code": "activation_corpus_scoped_order_update_allowed",
            },
            {
                "id": "allow_real_driver_order_updates",
                "enabled": True,
                "match": {
                    "env": ["prod"],
                    "actor": [f"pgwire-unauthenticated:{PG_USER}"],
                    "app": [APP_NAME],
                    "role": [PG_USER],
                    "operation": ["UPDATE"],
                    "target": {
                        "db": [PG_DB],
                        "schema": ["public"],
                        "table": ["orders"],
                    },
                },
                "decision": "ALLOW",
                "reason_code": "real_driver_order_update_allowed",
            },
            {
                "id": "allow_insert_real_driver_items",
                "enabled": True,
                "match": {
                    "operation": ["INSERT"],
                    "target": {
                        "db": [PG_DB],
                        "schema": ["public"],
                        "table": ["axis_driver_items"],
                    },
                },
                "decision": "ALLOW",
                "reason_code": "real_driver_insert_allowed",
            },
            {
                "id": "deny_batch_update_real_driver_items",
                "enabled": True,
                "match": {
                    "operation": ["UPDATE"],
                    "scope": ["batch"],
                },
                "decision": "BLOCK",
                "reason_code": "real_driver_batch_update_blocked",
            },
            {
                "id": "allow_update_real_driver_items",
                "enabled": True,
                "match": {
                    "operation": ["UPDATE"],
                    "target": {
                        "db": [PG_DB],
                        "schema": ["public"],
                        "table": ["axis_driver_items"],
                    },
                },
                "decision": "ALLOW",
                "reason_code": "real_driver_update_allowed",
            },
            {
                "id": "deny_delete_real_driver",
                "enabled": True,
                "match": {"operation": ["DELETE"]},
                "decision": "BLOCK",
                "reason_code": "real_driver_delete_blocked",
            },
        ],
        "risk_tags": [],
    }
    policy_path = policy_dir / "pgwire_real_driver_policy.json"
    policy_bytes = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()
    policy_path.write_bytes(policy_bytes)
    manifest = {
        "manifest_version": 1,
        "active_policy": policy_path.name,
        "policy_id": "pgwire_real_driver_policy",
        "policy_version": policy["policy_version"],
        "sha256": hashlib.sha256(policy_bytes).hexdigest(),
        "environment": "test",
        "created_at": "2026-07-05T00:00:00Z",
        "description": "Real PostgreSQL driver pgwire integration policy",
    }
    manifest_path = policy_dir / "policy_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest_path


def start_postgres(port: int):
    name = f"axis-pgwire-real-{uuid.uuid4()}"
    run(
        [
            "docker",
            "run",
            "--rm",
            "-d",
            "--name",
            name,
            "-e",
            f"POSTGRES_USER={PG_USER}",
            "-e",
            f"POSTGRES_PASSWORD={PG_PASSWORD}",
            "-e",
            f"POSTGRES_DB={PG_DB}",
            "-p",
            f"127.0.0.1:{port}:5432",
            PG_IMAGE,
        ],
        timeout=180,
    )
    return name


def stop_postgres(name: str):
    run(["docker", "rm", "-f", name], timeout=60, check=False)


def start_axis(tmp: Path, pg_port: int, pgwire_port: int, http_port: int):
    if not AXIS_BIN.exists():
        pytest.fail(f"AXIS binary not found at {AXIS_BIN}; run `cargo build` first")

    policy_dir = tmp / "policies"
    policy_dir.mkdir()
    manifest_path = write_policy(policy_dir)
    audit_wal = tmp / "audit.wal"
    key_dir = tmp / "audit-keys"
    keygen = AXIS_BIN.with_name("axis-evidence-keygen" + AXIS_BIN.suffix)
    run([str(keygen), "--out", str(key_dir)])
    env = os.environ.copy()
    env.update(
        {
            "AXIS_RUNTIME_PROFILE": "local",
            "AXIS_PGWIRE_ENABLED": "true",
            "AXIS_PGWIRE_LISTEN_ADDR": f"127.0.0.1:{pgwire_port}",
            "AXIS_PGWIRE_BACKEND_ADDR": f"127.0.0.1:{pg_port}",
            "AXIS_PGWIRE_LAB_MODE": "true",
            # This harness provisions an ephemeral plaintext PostgreSQL on loopback.
            "AXIS_PGWIRE_UPSTREAM_TLS_MODE": "disable",
            "AXIS_PGWIRE_MAX_BATCH_ITEMS": "64",
            "LISTEN_ADDR": f"127.0.0.1:{http_port}",
            "DATABASE_URL": (
                f"host=127.0.0.1 port={pg_port} user={PG_USER} "
                f"password={PG_PASSWORD} dbname={PG_DB}"
            ),
            "AXIS_PG_CATALOG_URL": (
                f"host=127.0.0.1 port={pg_port} user={PG_CATALOG_USER} "
                f"password={PG_CATALOG_PASSWORD} dbname={PG_DB} connect_timeout=2"
            ),
            "DB_NAME": PG_DB,
            "AXIS_POLICY_DIR": str(policy_dir),
            "AXIS_POLICY_MANIFEST": str(manifest_path),
            "POLICY_PATH": str(policy_dir / "pgwire_real_driver_policy.json"),
            "AXIS_POLICY_STORE_PATH": str(tmp / "policy_store"),
            "AXIS_AUDIT_WAL_PATH": str(audit_wal),
            "AXIS_AUDIT_SIGNING_KEY_PATH": str(key_dir / "axis-evidence-ed25519.private.json"),
            "AUDIT_WAL_PATH": str(audit_wal),
            "AXIS_AUDIT_LOG_PATH": str(tmp / "audit.log"),
            "AUDIT_INDEX_PATH": str(tmp / "audit.index.json"),
            "AXIS_APPROVAL_STORE_PATH": str(tmp / "approvals.sqlite"),
            "AXIS_RATE_LIMIT_ENABLED": "false",
            "RUST_LOG": "warn",
        }
    )
    proc = subprocess.Popen(
        [str(AXIS_BIN)],
        cwd=ROOT,
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        wait_for_tcp("127.0.0.1", pgwire_port, timeout=30)
    except Exception:
        stop_axis(proc)
        stdout, stderr = proc.communicate(timeout=5)
        raise AssertionError(f"AXIS failed to start\nstdout:\n{stdout}\nstderr:\n{stderr}")
    return proc, audit_wal


def stop_axis(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)


@pytest.fixture(scope="module")
def real_pgwire():
    run(["docker", "info"], timeout=30)
    pg_port = free_port()
    pgwire_port = free_port()
    http_port = free_port()
    container = start_postgres(pg_port)
    tmpdir = tempfile.TemporaryDirectory(prefix="axis-pgwire-real-")
    axis = None
    try:
        backend_dsn = (
            f"postgresql://{PG_USER}:{PG_PASSWORD}@127.0.0.1:{pg_port}/{PG_DB}"
        )
        wait_for_postgres(backend_dsn)
        with psycopg.connect(backend_dsn) as conn:
            # Catalog-only LOGIN: docs/operations/PG_CATALOG_ACCOUNT.md.
            # No user-table privileges or membership in the writer role.
            conn.execute(
                psycopg.sql.SQL(
                    "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                    "NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD {}"
                ).format(
                    psycopg.sql.Identifier(PG_CATALOG_USER),
                    psycopg.sql.Literal(PG_CATALOG_PASSWORD),
                )
            )
            conn.execute(
                psycopg.sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                    psycopg.sql.Identifier(PG_DB),
                    psycopg.sql.Identifier(PG_CATALOG_USER),
                )
            )
            conn.execute(
                """
                CREATE TABLE axis_driver_items (
                    id integer PRIMARY KEY,
                    tenant_id text NOT NULL,
                    name text NOT NULL,
                    counter integer NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE orders (
                    id integer PRIMARY KEY,
                    status text NOT NULL,
                    amount integer NOT NULL
                )
                """
            )
            conn.execute(
                "INSERT INTO axis_driver_items (id, tenant_id, name, counter) "
                "VALUES (100, 'tenant_real_driver', 'seed', 0)"
            )
            conn.execute(
                "INSERT INTO orders (id, status, amount) VALUES "
                "(1, 'pending', 100), "
                "(2, 'pending', 200), "
                "(3, 'pending', 75000)"
            )
        axis, audit_wal = start_axis(Path(tmpdir.name), pg_port, pgwire_port, http_port)
        proxy_dsn = (
            f"postgresql://{PG_USER}:{PG_PASSWORD}@127.0.0.1:{pgwire_port}/{PG_DB}"
            f"?application_name={APP_NAME}"
        )
        yield {
            "backend_dsn": backend_dsn,
            "proxy_dsn": proxy_dsn,
            "audit_wal": audit_wal,
        }
    finally:
        if axis is not None:
            stop_axis(axis)
        tmpdir.cleanup()
        stop_postgres(container)


def audit_text(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.exists() else ""


def assert_no_raw_values_in_audit(path: Path, values):
    text = audit_text(path)
    for value in values:
        assert value not in text


def reset_orders(real_pgwire):
    with psycopg.connect(real_pgwire["backend_dsn"]) as conn:
        conn.execute("UPDATE orders SET status = 'pending' WHERE id IN (1, 2, 3)")


def restore_orders(real_pgwire):
    with psycopg.connect(real_pgwire["backend_dsn"]) as conn:
        conn.execute("DELETE FROM orders")
        conn.execute(
            "INSERT INTO orders (id, status, amount) VALUES "
            "(1, 'pending', 100), "
            "(2, 'pending', 200), "
            "(3, 'pending', 75000)"
        )


def order_statuses(real_pgwire):
    with psycopg.connect(real_pgwire["backend_dsn"]) as conn:
        rows = conn.execute(
            "SELECT id, status FROM orders WHERE id IN (1, 2) ORDER BY id"
        ).fetchall()
    return {row[0]: row[1] for row in rows}


def all_order_statuses(real_pgwire):
    with psycopg.connect(real_pgwire["backend_dsn"]) as conn:
        rows = conn.execute(
            "SELECT id, status FROM orders WHERE id IN (1, 2, 3) ORDER BY id"
        ).fetchall()
    return {row[0]: row[1] for row in rows}


def item_counter(real_pgwire, item_id: int):
    with psycopg.connect(real_pgwire["backend_dsn"]) as conn:
        return conn.execute(
            "SELECT counter FROM axis_driver_items WHERE id = %s",
            (item_id,),
        ).fetchone()[0]


def test_psycopg3_parameterized_select_through_proxy(real_pgwire):
    with psycopg.connect(real_pgwire["proxy_dsn"]) as conn:
        selected = conn.execute(
            "SELECT %s::text",
            ("psycopg-select-secret",),
        ).fetchone()[0]
    assert selected == "psycopg-select-secret"


def test_psycopg3_mid_query_cancel_reaches_backend_and_connection_recovers(real_pgwire):
    outcome = {}
    query_started = threading.Event()

    with psycopg.connect(real_pgwire["proxy_dsn"], autocommit=True) as conn:
        def run_long_query():
            query_started.set()
            try:
                conn.execute("SELECT pg_sleep(30)")
                outcome["completed"] = True
            except BaseException as exc:
                outcome["error"] = exc

        query_thread = threading.Thread(target=run_long_query, daemon=True)
        query_thread.start()
        assert query_started.wait(timeout=2), "long query did not start"
        time.sleep(0.5)

        conn.cancel()
        query_thread.join(timeout=10)

        assert not query_thread.is_alive(), "cancel did not stop pg_sleep"
        error = outcome.get("error")
        assert isinstance(error, psycopg.errors.QueryCanceled), outcome
        assert error.sqlstate == "57014"
        assert conn.execute("SELECT 1").fetchone()[0] == 1

    audit = audit_text(real_pgwire["audit_wal"])
    for event_type in (
        "AXIS_BACKEND_KEYDATA_INTERCEPTED",
        "AXIS_BACKEND_KEYDATA_SUBSTITUTED",
        "AXIS_CANCEL_REQUEST_RECEIVED",
        "AXIS_CANCEL_REQUEST_VALIDATED",
        "AXIS_CANCEL_FORWARDED_TO_BACKEND",
        "AXIS_CANCEL_BACKEND_RESULT",
    ):
        assert event_type in audit


def test_psycopg3_parameterized_insert_through_proxy(real_pgwire):
    item_id = unique_id()
    with psycopg.connect(real_pgwire["proxy_dsn"]) as conn:
        conn.execute(
            "INSERT INTO axis_driver_items (id, tenant_id, name, counter) "
            "VALUES (%s, 'tenant_real_driver', %s, %s)",
            (item_id, "psycopg-insert-secret", 1),
        )
        conn.commit()

    with psycopg.connect(real_pgwire["backend_dsn"]) as conn:
        row = conn.execute(
            "SELECT name, counter FROM axis_driver_items WHERE id = %s",
            (item_id,),
        ).fetchone()
    assert row == ("psycopg-insert-secret", 1)


def test_psycopg3_parameterized_update_through_proxy(real_pgwire):
    item_id = unique_id()
    with psycopg.connect(real_pgwire["backend_dsn"]) as conn:
        conn.execute(
            "INSERT INTO axis_driver_items (id, tenant_id, name, counter) "
            "VALUES (%s, 'tenant_real_driver', 'before-update', 1)",
            (item_id,),
        )

    with psycopg.connect(real_pgwire["proxy_dsn"]) as conn:
        updated = conn.execute(
            "UPDATE axis_driver_items SET name = %s, counter = counter + 1 "
            f"WHERE id = {item_id} AND tenant_id = 'tenant_real_driver'",
            ("psycopg-update-secret",),
        )
        assert updated.statusmessage == "UPDATE 1"
        conn.commit()

    with psycopg.connect(real_pgwire["backend_dsn"]) as conn:
        row = conn.execute(
            "SELECT name, counter FROM axis_driver_items WHERE id = %s",
            (item_id,),
        ).fetchone()
    assert row == ("psycopg-update-secret", 2)


def test_psycopg3_deny_delete_returns_42501(real_pgwire):
    with psycopg.connect(real_pgwire["proxy_dsn"]) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as denied:
            conn.execute(
                "DELETE FROM axis_driver_items WHERE name = %s",
                ("psycopg-delete-secret",),
            )
        assert denied.value.sqlstate == "42501"
        assert "portal does not exist" not in str(denied.value)
        conn.rollback()


def test_psycopg3_rollback_recovery_after_deny(real_pgwire):
    with psycopg.connect(real_pgwire["proxy_dsn"]) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(
                "DELETE FROM axis_driver_items WHERE name = %s",
                ("psycopg-recovery-delete-secret",),
            )
        conn.rollback()

        recovered = conn.execute("SELECT %s::int", (7,)).fetchone()[0]
    assert recovered == 7


def test_psycopg3_simple_query_multistatement_delete_denied_and_connection_recovers(real_pgwire):
    restore_orders(real_pgwire)
    with psycopg.connect(real_pgwire["proxy_dsn"], autocommit=True) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as denied:
            conn.execute("SELECT 1; DELETE FROM orders WHERE amount > 50000;")
        assert denied.value.sqlstate == "42501"
        assert "query blocked by policy" in str(denied.value)

        recovered = conn.execute("SELECT 1").fetchone()[0]

    assert recovered == 1
    assert all_order_statuses(real_pgwire) == {
        1: "pending",
        2: "pending",
        3: "pending",
    }


def test_psycopg3_unnamed_statement(real_pgwire):
    with psycopg.connect(real_pgwire["proxy_dsn"]) as conn:
        unnamed_a = conn.execute("SELECT %s::text", ("unnamed-a",)).fetchone()[0]
        unnamed_b = conn.execute("SELECT %s::text", ("unnamed-b",)).fetchone()[0]
    assert (unnamed_a, unnamed_b) == ("unnamed-a", "unnamed-b")


def test_psycopg3_repeated_prepared_execution(real_pgwire):
    item_id = unique_id()
    with psycopg.connect(real_pgwire["backend_dsn"]) as conn:
        conn.execute(
            "INSERT INTO axis_driver_items (id, tenant_id, name, counter) "
            "VALUES (%s, 'tenant_real_driver', 'prepared-psycopg', 1)",
            (item_id,),
        )

    prepared_sql = (
        "UPDATE axis_driver_items SET counter = counter + %s "
        f"WHERE id = {item_id} AND tenant_id = 'tenant_real_driver'"
    )
    with psycopg.connect(real_pgwire["proxy_dsn"]) as conn:
        for _ in range(6):
            conn.execute(prepared_sql, (1,), prepare=True)
        conn.commit()

    assert item_counter(real_pgwire, item_id) == 7


def test_psycopg3_no_raw_parameter_leakage(real_pgwire):
    item_id = unique_id()
    raw_values = [
        f"psycopg-leak-select-{item_id}",
        f"psycopg-leak-insert-{item_id}",
        f"psycopg-leak-delete-{item_id}",
    ]
    with psycopg.connect(real_pgwire["proxy_dsn"]) as conn:
        assert conn.execute("SELECT %s::text", (raw_values[0],)).fetchone()[0] == raw_values[0]
        conn.execute(
            "INSERT INTO axis_driver_items (id, tenant_id, name, counter) "
            "VALUES (%s, 'tenant_real_driver', %s, 1)",
            (item_id, raw_values[1]),
        )
        conn.commit()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(
                "DELETE FROM axis_driver_items WHERE name = %s",
                (raw_values[2],),
            )
        conn.rollback()

    assert_no_raw_values_in_audit(real_pgwire["audit_wal"], raw_values)


def test_psycopg3_transaction_abort_semantics_after_policy_deny(real_pgwire):
    reset_orders(real_pgwire)
    with psycopg.connect(real_pgwire["proxy_dsn"], autocommit=True) as conn:
        conn.execute("BEGIN")
        first = conn.execute(
            "UPDATE orders SET status = 'shipped' WHERE id = 1",
            prepare=True,
        )
        assert first.statusmessage == "UPDATE 1"

        with pytest.raises(psycopg.errors.InsufficientPrivilege) as denied:
            conn.execute(
                "DELETE FROM orders WHERE amount > 50000",
                prepare=True,
            )
        assert denied.value.sqlstate == "42501"
        assert "portal does not exist" not in str(denied.value)

        with pytest.raises(psycopg.Error) as aborted:
            conn.execute(
                "UPDATE orders SET status = 'shipped' WHERE id = 2",
            )
        assert aborted.value.sqlstate == "25P02"

        try:
            commit_status = conn.execute("COMMIT").statusmessage
        except psycopg.Error as commit_error:
            assert commit_error.sqlstate in {"25P02", "25P01", "42501"}
        else:
            assert commit_status != "COMMIT"

    assert order_statuses(real_pgwire) == {1: "pending", 2: "pending"}

    reset_orders(real_pgwire)
    with psycopg.connect(real_pgwire["proxy_dsn"], autocommit=True) as conn:
        conn.execute("BEGIN")
        assert (
            conn.execute(
                "UPDATE orders SET status = 'shipped' WHERE id = 1",
                prepare=True,
            ).statusmessage
            == "UPDATE 1"
        )
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(
                "DELETE FROM orders WHERE amount > 50000",
                prepare=True,
            )
        conn.rollback()
        recovered = conn.execute("SELECT %s::int", (101,)).fetchone()[0]

    assert recovered == 101
    assert order_statuses(real_pgwire) == {1: "pending", 2: "pending"}


def test_psycopg3_sql_prepare_execute_delete_denied(real_pgwire):
    reset_orders(real_pgwire)
    with psycopg.connect(real_pgwire["proxy_dsn"], autocommit=True) as conn:
        conn.execute("DEALLOCATE ALL")
        conn.execute(
            "PREPARE risky_delete(integer) AS DELETE FROM orders WHERE amount > $1"
        )
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as denied:
            conn.execute("EXECUTE risky_delete(50000)")
        assert denied.value.sqlstate == "42501"
        assert "portal does not exist" not in str(denied.value)
        conn.execute("ROLLBACK")

    assert all_order_statuses(real_pgwire) == {
        1: "pending",
        2: "pending",
        3: "pending",
    }


def test_opaque_function_body_hits_ir_approval_floor(real_pgwire):
    """Approved 8B-1c expectation change (report §4): an opaque routine body is
    not provable, so the IR decision floor (StoredRoutineBody) is REQUIRE_APPROVAL
    and a policy without a routine-specific rule cannot pierce it. The call fails
    closed with P0001, the DELETE inside the body never runs, and the connection
    stays usable. This replaces the old documented limitation that expected the
    side effect to execute under ALLOW."""
    restore_orders(real_pgwire)
    function_name = f"axis_opaque_delete_{unique_id()}"
    with psycopg.connect(real_pgwire["backend_dsn"]) as conn:
        conn.execute(
            f"""
            CREATE OR REPLACE FUNCTION {function_name}()
            RETURNS integer
            LANGUAGE plpgsql
            AS $$
            DECLARE
                deleted_count integer;
            BEGIN
                DELETE FROM orders WHERE amount > 50000;
                GET DIAGNOSTICS deleted_count = ROW_COUNT;
                RETURN deleted_count;
            END;
            $$;
            """
        )

    try:
        with psycopg.connect(real_pgwire["proxy_dsn"], autocommit=True) as conn:
            with pytest.raises(psycopg.errors.RaiseException) as denied:
                conn.execute(f"SELECT {function_name}()")
            assert denied.value.sqlstate == "P0001"
            assert "requires approval" in str(denied.value)
            recovered = conn.execute("SELECT 1").fetchone()[0]

        assert recovered == 1
        assert all_order_statuses(real_pgwire) == {
            1: "pending",
            2: "pending",
            3: "pending",
        }
    finally:
        with psycopg.connect(real_pgwire["backend_dsn"]) as conn:
            conn.execute(f"DROP FUNCTION IF EXISTS {function_name}()")
        restore_orders(real_pgwire)


def test_psycopg3_savepoint_recovery_after_policy_deny(real_pgwire):
    reset_orders(real_pgwire)
    marker = f"AXIS_SECRET_PSYCOPG_SAVEPOINT_{unique_id()}"
    with psycopg.connect(real_pgwire["proxy_dsn"], autocommit=True) as conn:
        conn.execute("BEGIN")
        conn.execute("UPDATE orders SET status = 'pre_savepoint' WHERE id = 1")
        conn.execute("SAVEPOINT axis_sp")
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as denied:
            conn.execute("DELETE FROM orders WHERE status = %s", (marker,))
        assert denied.value.sqlstate == "42501"
        assert "portal does not exist" not in str(denied.value)

        with pytest.raises(psycopg.Error):
            conn.execute("UPDATE orders SET status = 'should_not_persist' WHERE id = 2")

        conn.execute("ROLLBACK TO SAVEPOINT axis_sp")
        conn.execute("UPDATE orders SET status = 'after_recovery' WHERE id = 3")
        conn.execute("COMMIT")

        assert conn.execute("SELECT 1").fetchone()[0] == 1

    assert all_order_statuses(real_pgwire) == {
        1: "pre_savepoint",
        2: "pending",
        3: "after_recovery",
    }
    assert_no_raw_values_in_audit(real_pgwire["audit_wal"], [marker])


def test_asyncpg_fetchval_with_parameters(real_pgwire):
    asyncio.run(_asyncpg_fetchval_with_parameters(real_pgwire))


async def _asyncpg_fetchval_with_parameters(real_pgwire):
    conn = await asyncpg.connect(real_pgwire["proxy_dsn"])
    try:
        value = await conn.fetchval("SELECT $1::text", "asyncpg-fetch-secret")
    finally:
        await conn.close()
    assert value == "asyncpg-fetch-secret"


def test_asyncpg_fetch_with_parameters(real_pgwire):
    asyncio.run(_asyncpg_fetch_with_parameters(real_pgwire))


async def _asyncpg_fetch_with_parameters(real_pgwire):
    conn = await asyncpg.connect(real_pgwire["proxy_dsn"])
    try:
        rows = await conn.fetch(
            "SELECT id FROM axis_driver_items WHERE name = $1",
            "seed",
        )
    finally:
        await conn.close()
    assert [row["id"] for row in rows] == [100]


def test_asyncpg_prepare_and_execute(real_pgwire):
    asyncio.run(_asyncpg_prepare_and_execute(real_pgwire))


async def _asyncpg_prepare_and_execute(real_pgwire):
    conn = await asyncpg.connect(real_pgwire["proxy_dsn"])
    try:
        stmt = await conn.prepare("SELECT $1::text")
        value = await stmt.fetchval("asyncpg-prepared-select")
    finally:
        await conn.close()
    assert value == "asyncpg-prepared-select"


def test_asyncpg_repeated_prepared_execution(real_pgwire):
    asyncio.run(_asyncpg_repeated_prepared_execution(real_pgwire))


async def _asyncpg_repeated_prepared_execution(real_pgwire):
    item_id = unique_id()
    with psycopg.connect(real_pgwire["backend_dsn"]) as conn:
        conn.execute(
            "INSERT INTO axis_driver_items (id, tenant_id, name, counter) "
            "VALUES (%s, 'tenant_real_driver', 'prepared-asyncpg', 1)",
            (item_id,),
        )

    conn = await asyncpg.connect(real_pgwire["proxy_dsn"])
    try:
        stmt = await conn.prepare(
            "UPDATE axis_driver_items SET name = $1, counter = counter + 1 "
            f"WHERE id = {item_id} AND tenant_id = 'tenant_real_driver' RETURNING counter"
        )
        assert await stmt.fetchval("asyncpg-prepared-a") == 2
        assert await stmt.fetchval("asyncpg-prepared-b") == 3
    finally:
        await conn.close()

    assert item_counter(real_pgwire, item_id) == 3


def test_asyncpg_deny_returns_42501(real_pgwire):
    asyncio.run(_asyncpg_deny_returns_42501(real_pgwire))


async def _asyncpg_deny_returns_42501(real_pgwire):
    conn = await asyncpg.connect(real_pgwire["proxy_dsn"])
    try:
        with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError) as denied:
            await conn.execute(
                "DELETE FROM axis_driver_items WHERE name = $1",
                "asyncpg-delete-secret",
            )
        assert denied.value.sqlstate == "42501"
        assert "portal does not exist" not in str(denied.value)
    finally:
        await conn.close()


def test_asyncpg_recovery_after_deny(real_pgwire):
    asyncio.run(_asyncpg_recovery_after_deny(real_pgwire))


async def _asyncpg_recovery_after_deny(real_pgwire):
    conn = await asyncpg.connect(real_pgwire["proxy_dsn"])
    try:
        with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
            await conn.execute(
                "DELETE FROM axis_driver_items WHERE name = $1",
                "asyncpg-recovery-delete-secret",
            )
        recovered = await conn.fetchval("SELECT $1::int", 11)
    finally:
        await conn.close()
    assert recovered == 11


def test_asyncpg_no_raw_parameter_leakage(real_pgwire):
    asyncio.run(_asyncpg_no_raw_parameter_leakage(real_pgwire))


async def _asyncpg_no_raw_parameter_leakage(real_pgwire):
    item_id = unique_id()
    raw_values = [
        f"asyncpg-leak-select-{item_id}",
        f"asyncpg-leak-insert-{item_id}",
        f"asyncpg-leak-delete-{item_id}",
    ]
    conn = await asyncpg.connect(real_pgwire["proxy_dsn"])
    try:
        assert await conn.fetchval("SELECT $1::text", raw_values[0]) == raw_values[0]
        await conn.execute(
            "INSERT INTO axis_driver_items (id, tenant_id, name, counter) "
            "VALUES ($1, 'tenant_real_driver', $2, 1)",
            item_id,
            raw_values[1],
        )
        with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
            await conn.execute(
                "DELETE FROM axis_driver_items WHERE name = $1",
                raw_values[2],
            )
    finally:
        await conn.close()

    assert_no_raw_values_in_audit(real_pgwire["audit_wal"], raw_values)


def test_asyncpg_transaction_abort_semantics_after_policy_deny(real_pgwire):
    asyncio.run(_asyncpg_transaction_abort_semantics_after_policy_deny(real_pgwire))


async def _asyncpg_transaction_abort_semantics_after_policy_deny(real_pgwire):
    reset_orders(real_pgwire)
    conn = await asyncpg.connect(real_pgwire["proxy_dsn"])
    try:
        await conn.execute("BEGIN")
        assert (
            await conn.execute("UPDATE orders SET status = 'shipped' WHERE id = 1")
            == "UPDATE 1"
        )

        delete_stmt = await conn.prepare("DELETE FROM orders WHERE amount > 50000")
        with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError) as denied:
            await delete_stmt.fetch()
        assert denied.value.sqlstate == "42501"
        assert "portal does not exist" not in str(denied.value)

        with pytest.raises(asyncpg.PostgresError) as aborted:
            await conn.execute("UPDATE orders SET status = 'shipped' WHERE id = 2")
        assert aborted.value.sqlstate == "25P02"

        try:
            commit_status = await conn.execute("COMMIT")
        except asyncpg.PostgresError as commit_error:
            assert commit_error.sqlstate in {"25P02", "25P01"}
        else:
            assert commit_status != "COMMIT"

        await conn.execute("ROLLBACK")
        recovered = await conn.fetchval("SELECT $1::int", 202)
    finally:
        await conn.close()

    assert recovered == 202
    assert order_statuses(real_pgwire) == {1: "pending", 2: "pending"}


def test_asyncpg_sql_prepare_execute_delete_denied(real_pgwire):
    asyncio.run(_asyncpg_sql_prepare_execute_delete_denied(real_pgwire))


async def _asyncpg_sql_prepare_execute_delete_denied(real_pgwire):
    reset_orders(real_pgwire)
    conn = await asyncpg.connect(real_pgwire["proxy_dsn"])
    try:
        await conn.execute("DEALLOCATE ALL")
        await conn.execute(
            "PREPARE risky_delete(integer) AS DELETE FROM orders WHERE amount > $1"
        )
        with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError) as denied:
            await conn.execute("EXECUTE risky_delete(50000)")
        assert denied.value.sqlstate == "42501"
        assert "portal does not exist" not in str(denied.value)
        await conn.execute("ROLLBACK")
    finally:
        await conn.close()

    assert all_order_statuses(real_pgwire) == {
        1: "pending",
        2: "pending",
        3: "pending",
    }


def test_asyncpg_savepoint_recovery_after_policy_deny(real_pgwire):
    asyncio.run(_asyncpg_savepoint_recovery_after_policy_deny(real_pgwire))


async def _asyncpg_savepoint_recovery_after_policy_deny(real_pgwire):
    reset_orders(real_pgwire)
    marker = f"AXIS_SECRET_ASYNCPG_SAVEPOINT_{unique_id()}"
    conn = await asyncpg.connect(real_pgwire["proxy_dsn"])
    try:
        await conn.execute("BEGIN")
        assert (
            await conn.execute("UPDATE orders SET status = 'pre_savepoint' WHERE id = 1")
            == "UPDATE 1"
        )
        await conn.execute("SAVEPOINT axis_sp")
        with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError) as denied:
            await conn.execute("DELETE FROM orders WHERE status = $1", marker)
        assert denied.value.sqlstate == "42501"
        assert "portal does not exist" not in str(denied.value)

        with pytest.raises(asyncpg.PostgresError):
            await conn.execute(
                "UPDATE orders SET status = 'should_not_persist' WHERE id = 2"
            )

        await conn.execute("ROLLBACK TO SAVEPOINT axis_sp")
        assert (
            await conn.execute("UPDATE orders SET status = 'after_recovery' WHERE id = 3")
            == "UPDATE 1"
        )
        await conn.execute("COMMIT")
        assert await conn.fetchval("SELECT 1") == 1
    finally:
        await conn.close()

    assert all_order_statuses(real_pgwire) == {
        1: "pre_savepoint",
        2: "pending",
        3: "after_recovery",
    }
    assert_no_raw_values_in_audit(real_pgwire["audit_wal"], [marker])


# ---------------------------------------------------------------------------
# JDBC tests — single-statement + batch rejection regression
# ---------------------------------------------------------------------------

JDBC_PROJECT = ROOT / "tests" / "jdbc-axis-test"
JAVA_HOME_HINT = Path(os.environ.get(
    "JAVA_HOME",
    os.path.expanduser("~/.axis-tools/jdk-21.0.11+10"),
))
MAVEN_HOME_HINT = Path(os.environ.get(
    "MAVEN_HOME",
    os.path.expanduser("~/.axis-tools/apache-maven-3.9.11"),
))


def _java_bin() -> str:
    candidates = [
        JAVA_HOME_HINT / "bin" / ("java.exe" if os.name == "nt" else "java"),
    ]
    for c in candidates:
        if c.exists():
            return str(c)
    return "java"


def _mvn_bin() -> str:
    ext = ".cmd" if os.name == "nt" else ""
    candidates = [
        MAVEN_HOME_HINT / "bin" / f"mvn{ext}",
    ]
    for c in candidates:
        if c.exists():
            return str(c)
    return f"mvn{ext}"


def _build_jdbc_project():
    """Build the JDBC test project with Maven (once per session)."""
    mvn = _mvn_bin()
    env = os.environ.copy()
    if JAVA_HOME_HINT.exists():
        env["JAVA_HOME"] = str(JAVA_HOME_HINT)
    result = subprocess.run(
        [mvn, "package", "-q", "-DskipTests"],
        cwd=str(JDBC_PROJECT),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=120,
        env=env,
    )
    if result.returncode != 0:
        raise AssertionError(
            f"Maven build failed:\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )


def _jdbc_classpath() -> str:
    _build_jdbc_project()

    jar = JDBC_PROJECT / "target" / "jdbc-axis-test-1.0-SNAPSHOT.jar"
    assert jar.exists(), f"JDBC jar not found at {jar}"

    dep_dir = JDBC_PROJECT / "target" / "dependency"
    if not dep_dir.exists():
        mvn = _mvn_bin()
        env = os.environ.copy()
        if JAVA_HOME_HINT.exists():
            env["JAVA_HOME"] = str(JAVA_HOME_HINT)
        subprocess.run(
            [mvn, "dependency:copy-dependencies", "-q"],
            cwd=str(JDBC_PROJECT),
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=120,
            env=env,
        )

    sep = ";" if os.name == "nt" else ":"
    cp_parts = [str(jar)]
    if dep_dir.exists():
        for f in dep_dir.iterdir():
            if f.suffix == ".jar":
                cp_parts.append(str(f))
    return sep.join(cp_parts)


def _jdbc_url_from_dsn(dsn: str, *, assume_min_server_version: bool) -> str:
    from urllib.parse import parse_qs, urlparse

    parsed = urlparse(dsn)
    jdbc_url = (
        f"jdbc:postgresql://{parsed.hostname}:{parsed.port}{parsed.path}"
        f"?user={parsed.username}&password={parsed.password}"
    )
    if assume_min_server_version:
        jdbc_url += "&assumeMinServerVersion=12"
    app_name_qs = parse_qs(parsed.query).get("application_name", [])
    if app_name_qs:
        jdbc_url += f"&ApplicationName={app_name_qs[0]}"
    return jdbc_url


def _run_jdbc_tests(proxy_dsn: str, backend_dsn: str) -> list:
    """Run the Java JDBC test harness and return parsed JSON results."""
    java = _java_bin()
    classpath = _jdbc_classpath()

    jdbc_url = _jdbc_url_from_dsn(proxy_dsn, assume_min_server_version=True)
    backend_jdbc_url = _jdbc_url_from_dsn(backend_dsn, assume_min_server_version=True)

    env = os.environ.copy()
    if JAVA_HOME_HINT.exists():
        env["JAVA_HOME"] = str(JAVA_HOME_HINT)

    result = subprocess.run(
        [java, "-cp", classpath, "com.axis.test.JdbcAxisTest", jdbc_url, backend_jdbc_url],
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=60,
        env=env,
    )
    if result.returncode != 0:
        raise AssertionError(
            f"JDBC test harness failed:\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )

    return json.loads(result.stdout)


def _run_jdbc_default_connection_test(proxy_dsn: str) -> list:
    """Run pgjdbc without assumeMinServerVersion to cover startup SET application_name."""
    java = _java_bin()
    classpath = _jdbc_classpath()

    jdbc_url = _jdbc_url_from_dsn(proxy_dsn, assume_min_server_version=False)

    env = os.environ.copy()
    if JAVA_HOME_HINT.exists():
        env["JAVA_HOME"] = str(JAVA_HOME_HINT)

    result = subprocess.run(
        [
            java,
            "-cp",
            classpath,
            "com.axis.test.JdbcAxisTest",
            jdbc_url,
            "default_connection",
        ],
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=60,
        env=env,
    )
    if result.returncode != 0:
        raise AssertionError(
            f"JDBC default connection test failed:\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )

    return json.loads(result.stdout)


def _jdbc_result(results: list, test_name: str) -> dict:
    """Extract a single test result by name."""
    for r in results:
        if r.get("test") == test_name:
            return r
    raise KeyError(f"JDBC test '{test_name}' not found in results: {results}")


@pytest.fixture(scope="module")
def jdbc_results(real_pgwire):
    """Run JDBC test harness once and cache results for all JDBC tests."""
    java_bin = Path(_java_bin())
    if not java_bin.exists() and "java" not in str(java_bin):
        pytest.skip("Java not available")
    mvn_bin = Path(_mvn_bin())
    if not mvn_bin.exists() and "mvn" not in str(mvn_bin):
        pytest.skip("Maven not available")
    return _run_jdbc_tests(real_pgwire["proxy_dsn"], real_pgwire["backend_dsn"])


@pytest.fixture(scope="module")
def jdbc_default_connection_results(real_pgwire):
    """Run pgjdbc once without assumeMinServerVersion and cache the startup probe."""
    java_bin = Path(_java_bin())
    if not java_bin.exists() and "java" not in str(java_bin):
        pytest.skip("Java not available")
    mvn_bin = Path(_mvn_bin())
    if not mvn_bin.exists() and "mvn" not in str(mvn_bin):
        pytest.skip("Maven not available")
    return _run_jdbc_default_connection_test(real_pgwire["proxy_dsn"])


def test_jdbc_default_connection_without_assume_min_server_version_succeeds(
    jdbc_default_connection_results,
):
    r = _jdbc_result(
        jdbc_default_connection_results,
        "jdbc_default_connection_without_assume_min_server_version_succeeds",
    )
    assert r["status"] == "PASS", f"JDBC default connection failed: {r}"


def test_jdbc_parameterized_select(jdbc_results):
    r = _jdbc_result(jdbc_results, "parameterized_select")
    assert r["status"] == "PASS", f"JDBC parameterized SELECT failed: {r}"


def test_jdbc_parameterized_insert(jdbc_results):
    r = _jdbc_result(jdbc_results, "parameterized_insert")
    assert r["status"] == "PASS", f"JDBC parameterized INSERT failed: {r}"


def test_jdbc_parameterized_update(jdbc_results):
    r = _jdbc_result(jdbc_results, "parameterized_update")
    assert r["status"] == "PASS", f"JDBC parameterized UPDATE failed: {r}"


def test_jdbc_denied_delete_returns_42501(jdbc_results):
    r = _jdbc_result(jdbc_results, "denied_delete")
    assert r["status"] == "PASS", f"JDBC denied DELETE failed: {r}"
    assert r.get("sqlstate") == "42501"


def test_jdbc_transaction_abort_semantics(jdbc_results):
    r = _jdbc_result(jdbc_results, "transaction_abort")
    assert r["status"] == "PASS", f"JDBC transaction abort failed: {r}"


def test_jdbc_savepoint_recovery_after_policy_deny(jdbc_results):
    r = _jdbc_result(jdbc_results, "savepoint_recovery")
    assert r["status"] == "PASS", f"JDBC savepoint recovery failed: {r}"


def test_jdbc_batch_insert_all_success(jdbc_results):
    r = _jdbc_result(jdbc_results, "batch_insert_all_success")
    assert r["status"] == "PASS", f"JDBC all-success batch failed: {r}"
    assert r.get("count") == 3


def test_jdbc_batch_denied_delete_fails_closed_and_recovers(jdbc_results):
    r = _jdbc_result(jdbc_results, "batch_denied_delete")
    assert r["status"] == "PASS", f"JDBC denied batch failed: {r}"
    assert r.get("sqlstate") == "42501"
    assert r.get("connection_usable") is True


def test_jdbc_batch_exceeding_size_bound_is_rejected(jdbc_results):
    r = _jdbc_result(jdbc_results, "batch_exceeds_size_bound")
    assert r["status"] == "PASS", f"JDBC oversized batch failed: {r}"
    assert r.get("sqlstate") == "42501"
    assert r.get("connection_usable") is True


def test_jdbc_prepared_batch_autocommit_size_bound_persistence(jdbc_results):
    r = _jdbc_result(jdbc_results, "prepared_batch_autocommit_size_bound_persistence")
    assert r["status"] == "PASS", f"JDBC autocommit prepared batch probe failed: {r}"
    assert r.get("sqlstate") == "42501"
    assert r.get("connection_usable") is True
    assert isinstance(r.get("first_item_present"), bool)
    assert isinstance(r.get("persisted_count"), int)


def test_jdbc_prepared_batch_explicit_transaction_size_bound_rollback(jdbc_results):
    r = _jdbc_result(jdbc_results, "prepared_batch_explicit_transaction_size_bound_rollback")
    assert r["status"] == "PASS", f"JDBC transaction prepared batch rollback failed: {r}"
    assert r.get("sqlstate") == "42501"
    assert r.get("connection_usable") is True
    assert r.get("persisted_count") == 0


def test_jdbc_empty_batch_succeeds(jdbc_results):
    r = _jdbc_result(jdbc_results, "batch_empty")
    assert r["status"] == "PASS", f"JDBC empty batch failed: {r}"


def test_jdbc_statement_batch_autocommit_denied_second_item_persistence(jdbc_results):
    r = _jdbc_result(jdbc_results, "batch_autocommit_denied_second_item_persistence")
    assert r["status"] == "PASS", f"JDBC autocommit batch persistence probe failed: {r}"
    assert r.get("sqlstate") == "42501"
    assert r.get("connection_usable") is True
    assert r.get("third_item_present") is False
    assert isinstance(r.get("first_item_present"), bool)


def test_jdbc_statement_batch_explicit_transaction_denied_second_item_rollback(jdbc_results):
    r = _jdbc_result(jdbc_results, "batch_explicit_transaction_denied_second_item_rollback")
    assert r["status"] == "PASS", f"JDBC transaction batch rollback probe failed: {r}"
    assert r.get("sqlstate") == "42501"
    assert r.get("connection_usable") is True
    assert r.get("first_item_present") is False
    assert r.get("third_item_present") is False


# ---------------------------------------------------------------------------
# Prisma tests — single-statement only (batch/bulk skipped per policy)
# ---------------------------------------------------------------------------

PRISMA_PROJECT = ROOT / "tests" / "prisma-axis-test"


def _npm_cmd() -> str:
    return "npm.cmd" if os.name == "nt" else "npm"


def _node_cmd() -> str:
    return "node.exe" if os.name == "nt" else "node"


def _setup_prisma_project(proxy_dsn: str):
    """Install deps and generate Prisma client against proxy DSN."""
    npm = _npm_cmd()

    # Install dependencies
    result = subprocess.run(
        [npm, "install", "--prefer-offline"],
        cwd=str(PRISMA_PROJECT),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=120,
        env={**os.environ, "DATABASE_URL": proxy_dsn},
    )
    if result.returncode != 0:
        raise AssertionError(
            f"npm install failed:\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )

    # Generate Prisma client using the backend DSN (we need the schema, not the proxy)
    npx = "npx.cmd" if os.name == "nt" else "npx"
    result = subprocess.run(
        [npx, "prisma", "generate"],
        cwd=str(PRISMA_PROJECT),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=60,
        env={**os.environ, "DATABASE_URL": proxy_dsn},
    )
    if result.returncode != 0:
        raise AssertionError(
            f"prisma generate failed:\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )


def _run_prisma_tests(proxy_dsn: str) -> list:
    """Run the Node.js Prisma test script and return parsed JSON results."""
    _setup_prisma_project(proxy_dsn)
    node = _node_cmd()

    result = subprocess.run(
        [node, "test_prisma.js"],
        cwd=str(PRISMA_PROJECT),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=60,
        env={**os.environ, "DATABASE_URL": proxy_dsn},
    )
    if result.returncode != 0:
        raise AssertionError(
            f"Prisma test script failed:\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )

    return json.loads(result.stdout)


def _prisma_result(results: list, test_name: str) -> dict:
    for r in results:
        if r.get("test") == test_name:
            return r
    raise KeyError(f"Prisma test '{test_name}' not found in results: {results}")


@pytest.fixture(scope="module")
def prisma_results(real_pgwire):
    """Run Prisma test harness once and cache results for all Prisma tests."""
    node = _node_cmd()
    try:
        subprocess.run(
            [node, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
    except FileNotFoundError:
        pytest.skip("Node.js not available")
    return _run_prisma_tests(real_pgwire["proxy_dsn"])


def test_prisma_parameterized_select(prisma_results):
    r = _prisma_result(prisma_results, "parameterized_select")
    assert r["status"] == "PASS", f"Prisma parameterized SELECT failed: {r}"


def test_prisma_single_insert(prisma_results):
    r = _prisma_result(prisma_results, "single_insert")
    assert r["status"] == "PASS", f"Prisma single INSERT failed: {r}"


def test_prisma_single_update(prisma_results):
    r = _prisma_result(prisma_results, "single_update")
    assert r["status"] == "PASS", f"Prisma single UPDATE failed: {r}"


def test_prisma_denied_delete_returns_42501(prisma_results):
    r = _prisma_result(prisma_results, "denied_delete")
    assert r["status"] == "PASS", f"Prisma denied DELETE failed: {r}"
    assert r.get("sqlstate") == "42501"


def test_prisma_transaction_abort_semantics(prisma_results):
    r = _prisma_result(prisma_results, "transaction_abort")
    assert r["status"] == "PASS", f"Prisma transaction abort failed: {r}"


def test_prisma_savepoint_recovery_after_policy_deny(prisma_results):
    r = _prisma_result(prisma_results, "savepoint_recovery")
    assert r["status"] == "PASS", f"Prisma savepoint recovery failed: {r}"
