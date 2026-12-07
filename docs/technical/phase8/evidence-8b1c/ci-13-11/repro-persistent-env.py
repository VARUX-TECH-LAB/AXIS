#!/usr/bin/env python3
"""Persistent local reproduction harness for the 8B-1c real-driver failures.

Mirrors tests/integration/test_pgwire_real_drivers.py setup exactly, but keeps
the PG container and AXIS process alive between invocations and writes audit
evidence to a stable directory.
"""
import json
import os
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = Path("/home/vl3/Masaüstü/AXİS.OSS/release-work/AXIS-public")
STATE = HERE / "state.json"

sys.path.insert(0, str(REPO / "tests" / "integration"))
import test_pgwire_real_drivers as h  # noqa: E402

import psycopg  # noqa: E402


def detached_start_axis(work, pg_port, pgwire_port, http_port):
    """harness start_axis but detached from our process group, logs to files."""
    real_popen = subprocess.Popen

    def popen(*args, **kwargs):
        kwargs["stdout"] = open(work / "axis.stdout", "ab")
        kwargs["stderr"] = open(work / "axis.stderr", "ab")
        kwargs["start_new_session"] = True
        return real_popen(*args, **kwargs)

    h.subprocess.Popen = popen
    try:
        return h.start_axis(work, pg_port, pgwire_port, http_port)
    finally:
        h.subprocess.Popen = real_popen


def state_load():
    if STATE.exists():
        return json.loads(STATE.read_text())
    return None


def state_save(st):
    STATE.write_text(json.dumps(st, indent=2))


def alive(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.0):
            return True
    except OSError:
        return False


def up():
    st = state_load()
    if st and alive(st["pgwire_port"]) and alive(st["pg_port"]):
        print("already up:", json.dumps(st, indent=2))
        return st
    pg_port = h.free_port()
    pgwire_port = h.free_port()
    http_port = h.free_port()
    container = h.start_postgres(pg_port)
    work = HERE / "run"
    if work.exists():
        subprocess.run(["rm", "-rf", str(work)], check=True)
    work.mkdir(parents=True)
    backend_dsn = f"postgresql://{h.PG_USER}:{h.PG_PASSWORD}@127.0.0.1:{pg_port}/{h.PG_DB}"
    h.wait_for_postgres(backend_dsn)
    with psycopg.connect(backend_dsn) as conn:
        conn.execute(
            psycopg.sql.SQL(
                "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                "NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD {}"
            ).format(
                psycopg.sql.Identifier(h.PG_CATALOG_USER),
                psycopg.sql.Literal(h.PG_CATALOG_PASSWORD),
            )
        )
        conn.execute(
            psycopg.sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                psycopg.sql.Identifier(h.PG_DB),
                psycopg.sql.Identifier(h.PG_CATALOG_USER),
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
            "(1, 'pending', 100), (2, 'pending', 200), (3, 'pending', 75000)"
        )
    axis, audit_wal = detached_start_axis(work, pg_port, pgwire_port, http_port)
    st = {
        "pg_port": pg_port,
        "pgwire_port": pgwire_port,
        "http_port": http_port,
        "container": container,
        "axis_pid": axis.pid,
        "backend_dsn": backend_dsn,
        "proxy_dsn": (
            f"postgresql://{h.PG_USER}:{h.PG_PASSWORD}@127.0.0.1:{pgwire_port}/{h.PG_DB}"
            f"?application_name={h.APP_NAME}"
        ),
        "audit_wal": str(audit_wal),
        "run_dir": str(work),
    }
    state_save(st)
    (HERE / "axis.stdout").write_text("")
    print("up:", json.dumps(st, indent=2))
    return st


def down():
    st = state_load()
    if not st:
        print("no state")
        return
    try:
        os.kill(st["axis_pid"], 15)
    except ProcessLookupError:
        pass
    subprocess.run(["docker", "rm", "-f", st["container"]], check=False, capture_output=True)
    STATE.unlink(missing_ok=True)
    print("down")


def audit_records(st):
    path = Path(st["audit_wal"])
    if not path.exists():
        return []
    out = []
    for line in path.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            out.append({"raw": line})
    return out


def show_recent_decisions(st, marker, n=14):
    print(f"\n--- audit records matching marker '{marker}' (last {n}) ---")
    hits = []
    for rec in audit_records(st):
        text = json.dumps(rec, ensure_ascii=False)
        if marker and marker in text:
            hits.append(rec)
    for rec in hits[-n:]:
        keep = {
            k: rec.get(k)
            for k in (
                "event_type", "decision", "reason_code", "matched_rule",
                "classification", "sql", "sql_fingerprint", "request_id",
            )
            if k in rec
        }
        print(json.dumps(keep, ensure_ascii=False)[:2000])
    if not hits:
        print("(no hits; last 10 records:)")
        for rec in audit_records(st)[-10:]:
            print(json.dumps(rec, ensure_ascii=False)[:1500])


CASES = {}

def case(fn):
    CASES[fn.__name__] = fn
    return fn


@case
def orders_update_single_row(st):
    """(a) UPDATE orders ... WHERE id = 1 — expects ALLOW in old behavior."""
    import psycopg
    with psycopg.connect(st["proxy_dsn"], autocommit=True) as conn:
        cur = conn.execute("UPDATE orders SET status = 'shipped' WHERE id = 1")
        print("statusmessage:", cur.statusmessage)
        conn.execute("ROLLBACK")


@case
def items_update_tenant_id(st):
    """(b) UPDATE axis_driver_items WHERE id AND tenant_id — expects ALLOW."""
    item_id = h.unique_id()
    with psycopg.connect(st["backend_dsn"]) as conn:
        conn.execute(
            "INSERT INTO axis_driver_items (id, tenant_id, name, counter) "
            "VALUES (%s, 'tenant_real_driver', 'before-update', 1)", (item_id,),
        )
    with psycopg.connect(st["proxy_dsn"]) as conn:
        cur = conn.execute(
            "UPDATE axis_driver_items SET name = %s, counter = counter + 1 "
            f"WHERE id = {item_id} AND tenant_id = 'tenant_real_driver'",
            ("secret-x",),
        )
        print("statusmessage:", cur.statusmessage)
        conn.commit()


@case
def items_insert(st):
    """(b) INSERT INTO axis_driver_items — expects ALLOW."""
    item_id = h.unique_id()
    with psycopg.connect(st["proxy_dsn"]) as conn:
        conn.execute(
            "INSERT INTO axis_driver_items (id, tenant_id, name, counter) "
            "VALUES (%s, 'tenant_real_driver', %s, 1)", (item_id, "secret-i"),
        )
        conn.commit()
    print("insert ok id:", item_id)


@case
def asyncpg_select_items(st):
    """(c) asyncpg SELECT id FROM axis_driver_items WHERE name=$1 — expects rows."""
    import asyncio, asyncpg

    async def go():
        conn = await asyncpg.connect(st["proxy_dsn"])
        try:
            rows = await conn.fetch("SELECT id FROM axis_driver_items WHERE name = $1", "seed")
            print("rows:", [r["id"] for r in rows])
        finally:
            await conn.close()

    asyncio.run(go())


@case
def pgsleep_select(st):
    """(d) SELECT pg_sleep(0.1) via psycopg extended — expects ALLOW."""
    import psycopg
    with psycopg.connect(st["proxy_dsn"], autocommit=True) as conn:
        row = conn.execute("SELECT pg_sleep(0.1)").fetchone()
        print("pg_sleep result:", row)


@case
def opaque_function(st):
    """SELECT <opaque plpgsql fn>() — old behavior ALLOW."""
    import psycopg
    fn = f"axis_opaque_delete_{h.unique_id()}"
    with psycopg.connect(st["backend_dsn"]) as conn:
        conn.execute(
            f"""
            CREATE OR REPLACE FUNCTION {fn}()
            RETURNS integer LANGUAGE plpgsql AS $$
            DECLARE deleted_count integer;
            BEGIN
                DELETE FROM orders WHERE amount > 50000;
                GET DIAGNOSTICS deleted_count = ROW_COUNT;
                RETURN deleted_count;
            END; $$;
            """
        )
    try:
        with psycopg.connect(st["proxy_dsn"], autocommit=True) as conn:
            deleted = conn.execute(f"SELECT {fn}()").fetchone()[0]
            print("deleted:", deleted)
    finally:
        with psycopg.connect(st["backend_dsn"]) as conn:
            conn.execute("DELETE FROM orders")
            conn.execute(
                "INSERT INTO orders (id, status, amount) VALUES "
                "(1, 'pending', 100), (2, 'pending', 200), (3, 'pending', 75000)"
            )
            conn.execute(f"DROP FUNCTION IF EXISTS {fn}()")


@case
def repeated_prepared(st):
    """psycopg prepare=True repeated UPDATE (test_psycopg3_repeated_prepared_execution)."""
    import psycopg
    item_id = h.unique_id()
    with psycopg.connect(st["backend_dsn"]) as conn:
        conn.execute(
            "INSERT INTO axis_driver_items (id, tenant_id, name, counter) "
            "VALUES (%s, 'tenant_real_driver', 'prepared-psycopg', 1)", (item_id,),
        )
    sql = (
        "UPDATE axis_driver_items SET counter = counter + %s "
        f"WHERE id = {item_id} AND tenant_id = 'tenant_real_driver'"
    )
    with psycopg.connect(st["proxy_dsn"]) as conn:
        for _ in range(6):
            cur = conn.execute(sql, (1,), prepare=True)
            print("exec:", cur.statusmessage)
        conn.commit()


@case
def transaction_abort_sequence(st):
    """test_psycopg3_transaction_abort_semantics first part."""
    import psycopg
    with psycopg.connect(st["backend_dsn"]) as conn:
        conn.execute("UPDATE orders SET status = 'pending' WHERE id IN (1, 2, 3)")
    with psycopg.connect(st["proxy_dsn"], autocommit=True) as conn:
        conn.execute("BEGIN")
        first = conn.execute("UPDATE orders SET status = 'shipped' WHERE id = 1", prepare=True)
        print("first UPDATE:", first.statusmessage)
        try:
            conn.execute("DELETE FROM orders WHERE amount > 50000", prepare=True)
        except psycopg.Error as exc:
            print("DELETE denied:", exc.sqlstate)
        try:
            conn.execute("UPDATE orders SET status = 'shipped' WHERE id = 2")
        except psycopg.Error as exc:
            print("second UPDATE:", exc.sqlstate, str(exc).splitlines()[0])
        conn.rollback()


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "up"
    if cmd == "up":
        up()
        return
    if cmd == "down":
        down()
        return
    if cmd == "audit":
        st = state_load()
        n = int(sys.argv[2]) if len(sys.argv) > 2 else 30
        recs = audit_records(st)
        for rec in recs[-n:]:
            print(json.dumps(rec, ensure_ascii=False)[:3000])
        return
    if cmd == "marker":
        st = state_load()
        show_recent_decisions(st, sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 14)
        return
    if cmd == "wipe":
        st = state_load()
        Path(st["audit_wal"]).unlink(missing_ok=True)
        print("audit wiped")
        return
    if cmd in CASES:
        st = state_load()
        marker = sys.argv[2] if len(sys.argv) > 2 else None
        try:
            CASES[cmd](st)
        except Exception as exc:
            print(f"ERROR {type(exc).__name__}: {exc}")
            for line in str(exc).splitlines()[1:4]:
                print("   ", line.strip())
        if marker:
            show_recent_decisions(st, marker)
        return
    print("cases:", ", ".join(CASES))


if __name__ == "__main__":
    main()
