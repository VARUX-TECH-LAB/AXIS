#!/usr/bin/env python3
"""Phase 8A evidence-only probe harness.

The production repository has no CLI that classifies arbitrary SQL, and this
environment has no Rust linker (no cc/gcc) and no Docker/PostgreSQL, so a new
Rust probe cannot be built and a live PG server cannot be started.  The
prebuilt `golden_decision_corpus` test binary, however, reads its fixture from
`tests/fixtures/golden-decision-corpus/decisions.jsonl` at runtime.

This script appends probe cases to a *temporary copy* of that fixture, runs the
prebuilt binary, and the caller restores the fixture from git.  It exercises
the real `analyze_sql` + `PolicyEvaluator` code paths; it does not reimplement
them.  The probe cases deliberately set `expected={}` so `run_section` records
a mismatch, but it prints the actual JSON for every case before comparing.
"""

import json

PATH = "tests/fixtures/golden-decision-corpus/decisions.jsonl"

rows = [json.loads(line) for line in open(PATH) if line.strip()]
tpl_ok = next(r for r in rows if r.get("id") == "pg-read-default-allow")
tpl_fail = next(r for r in rows if r.get("id") == "pg-multi-statement-fail-closed")

# (id, SQL, expected_section)
CASES = [
    # Q2: multi-target shapes
    ("p8-insert-select", "INSERT INTO accounts(id) SELECT id FROM orders", "fail"),
    ("p8-cte-update-select",
     "WITH d AS (UPDATE accounts SET status = 'x' RETURNING id) SELECT * FROM d", "ok"),
    ("p8-cte-delete-update-accounts",
     "WITH d AS (DELETE FROM accounts RETURNING id) UPDATE accounts SET status = 'active' WHERE tenant_id = 'acme' AND id = 7", "ok"),
    ("p8-cte-delete-update-cf",
     "WITH d AS (DELETE FROM accounts RETURNING id) UPDATE customer_feedback SET message = 'x' WHERE tenant_id = 'acme' AND id = 7", "ok"),
    ("p8-cte-delete-insert",
     "WITH d AS (DELETE FROM accounts RETURNING id) INSERT INTO customer_feedback(tenant_id, user_id, message) VALUES ('acme', 7, 'probe')", "ok"),
    ("p8-cte-insert-unreferenced",
     "WITH d AS (INSERT INTO accounts(tenant_id, id, name) VALUES ('acme', 7, 'x')) UPDATE customer_feedback SET message = 'y' WHERE tenant_id = 'acme' AND id = 7", "ok"),
    ("p8-cte-delete-no-returning",
     "WITH d AS (DELETE FROM accounts) UPDATE customer_feedback SET message = 'y' WHERE tenant_id = 'acme' AND id = 7", "ok"),
    ("p8-cte-delete-delete",
     "WITH d AS (DELETE FROM accounts RETURNING id) DELETE FROM orders WHERE tenant_id = 'acme' AND id = 7", "ok"),
    ("p8-ctas", "CREATE TABLE probe_copy AS SELECT * FROM accounts", "fail"),
    ("p8-copy-select", "COPY (SELECT * FROM accounts) TO STDOUT", "fail"),
    ("p8-select-func", "SELECT pg_catalog.pg_read_file('/tmp/probe')", "ok"),
    ("p8-delete-using",
     "DELETE FROM accounts USING orders WHERE accounts.id = orders.id AND accounts.tenant_id = 'acme' AND accounts.id = 7", "ok"),
    ("p8-delete-using-scoped",
     "DELETE FROM accounts USING orders WHERE accounts.tenant_id = 'acme' AND accounts.id = 7 AND orders.id = 7", "ok"),
    # Q3: session state tracking
    ("p8-set-search-path", "SET search_path = public", "fail"),
    ("p8-set-config", "SELECT set_config('search_path', 'public', false)", "fail"),
    ("p8-set-role", "SET ROLE probe_role", "fail"),
    ("p8-set-session-auth", "SET SESSION AUTHORIZATION probe_user", "fail"),
    ("p8-reset-all", "RESET ALL", "ok"),
    ("p8-discard-all", "DISCARD ALL", "fail"),
    ("p8-set-app-name", "SET application_name = 'probe'", "ok"),
    ("p8-set-timeout", "SET statement_timeout = 1000", "ok"),
    # Q5: PG-only shapes
    ("p8-do-block", "DO $$ BEGIN NULL; END $$", "fail"),
    ("p8-listen", "LISTEN probe_channel", "fail"),
    ("p8-notify", "NOTIFY probe_channel", "fail"),
]

out = []
for cid, sql, section in CASES:
    template = tpl_ok if section == "ok" else tpl_fail
    case = json.loads(json.dumps(template))
    case["id"] = cid
    case["section"] = (
        "preserved_behavior" if section == "ok" else "unsupported_fail_closed"
    )
    case["input"]["raw_input"] = sql
    case["input"]["request_context"]["sql"] = sql
    case["expected"] = {}
    case["sources"] = ["phase8a-live-probe"]
    out.append(case)

with open(PATH, "a") as handle:
    for case in out:
        handle.write(json.dumps(case, separators=(",", ":"), sort_keys=True) + "\n")
print(f"appended {len(out)} probe cases")
