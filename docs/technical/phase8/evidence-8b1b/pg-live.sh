#!/usr/bin/env bash
# Phase 8B-1b live evidence: temporary PostgreSQL 18.7 cluster, Unix socket
# only (listen_addresses=''), destroyed after the run. Trust auth on the
# socket is test-local; no credentials exist in this repository.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"   # repo root
SOCK=/tmp/axis-pg-8b1b-sock
DATA=/tmp/axis-pg-8b1b-data
EV="$REPO/docs/technical/phase8/evidence-8b1b"

rm -rf "$SOCK" "$DATA"; mkdir -p "$SOCK"
initdb -D "$DATA" -A trust -U axis_owner --no-locale -E UTF8 > "$EV/pg-initdb.log" 2>&1
pg_ctl -D "$DATA" -l "$EV/pg-server.log" \
  -o "-k $SOCK -p 5499 -c listen_addresses=''" -w start > "$EV/pg-start.log" 2>&1
psql -h "$SOCK" -p 5499 -U axis_owner -d postgres \
  -c "CREATE DATABASE axis_shadow" > "$EV/pg-createdb.log" 2>&1
psql -h "$SOCK" -p 5499 -U axis_owner -d axis_shadow -v ON_ERROR_STOP=1 \
  -f "$EV/fixture-schema.sql" > "$EV/pg-fixture-load.log" 2>&1

# Catalog-side verification of the fixture (what the resolver must see).
psql -h "$SOCK" -p 5499 -U axis_catalog -d axis_shadow -tA \
  -c "SELECT n.nspname||'.'||c.relname||' '||c.relkind
      FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','f')
      ORDER BY 1" > "$EV/pg-fixture-verify.txt" 2>&1
psql -h "$SOCK" -p 5499 -U axis_catalog -d axis_shadow -tA \
  -c "SELECT c.relname||' trigger='||t.tgname||' fn='||p.proname
      FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
      JOIN pg_proc p ON p.oid=t.tgfoid WHERE NOT t.tgisinternal" \
  >> "$EV/pg-fixture-verify.txt" 2>&1
psql -h "$SOCK" -p 5499 -U axis_catalog -d axis_shadow -tA \
  -c "SELECT c.relname||' rule='||r.rulename FROM pg_rewrite r
      JOIN pg_class c ON c.oid=r.ev_class WHERE r.rulename <> '_RETURN'" \
  >> "$EV/pg-fixture-verify.txt" 2>&1
psql -h "$SOCK" -p 5499 -U axis_catalog -d axis_shadow -tA \
  -c "SELECT pn.nspname||'.'||pc.relname||' <- '||cn.nspname||'.'||cc.relname
      ||' del='||f.confdeltype||' upd='||f.confupdtype
      FROM pg_constraint f
      JOIN pg_class pc ON pc.oid=f.confrelid JOIN pg_namespace pn ON pn.oid=pc.relnamespace
      JOIN pg_class cc ON cc.oid=f.conrelid JOIN pg_namespace cn ON cn.oid=cc.relnamespace
      WHERE f.contype='f' ORDER BY 1" >> "$EV/pg-fixture-verify.txt" 2>&1

# Live harness runs (see shadow-live-run-2-final.txt, negative-control-*.txt).
export AXIS_PG_CATALOG_SOCKET="$SOCK" AXIS_PG_CATALOG_PORT=5499
export AXIS_PG_CATALOG_DB=axis_shadow AXIS_PG_CATALOG_USER=axis_catalog
cd "$REPO"
cargo test --locked --test pg_effects_shadow -- \
  --ignored --nocapture pg_effects_shadow_harness_with_live_catalog \
  > "$EV/shadow-live-repro.log" 2>&1

pg_ctl -D "$DATA" -m fast -w stop > "$EV/pg-stop.log" 2>&1
rm -rf "$SOCK" "$DATA"
echo DONE
