#!/usr/bin/env bash
# Phase 8A evidence-only probe runner.
#
# Preconditions in this environment:
#   - no Docker / PostgreSQL server
#   - no cc/gcc, so no new Rust probe can be linked
#   - prebuilt golden_decision_corpus test binary exists under target/
#
# The prebuilt binary reads tests/fixtures/golden-decision-corpus/decisions.jsonl
# at runtime.  This script backs up that fixture, appends probe cases, runs the
# three PG sections, restores the fixture, and verifies the restore by sha256.
#
# The probe cases set expected={} on purpose: run_section prints the actual JSON
# before comparing, then exits 101.  Exit 101 here is expected and is not a
# product failure.

set -euo pipefail

REPO="$(cd "$(dirname "$0")/../../../.." && pwd)"
cd "$REPO"

FIXTURE="tests/fixtures/golden-decision-corpus/decisions.jsonl"
BACKUP="/tmp/opencode/phase8a-decisions.jsonl.orig"
BIN="target/debug/build/varux-db-guard/cc29752de0918388/out/golden_decision_corpus-cc29752de0918388"

before="$(sha256sum "$FIXTURE" | cut -d' ' -f1)"
cp "$FIXTURE" "$BACKUP"

python3 docs/technical/phase8/evidence-8a/probe/make_probe_corpus.py

set +e
"$BIN" --exact golden_pg_preserved_behavior --nocapture > /tmp/opencode/phase8a-ok.raw 2>&1
echo "preserved_exit=$?"
"$BIN" --exact golden_pg_unsupported_inputs_fail_closed --nocapture > /tmp/opencode/phase8a-fail.raw 2>&1
echo "unsupported_exit=$?"
set -e

cp "$BACKUP" "$FIXTURE"
after="$(sha256sum "$FIXTURE" | cut -d' ' -f1)"
echo "fixture_before=$before"
echo "fixture_after=$after"
[ "$before" = "$after" ] || { echo "FIXTURE RESTORE FAILED" >&2; exit 1; }

grep '^GOLDEN_PG id=p8' /tmp/opencode/phase8a-ok.raw
grep '^GOLDEN_PG id=p8' /tmp/opencode/phase8a-fail.raw
