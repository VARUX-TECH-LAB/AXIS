#!/usr/bin/env bash
# 8B-2 step D negative controls: each reopens the same-Sync RESET ALL window.
set -u
cd "/home/vl3/Masaüstü/AXİS.OSS/release-work/AXIS-public" || exit 1
EV=docs/technical/phase8/evidence-8b2/negative-controls
mkdir -p "$EV"
export CARGO_TERM_COLOR=never
run() {
  local name="$1" patch="$2" cmd="$3"
  cp src/pgwire/session.rs /tmp/nc_session_d.rs
  eval "$patch"
  {
    echo "# NEGATIVE CONTROL $name"
    echo "# patch: $patch"
    echo "# command: $cmd"
    env -u PYTHONHOME -u PYTHONPATH bash -c "$cmd" 2>&1
    echo "EXIT=$?"
  } > "$EV/$name.txt"
  echo "$name -> red-lines=$(grep -cE '^test result: FAILED|panicked|error\[|error:' "$EV/$name.txt") $(grep -oE 'EXIT=[0-9]+' "$EV/$name.txt" | tail -1)"
  cp /tmp/nc_session_d.rs src/pgwire/session.rs
}

# D1: the stale probed value is trusted again while a re-probe is pending.
run nc-d1-stale-path-trusted \
  "sed -i 's|^        if self.pending_search_path_reprobe {|        if false {|' src/pgwire/session.rs" \
  "cargo test --lib -- reset_all"

# D2: the Bind of a RESET ALL no longer arms the re-probe.
run nc-d2-no-arm-on-bind \
  "sed -i 's|        if is_reset_all_sql(&statement.sql_template) {|        if false {|' src/pgwire/session.rs" \
  "cargo test --lib -- reset_all_in_same"

# D3: a RESET ALL inside a batch no longer invalidates later statements.
run nc-d3-batch-hook-removed \
  "sed -i 's|            if is_reset_all_sql(&built.context.sql) {|            if false {|' src/pgwire/session.rs" \
  "cargo test --lib -- reset_all_inside"
