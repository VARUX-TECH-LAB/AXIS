#!/usr/bin/env bash
# 8B-2 step C negative controls. Each breaks one part of the Execute-time
# re-decision and must turn the step-C tests red.
set -u
cd "/home/vl3/Masaüstü/AXİS.OSS/release-work/AXIS-public" || exit 1
EV=docs/technical/phase8/evidence-8b2/negative-controls
mkdir -p "$EV"
export CARGO_TERM_COLOR=never

run() {
  local name="$1" patch="$2" cmd="$3"
  cp src/pgwire/session.rs /tmp/nc_session_c.rs
  cp src/pgwire/upstream_permit.rs /tmp/nc_permit_c.rs
  eval "$patch"
  {
    echo "# NEGATIVE CONTROL $name"
    echo "# patch: $patch"
    echo "# command: $cmd"
    env -u PYTHONHOME -u PYTHONPATH bash -c "$cmd" 2>&1
    echo "EXIT=$?"
  } > "$EV/$name.txt"
  echo "$name -> red-lines=$(grep -cE '^test result: FAILED|panicked|error\[|error:' "$EV/$name.txt") $(grep -oE 'EXIT=[0-9]+' "$EV/$name.txt" | tail -1)"
  cp /tmp/nc_session_c.rs src/pgwire/session.rs
  cp /tmp/nc_permit_c.rs src/pgwire/upstream_permit.rs
}

# C1: the re-decided bridge result stops gating the permit. The Bind-time Allow
#     alone would then authorise the wire write, i.e. the Phase-8A finding lives
#     again, so the re-decision test must go red.
# Both halves have to go: the mint checks the fresh seal and the handler checks
# the stricter-of-two floor, so removing only one leaves the deny intact
# (defence in depth, itself worth recording).
run nc-c1-execute-reevaluation-not-enforced \
  "sed -i 's|    require_allow(revalidated)?;|    let _ = revalidated;|' src/pgwire/upstream_permit.rs && sed -i 's|let final_decision = if revalidated.decision.severity() >= admitted.severity() {|let final_decision = if false {|' src/pgwire/session.rs" \
  "cargo test --lib -- execute_redecides"

# C2: the stricter-of-two floor is dropped, so a stricter Bind admission stops
#     mattering at Execute.
run nc-c2-admitted-floor-dropped \
  "sed -i 's|    if admitted != Decision::Allow {|    if false {|' src/pgwire/upstream_permit.rs" \
  "cargo test --lib -- mints_refuse"

# C3: the Execute permit stops binding the frame to the portal it re-decided.
run nc-c3-portal-byte-binding-removed \
  "env -u PYTHONHOME -u PYTHONPATH python3 docs/technical/phase8/evidence-8b2/nc-c3.py" \
  "cargo test --lib -- mints_refuse"
