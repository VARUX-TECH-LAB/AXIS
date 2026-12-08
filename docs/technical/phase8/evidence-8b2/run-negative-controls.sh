#!/usr/bin/env bash
# 8B-2 negative controls. Each control breaks one guard, runs the tests that
# must notice, and restores the file. Raw output is captured per control.
set -u
cd "/home/vl3/Masaüstü/AXİS.OSS/release-work/AXIS-public" || exit 1
EV=docs/technical/phase8/evidence-8b2/negative-controls
mkdir -p "$EV"
export CARGO_TERM_COLOR=never

snapshot() {
  cp src/pgwire/upstream_permit.rs /tmp/nc_permit.rs
  cp src/pgwire/forwarder.rs /tmp/nc_forwarder.rs
  cp src/pgwire/upstream.rs /tmp/nc_upstream.rs
  cp src/pgwire/session.rs /tmp/nc_session.rs
}
restore() {
  cp /tmp/nc_permit.rs src/pgwire/upstream_permit.rs
  cp /tmp/nc_forwarder.rs src/pgwire/forwarder.rs
  cp /tmp/nc_upstream.rs src/pgwire/upstream.rs
  cp /tmp/nc_session.rs src/pgwire/session.rs
}
run() { # name, patch-cmd, test-cmd
  local name="$1" patch="$2" cmd="$3"
  snapshot
  eval "$patch"
  {
    echo "# NEGATIVE CONTROL $name"
    echo "# patch: $patch"
    echo "# command: $cmd"
    env -u PYTHONHOME -u PYTHONPATH bash -c "$cmd" 2>&1
    echo "EXIT=$?"
  } > "$EV/$name.txt"
  local failed
  failed=$(grep -cE "^test result: FAILED|panicked|error\[|error:" "$EV/$name.txt")
  echo "$name -> red-lines=$failed exit=$(grep -oE 'EXIT=[0-9]+' "$EV/$name.txt" | tail -1)"
  restore
}

# B1: a mint no longer requires the bridge decision to be Allow.
run nc-b1-mint-ignores-allow \
  "sed -i 's|require_allow(sealed)?;|/* NC: guard removed */;|' src/pgwire/upstream_permit.rs" \
  "cargo test --lib -- mints_refuse non_allow"

# B2: the channel stops rejecting a stale sequence.
run nc-b2-no-sequence-guard \
  "perl -0pi -e 's/        if permit\.seq\(\) <= self\.last_seq \{.*?\n        \}\n//s' src/pgwire/forwarder.rs" \
  "cargo test --lib -- channel_rejects_stale"

# B3: the channel stops enforcing the connection phase.
run nc-b3-no-phase-guard \
  "perl -0pi -e 's/        if !permit\.kind\(\)\.allowed_in\(self\.phase\) \{.*?\n        \}\n//s' src/pgwire/forwarder.rs" \
  "cargo test --lib -- channel_phase_rejects"

# B4: the backend transport regains a plain AsyncWrite surface.
run nc-b4-stream-regains-asyncwrite \
  "sed -i 's/^pub trait BackendStream: AsyncRead + Unpin + Send {/pub trait BackendStream: AsyncRead + AsyncWrite + Unpin + Send {/' src/pgwire/upstream.rs && sed -i 's/^use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};/use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};/' src/pgwire/upstream.rs" \
  "cargo test --test pg_upstream_channel"

# B5: the Bind stage is wired straight back to an unpermitted write.
run nc-b5-unbounded-bind \
  "env -u PYTHONHOME -u PYTHONPATH python3 docs/technical/phase8/evidence-8b2/nc-b5.py" \
  "cargo test --lib -- extended_cycle_forwards"
