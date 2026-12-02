# AXIS Phase 6.1.1 — MySQL control commands (F-M03)

2026-12-02 (Europe/Istanbul). Branch: `fix/mysql-control-commands`.
Base: fetched `origin/main` = local `main` = `2026b97e4d2eeadca55a5a2d83dbf3c7600f192d`;
not `faz6/execution-gate`. Inventory read with
`git show afbd48d:docs/technical/phase6/PHASE6_1_INVENTORY.md`.
Fix commit: `33b9583`. No push.

## Command decisions

Every recognized enum variant now has an explicit match arm. No `Some(_)`
forwarding fallback remains: adding an enum variant requires updating the match.
Unknown and empty commands return ERR without forwarding. Existing explicit
StmtClose/StmtReset/ResetConnection cleanup and long-data behavior are unchanged;
this is not a claim that all upstream writes have a structural execution gate.

| Command | Decision and reason |
| --- | --- |
| COM_PROCESS_KILL | Policy-independent hard-deny; ERR 1142 / 42000 / `admin_blocked`, same full message as baseline SQL `KILL 42`; audit. |
| COM_DEBUG | Policy-independent hard-deny; ERR 1142 / 42000 / `mysql.debug_hard_deny`; audit. |
| COM_FIELD_LIST | Decode `table\0wildcard`; construct WireCommand `Read(Table)` with active database; use `mysql_policy.evaluate_effects`, allow only ALLOW; audit. No SQL interpolation. Malformed, undecodable, BLOCK, approval, or failed policy load returns ERR. |
| COM_STATISTICS | Forward server uptime/thread statistics, with audit; reject malformed payload. |
| COM_SET_OPTION | Forward valid 2-byte option 0/1, with audit; reject malformed/unknown options. Batch denial remains independent of this server-side option; evidence below. |
| COM_QUIT | Forward valid teardown, with audit. Malformed teardown returns ERR and preserves CommandReady. |
| Empty command payload | ERR 1142 / 42000; 0 upstream bytes; audit. |

`ControlCommandDecision` goes to the existing structured audit channel/sink when
configured, and to tracing otherwise. These are dispatch decisions, not claims
that the server completed a command. Unit tests check actual upstream socket
bytes (including absence on denies), counter deltas and audit events for every
listed command, permissive policy / engine-on-and-off hard-denies, read-blocking
and failed FIELD_LIST policies, malformed payloads and unknown commands.

FIELD_LIST uses the requested Read(table) branch, so the conditional requirement
to test mysql CLI behavior when FIELD_LIST is hard-denied does not apply. Real
CLI auto-rehash compatibility was not separately measured: **BELİRSİZ**.

## SET_OPTION and real MySQL 8.4

[Raw output](evidence-6.1.1/mysql84.txt): **4 passed, 0 failed, 0 ignored**, exit 0.
The disposable server is MySQL **8.4.11**, image `mysql:8.4.11`. Docker bridge
creation failed with `operation not supported`; host networking with mysqld
bound to `127.0.0.1:3307` was used instead.

PyMySQL 1.1.2 performs real server authentication. Control commands use synthetic
frames through its private `_execute_command` API; the empty command is an
explicit four-byte zero-length frame. These are not public driver command APIs.
The Rust harness measures the real relay's upstream-forward-byte counter around
each command, before any liveness query; this is not a pcap capture.

- PROCESS_KILL: two authenticated connections; the proxied connection sends
  `0x0c + victim_thread_id(LE)` to the direct connection's real CONNECTION_ID.
  ERR 1142, upstream delta **0**, victim SELECT 1 succeeds, proxied SELECT 1
  succeeds. The original frame never reaches MySQL, so no claim is made about
  whether MySQL 8.4 itself would still implement historical opcode 0x0c.
- SET_OPTION: a direct control connection proves option 0 actually enables
  `SELECT 1; SELECT 2` on the real server without the handshake MULTI_STATEMENTS
  bit. Through AXIS, option 0 receives server EOF and forwards exactly **7 bytes**.
  The subsequent batch receives ERR with **0 bytes** upstream, both with and
  without the handshake bit, under an ALLOW-all policy and engine safety enabled.
- Without that handshake bit, effect extraction rejects a multi-AST string with
  `Unknown(MultiStatementAmbiguity, Block)` (`effects.rs:205`), which no policy can
  relax. With the bit, the existing `engine.multi_statement_hard_deny` rejects two
  split statements. Hence valid SET_OPTION is forwarded, not hard-denied.
- The existing engine-safety switch is not changed: when it is disabled, the
  handshake-enabled multi-statement path has no engine hard-deny. These tests
  establish independence from the server option under the existing enabled
  safety contract, not an unconditional multi-statement ban for every config.
- Empty payload: synthetic zero-length command returns ERR 1142, upstream delta
  **0**, and the proxied connection still executes SELECT 1.

## Gates and counts from raw output

Counts below are summed from each file's `test result:` lines. Ignored e2e tests
in the workspace run are not counted as executed live tests.

| Check | Passed / failed / ignored | Exit | Raw output |
| --- | --- | --- | --- |
| `cargo test --workspace --locked` | **766 / 0 / 92** (55 result lines) | 0 | [workspace-test.txt](evidence-6.1.1/workspace-test.txt) |
| Focused command unit tests (`--lib control_ -- --nocapture`) | **12 / 0 / 0** | 0 | [unit.txt](evidence-6.1.1/unit.txt) |
| MySQL 8.4 ignored tests, explicitly executed serially | **4 / 0 / 0** | 0 | [mysql84.txt](evidence-6.1.1/mysql84.txt) |
| PG baseline golden tests | **7 / 0 / 0** | 0 | [pg-before-test.txt](evidence-6.1.1/pg-before-test.txt) |
| `cargo clippy --workspace -- -D warnings` | n/a | 0 | [clippy.txt](evidence-6.1.1/clippy.txt) |
| `cargo fmt --check` | n/a | 0 | [fmt.txt](evidence-6.1.1/fmt.txt) |
| `cargo deny check` | advisories, bans, licenses, sources all ok | 0 | [deny.txt](evidence-6.1.1/deny.txt) |

Workspace command uses `PATH=<release-work/venv>/bin:$PATH` so existing Python
fixtures can import PyMySQL. Live command:

```sh
AXIS_E2E=1 AXIS_TEST_PYTHON=<release-work/venv>/bin/python \
  cargo test --locked -p protocol-mysql --test phase6_control_commands \
  -- --ignored --nocapture --test-threads=1
```

No new `#[allow]` was added. Existing test/compiler and dependency future-compat
warnings remain visible in the raw logs; clippy's requested invocation succeeds.

## Version baseline discrepancy and PG invariance

The requested `/5 -> /6` premise differs from fetched main: it already contains
MySQL `/7`. The monotonic protocol-only bump is therefore **`/7 -> /8`**.
Engine `/1` and PG `/1` remain unchanged. Raw source constants are in
[versions.txt](evidence-6.1.1/versions.txt).

Raw [before](evidence-6.1.1/pg-before.txt) / [after](evidence-6.1.1/pg-after.txt):

```text
before
PG golden corpus sha256=05100ff3f464263dd0757baa3f21f1fb17bc42295dde8e627b410053c7daca12
PG effective_policy_id=67c5c353263984e412b964cc7334c20bfbf4cb879abb2d9da85e120a8b31cfd9
after
PG golden corpus sha256=05100ff3f464263dd0757baa3f21f1fb17bc42295dde8e627b410053c7daca12
PG effective_policy_id=67c5c353263984e412b964cc7334c20bfbf4cb879abb2d9da85e120a8b31cfd9
```

Corpus hashing preserves original bytes/newlines, selecting only JSONL rows
whose `protocol` is `postgresql`; baseline bytes come from `git show main:...`.
The effective ID comes from the PG generator's real policy snapshot; baseline
and final golden tests independently assert it against the loaded active policy.
The complete shared corpus and PG generator output hashes are also unchanged
and recorded in the same files. No PG source/policy/corpus bytes were edited.

## Failed runs and changed test expectations

- Initial workspace run: **258 passed / 1 failed / 71 ignored**, exit 101,
  stopped at existing `g1_downstream_strip_preferred_sends_no_sslrequest` because
  system Python lacked PyMySQL. [Raw failure](evidence-6.1.1/workspace-test-initial.txt).
  Re-running with the existing venv PATH passed; no test assertion was weakened.
- Initial new MySQL suite: **0 passed / 4 failed**, exit 101, because PyMySQL's
  caching_sha2_password auth needed the missing `cryptography` package.
  [Raw failure](evidence-6.1.1/mysql84-initial.txt). Installing it in the external
  venv resolved the failures; authentication/test expectations were unchanged.
- New unit fixture initially had two compile errors (registry capacity argument
  and optional target-name comparison); corrected before the passing run.
- The only changed existing assertion is
  `crates/axis-policy/tests/phase5a3_identity.rs:10`: MySQL invariant `/7 -> /8`
  to pin the intentional version bump. Engine/PG assertions are unchanged.
- SQL KILL was not edited. Under the baseline policy, wire and SQL KILL return
  the same ERR code/state/reason/full message. Under ALLOW-all, SQL KILL remains
  BLOCK but its reason becomes `mysql_effects_unknown`, while wire KILL always
  uses `admin_blocked`. This pre-existing SQL reason sensitivity is explicitly
  reported rather than changing the SQL path to force consistency.
