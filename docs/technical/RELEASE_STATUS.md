# AXIS release status — experimental developer preview

Status date: 2026-12-02.

This document states what was actually verified in this release candidate, how
it was verified, and what is known to be incomplete. It exists so a reviewer can
tell measured results apart from intentions. Nothing here is a
production-readiness claim.

## Scope of this revision

The publishable runtime is present: the `varux-db-guard` binary, the policy
engine, the PostgreSQL and MySQL protocol implementations, the signed audit
layer, and the build files. The Control Plane, the desktop application, and the
Analytics implementation are **not** included and are not licensed by this
repository.

## Release candidate identity

| Item | Value |
| --- | --- |
| Public repository | `https://github.com/VARUX-TECH-LAB/AXIS` |
| Public base commit at time of writing | `12d4f087f07744dc2567db0fd3ed9ea1775d5c06` |
| Local release-candidate commits | `71e592b949e9bfa81a8f4b824a7c2e1f4164457a` (source transfer), followed by one review-fix and documentation commit |
| Upstream private source | `AXIS-faz5a`, branch `faz5b/approval-fields`, commit `1c096cb530964c897940628f6c3418578e2e4920` |
| Transfer method | allowlist plus `git archive`; 280 files SHA-256 verified, 0 mismatches |

The policy-critical sources were re-verified byte-identical to the private
commit during this review: `crates/protocol-mysql/src/effects.rs`,
`crates/protocol-mysql/src/policy_bridge.rs`, `crates/protocol-mysql/src/engine_metadata.rs`,
and `crates/axis-contract/src/effects.rs`.

## Verified in this review

Live MySQL matrix — the full ignored-test set for the MySQL protocol crate, run
serially against real disposable servers:

```sh
scripts/testing/post-format-test-lab.sh up     # MySQL 8.4.11 plain 3307, TLS 3308, PostgreSQL cert 17432
scripts/testing/catalog-test-lab.sh up         # catalog fixtures 3311 / 3312
PATH=<venv>/bin:$PATH AXIS_E2E=1 \
  AXIS_PHASE5A_MYSQL_PORT=3311 AXIS_PHASE5A1_MYSQL_PORT=3311 AXIS_PHASE5A2_MYSQL_PORT=3312 \
  cargo test --locked -p protocol-mysql --features test-support --tests \
    --no-fail-fast -- --include-ignored --test-threads=1
```

Result: **24 test binaries, 345 passed, 0 failed, 0 ignored**, exit code 0.
Counts were re-summed from the raw per-binary `test result:` lines, not taken
from a summary.

Dependencies:

* `cargo audit` (0.23.0): **0 vulnerabilities**. Four non-vulnerability
  advisories remain and are triaged below.
* `cargo deny check` (0.22.2): advisories, bans, licenses, sources all `ok`,
  exit code 0, using the explicit per-advisory ignore list in `deny.toml`.
* `cargo fmt --all --check`: clean.

## Dependency advisory triage

Accepted in `deny.toml` by advisory ID, each with a reason. Re-do this analysis
whenever the affected dependency is bumped.

| Advisory | Crate | Class | Assessment |
| --- | --- | --- | --- |
| RUSTSEC-2026-0543 | chrono 0.4.45 | unmaintained | Direct dependency used for audit timestamps. No known vulnerability and the advisory offers no safe upgrade. Migrating to `jiff`/`time` would touch signed audit fixtures and is out of scope for a preview. |
| RUSTSEC-2026-0173 | proc-macro-error2 2.0.1 | unmaintained | Compile-time proc-macro only; not present in the shipped binary. |
| RUSTSEC-2026-0002 | lru 0.12.5 | unsound (`IterMut` violates Stacked Borrows) | **Not reachable.** `lru` is pulled in only by `mysql_async` 0.34.2, whose `conn/stmt_cache.rs` uses `LruCache<u32, Entry>` and never calls `iter_mut()`; its only iterator use is `iter()` behind `#[cfg(test)]`. |
| RUSTSEC-2026-0253 | lru 0.12.5 | unsound (panic safety in `pop()`) | **Not reachable as used.** `mysql_async` does call `pop()` and `pop_lru()` (`conn/stmt_cache.rs:82,97`), but the unsoundness needs the dropped value's `Drop` to panic. The value is `Entry { stmt: Arc<StmtInner>, query: QueryString(Arc<[u8]>) }`, and `StmtInner` has no `Drop` implementation — only `Arc<[u8]>`, `Option<Box<[Column]>>`, `StmtPacket`, `u32`. Dropping it cannot panic. |

The two `lru` assessments are a source review of the pinned versions in
`Cargo.lock`, not a formal proof. They must be repeated after any `mysql_async`
or `lru` upgrade.

## Phase 6.1.2 — safe MySQL engine default

**Fixed in `3812179`:** `EngineSafetyConfig` and `axis-mysql-tap` now default to
engine safety on. The binary refuses startup without nonempty
`AXIS_MYSQL_INTROSPECTION_USER` / `AXIS_MYSQL_INTROSPECTION_PASSWORD`.
Explicit `AXIS_MYSQL_ENGINE_SAFETY=off` emits WARN and must durably commit a signed
`EngineSafetyDisabled` event before listening. Off removes storage/mixed-engine
and implicit-commit approval escalation and multi-statement hard-deny; policy
and available catalog checks remain. Credential presence is checked at startup;
connection/grant failures still follow the resolver's existing runtime behavior.
See [runtime configuration](mysql/07-storage-engine-transactions-and-approval.md#runtime-configuration).

MySQL invariant identity changed `/8` → `/9`; engine `/1` and PG `/1` are unchanged.
PG effective policy identity, fixture bytes and generator bytes match before/after.
Workspace: **770/0/94**; real MySQL 8.4.11 protocol matrix: **361/0/0**;
binary startup/live tests: **3/0/0**; signed transport: **2/0/0**.
The 117-row legitimate corpus has one permissive-policy difference (approval →
block for the batch), with the same not-allowed rate. Scope, per-row results,
raw checks and explicit legacy fixture opt-outs are in the
[Phase 6.1.2 report](phase6/PHASE6_1_2_ENGINE_SAFETY.md).
Phase 6.2 upstream-write limits below remain open.

## PostgreSQL upgrade note

Upgrade notu: enforce modunda AXIS_PG_CATALOG_URL zorunlu; yoksa AXIS başlamaz.

## Known limitations and compatibility gaps

The numbered compatibility gaps below fail **closed**. The following Phase 6
upstream-write limits also include forwarding before or without a policy
decision; they must not be described as universally fail-closed.

### Phase 6 upstream-write limits

- **F-P01:** PG Parse SQL text reaches upstream before the Bind decision.
  Parse does not execute (`src/pgwire/session.rs:1715`).
- **F-P02:** PG Describe/Close/Flush/Sync/Terminate and empty Simple Query
  forward without policy evaluation (`src/pgwire/session.rs:2515`, `:2555`,
  `:2571`, `:2593`, `:379`, `:915`).
- **F-P03:** PG CancelRequest uses a separate upstream connection outside the
  main forwarder; authorized by cancel-key possession
  (`src/pgwire/cancel.rs:379`).
- **F-M02:** MySQL COM_STMT_SEND_LONG_DATA bytes reach upstream before the
  EXECUTE decision (`crates/protocol-mysql/src/tap.rs:2209`, `:2212`, `:2491`).
  Planned fix: phase 6.3.
- **F-M04:** MySQL packets outside the command phase are forwarded; phase
  violations are only logged (`crates/protocol-mysql/src/tap.rs:2379`, `:2406`,
  `:2491`). Planned fix: phase 6.2.
- **F-M01:** MySQL decoder error path relays raw frames if
  `max_logical_message_size` is configured below the protocol maximum; not
  reachable with defaults (`crates/protocol-mysql/src/tap.rs:2562`;
  `crates/protocol-mysql/src/framing.rs:91`). Planned fix: phase 6.2.
- **F-M03:** fixed in `33b9583`: explicit control-command dispatch, hard-denied
  PROCESS_KILL/DEBUG, policy-evaluated FIELD_LIST, audited
  STATISTICS/SET_OPTION/QUIT, and rejected empty command payloads
  (`crates/protocol-mysql/src/tap.rs:2270`–`:2395`). Existing explicit prepared
  statement/connection cleanup arms remain. Verification and scope:
  [Phase 6.1.1 report](phase6/PHASE6_1_1_MYSQL_CONTROLS.md).

### Compatibility gaps

1. **Unenumerated `ALTER TABLE` options are blocked.** The effect-set builder
   enumerates only `RENAME TO`, `ADD/DROP/RENAME COLUMN`, `DROP CONSTRAINT` and
   `ADD CONSTRAINT ... FOREIGN KEY`. Any other option — including the common
   `ALTER TABLE t ENGINE=...` — records `Unknown(UnsupportedSyntax, Block)` and
   is blocked with reason `mysql_effects_unknown`, even under a permissive DDL
   policy. The decision floor is monotonic, so no policy can override it.
2. **`DESCRIBE tbl col` and `DESCRIBE tbl 'wild%'` are blocked.** The
   *classifier* treats the bare-table DESCRIBE form, including a column filter,
   as a pure read, but the effect-set builder has no representation for the
   column-filter form and floors the statement at BLOCK. The classifier's
   intent and the effect-set floor disagree, and the floor wins. Pinned by
   `g1_describe_column_filter_fails_closed_e2e`.
3. **Functions outside the curated builtin list require approval.**
   `builtin_functions` holds roughly two dozen entries. A call to anything not
   on it — for example `SELECT LENGTH(?)` — classifies as `ROUTINE_CALL` and
   floors at `REQUIRE_APPROVAL`. This is deliberate (an unknown function body
   cannot be reasoned about) but it is a real compatibility surface.
4. **An open introspection breaker fails closed for reads too.** Every
   statement referencing a catalog relation carries
   `ViewResolutionRequired` and `DependencyClosureNotQueried`, which only a
   response obtained for that very statement may clear. While the breaker is
   Open or HalfOpen no such response exists, so relation-referencing **reads**
   are held for approval as well as writes. Only relation-free statements such
   as `SELECT 1` continue to flow. An uncached relation is denied outright with
   `engine.introspection_unavailable_fail_closed` and the connection stays
   alive. Pinned by `e2b_breaker_open_fails_closed_for_relation_statements`.
5. **Writes re-introspect per statement.** `CatalogSnapshot::resolve` calls
   `resolve_fresh` for every referenced relation because only a per-statement
   response may clear an unknown. The per-transaction engine memo in the tap is
   therefore bypassed for writes and no longer reduces `INFORMATION_SCHEMA`
   traffic. Expect one introspection query per write statement. Pinned by
   `e8_tx_write_resolution_is_authoritative_per_statement`.
6. **File-I/O blocks are attributed to the effect-set invariant.**
   `SELECT ... INTO OUTFILE` is still blocked with zero bytes forwarded and no
   file created, and the `SecurityBlocked { kind: "file_io" }` audit event is
   still emitted (it is keyed on the classifier category). But because the
   effect-set floor blocks first, and `policy_bridge` applies the Faz F file-I/O
   hard deny only when the decision is not already Block, the reported reason is
   `mysql_effects_unknown` rather than `mysql_file_io_hard_deny`. Audit
   attribution is therefore weaker than the classifier's own understanding.
7. **A minimal-grant introspection account cannot prove dependencies.**
   Trigger visibility requires a direct matching `TRIGGER` grant (global grants
   can be partially revoked and are deliberately insufficient); referential
   completeness requires a global `SELECT` with `partial_revokes = 0`. An
   account holding only table-level `SELECT` leaves both unproven, so writes it
   guards are held. This is why the test labs grant `TRIGGER` explicitly.
8. **PostgreSQL target resolution still assumes the public schema.** User
   schemas, opaque function bodies, and session or catalog changes can
   invalidate it. The `search_path` guards are partial mitigations, not general
   semantic resolution. See [SECURITY.md](../../SECURITY.md).
9. **Signed audit proofs show integrity, not completeness.** A valid signature
   chain demonstrates that recorded events were not altered. It does not prove
   that every event was recorded, nor anything about database commit ordering.
   Replay protection and part of the transport-loss accounting are
   process-local.

## Not verified in this review

* **PostgreSQL JDBC and Prisma driver paths.** The real-driver PostgreSQL suite
  was run with `-k 'not jdbc and not prisma'`. Java/Maven are not installed in
  this environment. The JDBC and Prisma rows in
  [driver_matrix.md](driver_matrix.md) come from earlier Windows-based recon and
  were not re-executed here.
* **Windows.** Everything in this candidate was verified on Linux.
* **Production deployment posture.** The local demo (`scripts/preview.py`) runs
  the `local`/lab profile with loopback-only ports and randomly generated
  secrets. Its auth and TLS settings are not production settings.

## Divergence from the private source tree

The live MySQL tests in this candidate were corrected during this review
(effect-set prerequisites, bound approval resolution, one fixture privilege
flag, and expectations that the phase5a invariants superseded). Those corrections
exist **only in this public tree**; the private `AXIS-faz5a` tree was not
modified. Back-porting them is a follow-up task, and until it happens the two
trees differ in `crates/protocol-mysql/tests/`, `tests/fixtures/mysql-catalog/`,
`scripts/testing/`, `deny.toml` and `build.rs`.

No product code or policy was weakened to obtain a passing matrix. Where a
statement is now denied or held that a test previously expected to flow, the
test was changed to pin the fail-closed behaviour and the reason was recorded
above.
