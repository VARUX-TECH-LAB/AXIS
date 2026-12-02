# AXIS MySQL — Storage Engines, Transactions & Approval Workflow

## Runtime configuration

`EngineSafetyConfig::default().enabled` is `true`. The `axis-mysql-tap` binary
accepts `AXIS_MYSQL_ENGINE_SAFETY=on|off` (unset means `on`; other values fail
startup), `AXIS_MYSQL_INTROSPECTION_USER`, and
`AXIS_MYSQL_INTROSPECTION_PASSWORD`. Both credentials must be present and
nonempty when safety is on. The binary refuses to start otherwise; it never
silently falls back to off. Credentials are carried to the dedicated resolver,
never taken from the application handshake or written to audit/log output.

This startup check validates configuration presence. It does not authenticate
or prove grants at startup: the resolver connects lazily and unavailable or
insufficient catalog evidence keeps existing fail-closed/approval behavior.
The account needs visibility of the proxied relations and their triggers/FKs;
the current dependency-closure proof additionally requires direct global SELECT,
`partial_revokes=OFF`, empty `init_connect`, and relevant TRIGGER privileges.
A schema-only account cannot prove absence of cross-schema FK dependencies.
See [release limitations](../RELEASE_STATUS.md#compatibility-gaps) before
provisioning privileges; this preview does not certify deployment readiness.

The flag enables COM_QUERY storage/mixed-engine assessment, implicit-commit
risk escalation, DDL engine-cache invalidation, and QUERY/PREPARE/EXECUTE
unsupported/multi-statement hard denies. It does not turn off policy evaluation,
file-I/O restrictions, or catalog refinement when a resolver is supplied.
Prepared catalog checks remain separate from COM_QUERY engine-risk assessment.

Explicit `AXIS_MYSQL_ENGINE_SAFETY=off` is the opt-out. Startup emits WARN and
synchronously commits `EngineSafetyDisabled` through the signed WAL transport
before opening the listener; audit commit failure aborts startup. Off permits
negotiated batches when other policy/effect checks allow them and removes engine
risk escalation, so it can weaken rollback/mixed-engine protections under a
permissive policy. An off deployment with credentials or an approval channel can
still construct session links and perform catalog queries. Existing BEGIN and
SET autocommit bookkeeping also depends on links, not solely on this flag.

Library callers must configure the introspection account in `TapConfig` and
explicitly set `enabled=false` for deliberate opt-outs. The binary startup
credential check and opt-out audit are binary behavior, not automatic behavior
of every library caller.


**Document ID:** AXIS-MYSQL-ARCH-001 (Part 07 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** Transactional vs. nontransactional engines, autocommit/implicit commit, pre-execution approval model  
**Part of:** [`00-index-and-scope.md`](00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

---

## 18. Storage-engine awareness

This is a major difference from PostgreSQL.

InnoDB is transactional. MySQL also supports nontransactional engines, and a transaction may touch both transactional and nontransactional data.

### Security consequence

A generic rule:

```text
EXECUTE -> hold -> rollback on rejection
```

is unsafe for nontransactional tables.

For nontransactional targets, AXIS MUST use:

```text
policy decision
      |
      +-- REQUIRE_APPROVAL --> wait BEFORE upstream execution
      |
      +-- ALLOW             --> execute
      +-- BLOCK             --> never execute
```

### Engine detection

AXIS SHOULD use metadata such as `INFORMATION_SCHEMA.TABLES.ENGINE` or equivalent verified metadata to determine target engine where the classifier can identify table targets.

### Mixed-engine statements

A statement touching both InnoDB and nontransactional tables is high risk because rollback semantics are not atomic across the whole operation.

Recommended classification:

```text
mixed transactional + nontransactional write
        => REQUIRE_APPROVAL / BLOCK according to policy
```

AXIS MUST NOT claim atomic rollback if the target set is not uniformly transactional.

---

## 19. Transactions, autocommit and implicit commits

### 19.1 Explicit transaction state

AXIS session state must track at least:

```text
autocommit
transaction_active
isolation_level (if relevant)
read_only transaction state (if observable)
savepoint state where needed
```

### 19.2 `COMMIT` / `ROLLBACK`

These are SQL transaction-control statements and can change the risk interpretation of preceding operations.

The audit event should link transaction-control events to the transaction/session identifier.

### 19.3 Implicit commit

MySQL contains statements that implicitly commit. DDL is the critical class.

Therefore AXIS MUST NOT model MySQL DDL as if it were PostgreSQL transactional DDL.

For an approval UI, a DDL approval SHOULD explicitly communicate:

> Executing this statement may commit preceding transaction work on the same session.

### 19.4 `START TRANSACTION`

Starting another transaction while one is active has MySQL-specific semantics and cannot be treated as a nested PostgreSQL transaction abstraction.

AXIS policy should track the real MySQL transaction state rather than invent nested transaction semantics.

---

## 20. Approval workflow — required MySQL design

### PostgreSQL-like unsafe assumption

Do not implement MySQL approval as:

```text
send statement upstream
wait for approval
ROLLBACK if rejected
```

This fails for nontransactional engines and is complicated by implicit commits.

### MySQL-safe approval model

```text
Client statement
      |
      v
Decode / classify
      |
      v
Policy decision
      |
      +------ ALLOW --------------------------+
      |                                       |
      +------ BLOCK -> return deny            |
      |                                       |
      +------ REQUIRE_APPROVAL                |
                  |                            |
                  v                            |
             HOLD STATEMENT                    |
                  |                            |
             approval result                  |
             /           \
          reject          approve
            |                 |
            v                 v
          deny            execute
```

The default AXIS approval semantics MUST therefore be **pre-execution** for MySQL.

### Approval timeout

If approval expires, AXIS MUST treat it as denial, not implicit allow.

### Connection while approval waits

The client connection may remain open while the request is pending, but AXIS MUST enforce bounded resources:

- maximum pending approvals per principal;
- maximum pending approvals per connection;
- maximum approval duration;
- timeout cleanup;
- cancellation on disconnect.

The client MUST NOT be allowed to bypass the pending request by reusing stale prepared state or opening a second execution path on the same session without a new policy decision.

---

<sub>**VARUX** — AXIS MySQL Architecture Specification · Part 07 of 15 · Document set `AXIS-MYSQL-ARCH-001` · varux.dev</sub>
