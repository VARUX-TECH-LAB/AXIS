# AXIS MySQL — Storage Engines, Transactions & Approval Workflow

**Document ID:** AXIS-MYSQL-ARCH-001 (Part 07 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** Transactional vs. nontransactional engines, autocommit/implicit commit, pre-execution approval model  
**Part of:** [`00-index-and-scope.md`](./00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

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
