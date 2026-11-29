# AXIS MySQL — Metadata, Stored Routines & Grants

**Document ID:** AXIS-MYSQL-ARCH-001 (Part 09 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** Metadata caching rules, DEFINER/INVOKER routines, GRANT/role changes as control-plane events  
**Part of:** [`00-index-and-scope.md`](./00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

---

## 29. Metadata strategy

Metadata can come from:

- SQL text;
- `INFORMATION_SCHEMA`;
- explicit `SHOW` statements;
- prepared statement metadata;
- cached server metadata.

### Cache rules

Metadata caches MUST have:

- a scope key;
- an invalidation strategy;
- bounded memory;
- a freshness policy;
- a clear audit relationship when stale metadata affects a decision.

AXIS MUST NOT cache storage-engine or privilege metadata indefinitely.

Schema changes and grants can occur outside the proxy's direct visibility.

For high-security modes, metadata SHOULD be refreshed when a policy decision depends on it and the cache is stale.

---

## 30. Stored routines, DEFINER and INVOKER

A stored routine can execute with security context different from the immediate caller, depending on its definition.

Therefore:

```text
CALL safe_name()
```

does not automatically prove:

```text
routine_effects == safe
```

AXIS's v1 policy should therefore include:

```text
routine_call = opaque_server_side_execution
```

Recommended controls:

1. deny by default;
2. optional procedure allowlist;
3. record routine name and database;
4. record caller identity;
5. document that routine internals are not fully wire-visible.

Trigger and event scheduler effects carry the same transparency limitation.

---

## 31. MySQL `GRANT` / role changes as control-plane events

Statements such as:

```sql
GRANT ...
REVOKE ...
CREATE USER ...
ALTER USER ...
CREATE ROLE ...
DROP ROLE ...
SET DEFAULT ROLE ...
```

are not ordinary application CRUD.

They affect authorization state and therefore deserve a privileged policy class:

```text
DCL / IDENTITY_CONTROL
```

Recommended v1 default:

```text
BLOCK or REQUIRE_APPROVAL
```

AXIS should not assume that a successful DCL statement is merely a “write.” It changes the future meaning of other statements.

---

<sub>**VARUX** — AXIS MySQL Architecture Specification · Part 09 of 15 · Document set `AXIS-MYSQL-ARCH-001` · varux.dev</sub>
