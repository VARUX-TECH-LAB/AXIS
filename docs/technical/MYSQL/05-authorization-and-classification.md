# AXIS MySQL — Authorization & SQL Classification

**Document ID:** AXIS-MYSQL-ARCH-001 (Part 05 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** AXIS policy vs. native MySQL authorization, classification taxonomy, policy decision ordering  
**Part of:** [`00-index-and-scope.md`](./00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

---

## 15. SQL authorization vs AXIS policy

There are two authorization systems in play:

```text
MySQL native authorization
        |
        | GRANT / roles / account rules
        v
     MySQL Server

AXIS policy authorization
        |
        | deterministic risk / tenant / workflow rules
        v
      AXIS Gate
```

AXIS is an additional control plane, not a replacement for MySQL grants.

### Fail-closed principle

An AXIS ALLOW does **not** imply the MySQL server will succeed.

A MySQL server rejection does **not** retroactively make AXIS's earlier ALLOW decision incorrect.

The audit model must record both:

- `axis_decision`;
- `upstream_result`.

---

## 16. SQL classification taxonomy

AXIS should classify MySQL operations semantically rather than by the first keyword alone.

Recommended base categories:

```text
READ
WRITE
DDL
DCL
TRANSACTION_CONTROL
SESSION_CONTROL
ADMINISTRATIVE
FILE_IO
ROUTINE_CALL
REPLICATION
PROCESS_CONTROL
UNSUPPORTED
```

A statement may carry multiple risk labels.

Example:

```sql
SELECT ... INTO OUTFILE '/tmp/x'
```

Semantic labels:

```text
READ_ORIGIN = SELECT
EFFECT = SERVER_FILE_WRITE
RISK = DATA_EXFILTRATION / FILE_IO
```

Final policy classification MUST use the higher-risk semantic effect.

---

## 28. Policy decision ordering

The deterministic order should be:

```text
1. Validate protocol state
2. Validate packet framing
3. Validate command support
4. Validate security-sensitive capability/state
5. Decode statement / prepared reference
6. Resolve session context
7. Resolve identity context
8. Resolve target metadata when policy requires it
9. Classify operation
10. Evaluate policy
11. Apply approval requirement if needed
12. Forward only after approval
13. Record upstream result
14. Advance state only after successful state transition
```

The most important invariant is step 14:

> Local AXIS state must never advance to a state that upstream has not confirmed.

---

<sub>**VARUX** — AXIS MySQL Architecture Specification · Part 05 of 15 · Document set `AXIS-MYSQL-ARCH-001` · varux.dev</sub>
