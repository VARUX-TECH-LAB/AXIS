# AXIS MySQL — Performance & Resource Limits

**Document ID:** AXIS-MYSQL-ARCH-001 (Part 10 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** Compression handling, backpressure/pipelining, connection multiplexing rule, resource-limit requirements  
**Part of:** [`00-index-and-scope.md`](./00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

---

## 33. Compression

The MySQL protocol can use transport compression.

AXIS must define whether compression is:

- terminated at AXIS and decoded there; or
- transparently forwarded without inspection.

For an enforcement proxy, AXIS MUST decode enough to reach the command/payload before classification. A future compressed transport must therefore be integrated below the command dispatcher, not around it.

Compressed traffic MUST NOT create a bypass where AXIS forwards opaque compressed command streams without inspection.

---

## 34. Backpressure and pipelining

Clients and drivers may send protocol traffic faster than AXIS can decide it.

AXIS MUST:

- bound unread input;
- avoid reading unbounded future commands while a prior approval is pending;
- maintain correct protocol ordering;
- prevent a client from queueing multiple state transitions behind a pending decision that changes session scope.

For stateful commands, AXIS SHOULD enforce:

```text
at most one unresolved security-critical execution transition per session
```

unless the protocol implementation can prove ordering and isolation.

---

## 35. Connection multiplexing rule

AXIS v1 SHOULD use:

```text
1 downstream MySQL TCP connection
        <->
1 logical AXIS MySQL session
        <->
1 upstream MySQL connection
```

Do not multiplex unrelated client identities over a single upstream connection in v1.

Prepared statement IDs, session variables, temporary tables, transactions, locks, and active database are connection/session-local concepts. Multiplexing them incorrectly is a security defect, not merely a performance issue.

---

## 36. Resource-limit requirements

MySQL support MUST have explicit limits for:

- maximum packet size accepted;
- maximum logical query size;
- maximum prepared-statement registry size;
- maximum long-data accumulation per statement;
- maximum concurrent sessions;
- maximum pending approvals;
- maximum metadata cache size;
- maximum connection idle time if configured;
- maximum statement execution time if AXIS policy supports timeout enforcement.

Every limit must have a deterministic failure behavior.

Silent truncation is prohibited.

---

<sub>**VARUX** — AXIS MySQL Architecture Specification · Part 10 of 15 · Document set `AXIS-MYSQL-ARCH-001` · varux.dev</sub>
