# AXIS MySQL — Dangerous Constructs & Security Boundaries

**Document ID:** AXIS-MYSQL-ARCH-001 (Part 06 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** OUTFILE/DUMPFILE, LOAD DATA LOCAL INFILE, CALL, replication, admin commands, file-system effects, non-negotiable security invariants  
**Part of:** [`00-index-and-scope.md`](./00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

---

## 17. Dangerous MySQL-specific SQL constructs

### 17.1 `SELECT ... INTO OUTFILE`

Writes query results to a file on the MySQL server host.

AXIS MUST NOT classify it as a normal read.

Recommended default:

```text
FILE_IO + DATA_EXPORT => REQUIRE_APPROVAL or BLOCK
```

The server also applies its own `secure_file_priv` and file-system rules; AXIS should treat those as upstream enforcement, not as a substitute for AXIS policy.

### 17.2 `SELECT ... INTO DUMPFILE`

Writes one row/value to a file without normal result formatting and is a high-risk file-write primitive.

Default AXIS recommendation: `BLOCK` unless a tightly-scoped policy explicitly permits it.

### 17.3 `LOAD DATA`

Server-side loading is a data-ingestion write operation and must be classified separately from ordinary INSERT.

### 17.4 `LOAD DATA LOCAL INFILE`

This creates a client-file transfer boundary. It is not merely “insert data.”

AXIS v1 recommendation:

- upstream AXIS MySQL client capability: `LOCAL_INFILE` MUST be disabled;
- downstream clients: AXIS SHOULD reject LOCAL INFILE by default;
- any future exception must be path-scoped, capability-scoped, and audited.

### 17.5 `CALL`

A `CALL` exposes only the routine invocation at the wire SQL layer. AXIS cannot inherently see the complete internal routine body, its triggers, or every nested statement through the same client request.

Therefore v1 should treat `CALL` as an opaque high-risk operation:

```text
CALL => REQUIRE_APPROVAL by default
```

A future allowlist may permit specific known-safe routines.

### 17.6 Trigger side effects

A permitted INSERT/UPDATE/DELETE can trigger additional server-side changes.

AXIS policy must be explicit about this blind spot:

> AXIS evaluates the client-visible request; it does not claim complete introspection of server-side trigger effects.

---

## 23. Local file loading boundary

`LOAD DATA LOCAL INFILE` can cause the client to send a local file requested by the server.

This is dangerous for a proxy because AXIS sits between a client and a server and therefore participates in both trust boundaries.

### Upstream leg requirement

AXIS's own MySQL client implementation MUST NOT advertise local-file capability upstream unless explicitly designed and tested.

### Downstream leg recommendation

AXIS SHOULD disable downstream LOCAL capability in v1.

### Threat model

```text
Client filesystem
      |
      | LOCAL file transfer
      v
    AXIS
      |
      v
MySQL server
```

The security policy must explicitly state who is allowed to cause a local file read and where that data can go.

---

## 24. Replication protocol boundary

Commands such as `COM_BINLOG_DUMP` represent a different data-plane mode.

An application-layer SQL gate must not accidentally treat a replication stream as ordinary query traffic.

### v1 behavior

`COM_BINLOG_DUMP` and replication-registration operations SHOULD be rejected.

The audit event should identify the protocol command and reason:

```text
unsupported_protocol_mode = replication
```

Supporting replication later would require a separate threat model, policy model, and evidence model.

---

## 25. Administrative / process-control commands

MySQL includes protocol-level commands capable of inspecting or affecting other sessions.

Examples include process information and process kill functionality.

These MUST NOT automatically inherit “SQL SELECT/WRITE” policy behavior.

Recommended default:

```text
cross-session inspection/control => BLOCK
```

A future policy may grant narrowly scoped administrative capability to dedicated principals.

---

## 32. File-system and server-side effects

AXIS must recognize that MySQL SQL can cause effects outside tables:

- file writes (`OUTFILE`, `DUMPFILE`);
- client file reads (`LOCAL INFILE`);
- administrative session control;
- server configuration/session state changes;
- routine side effects.

The policy taxonomy therefore needs an **effect dimension**, not just SQL verb classes.

Example:

```text
operation = SELECT
row_effect = READ
external_effect = SERVER_FILE_WRITE
risk = HIGH
```

---

## 37. Security invariants — non-negotiable

### Identity invariants

- `COM_CHANGE_USER` cannot silently change AXIS identity.
- An audit record must have a unique identity segment.
- Upstream MySQL identity must be traceable to the AXIS principal mapping.

### Scope invariants

- Active database changes only after successful upstream confirmation.
- `COM_RESET_CONNECTION` invalidates stale session-dependent policy state.

### Execution invariants

- `COM_STMT_EXECUTE` cannot execute without a valid statement registry entry.
- Every executable statement reaches policy.
- Approval-required statements do not reach upstream before approval.
- Unknown commands cannot bypass the classifier.

### Transaction invariants

- AXIS never claims rollback safety for nontransactional data.
- DDL is not treated as fully rollbackable PostgreSQL-style work.
- Mixed-engine transactions are treated as reduced-atomicity operations.

### File invariants

- `LOCAL INFILE` is disabled in the AXIS upstream client by default.
- `OUTFILE`/`DUMPFILE` are not classified as ordinary reads.

### Audit invariants

- Audit records are append-only/hash-linked.
- Decision and upstream outcome are separately represented.
- Secrets are never logged.

---

<sub>**VARUX** — AXIS MySQL Architecture Specification · Part 06 of 15 · Document set `AXIS-MYSQL-ARCH-001` · varux.dev</sub>
