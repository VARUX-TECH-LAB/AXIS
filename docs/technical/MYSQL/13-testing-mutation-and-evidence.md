# AXIS MySQL — Testing, Mutation & Evidence Requirements

**Document ID:** AXIS-MYSQL-ARCH-001 (Part 13 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** Ten-layer test pyramid, mandatory protocol/security/state/approval vectors, mutation testing, evidence bar  
**Part of:** [`00-index-and-scope.md`](./00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

---

## 41. Testing strategy

Do not consider MySQL support complete because a normal `SELECT 1` works.

The test pyramid should be:

```text
Layer 1: packet/framing vectors
Layer 2: connection/auth state machine
Layer 3: command dispatch
Layer 4: SQL classifier
Layer 5: prepared registry
Layer 6: session-state transitions
Layer 7: transaction/engine semantics
Layer 8: security abuse cases
Layer 9: ORM/driver compatibility
Layer 10: end-to-end evidence verification
```

### 41.1 Mandatory protocol vectors

- split packet across TCP reads;
- maximum payload boundary;
- malformed length;
- sequence mismatch;
- auth switch;
- TLS upgrade;
- capability mismatch;
- multi-statement capability on/off;
- prepared statement with zero parameters;
- prepared statement with many parameter types;
- long data;
- statement close/reset;
- connection reset;
- database switch;
- unsupported command.

### 41.2 Mandatory security vectors

- `SELECT ... INTO OUTFILE` must never classify as READ-only;
- `INTO DUMPFILE` must be blocked/approved;
- `LOAD DATA LOCAL INFILE` must be denied by default;
- `COM_CHANGE_USER` must not switch policy identity;
- replication commands must be rejected;
- cross-session process commands must be rejected;
- `CALL` must follow opaque-routine policy;
- mixed-engine write must not claim rollback safety.

### 41.3 Mandatory state vectors

```text
USE db1
 -> policy scope=db1
USE db2
 -> policy scope=db2 only after upstream success
RESET CONNECTION
 -> clear prepared registry + reset session model
```

### 41.4 Approval vectors

```text
REQUIRE_APPROVAL
  -> statement is NOT forwarded before approval
reject
  -> no upstream mutation
approve
  -> exactly one execution
```

The harness must detect duplicate execution as a failure.

---

## 42. Mutation and negative testing

The MySQL harness should include deliberate mutations of:

- packet sequence ID;
- packet length;
- command byte;
- statement ID;
- prepared registry lookup;
- active database state;
- charset state;
- engine metadata;
- approval state;
- audit previous-hash;
- identity segment;
- capability flags.

A mutation that lets an operation reach upstream without a corresponding policy event is a **critical failure**.

---

## 43. Evidence requirements

AXIS should apply the existing “no raw evidence, no PASS” discipline to MySQL.

For each claimed feature, store:

```text
scenario_id
client/driver
MySQL version
AXIS version / commit
capability set
TLS mode
auth plugin
exact command class
policy decision
upstream result
audit event id
verification result
```

Examples of weak evidence that do NOT prove support:

```text
“MySQL connection succeeded.”
“SELECT 1 worked.”
“Prisma connected.”
```

Examples of strong evidence:

```text
Prepared UPDATE via COM_STMT_PREPARE + COM_STMT_EXECUTE
 -> policy evaluated twice at the defined boundaries
 -> one upstream execution
 -> audit chain verified
 -> deny mutation test prevented execution
```

---

<sub>**VARUX** — AXIS MySQL Architecture Specification · Part 13 of 15 · Document set `AXIS-MYSQL-ARCH-001` · varux.dev</sub>
