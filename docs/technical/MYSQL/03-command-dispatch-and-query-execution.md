# AXIS MySQL — Command Dispatch & Query Execution

**Document ID:** AXIS-MYSQL-ARCH-001 (Part 03 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** COM dispatcher, COM_QUERY text path, prepared-statement architecture, result protocol  
**Part of:** [`00-index-and-scope.md`](./00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

---

## 8. Command dispatcher

During the command phase the first payload byte identifies the MySQL command.

The command dispatcher is the first enforcement layer after packet decoding.

| Command family | Examples | AXIS default |
|---|---|---|
| SQL text | `COM_QUERY` | decode + classify |
| Prepared | `COM_STMT_PREPARE` | parse + registry |
| Prepared execute | `COM_STMT_EXECUTE` | lookup + bind + classify |
| Prepared lifecycle | `COM_STMT_CLOSE`, `COM_STMT_RESET` | allow + state update |
| Long parameters | `COM_STMT_SEND_LONG_DATA` | state update; execute is decision point |
| Cursor fetch | `COM_STMT_FETCH` | deny in v1 unless implemented |
| Database scope | `COM_INIT_DB` | policy-controlled scope transition |
| Identity | `COM_CHANGE_USER` | deny in v1 recommended |
| Session reset | `COM_RESET_CONNECTION` | allow + full session-state reset |
| Ping | `COM_PING` | allow, audit minimally |
| Process control | `COM_PROCESS_KILL` etc. | deny or require elevated policy |
| Field metadata | `COM_FIELD_LIST` | explicit metadata policy |
| Replication | `COM_BINLOG_DUMP`, registration | deny in v1 |
| Close | `COM_QUIT` | allow |

AXIS MUST NOT treat an unknown command code as harmless. Unknown/unsupported command codes MUST result in a deterministic protocol error and connection close or a documented deny response, depending on protocol safety.

---

## 9. `COM_QUERY`: text SQL path

`COM_QUERY` is the main statement path.

AXIS MUST:

1. decode the command packet;
2. recover SQL text using the current client-character-set assumptions;
3. split multiple statements only when multi-statements are actually enabled;
4. parse/classify each statement independently;
5. evaluate policy for each statement;
6. preserve exact statement ordering;
7. forward only if every required policy condition is satisfied.

### Multi-statement invariant

For:

```sql
UPDATE a SET x = 1; SELECT * FROM a; DELETE FROM b;
```

AXIS MUST create three decision points. It MUST NOT produce one coarse “query allowed” decision for the entire payload.

A denied third statement MUST NOT be bypassed because the first statement was allowed.

---

## 10. Prepared statement architecture

This is one of the most important MySQL-specific components.

MySQL's classic prepared-statement flow is approximately:

```text
COM_STMT_PREPARE(SQL text)
        |
        v
 upstream PREPARE
        |
        +--> statement_id
        +--> parameter metadata
        +--> result metadata
        |
        v
 AXIS prepared registry
        |
        v
COM_STMT_EXECUTE(statement_id, binary params)
```

`COM_STMT_EXECUTE` carries the statement ID and typed binary parameter values; the SQL text is not repeated in the execute command.

### 10.1 Registry

Per downstream AXIS session, maintain a mapping similar to:

```text
Client statement ID
        -> canonical SQL
        -> parsed policy representation
        -> parameter metadata
        -> result metadata
        -> preparation timestamp
        -> session scope at prepare
        -> current validity
```

The registry MUST be connection-local unless AXIS introduces an explicit namespace for prepared IDs.

### 10.2 Prepare-time policy

At `COM_STMT_PREPARE`, AXIS MUST parse/classify the SQL and assign a policy identity.

Preparing a dangerous statement MUST NOT be equivalent to executing it.

Recommended rule:

- PREPARE policy determines whether the statement is eligible for execution;
- EXECUTE policy re-checks the statement against current session scope and current policy version;
- parameter-sensitive rules are evaluated using the actual execute-time parameters where policy requires them.

### 10.3 Execute-time policy

AXIS MUST NOT simply say:

> “This statement was allowed when prepared, therefore every later execute is allowed.”

The execute-time context can change through:

- active database changes;
- roles/session settings;
- transaction state;
- policy version changes;
- parameter values;
- session reset/change-user events.

Therefore `COM_STMT_EXECUTE` MUST re-evaluate the relevant policy context.

### 10.4 Close/reset

`COM_STMT_CLOSE` MUST remove the registry entry.

`COM_STMT_RESET` MUST reset per-statement parameter state as defined by the protocol and MUST NOT leave stale parameter metadata in AXIS.

`COM_STMT_SEND_LONG_DATA` MUST accumulate state only for the targeted statement ID; the final security decision belongs to execution, not to an isolated chunk.

### 10.5 Cursor mode

`COM_STMT_FETCH` introduces a cursor-oriented execution mode. Because this was already a known limitation class on the PostgreSQL side, MySQL v1 SHOULD deny cursor fetch until a complete protocol state model exists.

---

## 11. Text vs binary result protocol

AXIS must be able to forward without corrupting either:

- text-protocol result sets;
- binary-protocol prepared-statement result sets.

The proxy MUST NOT decode and re-encode values unnecessarily. Prefer lossless framing-aware forwarding once the policy decision has been made.

### Audit implication

The audit record should store semantic information (statement digest, decision, identity, scope, metadata) rather than full result payloads by default.

Result payload logging SHOULD be off by default because result rows may contain secrets or personal data.

---

<sub>**VARUX** — AXIS MySQL Architecture Specification · Part 03 of 15 · Document set `AXIS-MYSQL-ARCH-001` · varux.dev</sub>
