# AXIS MySQL — Rust Implementation Architecture

**Document ID:** AXIS-MYSQL-ARCH-001 (Part 12 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** axis-core / protocol-mysql crate boundary, protocol-neutral trait, normalized policy evaluation object  
**Part of:** [`00-index-and-scope.md`](./00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

---

## 39. Implementation architecture in Rust

The existing PG implementation should not be copied line-for-line.

A clean protocol-neutral boundary is:

```text
axis-core
  |
  +-- policy
  +-- audit
  +-- identity
  +-- approval
  +-- session model
  |
  +-- protocol-pg
  |     +-- pg framing
  |     +-- pg startup/auth
  |     +-- pg extended query
  |     +-- pg result/error
  |
  +-- protocol-mysql
        +-- mysql framing
        +-- mysql connection phase
        +-- capability negotiation
        +-- auth state machine
        +-- command dispatcher
        +-- prepared registry
        +-- session state
        +-- text/binary result forwarding
        +-- mysql error encoding
```

### Protocol-neutral interface

A useful abstraction is:

```rust
trait DatabaseProtocolSession {
    type Command;
    type SessionState;
    type Error;

    fn decode_command(...);
    fn classify_boundary(...);
    fn apply_state_transition(...);
    fn encode_error(...);
}
```

The policy engine should receive a normalized semantic request rather than raw PG or MySQL packets:

```text
ProtocolRequest {
    protocol: Mysql,
    principal,
    identity_segment,
    command_kind,
    statement_digest,
    parsed_operation,
    target_objects,
    database_scope,
    transaction_state,
    engine_facts,
    session_facts,
}
```

This permits shared AXIS policy/audit logic without pretending the wire protocols are identical.

---

## 40. MySQL policy evaluation object

Recommended normalized object:

```text
MysqlRequestContext {
  session_id
  identity_segment
  mysql_connection_id
  mysql_user
  mysql_host_context
  auth_plugin
  tls_state
  active_database
  sql_mode
  charset_client
  autocommit
  transaction_state
  command
  statement_id?
  statement_sql?
  parsed_class
  target_databases
  target_tables
  target_columns
  target_engines
  external_effects
  effective_capabilities
  policy_version
}
```

The context should be deterministic and serializable for evidence testing.

---

<sub>**VARUX** — AXIS MySQL Architecture Specification · Part 12 of 15 · Document set `AXIS-MYSQL-ARCH-001` · varux.dev</sub>
