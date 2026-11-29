# AXIS MySQL — Audit Schema & Error Handling

**Document ID:** AXIS-MYSQL-ARCH-001 (Part 08 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** Cryptographic audit envelope, MySQL-specific audit fields, three-way error classification  
**Part of:** [`00-index-and-scope.md`](./00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

---

## 26. Audit and evidence schema

AXIS should keep a shared cryptographic audit envelope while separating protocol-specific details.

### 26.1 Common envelope

```json
{
  "event_id": "...",
  "timestamp": "...",
  "protocol": "mysql",
  "session_id": "...",
  "identity_segment": "...",
  "principal": "...",
  "decision": "ALLOW|BLOCK|REQUIRE_APPROVAL",
  "policy_version": "...",
  "statement_digest": "...",
  "previous_hash": "...",
  "event_hash": "...",
  "signature": "..."
}
```

### 26.2 MySQL-specific fields

```json
{
  "server_version": "...",
  "mysql_connection_id": 123,
  "command": "COM_QUERY",
  "mysql_statement_id": null,
  "active_database": "app",
  "auth_plugin": "caching_sha2_password",
  "tls": true,
  "client_cert_fingerprint": "...",
  "effective_capabilities": ["..."],
  "character_set_client": "utf8mb4",
  "sql_mode": "...",
  "transaction_state": "ACTIVE|IDLE",
  "autocommit": true,
  "target_engines": ["InnoDB"]
}
```

Sensitive fields MUST be redacted or hashed according to the AXIS audit privacy policy.

### 26.3 Upstream result

Every execution event should eventually be linkable to:

```text
axis_decision
upstream_success/failure
mysql_error_code
sqlstate
rows_affected (when available)
last_insert_id (when policy/audit permits)
```

Never assume a MySQL error code is equivalent to a PostgreSQL SQLSTATE.

---

## 27. Error handling

AXIS must distinguish three classes:

### A. AXIS protocol/policy rejection

AXIS itself rejected the request.

Example reason:

```text
MYSQL_COMMAND_UNSUPPORTED
MYSQL_LOCAL_INFILE_DISABLED
MYSQL_REPLICATION_COMMAND_DENIED
MYSQL_POLICY_BLOCK
MYSQL_APPROVAL_REQUIRED
```

### B. Upstream authentication failure

MySQL rejected authentication.

### C. Upstream SQL execution failure

MySQL parsed/executed the request and returned an error.

These three events MUST NOT collapse into one generic “query failed” audit record.

---

<sub>**VARUX** — AXIS MySQL Architecture Specification · Part 08 of 15 · Document set `AXIS-MYSQL-ARCH-001` · varux.dev</sub>
