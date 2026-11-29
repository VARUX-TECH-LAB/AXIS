# AXIS MySQL — Session Identity & Scope

**Document ID:** AXIS-MYSQL-ARCH-001 (Part 04 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** COM_CHANGE_USER, COM_INIT_DB, account identity model, charset/SQL mode, session reset & pooling  
**Part of:** [`00-index-and-scope.md`](./00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

---

## 12. Session identity and `COM_CHANGE_USER`

`COM_CHANGE_USER` breaks the naive invariant:

```text
TCP connection == one MySQL identity forever
```

It can change the authenticated account while keeping the TCP connection.

### Recommended AXIS v1 behavior

**Reject `COM_CHANGE_USER` and require a new connection.**

Rationale:

- simplest identity invariant;
- clean audit-chain ownership;
- predictable policy scope;
- avoids cross-principal connection pooling ambiguity;
- avoids re-authentication bugs inside a long-lived socket.

The rejection MUST happen before the old identity is replaced.

If a future version supports it, it must create an explicit identity segment:

```text
connection 7
  identity segment A
     user=A
     scope=X
     audit chain segment A
  CHANGE_USER
  identity segment B
     user=B
     scope=Y
     audit chain segment B
```

A single undifferentiated audit identity for the entire socket is unsafe.

---

## 13. Database scope and `COM_INIT_DB`

MySQL can change the default database during an existing connection.

Therefore AXIS MUST represent the active database independently of the original handshake database.

### Scope transition

On successful `COM_INIT_DB`:

```text
old_database -> new_database
```

AXIS MUST:

1. validate the target database against policy;
2. forward only when permitted;
3. update session scope only after upstream confirms success;
4. record the transition in audit evidence.

### Important ordering rule

AXIS MUST NOT update local scope before upstream success. Otherwise a failed `USE`/`COM_INIT_DB` could leave the policy engine believing it is in a database the server never entered.

---

## 14. MySQL account identity model

A MySQL account is fundamentally represented as:

```text
'user'@'host'
```

The username alone is therefore insufficient as a complete identity key.

AXIS identity SHOULD include:

```text
principal_id
mysql_user
mysql_host_pattern / effective host identity where observable
auth_plugin
client_certificate_fingerprint
connection_id
session_segment_id
```

### Roles

MySQL roles are named privilege collections and can be assigned to users. Role activation is session-sensitive.

AXIS SHOULD record active-role state when it is relevant to policy decisions.

AXIS MUST NOT assume:

```text
same username => same effective privileges
```

because host matching and role state can differ.

---

## 21. Charset, collation and SQL mode

MySQL statement interpretation depends on session-level character-set and SQL-mode state.

Relevant session concepts include:

- `character_set_client`;
- `character_set_connection`;
- `character_set_results`;
- collation;
- `sql_mode`;
- time zone and other session variables where semantic policy depends on them.

### AXIS invariant

The classifier MUST know the current effective input character set before converting bytes into text for parsing.

AXIS MUST NOT do:

```text
raw bytes -> assume UTF-8 -> parse SQL
```

unless the connection contract itself guarantees UTF-8.

### Session changes

Statements such as `SET NAMES` and `SET SESSION sql_mode=...` modify the session context.

AXIS MUST update its local session model only after the upstream confirms a successful change.

A policy version should bind to both SQL semantics and session semantics where required.

---

## 22. Session-state reset and pooling

Connection pools may reuse a MySQL TCP connection.

`COM_RESET_CONNECTION` can reset session state without changing the MySQL user.

AXIS MUST treat it as a **security-relevant state transition**, not a no-op.

After a successful reset, AXIS MUST clear or reinitialize at least:

- active database scope;
- transaction state;
- prepared statements / statement registry;
- session variables maintained by AXIS;
- pending statement-specific protocol state;
- temporary policy context;
- any cached metadata whose validity depends on session state.

The exact reset semantics must follow the upstream MySQL protocol behavior actually implemented by the target version.

---

<sub>**VARUX** — AXIS MySQL Architecture Specification · Part 04 of 15 · Document set `AXIS-MYSQL-ARCH-001` · varux.dev</sub>
