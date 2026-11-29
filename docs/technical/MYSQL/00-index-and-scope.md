# AXIS — MySQL Architecture, Wire Protocol, Security Boundaries & Behavior Specification

**Document ID:** AXIS-MYSQL-ARCH-001 (Part 00 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** Index — Executive statement, reference model, version baseline  
**Part of:** [`00-index-and-scope.md`](./00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

---

## 0. Executive statement

AXIS MySQL support is **not** a PostgreSQL SQL-dialect adapter. The security boundary moves down into a MySQL-specific connection state machine and command dispatcher.

The MySQL path MUST understand, at minimum:

1. packet framing and sequence IDs;
2. connection-phase capability negotiation;
3. TLS upgrade and authentication-plugin negotiation;
4. MySQL `COM_*` command dispatch;
5. text-protocol and prepared-statement/binary-protocol execution;
6. statement-ID lifecycle;
7. mutable session database and session variables;
8. MySQL transaction/autocommit/implicit-commit semantics;
9. storage-engine transactionality;
10. MySQL privilege/account identity semantics (`'user'@'host'`, roles, grants);
11. MySQL-specific dangerous statements and protocol operations;
12. an audit model that records MySQL-specific state without pretending it is PostgreSQL state.

The current project draft already identifies the major breakpoints: connection identity can change with `COM_CHANGE_USER`, database scope can change with `COM_INIT_DB`, transaction rollback depends on storage engine, DDL may implicitly commit, `SELECT ... INTO OUTFILE/DUMPFILE` is a write/exfiltration surface, `CALL` is opaque to a wire proxy, `LOAD DATA LOCAL INFILE` has a client-file security boundary, and replication commands need a different threat model.

---
## 1. Reference model: what AXIS is supposed to do

AXIS remains a deterministic pre-execution database gate:

```text
Application / ORM / Driver
          |
          | MySQL classic protocol
          v
+---------------------------+
| AXIS MySQL Listener       |
|                           |
|  TLS / Auth State Machine |
|  Packet Framer            |
|  COM Dispatcher           |
|  Session State            |
|  Prepared-Statement Map   |
|  SQL Classifier           |
|  Policy Engine            |
|  Approval Gate             |
|  Audit / Evidence         |
+---------------------------+
          |
          | MySQL classic protocol
          v
     MySQL Server
```

The important invariant is:

> **No statement is forwarded to upstream solely because it looks syntactically valid. Every executable operation must cross a deterministic policy decision point.**

For MySQL this decision point is not always a packet containing SQL text. `COM_STMT_EXECUTE`, for example, refers to a previously prepared statement by ID and sends parameter values separately. AXIS therefore has to bind protocol state to policy state.

---
## 2. Version baseline and compatibility policy

### 2.1 Primary baseline

Use **MySQL 8.4 LTS** as the first-class compatibility target. MySQL 8.4 uses `caching_sha2_password` as its default authentication plugin and has `mysql_native_password` disabled by default. `mysql_native_password` is removed from the server in MySQL 9.0. Therefore AXIS MUST NOT design its authentication layer around native-password being universally available.

### 2.2 Second LTS line: MySQL 9.7

> **VARUX correction (verified against Oracle's current release notes, August 2026):** the original draft treated everything past 8.4 as a single undifferentiated "9.x" compatibility bucket. That is no longer accurate.

Oracle has since shipped a second LTS series, **MySQL 9.7 LTS**, GA'd April 21, 2026. MySQL Server releases under active production support are now **8.4 LTS and 9.7 LTS concurrently** — 9.7 is not a later innovation release to be treated as a compatibility afterthought; it is a second first-class, long-term target carrying Oracle's standard Lifetime Support Policy window (5 years Premier + 3 years Extended support), same as 8.4.

MySQL 9.7 LTS also moves capabilities into Community Edition that were previously Enterprise-only (Replication Applier Metrics, Group Replication Flow Control Statistics / Resource Manager / Primary Election, Telemetry), and adds OpenID authentication, in-database JavaScript stored programs, and a Hypergraph query optimizer. None of this changes the wire protocol contract AXIS enforces, but AXIS MUST NOT assume behavioral parity between 8.4 and 9.7 at the SQL or session-variable level merely because both are LTS.

### 2.3 Calendar-versioned Innovation releases (MySQL 26.x)

Starting with the July 2026 release, MySQL Innovation releases abandoned sequential numbering (9.0, 9.1 … 9.7) for calendar versioning in `YY.M` format. **MySQL 9.7 was the final release on the old sequential scheme.** The first calendar-versioned Innovation release is **MySQL 26.7** (July 2026); the next is scheduled as MySQL 26.10 (October 2026), and further Innovation releases will continue quarterly under this scheme.

AXIS MUST treat this as a naming-scheme change, not a version-compatibility signal. Updated compatibility profile set:

- `mysql_8_4_lts` — first-class supported profile, own explicit test matrix;
- `mysql_9_7_lts` — first-class supported profile, own explicit test matrix (added per 2.2);
- `mysql_26_x_innovation` — compatibility profile only, re-verified per quarterly Innovation release, since Innovation releases can carry behavior changes (deprecated-feature removal, SQL-standard-alignment shifts) that an LTS line will not;
- unsupported / unknown server versions, or any version string AXIS cannot parse against this scheme — fail closed for features AXIS cannot safely characterize.

### 2.4 Compatibility rule

AXIS MUST NOT infer that behavior observed on one LTS line (or one Innovation release) is identical on another merely because the wire protocol is broadly compatible. Each profile requires its own evidence per Section 43 (Evidence requirements).

### 2.5 Server family scope

`MySQL` and `MariaDB` MUST be treated as separate protocol/product compatibility families. A connection identifying itself as a MariaDB server MUST NOT silently enter the MySQL policy profile unless AXIS has a dedicated verified MariaDB profile.

---
## Document set

This specification was delivered as one 1,780-line file and has been split into 15 focused documents for readability, review, and independent versioning. All 15 share the document ID prefix `AXIS-MYSQL-ARCH-001` and the status/scope stated above. Read this index first, then the part relevant to what you're working on.

| Part | File | Covers |
|---|---|---|
| 00 | `00-index-and-scope.md` | This file — executive statement, reference model, version baseline |
| 01 | `01-wire-protocol-and-connection-lifecycle.md` | Packet framing, sequence IDs, connection state machine |
| 02 | `02-tls-auth-and-capability-negotiation.md` | mTLS, authentication plugins (incl. MFA), capability negotiation |
| 03 | `03-command-dispatch-and-query-execution.md` | Command dispatcher, `COM_QUERY`, prepared statements, result protocol |
| 04 | `04-session-identity-and-scope.md` | `COM_CHANGE_USER`, `COM_INIT_DB`, account identity, charset/SQL mode, session reset |
| 05 | `05-authorization-and-classification.md` | AXIS policy vs. MySQL grants, SQL classification taxonomy, decision ordering |
| 06 | `06-dangerous-constructs-and-security-boundaries.md` | `OUTFILE`/`DUMPFILE`, `LOAD DATA LOCAL`, replication, admin commands, security invariants |
| 07 | `07-storage-engine-transactions-and-approval.md` | Storage-engine awareness, transactions/implicit commit, approval workflow |
| 08 | `08-audit-evidence-and-error-handling.md` | Audit envelope schema, error-class taxonomy |
| 09 | `09-metadata-routines-and-grants.md` | Metadata caching, stored routines/DEFINER, `GRANT`/role changes |
| 10 | `10-performance-and-resource-limits.md` | Compression, backpressure, connection multiplexing, resource limits |
| 11 | `11-v1-scope-and-behavior-matrix.md` | Full v1 support matrix, known limitations |
| 12 | `12-rust-implementation-architecture.md` | `axis-core`/`protocol-mysql` crate boundary, policy evaluation object |
| 13 | `13-testing-mutation-and-evidence.md` | Test pyramid, mutation/negative testing, evidence requirements |
| 14 | `14-phase-plan-and-final-architecture.md` | Phase A–H rollout plan, final architecture diagram, source-backed facts |

## Provenance

The uploaded draft `AXIS-MySQL-Protocol-Boundaries.md` was the initial architectural analysis. This document set reorganizes those findings into an implementation-oriented contract: what AXIS must know, what AXIS must reject, where policy must run, what session state must be tracked, and what must be proven with evidence before a MySQL feature is marked supported.

The original draft explicitly warned that it was an architectural analysis rather than a code-level verification, and that implementation must be cross-checked against the actual classifier, policy engine, audit writer, and mTLS modules. **That warning remains in force across all 15 parts.**

**Implementation status at document generation:** not claimed complete. This is the design/reference baseline for the MySQL implementation and verification work — see Part 11 for the exact v1 support matrix and Part 13 for the evidence bar each claim must clear.

---

<sub>**VARUX** — AXIS MySQL Architecture Specification · Part 00 of 15 · Document set `AXIS-MYSQL-ARCH-001` · varux.dev</sub>
