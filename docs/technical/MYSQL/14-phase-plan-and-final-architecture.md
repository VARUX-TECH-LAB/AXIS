# AXIS MySQL — Phase Plan, Final Architecture & Source-Backed Facts

**Document ID:** AXIS-MYSQL-ARCH-001 (Part 14 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** Phase A-H rollout plan, final architecture decision diagram, and the source-verified facts underpinning this specification  
**Part of:** [`00-index-and-scope.md`](./00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

---

## 45. Phase plan

### Phase A — Wire observer

Goal: parse packets and commands without policy enforcement.

Must prove:

- framing;
- sequence IDs;
- handshake;
- capabilities;
- auth state;
- command dispatch.

### Phase B — `COM_QUERY`

Add:

- text SQL parsing;
- multi-statement splitting;
- classifier;
- MySQL error forwarding;
- audit event type.

### Phase C — Prepared statements

Add:

- statement registry;
- `PREPARE -> EXECUTE -> CLOSE/RESET` state machine;
- binary parameter decoder;
- execute-time policy re-evaluation.

### Phase D — Session model

Add:

- `COM_INIT_DB`;
- `COM_RESET_CONNECTION`;
- SQL mode/charset tracking;
- transaction state tracking.

Keep `COM_CHANGE_USER` denied.

### Phase E — Transaction/storage safety

Add:

- storage-engine metadata;
- mixed-engine detection;
- implicit-commit classification;
- pre-execution approval semantics.

### Phase F — Security hardening

Add:

- LOCAL INFILE blocking;
- file-effect detection;
- DCL/process-control classes;
- replication denial;
- fuzzing / mutation tests.

### Phase G — Driver/ORM compatibility

Test at minimum:

- JDBC MySQL driver;
- common Java ORM behavior;
- Prisma MySQL connector;
- Python MySQL drivers;
- Go MySQL clients;
- .NET MySQL drivers.

The purpose is not to trust each driver but to identify which protocol paths each driver actually uses.

### Phase H — Pilot readiness

Only after raw evidence exists should AXIS publish:

- supported MySQL versions;
- supported authentication modes;
- supported drivers;
- known limitations;
- performance envelope;
- failure behavior;
- security posture.

---

## 46. Final architecture decision

The recommended AXIS MySQL design is:

```text
                    MYSQL CLIENT
                         |
                         v
              +----------------------+
              | AXIS MySQL Listener  |
              +----------------------+
                         |
            +------------+------------+
            |                         |
       TLS/Auth                  Packet Framer
            |                         |
            +------------+------------+
                         v
                 COM Dispatcher
                         |
        +----------------+----------------+
        |                |                |
    COM_QUERY       PREPARE/EXECUTE     Session cmds
        |                |                |
        +----------------+----------------+
                         v
                  Session Model
                         |
                  Policy Context
                         |
              +----------+----------+
              |                     |
           ALLOW              APPROVAL/BLOCK
              |                     |
              +----------+----------+
                         v
                  AXIS Upstream
                         |
                         v
                    MYSQL SERVER
```

The central rule is:

> **AXIS must enforce MySQL semantics before MySQL execution, while preserving a faithful, protocol-correct session on both sides.**

This means the MySQL implementation is its own protocol implementation, with shared AXIS policy/audit primitives above it.

---

## 47. Source-backed MySQL facts that informed this specification

The following were checked against current Oracle MySQL documentation during preparation of this document:

- MySQL classic protocol has explicit connection and command phases; command packets identify their command type in the first payload byte.
- `COM_STMT_EXECUTE` sends a statement ID and binary parameter values, which requires client-side statement state for a proxy.
- `caching_sha2_password` is the MySQL 8.4 default authentication plugin; `mysql_native_password` is deprecated/disabled by default in 8.4 and removed from the server in 9.0.
- MySQL supports account-level TLS requirements such as `REQUIRE SSL`, `REQUIRE X509`, `REQUIRE SUBJECT`, and `REQUIRE ISSUER`.
- InnoDB is transaction-safe; MySQL also supports nontransactional storage engines, so rollback cannot be assumed universally.
- Some MySQL statements cause implicit commits and some statements cannot be rolled back.
- `LOAD DATA LOCAL` has a client-host file-read security boundary and is controlled by local-infile capability/configuration.
- `SELECT ... INTO OUTFILE` and `SELECT ... INTO DUMPFILE` can write files on the server host.
- MySQL roles are privilege collections assigned to accounts and can be activated/defaulted as part of account/session authorization.
- MySQL now maintains two concurrently supported LTS lines — 8.4 LTS and 9.7 LTS (GA April 21, 2026) — each carrying Oracle's standard 5-year Premier + 3-year Extended support window.
- Innovation releases moved to calendar versioning (`YY.M`) starting with MySQL 26.7 (July 2026); MySQL 9.7 was the last sequentially numbered release.
- `default_authentication_plugin` was deprecated in MySQL 8.0.34 and is superseded by the `authentication_policy` system variable from MySQL 8.4 onward, which governs up to three ordered authentication factors per account.
- MySQL 8.4 and 9.7 support multifactor authentication (2FA/3FA), including WebAuthn passwordless authentication.

### References

1. Oracle MySQL 8.4 Reference Manual — Caching SHA-2 Pluggable Authentication  
   https://dev.mysql.com/doc/refman/8.4/en/caching-sha2-pluggable-authentication.html
2. Oracle MySQL 8.4 Reference Manual — Native Pluggable Authentication  
   https://dev.mysql.com/doc/refman/8.4/en/native-pluggable-authentication.html
3. Oracle MySQL protocol documentation — Command Phase  
   https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_command_phase.html
4. Oracle MySQL protocol documentation — COM_STMT_EXECUTE  
   https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_com_stmt_execute.html
5. Oracle MySQL 8.4 Reference Manual — Statements That Cannot Be Rolled Back  
   https://dev.mysql.com/doc/refman/8.4/en/cannot-roll-back.html
6. Oracle MySQL 8.4 Reference Manual — Statements That Cause an Implicit Commit  
   https://dev.mysql.com/doc/refman/8.4/en/implicit-commit.html
7. Oracle MySQL 8.4 Reference Manual — Security Considerations for LOAD DATA LOCAL  
   https://dev.mysql.com/doc/refman/8.4/en/load-data-local-security.html
8. Oracle MySQL 8.4 Reference Manual — SELECT ... INTO  
   https://dev.mysql.com/doc/refman/8.4/en/select-into.html
9. Oracle MySQL 8.4 Reference Manual — CREATE USER / TLS requirements  
   https://dev.mysql.com/doc/refman/8.4/en/create-user.html
10. Oracle MySQL 8.4 Reference Manual — Using Roles  
    https://dev.mysql.com/doc/refman/8.4/en/roles.html
11. Oracle MySQL 8.4 Reference Manual — Storage Engines  
    https://dev.mysql.com/doc/refman/8.4/en/storage-engines.html
12. Oracle MySQL Blog — MySQL Release Models: LTS, Innovation, and Single Release  
    https://blogs.oracle.com/mysql/mysql-release-models-lts-innovation-and-single-release
13. Oracle MySQL Blog — MySQL 9.7 LTS Is Here  
    https://blogs.oracle.com/mysql/mysql-9-7-lts-is-here-upgrade-and-modernize-on-a-stronger-community-edition
14. Oracle MySQL 8.4 Reference Manual — Pluggable Authentication (`authentication_policy`)  
    https://dev.mysql.com/doc/refman/8.4/en/pluggable-authentication.html
15. Oracle MySQL 8.4 Reference Manual — Multifactor Authentication  
    https://dev.mysql.com/doc/refman/8.4/en/multifactor-authentication.html

> **Verification note:** the facts in §2.2–§2.3 and §6.4, and references 12–15, were checked against Oracle's live MySQL documentation and blog on **August 31, 2026** — after the rest of this specification was originally drafted. They supersede any earlier version-baseline assumption elsewhere in this document set; where an older section still says "9.x" as an undifferentiated compatibility bucket, §2.2–§2.3 is the corrected reading.

---

<sub>**VARUX** — AXIS MySQL Architecture Specification · Part 14 of 15 · Document set `AXIS-MYSQL-ARCH-001` · varux.dev</sub>
