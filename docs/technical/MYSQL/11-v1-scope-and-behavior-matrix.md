# AXIS MySQL — v1 Scope, Behavior Matrix & Known Limitations

**Document ID:** AXIS-MYSQL-ARCH-001 (Part 11 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** The definitive per-feature v1 behavior matrix and the official list of known architectural limitations  
**Part of:** [`00-index-and-scope.md`](./00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

---

## 38. Recommended v1 behavior matrix

| Feature | v1 behavior |
|---|---|
| MySQL classic protocol | SUPPORTED |
| MySQL 8.4 | PRIMARY TARGET |
| MySQL 9.7 LTS | SECOND FIRST-CLASS TARGET (own test matrix — see §2.2) |
| MySQL 26.x Innovation (calendar-versioned) | COMPATIBILITY PROFILE — re-verified per quarterly release (see §2.3) |
| `COM_QUERY` | SUPPORTED |
| multi-statements | SUPPORTED only when correctly negotiated + individually classified |
| prepared statements | SUPPORTED |
| `COM_STMT_EXECUTE` | SUPPORTED with statement registry + execute-time policy |
| `COM_INIT_DB` | SUPPORTED with scope transition |
| `COM_CHANGE_USER` | DENY |
| `COM_RESET_CONNECTION` | SUPPORTED with full session reset |
| `COM_STMT_FETCH` | DENY in v1 |
| `LOAD DATA LOCAL INFILE` | DENY by default |
| `SELECT ... INTO OUTFILE` | REQUIRE_APPROVAL / BLOCK |
| `SELECT ... INTO DUMPFILE` | BLOCK by default |
| `CALL` | REQUIRE_APPROVAL by default |
| replication command path | DENY |
| process kill / cross-session control | DENY by default |
| nontransactional engine + approval | pre-execution approval only |
| mixed storage engines | elevated risk / policy-specific |
| mTLS downstream | SUPPORTED |
| TLS upstream | SUPPORTED |
| `caching_sha2_password` | SUPPORTED target |
| `mysql_native_password` | compatibility only; not required |
| MariaDB | NOT implicitly supported |
| MySQL X Protocol | OUT OF SCOPE |

---

## 44. Known limitations — official v1 draft

These are architectural constraints/known limitations until implementation and evidence say otherwise:

1. Stored routine internals are not fully visible to the wire proxy.
2. Trigger/event side effects are not fully visible to the client-facing wire request.
3. Replication protocol is excluded from v1.
4. `COM_CHANGE_USER` is denied in v1.
5. `COM_STMT_FETCH` is denied in v1.
6. LOCAL INFILE is denied by default.
7. Nontransactional storage engines cannot rely on rollback-based approval semantics.
8. Mixed transactional/nontransactional statements require elevated handling.
9. MySQL DDL may implicitly commit and is not modeled as PostgreSQL-style transactional DDL.
10. Column-level grants and active-role resolution must be proven before being used as hard policy inputs.
11. Charset/session-mode changes require correct state tracking before claims of parser-level safety can be made.
12. MariaDB compatibility is not implied by MySQL compatibility.
13. MySQL X Protocol is not part of classic-protocol support.
14. Unsupported or unknown protocol commands fail closed.
15. AXIS does not claim visibility into every server-side effect of stored programs.
16. Multifactor authentication (`authentication_policy`, WebAuthn passwordless, 2FA/3FA) is not yet modeled in the connection-phase state machine and must be proven, per Section 6.4, before AXIS claims support for accounts under a multifactor policy.

---

<sub>**VARUX** — AXIS MySQL Architecture Specification · Part 11 of 15 · Document set `AXIS-MYSQL-ARCH-001` · varux.dev</sub>
