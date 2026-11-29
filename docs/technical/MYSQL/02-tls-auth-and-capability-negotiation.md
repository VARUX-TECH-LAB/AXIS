# AXIS MySQL — TLS, Authentication & Capability Negotiation

**Document ID:** AXIS-MYSQL-ARCH-001 (Part 02 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** mTLS boundaries, authentication plugins (including multifactor auth), capability negotiation  
**Part of:** [`00-index-and-scope.md`](./00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

---

## 5. TLS and mTLS model

### 5.1 Downstream: client -> AXIS

AXIS should offer a strict mTLS profile for enterprise deployments.

Required properties:

- TLS version/cipher policy is configurable and hardened;
- client certificate validation occurs before the connection is admitted to command execution;
- certificate identity is captured in the AXIS session identity object;
- failed certificate validation is audited as a connection-security event, not as an SQL denial.

### 5.2 Upstream: AXIS -> MySQL

AXIS MUST create a separate TLS client context for the upstream MySQL leg.

The upstream connection MAY use MySQL account requirements such as `REQUIRE SSL`, `REQUIRE X509`, `REQUIRE SUBJECT`, or `REQUIRE ISSUER`. These are MySQL account-level authorization requirements and must be distinguished from AXIS downstream mTLS.

### 5.3 No identity smuggling

AXIS MUST NOT claim that the downstream certificate alone proves the MySQL account identity. The mapping must be explicit:

```text
Downstream TLS identity
        |
        v
AXIS principal
        |
        +---- policy identity
        |
        +---- upstream MySQL username
        |
        +---- optional host/account mapping
```

If the mapping is ambiguous, AXIS MUST fail closed.

---

## 6. Authentication plugins

### 6.1 Supported baseline

`caching_sha2_password` is the primary modern target. MySQL 8.4 documents it as the default authentication plugin.

`mysql_native_password`:

- deprecated in 8.0.34;
- disabled by default in 8.4;
- removed from the MySQL 9.0 server.

Therefore the AXIS MySQL implementation MUST NOT make native password a mandatory dependency.

### 6.2 Authentication negotiation

AXIS MUST preserve enough handshake state to handle authentication method changes, including an authentication-switch exchange when the server requires another method.

AXIS MUST audit:

- advertised plugin;
- negotiated/actual plugin;
- authentication success/failure;
- TLS state at authentication;
- AXIS principal;
- upstream account identity.

### 6.3 Password secrecy

AXIS MUST NOT place raw passwords, authentication responses, RSA private keys, client private keys, or session secrets in the SQL audit log.

---

### 6.4 `authentication_policy` and multifactor authentication

> **VARUX addition — gap identified against current MySQL 8.4/9.7 documentation.**

The original draft modeled authentication as effectively single-factor: one advertised plugin, one negotiated plugin, one success/failure outcome. Current MySQL versions do not guarantee that model holds.

- `default_authentication_plugin` was deprecated in MySQL 8.0.34 and is not a settable server variable from MySQL 8.4 onward. Its 8.4/9.7 equivalent is the `authentication_policy` system variable, which can require up to three ordered authentication factors per account and is itself queryable at runtime (`SHOW VARIABLES LIKE 'authentication_policy'`).
- MySQL 8.4 and 9.7 both support multifactor authentication (2FA/3FA), including WebAuthn passwordless authentication as a valid method for a factor.
- An account under a multifactor policy does not necessarily complete authentication in one request/response exchange; the handshake can legitimately span multiple authentication-method exchanges before `AUTH_IN_PROGRESS` (Section 4) resolves to `SUCCESS` or `FAIL`.

In addition to the audit requirements in 6.2, AXIS MUST:

- represent authentication as an ordered sequence of factor attempts, not a single plugin/outcome pair;
- record the factor count and the plugin used per factor (never the credential itself — see 6.3);
- treat a partially completed multifactor handshake as `AUTH_IN_PROGRESS`, not as a transient error, in the connection state machine;
- fail closed if AXIS cannot fully parse a factor exchange it does not recognize (an unfamiliar or Enterprise-only plugin), rather than assuming equivalence to a known single-factor plugin.

The `authentication_policy` value is account/server configuration, not per-connection session state. AXIS SHOULD treat changes to it as a control-plane event on par with the `GRANT` / role-management statements in Section 31 — it changes future connections' authentication requirements without touching table data.

---

## 7. Capability negotiation

The MySQL client and server negotiate capability flags during the handshake. Capability negotiation is a **security-relevant state**, not cosmetic metadata.

AXIS MUST record at least the effective capabilities relevant to:

- TLS;
- plugin authentication;
- multi-statements;
- multi-results;
- local file loading;
- protocol variants;
- query attributes;
- compression, if accepted;
- prepared statements.

### Mandatory principle

AXIS MUST compute and retain the **effective** capability set, not only what the client offered or what the upstream server advertised.

```text
client_caps
      AND
server_caps
      AND
AXIS_allowed_caps
      = effective_caps
```

For security-sensitive capabilities AXIS may force-disable a capability even when both endpoints support it.

---

<sub>**VARUX** — AXIS MySQL Architecture Specification · Part 02 of 15 · Document set `AXIS-MYSQL-ARCH-001` · varux.dev</sub>
