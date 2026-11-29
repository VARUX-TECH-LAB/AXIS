# AXIS MySQL — Wire Protocol & Connection Lifecycle

**Document ID:** AXIS-MYSQL-ARCH-001 (Part 01 of 15)  
**Status:** Architecture / implementation baseline — must be validated against the Rust code before claiming support  
**Scope of this part:** Packet framing, sequence-ID validation, and the MySQL connection state machine  
**Part of:** [`00-index-and-scope.md`](./00-index-and-scope.md) — read the index first for full document-set context and normative-language definitions (MUST / SHOULD / MAY).

---

## 3. Wire framing

MySQL classic protocol frames data as:

```text
3 bytes   payload length
1 byte    sequence-id
N bytes   payload
```

The normal maximum payload per packet is `0xFFFFFF` bytes. Larger payloads are split across packets.

### AXIS requirements

AXIS MUST:

- validate payload length before allocating or copying;
- validate sequence-ID progression according to the current protocol exchange;
- reject impossible/truncated frames;
- protect against integer overflow in length arithmetic;
- enforce a configurable maximum logical message size;
- distinguish packet boundaries from SQL statement boundaries.

A packet boundary is **not** a statement boundary.

### Security boundary

AXIS MUST never classify arbitrary bytes until the packet has been decoded into the expected protocol state. In particular, the first payload byte is a command code only during the command phase; the connection phase has different packet semantics.

---

## 4. Connection lifecycle state machine

The MySQL classic connection MUST be represented by an explicit state machine rather than a PostgreSQL-style generic startup flow.

Recommended states:

```text
TCP_ACCEPTED
   |
   v
SERVER_HANDSHAKE_SENT
   |
   +--> TLS_UPGRADE_REQUESTED --> TLS_ESTABLISHED
   |                               |
   +-------------------------------+
                   |
                   v
         HANDSHAKE_RESPONSE
                   |
                   v
            AUTH_IN_PROGRESS
                   |
             +-----+-----+
             |           |
           FAIL        SUCCESS
             |           |
             v           v
         CLOSED     COMMAND_READY
                         |
        +----------------+----------------+
        |                |                |
   command packet   change-user     reset-connection
        |                |                |
        v                v                v
   policy path      re-auth path      session reset
```

AXIS MUST reject packets that are valid in another phase but invalid in the current state.

### Why this matters

PostgreSQL has a recognizable startup/auth/query progression. MySQL allows multiple protocol-level events to modify the effective session after authentication. Treating MySQL as “connect once, identify once, then SQL forever” creates identity and scope bugs.

---

<sub>**VARUX** — AXIS MySQL Architecture Specification · Part 01 of 15 · Document set `AXIS-MYSQL-ARCH-001` · varux.dev</sub>
