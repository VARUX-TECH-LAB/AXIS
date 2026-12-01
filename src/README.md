# AXIS runtime source

This directory contains the published Rust runtime for the experimental AXIS developer preview. The `varux-db-guard` binary is built from the repository root; the Cargo workspace also includes `axis-contract`, `axis-identity`, `axis-policy`, and `protocol-mysql`.

```sh
cargo build --locked --release --bin varux-db-guard
```

## Source map

| Path | Responsibility |
| --- | --- |
| `main.rs`, `lib.rs` | Runtime entry point and library modules |
| `gate/` | SQL classification and decision enforcement |
| `pgwire/` | PostgreSQL wire-protocol handling |
| `policy/` | Policy loading, validation, and lifecycle |
| `approval/` | Approval records and retry validation |
| `audit/` | Signed audit recording and verification |
| `db/` | Database execution |
| `security/` | Authentication, identity, TLS, and redaction |
| `session/`, `runtime/` | Session metadata and runtime visibility |

The MySQL protocol implementation is in [protocol-mysql/](../crates/protocol-mysql/). For the runnable local preview, see the [root README](../README.md#quick-start). Build dependencies and checks are in [CONTRIBUTING.md](../CONTRIBUTING.md).

This is not production-ready software. The [release status](../docs/technical/RELEASE_STATUS.md) describes verified paths and known limitations. Project-authored source follows [AGPL-3.0-only](../LICENSE); see [licensing scope](../docs/project/licensing.md).
