# AXIS
![CI](https://github.com/VARUX-TECH-LAB/AXIS/actions/workflows/ci.yml/badge.svg)

**Inspect SQL before it reaches your database.**

AXIS is an open-source database security proxy written in Rust and developed by VARUX. It sits between an application and PostgreSQL or MySQL, evaluates each statement against deterministic policy and security gates, and records signed audit evidence.

> **Experimental developer preview — not production-ready.** Use disposable databases and synthetic data. Do not place this preview in a production enforcement path or connect it to sensitive data. See the [release status](docs/technical/RELEASE_STATUS.md) for the verified scope and remaining gaps.

> **Active development continues privately.** This repository reflects the latest public preview (`v0.3.0-preview`).

[How it works](#how-it-works) · [Repository](#repository-structure) · [Quick start](#quick-start) · [Build](#build) · [Limitations](#limitations-and-compatibility) · [Contributing](#security-and-contributing) · [License](#license)

## How it works

Point your application's database connection at AXIS. The proxy inspects SQL and request context, evaluates the active policy, and enforces one of three decisions before forwarding a statement.

```mermaid
flowchart TD
    App["Application / database driver"] --> Wire["AXIS-OSS: PostgreSQL / MySQL wire proxy"]
    Wire --> Inspect["Parse SQL, resolve targets and build request context"]
    Inspect --> Policy["Evaluate active policy and security gates"]
    Policy --> Decision{"Enforcement decision"}

    Decision -->|ALLOW| Execute["Forward permitted statement"]
    Execute --> DB[("PostgreSQL / MySQL")]
    DB --> Result["Return database result to application"]

    Decision -->|BLOCK| Deny["Return denial; do not execute"]
    Decision -->|REQUIRE_APPROVAL| Hold["Create approval request; do not execute"]
    Hold --> Operator["Operator reviews through approval API"]
    Operator --> Retry["If approved: client retries via /query with approval ID"]
    Retry --> Check["Validate approval and matching request context"]
    Check --> Policy

    Decision -.-> Audit["Signed, hash-linked audit evidence"]
    Operator -.-> Audit
    Execute -.-> Audit
    Audit --> Verify["Audit verification API / offline verifier"]
```

| Decision | What happens |
| --- | --- |
| `ALLOW` | The permitted statement is forwarded to the database. |
| `BLOCK` | AXIS returns a denial without executing the statement. |
| `REQUIRE_APPROVAL` | AXIS creates an approval request and holds execution for review. |

Approval alone does not execute SQL. The HTTP preview retries the same request through `/query` with its `approval_id`; approval validation and enforcement checks still apply. The runnable example is in [scripts/preview.py](scripts/preview.py).

Dashed arrows represent audit recording, not SQL forwarding. Audit signatures and hash links verify the integrity of recorded events; they do not prove that every event was recorded or establish database commit order.

## What is included

The published core contains the `varux-db-guard` runtime, PostgreSQL and MySQL protocol implementations, policy engine, approval handling, signed audit layer, and verification tooling.

The Control Plane, desktop application, and Analytics implementation are outside this preview. Historical demo material may describe earlier revisions; use the [release status](docs/technical/RELEASE_STATUS.md) to assess this checkout.

## Repository structure

```text
AXIS/
├── src/        Rust runtime and PostgreSQL proxy
├── crates/     Shared contracts, identity, policy, and MySQL protocol
├── policies/   Example policies and integrity manifest
├── tests/      Integration tests and preserved fixtures
├── scripts/    Local preview, verification, and test tooling
├── docker/     Container entrypoint and PostgreSQL bootstrap
├── demo/       Captured evidence and synthetic labs
└── docs/       Technical references, project documents, and archive
```

Build commands run from the repository root. Start with the [documentation index](docs/README.md), [crate map](crates/README.md), or [script guide](scripts/README.md). Historical presentations and pilot walkthroughs live in [docs/archive/](docs/archive/README.md).

## Quick start

Run these commands from the repository root on a Linux development machine.

**Prerequisites:** Rust 1.95, Docker, Python 3, a C compiler, pkg-config, OpenSSL development files, and libclang. See [CONTRIBUTING.md](CONTRIBUTING.md) for build dependencies and local checks.

```sh
# Build AXIS and start a disposable PostgreSQL 16 container.
python3 scripts/preview.py up

# Check allowed reads, blocked writes, approval retry, and audit verification.
python3 scripts/preview.py smoke

# Stop AXIS and remove the disposable database container.
python3 scripts/preview.py down
```

This helper starts a **PostgreSQL-only** preview with synthetic data. It does not start a MySQL lab.

| Local endpoint | Address |
| --- | --- |
| HTTP API | `127.0.0.1:16543` |
| PostgreSQL wire proxy | `127.0.0.1:16546` |

The helper uses the `local`/lab profile and generates random local secrets under `~/.cache/axis-preview`. Local audit files and secrets remain there after `down`. Its authentication and TLS settings are for local review, not production deployment.

## Build

Build the runtime binary:

```sh
cargo build --locked --release --bin varux-db-guard
```

Or build the container image:

```sh
docker build \
  --build-arg AXIS_GIT_COMMIT="$(git rev-parse HEAD)" \
  --build-arg AXIS_SOURCE_DIGEST="$(git rev-parse HEAD)" \
  --build-arg AXIS_SOURCE_URL="$(git remote get-url origin)" \
  --build-arg AXIS_BUILD_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --build-arg AXIS_WORKTREE_STATUS="$(if [ -z "$(git status --porcelain)" ]; then echo clean; else echo dirty; fi)" \
  -t axis:preview .
```

Building an image does not configure a deployment. Use the local preview above for the disposable review environment, and [CONTRIBUTING.md](CONTRIBUTING.md) for test commands.

## MySQL engine safety configuration

`axis-mysql-tap` enables engine safety by default. It adds storage/mixed-engine
and implicit-commit approval escalation plus a policy-independent multi-statement
hard deny. Start it with an audit signing key and a dedicated introspection account:

```sh
export AXIS_MYSQL_INTROSPECTION_USER=axis_meta
export AXIS_MYSQL_INTROSPECTION_PASSWORD='<service-account-password>'
cargo run --locked --bin axis-mysql-tap -- 127.0.0.1:3309 127.0.0.1:3307 ./data/mysql-audit/audit.wal ./keys/axis-evidence-ed25519.private.json
```

Missing credentials prevent startup. Explicit `AXIS_MYSQL_ENGINE_SAFETY=off`
disables these engine safeguards, emits a startup WARN, and requires a durable
signed opt-out audit event before listening. This can allow negotiated SQL batches
and removes engine risk escalation; existing policy and catalog checks still apply.
See [configuration and limits](docs/technical/mysql/07-storage-engine-transactions-and-approval.md#runtime-configuration).

## Recorded verification

The [release review dated 29 November 2026](docs/technical/RELEASE_STATUS.md) records the following results on Linux. These are results from that review, not checks automatically rerun for every checkout.

| Check | Recorded result |
| --- | --- |
| Live MySQL matrix against disposable MySQL 8.4 servers | 24 test binaries; 345 passed, 0 failed, 0 ignored |
| `cargo audit` | 0 vulnerabilities reported; four other advisories triaged in [deny.toml](deny.toml) |
| `cargo deny check` | Passed with the documented per-advisory exceptions |
| `cargo fmt --all --check` | Clean |

The release status contains commands, environment details, advisory assessments, and compatibility gaps. Ignored or unrun tests are not passing tests.

## Limitations and compatibility

- **PostgreSQL target resolution assumes the `public` schema.** User schemas, opaque function bodies, and session or catalog changes can invalidate it. The `search_path` guards are partial mitigations.
- **MySQL functions outside the curated builtin list require approval.** For example, `LENGTH(?)` is held for review because function bodies are opaque to the analysis.
- **Unenumerated MySQL `ALTER TABLE` options are blocked.** This includes options such as `ENGINE=`.
- **Catalog introspection can hold reads as well as writes.** Writes re-introspect the catalog per statement.
- **Audit integrity has limits.** Signed evidence does not establish completeness or database commit order; replay protection and some transport-loss accounting remain process-local.

PostgreSQL JDBC and Prisma paths were **not reverified** in this preview, and Windows was **not verified**. Consult the [driver matrix](docs/technical/driver_matrix.md) and the [full limitations list](docs/technical/RELEASE_STATUS.md#known-limitations-and-compatibility-gaps) before assessing compatibility.

## Documentation

| Resource | Purpose |
| --- | --- |
| [Release status](docs/technical/RELEASE_STATUS.md) | Published scope, recorded verification, and known gaps |
| [Driver matrix](docs/technical/driver_matrix.md) | Client and protocol compatibility evidence |
| [Documentation index](docs/README.md) | Technical, demo, and reviewer documentation |
| [Historical demo evidence](demo/REVIEWER_START_HERE.md) | Review material from earlier revisions |
| [Contributing guide](CONTRIBUTING.md) | Build dependencies, checks, and evidence requirements |

## Security and contributing

Report vulnerabilities privately through the channel in [SECURITY.md](SECURITY.md). Do not post credentials, customer SQL, or actionable exploit details in public issues.

For setup and compatibility feedback, use [GitHub Issues](https://github.com/VARUX-TECH-LAB/AXIS/issues). Include the revision, protocol, environment, expected behavior, and a minimal synthetic reproduction. Follow [CONTRIBUTING.md](CONTRIBUTING.md) for code changes and validation; never weaken a security gate or policy to make tests pass.

Community participation follows the [code of conduct](CODE_OF_CONDUCT.md).

## License

Project-authored material is licensed under **AGPL-3.0-only** unless a file states otherwise. See [LICENSE](LICENSE) for the full text, [licensing scope](docs/project/licensing.md) for scope and history, and [NOTICE](NOTICE) for copyright notices. Third-party material retains its applicable licenses and notices.

Developed by **VARUX** — [varuxcyber.com](https://varuxcyber.com/).


<img width="2048" height="1152" alt="1783984015119" src="https://github.com/user-attachments/assets/d13a1f51-a8f8-4491-943a-800e4d2ee377" />

