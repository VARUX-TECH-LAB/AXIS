# AXIS

![CI](https://github.com/VARUX-TECH-LAB/AXIS/actions/workflows/ci.yml/badge.svg)

A database security proxy by VARUX. AXIS sits on the PostgreSQL and MySQL wire protocols between an application and its database, makes a deterministic policy decision for each statement (`ALLOW`, `BLOCK`, or `REQUIRE_APPROVAL`), and writes a signed audit trail of what it decided. It is written in Rust.

**Status: experimental developer preview. Not production-ready.** Do not put it in a production enforcement path or connect it to sensitive data. What was verified, how, and what is incomplete is recorded in [docs/technical/RELEASE_STATUS.md](docs/technical/RELEASE_STATUS.md).

## Quick start (local preview)

Requires Rust 1.95, Docker, Python 3, and the build dependencies listed in [CONTRIBUTING.md](CONTRIBUTING.md).

```sh
python3 scripts/preview.py up      # builds, starts a disposable PostgreSQL 16 container and AXIS
python3 scripts/preview.py smoke   # ALLOW read, BLOCK write, approval flow, audit verification
python3 scripts/preview.py down    # stops AXIS and removes the container
```

The preview uses the `local`/lab profile with PostgreSQL only, synthetic data, loopback-only ports (HTTP `127.0.0.1:16543`, PostgreSQL wire `127.0.0.1:16546`) and randomly generated local secrets kept under `~/.cache/axis-preview`. **Its authentication and TLS settings are not production settings.**

## Build

```sh
cargo build --locked --release --bin varux-db-guard
```

Or as a container image:

```sh
docker build --build-arg AXIS_GIT_COMMIT="$(git rev-parse HEAD)" -t axis:preview .
```

Local checks and test commands are in [CONTRIBUTING.md](CONTRIBUTING.md).

## What was verified

From [RELEASE_STATUS.md](docs/technical/RELEASE_STATUS.md), on Linux:

- Live MySQL test matrix against disposable MySQL 8.4 servers: 24 test binaries, 345 passed, 0 failed.
- `cargo audit`: 0 vulnerabilities; four non-vulnerability advisories are triaged by ID in [deny.toml](deny.toml).
- `cargo deny check` and `cargo fmt --check`: clean.

## Known limitations

Each of these fails closed (deny or hold), and the full list with test names is in [RELEASE_STATUS.md](docs/technical/RELEASE_STATUS.md#known-limitations-and-compatibility-gaps):

- **PostgreSQL target resolution assumes the `public` schema.** User schemas, opaque function (UDF) bodies, and session or catalog changes can invalidate it. The `search_path` guards are partial mitigations.
- **Function bodies are opaque.** On MySQL, a call to any function outside the curated builtin list (for example `LENGTH(?)`) is held for `REQUIRE_APPROVAL`.
- MySQL `ALTER TABLE` options the effect-set builder does not enumerate (for example `ENGINE=`) are blocked.
- An open introspection breaker holds reads as well as writes; writes re-introspect the catalog per statement.
- Signed audit proves integrity of recorded events, not completeness or database commit order.

Client compatibility is tracked in [docs/technical/driver_matrix.md](docs/technical/driver_matrix.md).

**Not verified in this preview:** PostgreSQL JDBC and Prisma driver paths (matrix rows are older recon), and Windows.

**Not included:** the Control Plane, the desktop application, and the Analytics implementation.

## License

Project-authored material is licensed under **AGPL-3.0-only** unless a file states otherwise. See [LICENSE](LICENSE) for the license text and [LICENSING.md](LICENSING.md) for scope and history. The copyright notice is in [NOTICE](NOTICE).

## Security and contributing

- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Do not post credentials, customer SQL, or exploit details in public issues.
- See [CONTRIBUTING.md](CONTRIBUTING.md) for checks and evidence expectations.
- Use [GitHub Issues](https://github.com/VARUX-TECH-LAB/AXIS/issues) for setup and compatibility feedback.

Historical demo evidence from earlier revisions remains under [demo/](demo/REVIEWER_START_HERE.md).

AXIS is developed by VARUX — [varuxcyber.com](https://varuxcyber.com/).
