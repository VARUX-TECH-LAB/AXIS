# Contributing to AXIS

Start with a small issue describing the behavior, protocol, expected result, and a synthetic reproduction. Do not send private data or credentials.

## Local checks

Rust 1.95, Python 3, a C compiler, pkg-config, OpenSSL development files, and libclang are required. On Debian/Ubuntu install build-essential, pkg-config, libssl-dev, clang, and libclang-dev.

```sh
cargo build --locked --bins
cargo test --locked --workspace --no-fail-fast
cargo fmt --all -- --check
cargo clippy --locked --workspace -- -D warnings
python3 scripts/testing/check_build_provenance.py
```

Ignored tests need the documented disposable database fixtures. They are not passed tests. Live MySQL failures must be reported separately from the offline result; see docs/technical/RELEASE_STATUS.md. Never turn off a security gate or weaken a policy to make tests pass.

## Evidence and compatibility

Record the commit, exact command, environment, exit code, and separate passed/failed/ignored counts. Distinguish real drivers, replay, mocks, and synthetic protocol injections. Preserve earlier failed runs when explaining a fix.

Audit or serialization changes must preserve the historical signed fixtures and their negative checks. Policy and fixture hashes are byte-sensitive; do not normalize signed data. Keep refactors separate from semantic changes.

Contributions are offered under the repository's AGPL-3.0-only license unless explicitly agreed otherwise. Contributors retain ownership of their contributions. There is no copyright assignment or CLA in this preview. Do not introduce third-party code without its source, license, and required notices.

Use the private reporting path in SECURITY.md for security issues. Be respectful in issues and reviews; critique behavior and evidence rather than people.

## Community expectations

Follow the [code of conduct](CODE_OF_CONDUCT.md) in project spaces. It describes expected behavior, reporting options, and moderation.
