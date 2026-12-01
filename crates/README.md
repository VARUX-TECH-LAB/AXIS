# Rust workspace crates

Build and test the workspace from the repository root. The runtime binary remains in `src/`; supporting crates live here.

| Crate | Responsibility |
| --- | --- |
| [axis-contract](axis-contract/) | Shared serialized contracts |
| [axis-identity](axis-identity/) | Operator identity proof verification and replay protection |
| [axis-policy](axis-policy/) | Policy model, validation, and evaluation |
| [protocol-mysql](protocol-mysql/) | MySQL wire protocol, classification, enforcement, and tests |

```sh
cargo build --locked --bins
cargo test --locked --workspace --no-fail-fast
```

Crate names and `cargo -p` selectors are unchanged. Historical evidence and source-location metadata may use the former root paths, such as `protocol-mysql/src/`; those sources now live under `crates/`. Recorded fixtures retain their original bytes.

See [CONTRIBUTING.md](../CONTRIBUTING.md) for dependencies and evidence requirements.
