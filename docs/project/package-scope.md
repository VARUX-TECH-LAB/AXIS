# AXIS public package scope

This checkout contains the experimental AXIS developer preview: the Rust runtime, policy engine, PostgreSQL and MySQL protocol implementations, approval handling, signed audit layer, build files, and verification tooling. The [root README](../../README.md) explains how to build and run the local PostgreSQL preview.

The Control Plane, desktop application, and Analytics implementation are not included. Historical demo evidence can show workflows from earlier revisions; it is not evidence that those applications are included here.

## Current preview and historical evidence

The [release status](../technical/RELEASE_STATUS.md) records the scope, environment, test results, and known limitations of this preview. It is experimental and not production-ready; use disposable databases and synthetic data.

The [demo directory](../../demo/README.md) retains captured evidence and reviewer assets. The historical marker `VARUX-AXIS-PUBLIC-DEMO-REDLINE-2026` identifies the earlier demo package. Captured results apply to their recorded revision and environment, not automatically to this checkout or later releases. The evidence consistency checker validates those fixtures; it does not run the current runtime.

## License

Published project-authored material is offered under **AGPL-3.0-only** unless a file states otherwise. See [LICENSE](../../LICENSE), [NOTICE](../../NOTICE), and [docs/project/licensing.md](licensing.md). The historical demo marker adds no restrictions to the current license. Third-party material retains its applicable licenses and notices.
