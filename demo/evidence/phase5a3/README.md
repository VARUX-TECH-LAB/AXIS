# Phase 5A3 MySQL evidence fixtures

These files support the `protocol-mysql` Phase 5A3 tests:

- `05-mysql-explain.stdout` is a captured MySQL 8.4.11 EXPLAIN fixture, consumed by `crates/protocol-mysql/tests/phase5a3_explain.rs`. It corroborates specific plans; it is not a general SQL soundness proof.
- `critical_driver.py` exercises the critical COUNT path with real PyMySQL 1.1.2. The ignored live test in `crates/protocol-mysql/tests/phase5a3_functions.rs` starts the proxy and passes its listening port to this driver.

The driver uses the deliberately public `phase5a2_app_fixture` password for the synthetic account provisioned by [phase5a2.sql](../../../tests/fixtures/mysql-catalog/phase5a2.sql). This is a disposable test credential, not a production secret. Do not reuse it for real deployments.

The files were relocated from the former root-level evidence directory without changing their contents. Moving a capture does not rerun its experiment. See [release status](../../../docs/technical/RELEASE_STATUS.md) and the [catalog lab helper](../../../scripts/testing/catalog-test-lab.sh) for review context and fixtures.

Project-authored material follows [AGPL-3.0-only](../../../LICENSE).
