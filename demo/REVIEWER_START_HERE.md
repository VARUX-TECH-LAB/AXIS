# AXIS reviewer entry point

This checkout includes the runnable AXIS core and historical evidence for review. The published project-authored material is covered by [AGPL-3.0-only](../LICENSE); see [licensing scope](../docs/project/licensing.md).

## Run the current developer preview

Read the [quick start and prerequisites](../README.md#quick-start), then run these commands from the repository root:

```sh
python3 scripts/preview.py up
python3 scripts/preview.py smoke
python3 scripts/preview.py down
```

The helper builds AXIS, starts a disposable PostgreSQL database, and checks allowed reads, blocked writes, approval retry, and audit verification. It uses synthetic data and local/lab authentication and TLS settings. This is not a production deployment or the historical full demo stack.

Use the [release status](../docs/technical/RELEASE_STATUS.md) and [driver matrix](../docs/technical/driver_matrix.md) to distinguish verified paths from unverified ones. The Control Plane, desktop application, and Analytics implementation are not included.

## Review historical evidence without running AXIS

- [Package scope](../docs/project/package-scope.md)
- [Evidence overview](pre-generated-evidence/README.md)
- [Selected responses](pre-generated-evidence/pilot-v1/selected-responses/)
- [Selected audit events](pre-generated-evidence/pilot-v1/selected-audit-events/)
- [Recorded limitations](evidence/pilot-v1/limitations/current-limitations.md)
- [Approval retry model](evidence/pilot-v1/limitations/approval-retry-model.md)
- [Transaction model](evidence/pilot-v1/limitations/transaction-model.md)

Captured results describe their recorded revision and environment; they do not automatically establish current behavior.

## Check fixture consistency

From the repository root, with Python 3:

```sh
python3 scripts/verify_pilot_evidence.py
```

The checker updates the evidence README's verification timestamp. Success means its fixture checks passed; it does not run AXIS, establish current security, or demonstrate compatibility with an untested driver.

## Send feedback

Report setup and compatibility feedback in [Issues](https://github.com/VARUX-TECH-LAB/AXIS/issues), including the revision, environment, protocol, and a synthetic reproduction. Follow [CONTRIBUTING.md](../CONTRIBUTING.md) for validation requirements and the [code of conduct](../CODE_OF_CONDUCT.md) for participation.

Do not upload credentials, customer queries, or sensitive security findings to a public issue. Use the private reporting channel in [SECURITY.md](../SECURITY.md) for vulnerabilities.
