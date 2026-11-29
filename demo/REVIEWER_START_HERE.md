# AXIS reviewer entry point

This checkout supports review of captured evidence. It does not include the runnable AXIS engine. The published project-authored material is covered by [AGPL-3.0-only](../LICENSE); see [licensing scope](../LICENSING.md).

## Review the existing package

- [Package scope and publication status](../PUBLIC_DEMO_NOTICE.md)
- [Evidence overview](pre-generated-evidence/README.md)
- [Selected responses](pre-generated-evidence/pilot-v1/selected-responses/)
- [Selected audit events](pre-generated-evidence/pilot-v1/selected-audit-events/)
- [Recorded limitations](evidence/pilot-v1/limitations/current-limitations.md)
- [Approval retry model](evidence/pilot-v1/limitations/approval-retry-model.md)
- [Transaction model](evidence/pilot-v1/limitations/transaction-model.md)

## Check fixture consistency

From the repository root, with Python 3:

```sh
python3 scripts/verify_pilot_evidence.py
```

The checker updates the evidence README's verification timestamp. A successful result means its fixture checks passed; it does not run AXIS, establish current security, or demonstrate compatibility with an untested driver.

## Help with the developer preview

The runnable preview is not published yet. Feedback on setup requirements, expected driver/ORM usage, and the clarity of these limitations is welcome in [Issues](https://github.com/VARUX-TECH-LAB/AXIS/issues).

Do not upload credentials, customer queries, or sensitive security findings to a public issue.
