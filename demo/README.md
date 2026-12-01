# AXIS demo and review assets

The runnable AXIS core is published in this repository. Start with the [root README](../README.md#quick-start) for the disposable PostgreSQL preview and [release status](../docs/technical/RELEASE_STATUS.md) for its verified scope and limitations.

This directory contains historical evidence, reviewer assets, and synthetic lab fixtures. Historical captures may include workflows from applications not published here. The Control Plane, desktop application, and Analytics implementation are outside this preview; the sample business application and reviewer client directories remain placeholders.

## Contents

| Path | Purpose |
| --- | --- |
| [Reviewer entry point](REVIEWER_START_HERE.md) | Run the current preview or inspect captured evidence |
| `evidence/pilot-v1/` | Captured pilot evidence fixtures |
| [Phase 5A3 evidence](evidence/phase5a3/README.md) | MySQL EXPLAIN capture and real-driver fixture |
| `pre-generated-evidence/` | Examples for review without running AXIS |
| `benchmark-results/` | Historical benchmark output fixtures |
| [Round 5 mTLS lab](labs/round5-mtls/README.md) | Synthetic PostgreSQL TLS test configuration |
| `sample-business-app/`, `reviewer/` | Placeholders for unpublished application/client source |

## Run the local preview

From the repository root, with the prerequisites in [CONTRIBUTING.md](../CONTRIBUTING.md):

```sh
python3 scripts/preview.py up
python3 scripts/preview.py smoke
python3 scripts/preview.py down
```

This runs the local PostgreSQL preview, not the historical full demo stack. Its authentication and TLS settings are not production settings.

## Inspect historical evidence

Start with [pre-generated evidence](pre-generated-evidence/README.md), [selected responses](pre-generated-evidence/pilot-v1/selected-responses/), [selected audit events](pre-generated-evidence/pilot-v1/selected-audit-events/), and [recorded limitations](evidence/pilot-v1/limitations/current-limitations.md).

Optional fixture consistency check, from the repository root:

```sh
python3 scripts/verify_pilot_evidence.py
```

The checker updates the pilot evidence README's verification timestamp. It validates captured fixtures, not the security or compatibility of the current runtime.

## License

Published project-authored material follows [AGPL-3.0-only](../LICENSE); see [licensing scope](../docs/project/licensing.md). The historical demo marker `VARUX-AXIS-PUBLIC-DEMO-REDLINE-2026` is not an additional restriction.
