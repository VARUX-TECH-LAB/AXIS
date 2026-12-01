# AXIS example policies

This directory contains the published policy fixtures and startup manifest used by the experimental developer preview. These are repository examples, not customer policies or a production deployment recommendation.

| File | Purpose |
| --- | --- |
| `policy_manifest.json` | Active policy reference, version, and expected SHA-256 |
| `prod_safety_baseline_v1.json` | Safety baseline selected by the checked-in manifest |
| `mysql_baseline_v1.json` | MySQL baseline fixture |
| `prod_main.json`, `gt_e2e_test.json` | Additional example and test policies |

The runtime validates policy inputs during startup. Policy hashes are byte-sensitive: do not normalize or edit policy files without updating their integrity metadata through the documented lifecycle. Names such as `prod_main` and the manifest's environment label do not certify production readiness.

See the [local preview](../README.md#quick-start), [release limitations](../docs/technical/RELEASE_STATUS.md), and [contribution checks](../CONTRIBUTING.md). Project-authored fixtures follow [AGPL-3.0-only](../LICENSE).
