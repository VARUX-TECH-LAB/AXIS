# Development and verification scripts

Run scripts from the repository root unless a script documents another working directory. Use synthetic fixtures and the prerequisites in [CONTRIBUTING.md](../CONTRIBUTING.md).

## Start here

| Script | Purpose |
| --- | --- |
| `preview.py` | Build and run the disposable PostgreSQL developer preview (`up`, `smoke`, `down`) |
| `verify_pilot_evidence.py` | Check historical pilot fixture consistency; updates the evidence README timestamp |
| `axis_evidence_bundle_verify.py` | Verify an exported evidence bundle |
| `update_policy_manifest.py` | Update example policy integrity metadata |

## Runtime checks and helpers

The `axis_*_smoke.py`, `axis_runtime_stress.py`, and `demo_axis_flow.py` scripts support specific runtime review scenarios. Inspect their arguments and environment requirements before running them. `mint_jwt.py` and `mint_jwt.js` are token helpers; do not commit generated tokens or real credentials.

## Test tooling

[testing/](testing/) contains disposable database labs, build-provenance checks, regression and stress helpers, and the PowerShell golden-corpus generator.

- `testing/post-format-test-lab.sh`: PostgreSQL certificate and MySQL plain/TLS fixtures.
- `testing/catalog-test-lab.sh`: MySQL catalog fixtures.
- `testing/check_build_provenance.py`: Cargo rebuild and source archive provenance checks.
- `testing/generate-golden-decision-corpus.ps1`: regenerate the decision corpus deliberately; review output changes separately from structural changes.

The [release status](../docs/technical/RELEASE_STATUS.md) records the commands actually used for this preview. Starting a lab or checking captured evidence is not a passing runtime test.
