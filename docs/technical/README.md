# Technical reference

The phase reports and evidence folders in this directory are development records: historical, mostly in Turkish, and kept as raw evidence. They describe how AXIS was built and verified, not current behavior. For current behavior see the repository README and https://docs.varuxcyber.com. Raw evidence files are not edited after the fact; absolute paths inside them refer to the original development machine.

Read [release status](RELEASE_STATUS.md) and the [driver matrix](driver_matrix.md) first. The references below span earlier revisions; they do not extend the verified scope of the current developer preview.

| Topic | Reference |
| --- | --- |
| Architecture and decisions | [Architecture overview](architecture/AXIS_ARCHITECTURE_OVERVIEW.md), [decision traceability](architecture/AXIS_DECISION_TRACEABILITY.md), [error codes](architecture/AXIS_ERROR_CODE_REGISTRY.md) |
| Operations | [Installation reference](operations/AXIS_INSTALL_GUIDE.md), [runbook](operations/AXIS_RUNBOOK.md), [runtime hardening](operations/runtime_hardening.md) |
| Security | [Security model](security/AXIS_SECURITY_MODEL.md), [threat model](security/AXIS_THREAT_MODEL.md), [review checklist](security/security_review_checklist.md) |
| Audit and evidence | [Verification and monitoring](audit/AUDIT_VERIFICATION_AND_MONITORING.md), [evidence bundle format](audit/evidence_bundle_v1.md), [WAL scaling plan](audit/audit_wal_scaling_plan.md) |
| Policy | [Policy lifecycle reference](policy/AXIS_POLICY_LIFECYCLE_TRUST_LAYER.md) |
| Testing | [Test command reference](testing/AXIS_TEST_COMMANDS.md), [external review guide](testing/external_review_guide.md) |
| MySQL | [Protocol documentation index](mysql/00-index-and-scope.md) |

For a runnable local setup, use the [root quick start](../../README.md#quick-start). Historical review reports, enterprise runbooks, pilot material, and presentations are in the [archive](../archive/README.md).
