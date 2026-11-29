# AXIS

A database security layer by VARUX for policy decisions, approval workflows, and auditable evidence.

**Status: AGPL release preparation.** This repository currently contains historical demo evidence, documentation, and a Python evidence checker. The runnable AXIS runtime, policy engine, protocol implementations, and build files have not been published here yet. You cannot install or run the AXIS proxy from this checkout.

## License

Project-authored material in this revision is licensed under **GNU Affero General Public License version 3 only (AGPL-3.0-only)**, unless a file explicitly states another license. See [LICENSE](LICENSE) for the unmodified license and [LICENSING.md](LICENSING.md) for scope and history.

You may use, study, modify, and redistribute the covered material, including commercially, under that license. Distribution carries source and notice obligations. If you modify a covered program and let users interact with that version remotely over a network, section 13 requires an offer of its Corresponding Source to those users.

AGPL does not ban competing services or require every unrelated application using a database proxy to be open source. It does not grant an endorsement or trademark license. Existing copyright, license, and relevant attribution notices must be preserved as the license requires.

## What you can try today

Review the captured evidence:

- [Reviewer entry point](demo/REVIEWER_START_HERE.md)
- [Evidence package](demo/evidence/pilot-v1/README.md)
- [Selected responses and audit events](demo/pre-generated-evidence/README.md)
- [Recorded limitations](demo/evidence/pilot-v1/limitations/current-limitations.md)

With Python 3, from the repository root:

```sh
python3 scripts/verify_pilot_evidence.py
```

The checker validates consistency of the bundled historical fixtures. It updates the verification timestamp in the evidence README. Its result is not a current runtime, production security, or universal driver-compatibility test.

## Planned developer preview

The next publication goal is a runnable developer preview with synthetic data, clear setup instructions, a defined protocol/driver support matrix, and documented limitations. Source publication, security review, and release validation remain pending. There is no release date or production-readiness claim.

The Control Plane, desktop application, and Analytics implementation are not included in this revision. Licensing of unpublished components is not decided by this repository's license. Any future combined distribution must satisfy the licenses of all included components.

## Feedback

Use [GitHub Issues](https://github.com/VARUX-TECH-LAB/AXIS/issues) for documentation, setup, and compatibility feedback. Include the repository commit and relevant environment. Do not post credentials, customer SQL, private data, or exploitable security details in public issues.

## VARUX

AXIS is developed by VARUX. Project website: [varuxcyber.com](https://varuxcyber.com/).

The earlier demo-only terms do not govern the project-authored material newly offered under AGPL in this revision. Prior revisions and any rights already granted under earlier licenses retain their historical context; see [LICENSING.md](LICENSING.md).
