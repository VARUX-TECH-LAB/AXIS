# Round 5 PostgreSQL mTLS lab fixtures

This directory contains historical PostgreSQL TLS test configuration: a Compose file, certificate generator, authentication rules, and a container entrypoint. It was moved from the repository root without changing those files.

The configurations use synthetic test identities and placeholder passwords. Generated keys and certificates are local lab artifacts, not repository deliverables; the `pki/` directory is ignored. The generator expects `/pki` in its execution environment and replaces existing certificate artifacts there. The historical Compose file publishes ports 17432–17436 and is not a production configuration.

For the current disposable test lab, use [post-format-test-lab.sh](../../../scripts/testing/post-format-test-lab.sh) from the repository root. It reuses this directory's entrypoint and authentication rules, creates PKI outside the checkout, and binds its test services to loopback:

```sh
scripts/testing/post-format-test-lab.sh up
scripts/testing/post-format-test-lab.sh down
```

This test lab is separate from the simpler [developer preview](../../../README.md#quick-start). Running the lab does not by itself run a test suite. See [release status](../../../docs/technical/RELEASE_STATUS.md) for test commands and scope.

Project-authored material follows [AGPL-3.0-only](../../../LICENSE).
