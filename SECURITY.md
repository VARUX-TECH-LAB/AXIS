# Security policy

AXIS is an experimental developer preview. Do not place it in a production enforcement path or connect it to sensitive data based on this preview's test results.

## Report privately

Use [GitHub private vulnerability reporting](https://github.com/VARUX-TECH-LAB/AXIS/security/advisories/new). Private reporting is enabled for this repository. Do not put credentials, customer SQL, or an actionable exploit in a public issue.

Include the public commit, protocol, operating mode, environment, minimal synthetic reproduction, observed behavior, and expected security boundary. Redact credentials. We do not currently promise a response SLA or ongoing support for older previews.

## Known boundaries

The preview is single-process, local/test-oriented software. PostgreSQL target resolution still contains a static public-schema assumption; user schemas, opaque function bodies, and session/catalog changes can invalidate it. The recent search_path guards are partial mitigations, not general semantic resolution. MySQL has conservative unknown/approval behavior and unresolved historical live-test compatibility issues. See the release status and driver matrix before relying on any particular path.

Valid audit signatures demonstrate integrity of recorded events, not completeness of all events or database commit order. Replay protection and some transport-loss accounting remain process-local. Local demo auth/TLS settings are not production deployment settings.
