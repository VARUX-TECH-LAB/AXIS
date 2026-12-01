# Audit Verification and Prometheus Monitoring

## HTTP verification depth

`GET /audit/verify` and `GET /evidence/verify` preserve the existing chain/hash
verification response fields. The optional `depth` query parameter controls the
additional Ed25519 work:

- `depth=chain` (default): verify chain continuity and event hashes only. Signature
  fields are returned with `signature_verification_performed=false` and
  `signature_verified=null`.
- `depth=full`: verify the chain and every event signature.
- `depth=signature`: accepted as an alias for `full`; legacy chain fields still need
  to be computed and returned for API compatibility.

The default remains `chain` because a Prometheus poll or Control Plane refresh must
not repeatedly perform public-key verification across the full WAL. Operators can
request full verification explicitly for an integrity check.

Each event signature is Ed25519 over this canonical byte sequence, in order:

1. 32 decoded bytes of `event_hash`.
2. 32 decoded bytes of `previous_hash`, or 32 zero bytes for the genesis event.
3. `sequence_number` as an unsigned 64-bit big-endian integer.
4. `recorded_at` converted to Unix nanoseconds as a signed 64-bit big-endian integer.

The verifier selects the public key by the event's `key_id` from the append-only key
epoch log next to the audit WAL. The signature itself is base64-decoded before
Ed25519 verification.

## Metrics authentication

`GET /metrics` uses the existing operator-token authentication path. It is exempt
from request JWT middleware only so Prometheus needs one credential, but the handler
always requires a valid operator token. With no token it returns 401; with an invalid
token it returns 403. The token value is never included in metrics or logs.

The endpoint accepts the token either as `Authorization: Bearer ...` or as
`x-axis-operator-token`. Bearer authentication is recommended for Prometheus because
it can read the secret from a mounted file.

## Example Prometheus scrape configuration

```yaml
scrape_configs:
  - job_name: axis
    scheme: http
    metrics_path: /metrics
    static_configs:
      - targets: ["axis-dbguard:6543"]
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/axis_metrics_operator_token
```

Do not put the token directly in the Prometheus configuration file. Mount the
credentials file read-only and restrict it to the Prometheus service account.

## Example alert rules

```yaml
groups:
  - name: axis
    rules:
      - alert: AxisAuditChainIntegrityFailed
        expr: axis_audit_chain_integrity == 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: AXIS audit WAL continuity is not intact

      - alert: AxisBlockRatioSpike
        expr: |
          sum(rate(axis_decisions_total{decision="block"}[5m]))
          /
          clamp_min(sum(rate(axis_decisions_total[5m])), 0.001) > 0.50
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: More than half of recent AXIS decisions are BLOCK

      - alert: AxisApprovalQueueBacklog
        expr: axis_approval_queue_depth > 10
        for: 10m
        labels:
          severity: warning
        annotations:
          summary: AXIS approval queue has remained above 10 items

      - alert: AxisServiceUnavailable
        expr: up{job="axis"} == 0
        for: 2m
        labels:
          severity: critical
        annotations:
          summary: Prometheus cannot scrape AXIS
```

Tune the block-ratio and approval thresholds against the expected workload. The
decision metric uses the bounded policy rule identifier as a label; it never exposes
raw SQL, actor names, request IDs, or token material.
