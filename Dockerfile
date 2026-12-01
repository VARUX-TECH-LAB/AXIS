FROM rust:1.95.0-bookworm AS builder

WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends clang libclang-dev \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
# All Cargo workspace members (root Cargo.toml `members`) must be present,
# otherwise `cargo build` fails to resolve the workspace manifest.
COPY crates/axis-contract ./crates/axis-contract
COPY crates/axis-identity ./crates/axis-identity
COPY crates/axis-policy ./crates/axis-policy
COPY crates/protocol-mysql ./crates/protocol-mysql
# protocol-mysql embeds policies/mysql_baseline_v1.json via include_bytes!.
COPY policies ./policies
# build.rs stamps AXIS_GIT_COMMIT into the binary (no .git in build context).
ARG AXIS_GIT_COMMIT
ENV AXIS_GIT_COMMIT=${AXIS_GIT_COMMIT}
RUN cargo build --locked --release --bin varux-db-guard

FROM debian:bookworm-slim

ARG AXIS_GIT_COMMIT
ARG AXIS_SOURCE_DIGEST
ARG AXIS_SOURCE_URL
ARG AXIS_BUILD_UTC
ARG AXIS_WORKTREE_STATUS

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl gosu \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 axis \
    && useradd --system --uid 10001 --gid axis --home-dir /app --shell /usr/sbin/nologin axis

RUN test -n "${AXIS_GIT_COMMIT}" \
    && test "${AXIS_GIT_COMMIT}" != "unknown" \
    && test "${AXIS_GIT_COMMIT}" = "${AXIS_SOURCE_DIGEST}" \
    && test -n "${AXIS_SOURCE_URL}" \
    && test "${AXIS_SOURCE_URL}" != "unknown" \
    && test -n "${AXIS_BUILD_UTC}" \
    && test "${AXIS_BUILD_UTC}" != "unknown" \
    && test "${AXIS_WORKTREE_STATUS}" != "unknown" \
    && { test "${AXIS_WORKTREE_STATUS}" = "clean" || test "${AXIS_WORKTREE_STATUS}" = "dirty"; }

LABEL org.opencontainers.image.revision="${AXIS_GIT_COMMIT}" \
      org.opencontainers.image.created="${AXIS_BUILD_UTC}" \
      org.opencontainers.image.source="${AXIS_SOURCE_URL}" \
      axis.source_digest="${AXIS_SOURCE_DIGEST}" \
      axis.worktree_status="${AXIS_WORKTREE_STATUS}"

WORKDIR /app
COPY --from=builder /app/target/release/varux-db-guard /usr/local/bin/varux-db-guard
COPY policies ./policies
COPY docker/entrypoint.sh /usr/local/bin/axis-entrypoint
RUN mkdir -p /app/data \
    && sed -i 's/\r$//' /usr/local/bin/axis-entrypoint \
    && chown -R axis:axis /app/data \
    && chmod 750 /app/data \
    && chmod 755 /usr/local/bin/varux-db-guard /usr/local/bin/axis-entrypoint

ENV LISTEN_ADDR=0.0.0.0:6543
ENV APP_ENV=prod
ENV OPERATING_MODE=enforce
ENV AXIS_POLICY_DIR=/app/policies
ENV AXIS_POLICY_MANIFEST=/app/policies/policy_manifest.json
ENV POLICY_PATH=/app/policies/prod_main.json
ENV AXIS_ENABLE_POLICY_RELOAD=false
ENV AUDIT_WAL_PATH=/app/data/audit.wal
ENV AUDIT_LOG_PATH=/app/data/audit.log
ENV AUDIT_INDEX_PATH=/app/data/index/audit_index_v1.json
ENV AXIS_APPROVAL_DB_PATH=/app/data/approvals.sqlite
ENV AXIS_APPROVAL_TTL_SECONDS=900
ENV AXIS_APPROVAL_EXECUTING_STALE_SECONDS=300

EXPOSE 6543
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=6 CMD curl -fsS http://127.0.0.1:6543/health >/dev/null || exit 1
ENTRYPOINT ["axis-entrypoint"]
CMD ["varux-db-guard"]
