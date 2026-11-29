#!/bin/sh
set -eu

mkdir -p /app/data
chown -R axis:axis /app/data
chmod 750 /app/data

# Bind-mounted signing key material (e.g. from Windows/Docker Desktop hosts)
# cannot be trusted to carry correct POSIX permissions. If a read-only source
# key is provided, stage a private, axis-owned copy inside the data volume
# and point the app at that copy instead of the mounted source.
if [ -n "${AXIS_AUDIT_SIGNING_KEY_SRC:-}" ] && [ -f "${AXIS_AUDIT_SIGNING_KEY_SRC}" ]; then
    install -m 600 -o axis -g axis "${AXIS_AUDIT_SIGNING_KEY_SRC}" /app/data/audit-signing-private.json
    export AXIS_AUDIT_SIGNING_KEY_PATH=/app/data/audit-signing-private.json
fi

exec gosu axis "$@"
