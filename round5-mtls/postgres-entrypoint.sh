#!/bin/bash
set -euo pipefail

if [[ "${ENABLE_SSL:-true}" == "true" ]]; then
  install -d -m 700 -o postgres -g postgres /var/lib/postgresql/round5-certs
  install -m 644 -o postgres -g postgres "/pki/${SERVER_CERT_FILE}" /var/lib/postgresql/round5-certs/server.crt
  install -m 600 -o postgres -g postgres "/pki/${SERVER_KEY_FILE}" /var/lib/postgresql/round5-certs/server.key
fi

exec /usr/local/bin/docker-entrypoint.sh "$@"
