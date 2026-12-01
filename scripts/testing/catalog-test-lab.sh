#!/usr/bin/env bash
# Separate disposable fixtures: tests deliberately mutate catalogs and grants.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
case "${1:-up}" in
  up)
    for phase in 1 2; do
      name="axis-oss-catalog-$phase"
      if docker container inspect "$name" >/dev/null 2>&1; then
        printf 'Container %s already exists; use down before a fresh run.\n' "$name" >&2
        exit 1
      fi
      port=$((3310 + phase))
      # --log-bin-trust-function-creators=1 is required at the mysqld level:
      # the fixture cannot SET GLOBAL it (init scripts run against the
      # entrypoint's temporary server), and without it the non-SUPER fixture
      # accounts hit MySQL error 1419 when a test creates a trigger.
      docker run -d --name "$name" --label axis.test-lab=catalog \
        -p "127.0.0.1:$port:3306" --tmpfs /var/lib/mysql \
        -e MYSQL_ROOT_PASSWORD=root -e 'MYSQL_ROOT_HOST=%' \
        -v "$repo/tests/fixtures/mysql-catalog/phase5a$phase.sql:/docker-entrypoint-initdb.d/fixture.sql:ro" \
        mysql:8.4.11 --log-bin-trust-function-creators=1 >/dev/null
    done
    for phase in 1 2; do
      ready=false
      for attempt in {1..90}; do
        if docker exec "axis-oss-catalog-$phase" mysqladmin --protocol=TCP -h127.0.0.1 -uroot -proot ping --silent >/dev/null 2>&1; then
          ready=true; break
        fi
        sleep 1
      done
      if [[ $ready != true ]]; then docker logs "axis-oss-catalog-$phase" >&2; exit 1; fi
      # A successful ping does not prove the init fixture was applied: the
      # entrypoint runs init scripts against a temporary server before the real
      # one accepts TCP connections, and a failing fixture would otherwise
      # surface much later as a confusing test error. Require the fixture
      # schema and the trust-function-creators flag before reporting ready.
      fixture_ready=false
      for attempt in {1..60}; do
        state=$(docker exec "axis-oss-catalog-$phase" mysql --protocol=TCP -h127.0.0.1 -uroot -proot -N -B -e \
          "SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name = 'prod_main'; SELECT @@GLOBAL.log_bin_trust_function_creators;" 2>/dev/null | paste -sd' ')
        if [[ $state == "1 1" ]]; then fixture_ready=true; break; fi
        sleep 1
      done
      if [[ $fixture_ready != true ]]; then
        printf 'Catalog fixture %s not applied (expected prod_main and log_bin_trust_function_creators=ON, got "%s"). Container logs:\n' \
          "$phase" "$state" >&2
        docker logs "axis-oss-catalog-$phase" >&2
        exit 1
      fi
    done
    printf 'Catalog fixtures ready: phase5a1=3311, phase5a2/3=3312. Synthetic credentials only.\n'
    ;;
  down)
    for phase in 1 2; do
      name="axis-oss-catalog-$phase"
      if [[ $(docker inspect -f '{{index .Config.Labels "axis.test-lab"}}' "$name" 2>/dev/null || true) == catalog ]]; then
        docker rm -f "$name" >/dev/null
      fi
    done
    ;;
  *) printf 'Usage: %s [up|down]\n' "$0" >&2; exit 2 ;;
esac
