#!/usr/bin/env bash
# Bridge-veth fallback for this environment; synthetic accounts only.
# Run from repository root with these three container names absent.
set -euo pipefail
repo=$PWD
lab_dir=$(mktemp -d /tmp/axis612-lab.XXXXXXXX)
cat > "$lab_dir/mysql-init.sql" <<'SQL'
CREATE USER IF NOT EXISTS 'axis_meta'@'%' IDENTIFIED BY 'axis_meta_pass_2026';
GRANT SELECT ON *.* TO 'axis_meta'@'%';
GRANT TRIGGER ON testdb.* TO 'axis_meta'@'%';
GRANT FILE ON *.* TO 'testuser'@'%';
SQL
chmod 0644 "$lab_dir/mysql-init.sql"
for port in 3307 3311 3312; do
  mysql_env=(-e MYSQL_ROOT_PASSWORD=root -e 'MYSQL_ROOT_HOST=%')
  if [[ $port == 3307 ]]; then
    fixture=$lab_dir/mysql-init.sql
    mysql_env+=(-e MYSQL_DATABASE=testdb -e MYSQL_USER=testuser -e MYSQL_PASSWORD=testpass)
  else
    fixture=$repo/tests/fixtures/mysql-catalog/phase5a$((port-3310)).sql
  fi
  docker run -d --name "axis-612-mysql-$port" --network host --label axis.test-lab=phase612 \
    --tmpfs /var/lib/mysql "${mysql_env[@]}" \
    -v "$fixture:/docker-entrypoint-initdb.d/fixture.sql:ro" mysql:8.4.11 \
    --port="$port" --mysqlx=OFF --tls-version= --local-infile=ON \
    --secure-file-priv=/var/lib/mysql-files/ --log-bin-trust-function-creators=1
done
for port in 3307 3311 3312; do
  ready=false
  for attempt in {1..90}; do
    if docker exec "axis-612-mysql-$port" mysql --protocol=TCP -h127.0.0.1 -P"$port" \
      -uroot -proot --get-server-public-key -N -e 'SELECT VERSION()' 2>/dev/null; then
      ready=true; break
    fi
    sleep 1
  done
  [[ $ready == true ]] || exit 1
done
