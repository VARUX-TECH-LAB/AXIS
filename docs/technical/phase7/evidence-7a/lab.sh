#!/usr/bin/env bash
# Phase 7A disposable MySQL lab (synthetic accounts only). Local image, host network, tmpfs.
set -euo pipefail
lab_dir=$(mktemp -d "${TMPDIR:-/tmp}/axis7a-lab.XXXXXXXX")
cat > "$lab_dir/init.sql" <<'SQL'
CREATE USER IF NOT EXISTS 'axis_meta'@'%' IDENTIFIED BY 'axis_meta_pass_2026';
GRANT SELECT ON *.* TO 'axis_meta'@'%';
CREATE TABLE testdb.t7a (id INT PRIMARY KEY, secret TEXT) ENGINE=InnoDB;
SQL
chmod 0644 "$lab_dir/init.sql"
docker run -d --name axis-7a-mysql-3307 --network host --label axis.test-lab=phase7a \
  --tmpfs /var/lib/mysql -e MYSQL_ROOT_PASSWORD=root -e 'MYSQL_ROOT_HOST=%' \
  -e MYSQL_DATABASE=testdb -e MYSQL_USER=testuser -e MYSQL_PASSWORD=testpass \
  -v "$lab_dir/init.sql:/docker-entrypoint-initdb.d/init.sql:ro" mysql:8.4.11 \
  --port=3307 --mysqlx=OFF --tls-version= --local-infile=ON
for attempt in {1..120}; do
  if docker exec axis-7a-mysql-3307 mysql --protocol=TCP -h127.0.0.1 -P3307 -uroot -proot --get-server-public-key \
     -N -e 'SELECT VERSION(); SHOW TABLES FROM testdb' 2>/dev/null; then exit 0; fi
  sleep 1
done
exit 1
