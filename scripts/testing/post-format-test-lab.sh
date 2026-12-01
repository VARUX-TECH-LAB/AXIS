#!/usr/bin/env bash
set -euo pipefail
umask 077

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
lab=$(realpath -m -- "${AXIS_TEST_LAB_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/axis-post-format-test-lab}")
case "$lab" in
    "$repo"|"$repo"/*) printf '%s\n' 'AXIS_TEST_LAB_DIR must be outside the repository.' >&2; exit 2 ;;
esac

make_ca() {
    local directory=$1 name=$2
    openssl req -x509 -newkey rsa:2048 -noenc -sha256 -days 30 \
        -subj "/CN=$name" -keyout "$directory/$name.key" -out "$directory/$name.pem"
}

make_leaf() {
    local directory=$1 name=$2 cn=$3 ca=$4 usage=$5 san=${6:-}
    openssl req -new -newkey rsa:2048 -noenc -sha256 -subj "/CN=$cn" \
        -keyout "$directory/$name.key" -out "$directory/$name.csr"
    {
        printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment'
        printf 'extendedKeyUsage=%s\n' "$usage"
        if [[ -n $san ]]; then printf 'subjectAltName=%s\n' "$san"; fi
    } > "$directory/$name.ext"
    openssl x509 -req -sha256 -days 30 -in "$directory/$name.csr" \
        -CA "$directory/$ca.pem" -CAkey "$directory/$ca.key" -CAcreateserial \
        -extfile "$directory/$name.ext" -out "$directory/$name.pem"
}

compose() {
    AXIS_TEST_PKI="$lab/pki" AXIS_TEST_REPO="$repo" docker compose -p axis-post-format-test -f - "$@" <<'YAML'
x-mysql: &mysql
  image: mysql:8.4.11
  environment:
    MYSQL_ROOT_PASSWORD: root
    MYSQL_ROOT_HOST: '%'
    MYSQL_DATABASE: testdb
    MYSQL_USER: testuser
    MYSQL_PASSWORD: testpass
  tmpfs: [/var/lib/mysql]
  healthcheck:
    test: [CMD, mysql, --protocol=TCP, --get-server-public-key, -h, 127.0.0.1, -utestuser, -ptestpass, testdb, -e, SELECT 1]
    interval: 2s
    timeout: 5s
    retries: 60

services:
  mysql-plain:
    <<: *mysql
    ports: ['127.0.0.1:3307:3306']
    command: [mysqld, '--tls-version=', --local-infile=ON, --secure-file-priv=/var/lib/mysql-files/]
    volumes:
      - ${AXIS_TEST_PKI}/mysql-init.sql:/docker-entrypoint-initdb.d/axis-lab.sql:ro

  mysql-tls:
    <<: *mysql
    ports: ['127.0.0.1:3308:3306']
    volumes:
      - ${AXIS_TEST_PKI}/mysql/ca.pem:/lab/ca.pem:ro
      - ${AXIS_TEST_PKI}/mysql/upstream.pem:/lab/server.pem:ro
      - ${AXIS_TEST_PKI}/mysql/upstream.key:/lab/server.key:ro
    entrypoint:
      - /bin/sh
      - -ec
      - |
        install -d -m 0700 -o mysql -g mysql /etc/mysql/axis-tls
        install -m 0644 -o mysql -g mysql /lab/ca.pem /lab/server.pem /etc/mysql/axis-tls/
        install -m 0600 -o mysql -g mysql /lab/server.key /etc/mysql/axis-tls/server.key
        exec docker-entrypoint.sh mysqld --ssl-ca=/etc/mysql/axis-tls/ca.pem --ssl-cert=/etc/mysql/axis-tls/server.pem --ssl-key=/etc/mysql/axis-tls/server.key

  postgres-cert:
    image: postgres:16-bookworm
    environment:
      POSTGRES_USER: axis_executor
      POSTGRES_DB: prod_main
      POSTGRES_PASSWORD: unused-certificate-auth-only
      SERVER_CERT_FILE: server.pem
      SERVER_KEY_FILE: server.key
    ports: ['127.0.0.1:17432:5432']
    tmpfs: [/var/lib/postgresql/data]
    volumes:
      - ${AXIS_TEST_PKI}/pg/server.pem:/pki/server.pem:ro
      - ${AXIS_TEST_PKI}/pg/server.key:/pki/server.key:ro
      - ${AXIS_TEST_PKI}/pg/ca.pem:/pki/ca.pem:ro
      - ${AXIS_TEST_REPO}/demo/labs/round5-mtls/postgres-entrypoint.sh:/config/postgres-entrypoint.sh:ro
      - ${AXIS_TEST_REPO}/demo/labs/round5-mtls/pg_hba.conf:/config/pg_hba.conf:ro
    entrypoint: [/bin/bash, /config/postgres-entrypoint.sh]
    command:
      - postgres
      - -c
      - ssl=on
      - -c
      - ssl_cert_file=/var/lib/postgresql/round5-certs/server.crt
      - -c
      - ssl_key_file=/var/lib/postgresql/round5-certs/server.key
      - -c
      - ssl_ca_file=/pki/ca.pem
      - -c
      - hba_file=/config/pg_hba.conf
    healthcheck:
      test: [CMD-SHELL, 'pg_isready -h 127.0.0.1 -U axis_executor -d prod_main']
      interval: 2s
      timeout: 5s
      retries: 60
YAML
}

case "${1:-up}" in
    up)
        mkdir -p -- "$lab"
        exec 9>"$lab/.lock"
        flock 9
        if [[ ! -d "$lab/pki" ]]; then
            staging=$(mktemp -d -- "$lab/.pki.XXXXXXXX")
            trap 'rm -rf -- "$staging"' EXIT
            mkdir -- "$staging/mysql" "$staging/pg"
            make_ca "$staging/mysql" ca
            make_ca "$staging/mysql" untrusted-ca
            make_leaf "$staging/mysql" upstream 127.0.0.1 ca serverAuth 'IP:127.0.0.1,DNS:localhost'
            make_leaf "$staging/mysql" server 127.0.0.1 ca serverAuth 'IP:127.0.0.1,DNS:localhost'
            make_leaf "$staging/mysql" server_sni alt-name.example ca serverAuth DNS:alt-name.example
            make_leaf "$staging/mysql" client axis-h-client ca clientAuth
            make_leaf "$staging/mysql" client_untrusted axis-h-client untrusted-ca clientAuth
            make_ca "$staging/pg" ca
            make_leaf "$staging/pg" server axis-round5-postgres ca serverAuth 'IP:127.0.0.1,DNS:localhost'
            make_leaf "$staging/pg" client axis_executor ca clientAuth
            cat > "$staging/mysql-init.sql" <<'SQL'
CREATE USER IF NOT EXISTS 'axis_meta'@'%' IDENTIFIED BY 'axis_meta_pass_2026';
GRANT SELECT ON *.* TO 'axis_meta'@'%';
GRANT TRIGGER ON testdb.* TO 'axis_meta'@'%';
GRANT FILE ON *.* TO 'testuser'@'%';
SQL
            chmod 0644 "$staging/mysql-init.sql" "$staging/pg/ca.pem"
            mv -- "$staging" "$lab/pki"
            trap - EXIT
        fi
        cat > "$lab/pki/mysql-init.sql" <<'SQL'
-- Synthetic test accounts; never use these credentials in production.
CREATE USER IF NOT EXISTS 'axis_meta'@'%' IDENTIFIED BY 'axis_meta_pass_2026';
GRANT SELECT ON *.* TO 'axis_meta'@'%';
GRANT TRIGGER ON testdb.* TO 'axis_meta'@'%';
GRANT FILE ON *.* TO 'testuser'@'%';
SQL
        chmod 0644 "$lab/pki/mysql-init.sql"
        openssl x509 -checkend 60 -noout -in "$lab/pki/mysql/upstream.pem"
        openssl x509 -checkend 60 -noout -in "$lab/pki/pg/server.pem"
        compose up -d --wait --wait-timeout 150
        printf 'Lab PKI: %s\n' "$lab/pki"
        ;;
    ps|down|config)
        compose "$1"
        ;;
    *)
        printf 'Usage: %s [up|ps|down|config]\n' "$0" >&2
        exit 2
        ;;
esac
