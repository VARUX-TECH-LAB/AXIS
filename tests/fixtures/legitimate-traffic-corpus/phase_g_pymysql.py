"""PyMySQL session of the legitimate traffic corpus.

The statements and their order are those of the Phase G real-driver test
(protocol-mysql/tests/phase_g_compat.rs:1068-1084). Errors are recorded per
statement instead of asserted, so a denied statement does not hide the rest.
Usage: python3 phase_g_pymysql.py HOST PORT USER PASSWORD
"""
import sys

import pymysql

TABLE = "g3_py"
host, port, user, password = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
conn = pymysql.connect(host=host, port=port, user=user, password=password, database='testdb', autocommit=False, connect_timeout=8, read_timeout=8, write_timeout=8, charset='utf8mb4', ssl_disabled=True)
print("PY connect ok", pymysql.VERSION_STRING, flush=True)
cur = conn.cursor()


def step(label, action):
    try:
        action()
        print(f"PY ok {label}", flush=True)
    except pymysql.MySQLError as error:
        print(f"PY error {label} {error.args!r}", flush=True)


step("set-names", lambda: cur.execute("SET NAMES utf8mb4"))
step("version", lambda: cur.execute("SELECT @@version"))
step("show-variables", lambda: cur.execute("SHOW VARIABLES LIKE 'max_allowed_packet'"))
step("select-1", lambda: cur.execute("SELECT 1"))
step("insert", lambda: cur.execute(f"INSERT INTO {TABLE} VALUES (1, 'py-alice')"))
step("count-1", lambda: cur.execute(f"SELECT COUNT(*) FROM {TABLE} WHERE id = 1"))
step("param-select", lambda: cur.execute(f"SELECT * FROM {TABLE} WHERE id = %s", (1,)))
step("update", lambda: cur.execute(f"UPDATE {TABLE} SET note='py-bob' WHERE id = 1"))
step("commit", conn.commit)
step("insert-rollback", lambda: cur.execute(f"INSERT INTO {TABLE} VALUES (2, 'py-tx-rollback')"))
step("rollback", conn.rollback)
step("count-2", lambda: cur.execute(f"SELECT COUNT(*) FROM {TABLE} WHERE id = 2"))
step("delete", lambda: cur.execute(f"DELETE FROM {TABLE} WHERE id = 1"))
step("commit-delete", conn.commit)
cur.close()
conn.close()
print("PY close ok", flush=True)
