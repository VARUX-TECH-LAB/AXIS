"""Real PyMySQL client; no packet fabrication and no audit injection."""
import concurrent.futures
import json
from pathlib import Path
import sys

import pymysql

assert pymysql.VERSION_STRING == "1.1.2"
port = int(sys.argv[1])


def connect():
    return pymysql.connect(host="127.0.0.1", port=port, user="testuser",
                           password="testpass", database="testdb", ssl_disabled=True,
                           autocommit=True, read_timeout=10, write_timeout=10)


if len(sys.argv) > 2:
    stop = Path(sys.argv[2])

    def load(_):
        successes = 0
        with connect() as conn:
            while not stop.exists():
                with conn.cursor() as cursor:
                    cursor.execute("SELECT 1")
                    assert cursor.fetchone() == (1,)
                    successes += 1
        return successes

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        counts = list(pool.map(load, range(16)))
    print(json.dumps({"real_driver": pymysql.VERSION_STRING, "load_successes": sum(counts)}), flush=True)
else:
    with connect() as conn:
        print(json.dumps({"ready": True, "client_port": conn._sock.getsockname()[1],
                          "real_driver": pymysql.VERSION_STRING}), flush=True)
        for line in sys.stdin:
            sql = json.loads(line)["sql"]
            try:
                with conn.cursor() as cursor:
                    cursor.execute(sql)
                    rows = cursor.fetchall()
                print(json.dumps({"sql": sql, "ok": True, "rows": rows}, default=str), flush=True)
            except pymysql.MySQLError as error:
                print(json.dumps({"sql": sql, "ok": False, "error": str(error)}), flush=True)
