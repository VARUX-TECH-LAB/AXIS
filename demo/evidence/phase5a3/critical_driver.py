"""Assert the critical COUNT path with the pinned real PyMySQL driver."""
import json
import sys
import pymysql

assert pymysql.VERSION_STRING == "1.1.2"
conn = pymysql.connect(host="127.0.0.1", port=int(sys.argv[1]), user="phase5a2_app",
                       password="phase5a2_app_fixture", database="prod_main", charset="utf8mb4",
                       ssl_disabled=True, autocommit=True, read_timeout=8, write_timeout=8)
print("REAL_DRIVER PyMySQL", pymysql.VERSION_STRING, flush=True)
with conn.cursor() as cur:
    for sql in ["SELECT COUNT(*) FROM accounts", "SELECT SUM(id), MAX(id), MIN(id) FROM accounts",
                "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='prod_main'",
                "SELECT COUNT(*) FROM performance_schema.global_variables"]:
        cur.execute(sql)
        rows = cur.fetchall()
        print(json.dumps({"sql": sql, "rows": rows, "driver_result": "SUCCESS"}, default=str), flush=True)
        assert rows and rows[0][0] >= 1
conn.close()
