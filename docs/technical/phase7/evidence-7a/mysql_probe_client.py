"""Phase 7A probe: real PyMySQL through the real axis-mysql-tap. One connection per query.
Prints one JSON line per query (input SQL repr + driver outcome). No audit injection."""
import json, sys
import pymysql

PORT = int(sys.argv[1])
QUERIES = [
    ("Q01_insert_literal",   "INSERT INTO t7a (id, secret) VALUES (101, 'LEAK_INSERT_7A')"),
    ("Q02_backtick",         "INSERT INTO `t7a` (`id`, `secret`) VALUES (102, 'LEAK_BACKTICK_7A')"),
    ("Q03_backslash_escape", "INSERT INTO t7a VALUES (103, 'it\\'s LEAK_ESCAPE_7A')"),
    ("Q04_hex_literal",      "SELECT id FROM t7a WHERE secret = 0x4C45414B5F4845585F3741"),
    ("Q05_dash_comment",     "SELECT 1 -- LEAK_DASHCOMMENT_7A"),
    ("Q06_hash_comment",     "SELECT 1 # LEAK_HASHCOMMENT_7A"),
    ("Q07_multiline_string", "INSERT INTO t7a VALUES (107, 'LEAK_ML1_7A\nLEAK_ML2_7A')"),
    ("Q08_update_no_where",  "UPDATE t7a SET secret = 'LEAK_UPDATE_NOWHERE_7A'"),
    ("Q09_ddl_comment",      "ALTER TABLE t7a COMMENT = 'LEAK_DDL_COMMENT_7A'"),
    ("Q10_pin_select",       "SELECT id FROM t7a WHERE id = 4711"),
    ("Q11_multi_statement",  "SELECT 1; SELECT 'LEAK_MULTI_7A'"),
    ("Q12_delete_literal",   "DELETE FROM t7a WHERE secret = 'LEAK_DELETE_7A'"),
]
only = set(sys.argv[2:])
for name, sql in QUERIES:
    if only and name not in only:
        continue
    out = {"name": name, "sql": sql}
    try:
        conn = pymysql.connect(host="127.0.0.1", port=PORT, user="testuser", password="testpass",
                               database="testdb", ssl_disabled=True, autocommit=True,
                               read_timeout=20, write_timeout=10,
                               client_flag=pymysql.constants.CLIENT.MULTI_STATEMENTS)
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
                out["ok"] = True
                out["rows"] = [list(r) for r in cur.fetchall()]
        finally:
            try: conn.close()
            except Exception: pass
    except Exception as error:  # driver-level outcome is evidence, not a failure of the probe
        out["ok"] = False
        out["error"] = f"{type(error).__name__}: {error}"
    print(json.dumps(out, ensure_ascii=False, default=str), flush=True)
