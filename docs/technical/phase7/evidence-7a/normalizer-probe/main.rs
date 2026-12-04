//! Phase 7A probe: feeds the 7A MySQL corpus (and PG controls) to the existing
//! normalizers WITHOUT modifying repository code. Prints raw JSON lines.
use varux_db_guard::gate::classifier::{fingerprint_sql, normalize_sql_with_status};
fn main() {
    let corpus: &[(&str, &str)] = &[
        ("Q01_insert_literal", "INSERT INTO t7a (id, secret) VALUES (101, 'LEAK_INSERT_7A')"),
        ("Q02_backtick", "INSERT INTO `t7a` (`id`, `secret`) VALUES (102, 'LEAK_BACKTICK_7A')"),
        ("Q03_backslash_escape", "INSERT INTO t7a VALUES (103, 'it\\'s LEAK_ESCAPE_7A')"),
        ("Q04_hex_literal", "SELECT id FROM t7a WHERE secret = 0x4C45414B5F4845585F3741"),
        ("Q05_dash_comment", "SELECT 1 -- LEAK_DASHCOMMENT_7A"),
        ("Q06_hash_comment", "SELECT 1 # LEAK_HASHCOMMENT_7A"),
        ("Q07_multiline_string", "INSERT INTO t7a VALUES (107, 'LEAK_ML1_7A\nLEAK_ML2_7A')"),
        ("Q08_update_no_where", "UPDATE t7a SET secret = 'LEAK_UPDATE_NOWHERE_7A'"),
        ("Q09_ddl_comment", "ALTER TABLE t7a COMMENT = 'LEAK_DDL_COMMENT_7A'"),
        ("Q10_pin_select", "SELECT id FROM t7a WHERE id = 4711"),
        ("Q11_multi_statement", "SELECT 1; SELECT 'LEAK_MULTI_7A'"),
        ("Q12_delete_literal", "DELETE FROM t7a WHERE secret = 'LEAK_DELETE_7A'"),
        ("X01_mysql_double_quoted_string", "SELECT * FROM t7a WHERE secret = \"LEAK_DQ_7A\""),
        ("X02_mysql_block_comment_hint", "SELECT /*!40001 SQL_NO_CACHE */ id FROM t7a WHERE secret = 'LEAK_HINT_7A'"),
        ("X03_mysql_b_literal", "SELECT * FROM t7a WHERE id = b'1010'"),
        ("X04_mysql_x_literal", "SELECT * FROM t7a WHERE secret = X'4C45414B'"),
        ("X05_mysql_charset_introducer", "SELECT _utf8mb4'LEAK_INTRO_7A'"),
        ("PG01_control_ddl", "CREATE TABLE t (secret text DEFAULT 'LEAK_PG_DDL_7A')"),
        ("PG02_control_copy", "COPY t FROM PROGRAM 'echo LEAK_PG_COPY_7A'"),
        ("PG03_control_select", "SELECT * FROM t WHERE secret = 'LEAK_PG_SELECT_7A'"),
    ];
    for (name, sql) in corpus {
        let pg = normalize_sql_with_status(sql);
        let mysql_cls = protocol_mysql::classifier::classify_mysql_sql(sql, "testdb");
        let (mysql_norm, mysql_err) = match &mysql_cls {
            Ok(c) => (Some(c.sql_normalized.clone()), None),
            Err(e) => (None, Some(e.clone())),
        };
        let leak = |s: &str| s.contains("LEAK") || s.contains("leak") || s.contains("4711") || s.contains("4C45414B") || s.contains("4c45414b");
        println!("{}", serde_json::json!({
            "name": name,
            "input": sql,
            "pg.normalize_sql_with_status.sql_normalized": pg.sql_normalized,
            "pg.normalization_failed": pg.normalization_failed,
            "pg.fingerprint": fingerprint_sql(&pg.sql_normalized),
            "pg.output_contains_literal_marker": leak(&pg.sql_normalized),
            "mysql.classifier.sql_normalized": mysql_norm,
            "mysql.classifier.error": mysql_err,
            "mysql.classifier.output_contains_literal_marker": mysql_norm.as_deref().map(leak),
            "mysql.prepared_enforce.fingerprint_sql(raw)": protocol_mysql::prepared_enforce::fingerprint_sql(sql),
        }));
    }
}
