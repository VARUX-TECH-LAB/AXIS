use protocol_mysql::policy_bridge::{MysqlPolicyEngine, MysqlPolicyOptions, MysqlPolicyRuntime};
use protocol_mysql::session::CLIENT_MULTI_STATEMENTS;
#[test]
fn seven_row_byte_conservation_gate() {
    let policy = MysqlPolicyRuntime::from_engine(MysqlPolicyEngine::from_bytes(br#"{"schema_version":"1.0","policy_version":"c-baseline","defaults":{"read":"ALLOW","write":"ALLOW","ddl":"ALLOW"},"write_rules":[]}"#).unwrap());
    for multi in [false, true] {
        let session = protocol_mysql::MySqlSessionState {
            charset_client: 45,
            effective_capabilities: if multi { CLIENT_MULTI_STATEMENTS } else { 0 },
            ..Default::default()
        };
        for (sql, expected) in [
            ("SELECT 1", "ALLOW"),
            ("SELECT 1 trailing garbage", "BLOCK"),
            ("SELECT 1 /*", "BLOCK"),
            ("SELECT 1\0", "BLOCK"),
            ("SELECT 1; SELECT 2", if multi { "ALLOW" } else { "BLOCK" }),
            ("SHOW INDEX FROM t trailing garbage", "BLOCK"),
            (
                "SET TRANSACTION ISOLATION LEVEL READ COMMITTED trailing garbage",
                "BLOCK",
            ),
        ] {
            let mut payload = vec![3];
            payload.extend_from_slice(sql.as_bytes());
            let d = protocol_mysql::com_query::decide_com_query_with_policy(
                &payload,
                &session,
                "testdb",
                &policy,
                &MysqlPolicyOptions::default(),
            )
            .unwrap();
            println!(
                "BYTE_CONSERVATION multi={multi} sql={sql:?} decision={} reason={} statements={:?}",
                d.decision.as_str(),
                d.reason_code,
                d.statements
            );
            assert_eq!(d.decision.as_str(), expected, "{sql:?}/multi={multi}");
        }
    }
    println!("SHOW INDEX suffix blocked; whitespace and closed comments remain tokenized");
}

#[test]
fn residual_multi_statement_drop_is_blocked_without_capability_and_fully_committed() {
    use protocol_mysql::{com_query::decide_com_query_with_policy, framing::encode_packet};
    let policy = MysqlPolicyRuntime::from_engine(MysqlPolicyEngine::from_bytes(br#"{"schema_version":"1.0","policy_version":"7c","defaults":{"read":"ALLOW","write":"ALLOW","ddl":"ALLOW"},"write_rules":[]}"#).unwrap());
    let session = protocol_mysql::MySqlSessionState {
        charset_client: 45,
        ..Default::default()
    };
    let payload = b"\x03SELECT 1; DROP TABLE t";
    let decision = decide_com_query_with_policy(
        payload,
        &session,
        "testdb",
        &policy,
        &MysqlPolicyOptions {
            allow_ddl: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(decision.decision.as_str(), "BLOCK");
    println!(
        "R2 multi=false decision={} reason={} statements={:?}",
        decision.decision.as_str(),
        decision.reason_code,
        decision.statements
    );
    let salt = protocol_mysql::digest::AuditDigestSalt::default();
    let a = encode_packet(payload, 0);
    let b = encode_packet(b"\x03SELECT 1; DROP TABLE u", 0);
    assert_ne!(salt.digest(&a), salt.digest(&b));
    assert_ne!(salt.digest(&a), salt.sql("SELECT 1"));
    println!("R2 identical_first_statement different_second_statement hashes_equal=false complete_frame=true");
}
