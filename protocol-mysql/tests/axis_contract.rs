use axis_contract::{Decision as ContractDecision, Operation as ContractOperation};
use protocol_mysql::classifier::{Operation, QueryType, ScopeEstimate, SqlTarget};
use protocol_mysql::com_query::Decision;
use protocol_mysql::MysqlAuditEvent;

#[test]
fn legacy_mysql_paths_reexport_the_canonical_types() {
    let operation: ContractOperation = Operation::Update;
    let decision: ContractDecision = Decision::RequireApproval;

    assert!(operation.is_write_path());
    assert!(decision.is_blocking());
    assert_eq!(decision.as_str(), "REQUIRE_APPROVAL");
    assert_eq!(
        serde_json::to_string(&QueryType::Read).unwrap(),
        r#""READ""#
    );
    assert_eq!(
        serde_json::to_string(&ScopeEstimate::Single).unwrap(),
        r#""single""#
    );
    assert_eq!(
        serde_json::to_string(&SqlTarget::default()).unwrap(),
        r#"{"db":null,"schema":null,"table":null}"#
    );
}

#[test]
fn mysql_persistent_audit_output_remains_string_based() {
    let event = MysqlAuditEvent {
        event_id: "event-1".to_string(),
        timestamp: "2026-11-18T00:00:00Z".to_string(),
        protocol: "mysql".to_string(),
        session_id: "session-1".to_string(),
        identity_segment: "identity-1".to_string(),
        decision: "REQUIRE_APPROVAL".to_string(),
        policy_version: "mysql-hardcoded-v1".to_string(),
        server_version: None,
        mysql_connection_id: None,
        command: "COM_QUERY".to_string(),
        active_database: Some("prod_main".to_string()),
        auth_plugin: None,
        auth_plugin_per_factor: None,
        tls: true,
        effective_capabilities: vec!["CLIENT_PROTOCOL_41".to_string()],
        character_set_client: "utf8mb4".to_string(),
        sql_mode: None,
        target_engines: None,
        statement_digest: Some("sha256:fixture".to_string()),
        reason_code: "ddl_requires_approval".to_string(),
        matched_rule: Some("default.ddl_approval".to_string()),
    };

    let actual = event.to_json();
    println!("MYSQL_AUDIT_JSON={actual}");
    assert_eq!(
        actual,
        r#"{"event_id":"event-1","timestamp":"2026-11-18T00:00:00Z","protocol":"mysql","session_id":"session-1","identity_segment":"identity-1","decision":"REQUIRE_APPROVAL","policy_version":"mysql-hardcoded-v1","server_version":null,"mysql_connection_id":null,"command":"COM_QUERY","active_database":"prod_main","auth_plugin":null,"auth_plugin_per_factor":null,"tls":true,"effective_capabilities":["CLIENT_PROTOCOL_41"],"character_set_client":"utf8mb4","sql_mode":null,"target_engines":null,"statement_digest":"sha256:fixture","reason_code":"ddl_requires_approval","matched_rule":"default.ddl_approval"}"#
    );
}
