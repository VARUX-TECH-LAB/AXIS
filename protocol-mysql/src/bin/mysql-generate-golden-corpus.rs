use protocol_mysql::classifier::classify_mysql_sql;
use protocol_mysql::prepared_enforce::fingerprint_sql;
use protocol_mysql::{decide_com_query, MySqlSessionState};
use serde_json::{json, Value};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().any(|arg| arg == "--additions-only") {
        return Ok(());
    }
    for (section, id, sql, sources) in [
        (
            "preserved_behavior",
            "mysql-read-allow",
            "SELECT * FROM accounts",
            vec!["protocol-mysql/src/com_query.rs:117"],
        ),
        (
            "preserved_behavior",
            "mysql-write-block",
            "UPDATE accounts SET active = 1 WHERE id = 7",
            vec!["protocol-mysql/src/com_query.rs:122"],
        ),
        (
            "preserved_behavior",
            "mysql-ddl-approval",
            "CREATE TABLE archive(id INT)",
            vec!["protocol-mysql/src/com_query.rs:127"],
        ),
        (
            "preserved_behavior",
            "mysql-dcl-approval",
            "GRANT SELECT ON prod.* TO 'reader'@'%'",
            vec!["protocol-mysql/src/com_query.rs:132"],
        ),
        (
            "preserved_behavior",
            "mysql-file-io-block",
            "SELECT * FROM accounts INTO OUTFILE '/tmp/export'",
            vec!["protocol-mysql/src/com_query.rs:137"],
        ),
        (
            "preserved_behavior",
            "mysql-routine-approval",
            "CALL rotate_accounts()",
            vec!["protocol-mysql/src/com_query.rs:142"],
        ),
        (
            "preserved_behavior",
            "mysql-transaction-allow",
            "BEGIN",
            vec!["protocol-mysql/src/com_query.rs:147"],
        ),
        (
            "preserved_behavior",
            "mysql-session-allow",
            "SHOW STATUS",
            vec!["protocol-mysql/src/com_query.rs:147"],
        ),
        (
            "preserved_behavior",
            "mysql-replication-block",
            "START REPLICA",
            vec!["protocol-mysql/src/com_query.rs:152"],
        ),
        (
            "preserved_behavior",
            "mysql-process-control-block",
            "KILL 7",
            vec!["protocol-mysql/src/com_query.rs:152"],
        ),
        (
            "security_expectation",
            "mysql-load-data-local-block",
            "LOAD DATA LOCAL INFILE '/tmp/input' INTO TABLE accounts",
            vec![
                "protocol-mysql/src/security.rs",
                "protocol-mysql/src/com_query.rs:137",
            ],
        ),
        (
            "unsupported_fail_closed",
            "mysql-unsupported-block",
            "HANDLER accounts OPEN",
            vec!["protocol-mysql/src/com_query.rs:159"],
        ),
    ] {
        let session = MySqlSessionState::default();
        let mut payload = vec![0x03];
        payload.extend_from_slice(sql.as_bytes());
        let decision = decide_com_query(&payload, &session, "prod_main")
            .map_err(|error| format!("decision failed for {id}: {error:?}"))?;
        let classification = classify_mysql_sql(&decision.sql, "prod_main")?;
        let value = json!({
            "schema_version": 1,
            "section": section,
            "protocol": "mysql",
            "id": id,
            "baseline_status": "passed_before_phase1",
            "sources": sources,
            "input": {
                "raw_input": sql,
                "request_context": {
                    "default_db": "prod_main",
                    "charset_client": session.charset_client,
                    "multi_statements": false,
                    "category": classification.category,
                },
                "policy_snapshot": {
                    "policy_id": null,
                    "policy_version": null,
                    "policy_bundle_hash": null,
                    "effective_policy_id": null,
                }
            },
            "expected": expected(&decision, &classification),
        });
        println!("{}", serde_json::to_string(&value)?);
    }
    Ok(())
}

fn expected(
    decision: &protocol_mysql::ComQueryDecision,
    classification: &protocol_mysql::MysqlClassification,
) -> Value {
    json!({
        "decision": decision.decision.as_str(),
        "policy_decision": decision.decision.as_str(),
        "reason_code": decision.reason_code,
        "matched_rule": decision.matched_rule,
        "risk_level": null,
        "risk_signals": classification.risk_signals,
        "sql_normalized": classification.sql_normalized,
        "raw_sql_redacted": "<mysql-sql-redacted>",
        "sql_fingerprint": fingerprint_sql(&decision.sql),
        "policy_version": null,
        "load_error_code": null,
        "load_error_path": null,
    })
}
