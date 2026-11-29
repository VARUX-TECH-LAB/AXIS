use varux_db_guard::config::OperatingMode;
use varux_db_guard::gate::ast_normalizer::strict_utf8_to_string;
use varux_db_guard::gate::classifier::{
    analyze_sql, analyze_sql_statement_batch, ClassificationError, Operation, QueryType,
    ScopeEstimate,
};
use varux_db_guard::pgwire::envelope::{build_envelope_from_analysis, PgwireSessionMetadata};
use varux_db_guard::pgwire::extended::messages::decode_bind_payload;
use varux_db_guard::pgwire::extended::resolver::{
    analyze_bind_with_typed_parameters, ParsedTemplateCache,
};
use varux_db_guard::pgwire::extended::statement::StatementState;
use varux_db_guard::pgwire::state::PgSessionState;
use varux_db_guard::policy::evaluator::{Decision, PolicyEvaluator};
use varux_db_guard::policy::loader::Policy;

fn corpus_sql(name: &str) -> String {
    let path = std::path::Path::new("tests")
        .join("evasion_corpus")
        .join(name);
    std::fs::read_to_string(path)
        .expect("corpus file")
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

fn bind_payload(
    portal_name: &str,
    statement_name: &str,
    parameter_format_codes: &[i16],
    parameters: &[Option<&[u8]>],
    result_format_codes: &[i16],
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(portal_name.as_bytes());
    payload.push(0);
    payload.extend_from_slice(statement_name.as_bytes());
    payload.push(0);
    payload.extend_from_slice(&(parameter_format_codes.len() as u16).to_be_bytes());
    for code in parameter_format_codes {
        payload.extend_from_slice(&code.to_be_bytes());
    }
    payload.extend_from_slice(&(parameters.len() as u16).to_be_bytes());
    for parameter in parameters {
        match parameter {
            Some(value) => {
                payload.extend_from_slice(&(value.len() as i32).to_be_bytes());
                payload.extend_from_slice(value);
            }
            None => payload.extend_from_slice(&(-1i32).to_be_bytes()),
        }
    }
    payload.extend_from_slice(&(result_format_codes.len() as u16).to_be_bytes());
    for code in result_format_codes {
        payload.extend_from_slice(&code.to_be_bytes());
    }
    payload
}

#[test]
fn dollar_quote_evasion_is_read_not_stacked_statement() {
    let analysis = analyze_sql(&corpus_sql("dollar_quote_evasion.sql"), "prod", "prod_main")
        .expect("dollar quote query");

    assert_eq!(analysis.query_type, QueryType::Read);
    assert_eq!(analysis.operation, Operation::Read);
}

#[test]
fn comment_injection_is_read_not_stacked_statement() {
    let analysis = analyze_sql(&corpus_sql("comment_injection.sql"), "prod", "prod_main")
        .expect("comment query");

    assert_eq!(analysis.query_type, QueryType::Read);
    assert_eq!(analysis.operation, Operation::Read);
}

#[test]
fn unicode_homoglyph_is_rejected_before_policy_classification() {
    let error = analyze_sql(&corpus_sql("unicode_homoglyph.sql"), "prod", "prod_main")
        .expect_err("homoglyph rejection");

    assert!(
        matches!(error, ClassificationError::Parse(reason) if reason.contains("PARSE_REJECTED_UNTRUSTED_INPUT"))
    );
}

#[test]
fn overlong_utf8_is_rejected_at_byte_boundary() {
    let bytes = [b'S', b'E', b'L', b'E', b'C', b'T', b' ', 0xc0, 0xaf];
    let error = strict_utf8_to_string(&bytes).expect_err("overlong UTF-8 rejection");

    assert_eq!(error.reason_code(), "PARSE_REJECTED_UNTRUSTED_INPUT");
}

#[test]
fn stacked_statement_hidden_by_comment_is_rejected() {
    let batch = analyze_sql_statement_batch(
        &corpus_sql("stacked_statement_hidden.sql"),
        "prod",
        "prod_main",
    )
    .expect("stacked statement batch");

    assert_eq!(batch.statements.len(), 2);
    assert!(batch.needs_batch_policy_path());
    assert_eq!(batch.statements[1].analysis.operation, Operation::Update);
}

#[test]
fn bind_time_value_substitution_classifies_resolved_typed_scope() {
    let sql = corpus_sql("bind_time_value_substitution.sql");
    let non_null_payload = bind_payload(
        "portal-allowed",
        "stmt",
        &[0],
        &[Some(b"acme"), Some(b"450")],
        &[0],
    );
    let null_payload = bind_payload("portal-denied", "stmt", &[0], &[Some(b"acme"), None], &[0]);
    let non_null_bind = decode_bind_payload(&non_null_payload).expect("non-null bind decode");
    let null_bind = decode_bind_payload(&null_payload).expect("null bind decode");
    let statement = StatementState::new("stmt", sql, vec![25, 23]);
    let mut cache = ParsedTemplateCache::default();

    let non_null = analyze_bind_with_typed_parameters(
        &mut cache,
        &statement,
        &non_null_bind,
        "prod",
        "prod_main",
    )
    .expect("non-null typed bind resolution");
    let null =
        analyze_bind_with_typed_parameters(&mut cache, &statement, &null_bind, "prod", "prod_main")
            .expect("null typed bind resolution");

    assert_eq!(non_null.analysis.operation, Operation::Update);
    assert_eq!(non_null.analysis.scope, ScopeEstimate::Single);
    assert!(non_null
        .analysis
        .risk_signals
        .contains(&"scope_has_tenant_id".to_string()));
    assert!(non_null
        .analysis
        .risk_signals
        .contains(&"scope_has_id".to_string()));
    assert_eq!(null.analysis.operation, Operation::Update);
    assert_eq!(null.analysis.scope, ScopeEstimate::Batch);
    assert!(null
        .analysis
        .risk_signals
        .contains(&"missing_scope_for_write".to_string()));

    let metadata = PgwireSessionMetadata {
        session_id: "bind-value-policy-test".to_string(),
        client_addr: "127.0.0.1:54321".to_string(),
        target_database: Some("prod_main".to_string()),
        unauthenticated_claimed_db_user: Some("test-user".to_string()),
        application_name_client_claimed: Some("test-app".to_string()),
    };
    let non_null_context = build_envelope_from_analysis(
        &statement.sql_template,
        &metadata,
        PgSessionState::Idle,
        "prod_main",
        "extended",
        non_null.analysis,
    )
    .context;
    let null_context = build_envelope_from_analysis(
        &statement.sql_template,
        &metadata,
        PgSessionState::Idle,
        "prod_main",
        "extended",
        null.analysis,
    )
    .context;
    let policy: Policy = serde_json::from_value(serde_json::json!({
        "schema_version": "1.0",
        "policy_version": "bind-value-policy-v1",
        "defaults": { "read": "ALLOW", "write": "BLOCK", "ddl": "BLOCK" },
        "write_rules": [
            {
                "id": "deny_null_or_broad_scope",
                "match": { "operation": ["UPDATE"], "scope": ["batch"] },
                "decision": "BLOCK",
                "reason_code": "null_or_broad_scope_blocked"
            },
            {
                "id": "allow_non_null_single_scope",
                "match": { "operation": ["UPDATE"], "scope": ["single"] },
                "decision": "ALLOW",
                "reason_code": "non_null_single_scope_allowed"
            }
        ],
        "risk_tags": []
    }))
    .expect("value-sensitive test policy");
    let evaluator = PolicyEvaluator::new(&policy);
    let allowed = evaluator.evaluate(&non_null_context, OperatingMode::Enforce);
    let denied = evaluator.evaluate(&null_context, OperatingMode::Enforce);
    assert_eq!(allowed.decision, Decision::Allow);
    assert_eq!(allowed.reason_code, "non_null_single_scope_allowed");
    assert_eq!(denied.decision, Decision::Block);
    assert_eq!(denied.reason_code, "null_or_broad_scope_blocked");
}

#[test]
fn malformed_adversarial_inputs_fail_closed_with_exact_reasons() {
    let cases = [
        ("SELECT * FROM", "parse"),
        ("UPDATE users SET WHERE id = 1", "parse"),
        ("DELETE FROM WHERE id = 1", "parse"),
        ("INSERT INTO users VALUES (", "parse"),
        ("SELECT 'unterminated", "parse"),
        ("/* unterminated comment", "parse"),
        ("SELECT \u{202e}1", "parse"),
        ("SELECT * FROM pаypal", "parse"),
        ("SELECT 1; SELECT 2", "multi"),
        ("DO $$ BEGIN RAISE NOTICE 'x'; END $$", "unsupported"),
    ];

    for (sql, expected) in cases {
        let error = analyze_sql(sql, "prod", "prod_main").expect_err(sql);
        match expected {
            "parse" => assert!(
                matches!(&error, ClassificationError::Parse(reason) if reason.contains("PARSE_REJECTED_UNTRUSTED_INPUT")),
                "{sql:?} returned {error:?}"
            ),
            "multi" => assert!(
                matches!(error, ClassificationError::MultipleStatements),
                "{sql:?} returned {error:?}"
            ),
            "unsupported" => assert!(
                matches!(error, ClassificationError::Unsupported(_)),
                "{sql:?} returned {error:?}"
            ),
            _ => unreachable!(),
        }
    }
}

#[test]
fn raw_utf8_boundary_rejects_invalid_truncated_and_surrogate_bytes() {
    for bytes in [
        &[0xff][..],
        &[0xe2, 0x82][..],
        &[0xed, 0xa0, 0x80][..],
        &[0xc0, 0xaf][..],
    ] {
        let error = strict_utf8_to_string(bytes).expect_err("invalid UTF-8");
        assert_eq!(error.reason_code(), "PARSE_REJECTED_UNTRUSTED_INPUT");
    }
}

#[test]
fn postgresql_parser_rejection_has_no_old_parser_fallback() {
    let error = analyze_sql("SELECT TOP 1 * FROM users", "prod", "prod_main")
        .expect_err("PostgreSQL grammar rejection");

    assert!(
        matches!(error, ClassificationError::Parse(reason) if reason.contains("PARSE_REJECTED_UNTRUSTED_INPUT"))
    );
}
