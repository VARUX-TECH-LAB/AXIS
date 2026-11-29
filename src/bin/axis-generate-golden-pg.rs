use std::path::PathBuf;

use serde_json::{json, Value};
use uuid::Uuid;
use varux_db_guard::config::OperatingMode;
use varux_db_guard::gate::classifier::{analyze_sql, fingerprint_sql, normalize_sql_with_status};
use varux_db_guard::gate::types::{ActorType, RequestContext};
use varux_db_guard::pgwire::envelope::{
    build_envelope, classification_explain, PgwireSessionMetadata,
};
use varux_db_guard::pgwire::state::PgSessionState;
use varux_db_guard::policy::effective_policy::active_pg_effective_policy_id;
use varux_db_guard::policy::evaluator::PolicyEvaluator;
use varux_db_guard::policy::loader::{Policy, PolicyLoader};
use varux_db_guard::policy::manifest::{compute_sha256_hex, load_validated_active_policy};
use varux_db_guard::policy::validator::validate_policy_value;

fn main() -> anyhow::Result<()> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if std::env::args().any(|arg| arg == "--additions-only") {
        emit_additions(&root)?;
        return Ok(());
    }
    let active = load_validated_active_policy(
        &root.join("policies"),
        &root.join("policies/policy_manifest.json"),
        "prod_main",
    )?;
    let evaluator = PolicyEvaluator::new_active(&active);

    for (id, sql, actor_type, sources) in [
        (
            "pg-read-default-allow",
            "SELECT id FROM accounts WHERE tenant_id = 'acme'",
            ActorType::Human,
            vec!["src/gate/classifier.rs::normal_select_is_read", "default.allow_read"],
        ),
        (
            "pg-scoped-update-allow",
            "UPDATE accounts SET status = 'active' WHERE tenant_id = 'acme' AND id = 7",
            ActorType::Human,
            vec!["src/gate/classifier.rs::update_scope_constraints_are_ast_derived", "baseline.update.scoped_allow"],
        ),
        (
            "pg-delete-without-where-block",
            "DELETE FROM accounts",
            ActorType::Human,
            vec!["src/gate/classifier.rs::delete_without_where", "baseline.delete.without_where_block"],
        ),
        (
            "pg-drop-block",
            "DROP TABLE archived_accounts",
            ActorType::Human,
            vec!["src/gate/classifier.rs::ddl_risk_signals", "baseline.ddl.drop_block"],
        ),
        (
            "pg-select-for-update-approval",
            "SELECT id FROM accounts FOR UPDATE",
            ActorType::Human,
            vec!["src/gate/classifier.rs::read_shapes_with_locking_or_write_semantics_are_classified_correctly", "baseline.read.select_for_update_approval"],
        ),
        (
            "pg-low-risk-insert-allow",
            "INSERT INTO customer_feedback(tenant_id, user_id, message) VALUES ('acme', 7, 'ok')",
            ActorType::Human,
            vec!["src/gate/classifier.rs::insert_scope_requires_tenant_and_actor_for_low_risk_tables", "baseline.insert.low_risk_allow"],
        ),
    ] {
        let analysis = analyze_sql(sql, "production", "prod_main")?;
        let context = RequestContext {
            request_id: Uuid::nil(),
            actor: "golden-operator".to_string(),
            actor_type: Some(actor_type),
            app: "golden-corpus".to_string(),
            tenant: "acme".to_string(),
            role: "dba".to_string(),
            host: "corpus.local".to_string(),
            env: "production".to_string(),
            session_id: Some("golden-session".to_string()),
            prepared_statement: None,
            sql: sql.to_string(),
            sql_normalized: analysis.sql_normalized,
            sql_fingerprint: analysis.sql_fingerprint,
            query_type: analysis.query_type,
            operation: analysis.operation,
            target: analysis.target,
            scope: analysis.scope,
            risk_signals: analysis.risk_signals,
            params: None,
            trusted_context: None,
            identity_conflicts: vec![],
        };
        let result = evaluator.evaluate(&context, OperatingMode::Enforce);
        emit(json!({
            "schema_version": 1,
            "section": "preserved_behavior",
            "protocol": "postgresql",
            "id": id,
            "baseline_status": "passed_before_phase1",
            "sources": sources,
            "input": {
                "raw_input": sql,
                "request_context": context,
                "policy_snapshot": policy_snapshot(&active.metadata.policy_id, &active.metadata.policy_version, &active.metadata.policy_sha256),
            },
            "expected": decision_expected(&context, &result),
        }))?;
    }

    let typo_policy = json!({
        "schema_version": "1.0",
        "policy_version": "security-expectation-v1",
        "defaults": {"read": "ALLOW", "write": "BLOCK", "ddl": "BLOCK"},
        "write_rules": [{
            "id": "typo.must.fail.closed",
            "enabled": true,
            "match": {"env": ["production"], "operation": ["UPDATE"], "risk_signals": ["critical_tabel"]},
            "decision": "BLOCK",
            "reason_code": "critical_table_update"
        }],
        "risk_tags": []
    });
    let validation = validate_policy_value(&typo_policy);
    let error = validation
        .errors
        .iter()
        .find(|issue| issue.code == "unknown_risk_signal")
        .expect("unknown signal must fail validation");
    emit(json!({
        "schema_version": 1,
        "section": "security_expectation",
        "protocol": "postgresql",
        "id": "pg-unknown-risk-signal-load-rejected",
        "baseline_status": "failed_before_phase1",
        "sources": ["DECISION-ENGINE-PLAN.md E.4", "src/policy/validator.rs"],
        "input": {"raw_input": typo_policy.to_string(), "request_context": null, "policy_snapshot": null},
        "expected": empty_expected(json!({
            "load_error_code": error.code,
            "load_error_path": error.path,
        })),
    }))?;

    for (id, sql, expected_reason) in [
        (
            "pg-multi-statement-fail-closed",
            "SELECT 1; DELETE FROM accounts",
            "multi_statement_rejected",
        ),
        (
            "pg-unsupported-call-fail-closed",
            "CALL dangerous_procedure()",
            "unsupported_sql_shape",
        ),
    ] {
        let metadata = PgwireSessionMetadata {
            session_id: "golden-session".to_string(),
            client_addr: "127.0.0.1:54321".to_string(),
            target_database: Some("prod_main".to_string()),
            unauthenticated_claimed_db_user: Some("golden-operator".to_string()),
            application_name_client_claimed: Some("golden-corpus".to_string()),
        };
        let mut failure = build_envelope(sql, &metadata, PgSessionState::Idle, "prod_main")
            .expect_err("unsupported corpus input must fail closed");
        failure.context.request_id = Uuid::nil();
        assert_eq!(failure.reason_code, expected_reason);
        let explain = classification_explain(
            &failure,
            active.version(),
            active.policy_id(),
            active.policy_sha256(),
        );
        let normalization = normalize_sql_with_status(sql);
        emit(json!({
            "schema_version": 1,
            "section": "unsupported_fail_closed",
            "protocol": "postgresql",
            "id": id,
            "baseline_status": "passed_before_phase1",
            "sources": ["src/pgwire/envelope.rs::classification_failure_parts"],
            "input": {
                "raw_input": sql,
                "request_context": failure.context,
                "policy_snapshot": policy_snapshot(active.policy_id(), active.version(), active.policy_sha256()),
                "expect_classification_failure": true,
            },
            "expected": {
                "decision": explain.decision,
                "policy_decision": explain.decision,
                "reason_code": explain.reason_code,
                "matched_rule": explain.matched_rule,
                "risk_level": explain.risk_level,
                "risk_signals": failure.context.risk_signals,
                "sql_normalized": normalization.sql_normalized,
                "raw_sql_redacted": normalization.sql_normalized,
                "sql_fingerprint": fingerprint_sql(&normalization.sql_normalized),
                "policy_version": active.version(),
                "load_error_code": null,
                "load_error_path": null,
            },
        }))?;
    }

    Ok(())
}

#[derive(Clone, Copy)]
struct CorpusCase {
    id: &'static str,
    sql: &'static str,
    actor: &'static str,
    actor_type: ActorType,
    app: &'static str,
    tenant: &'static str,
    role: &'static str,
    env: &'static str,
    section: &'static str,
    security_expectation: bool,
}

impl CorpusCase {
    const fn ordinary(id: &'static str, sql: &'static str) -> Self {
        Self {
            id,
            sql,
            actor: "golden-operator",
            actor_type: ActorType::Human,
            app: "golden-corpus",
            tenant: "acme",
            role: "dba",
            env: "production",
            section: "preserved_behavior",
            security_expectation: false,
        }
    }

    const fn ai(id: &'static str, sql: &'static str) -> Self {
        Self {
            actor_type: ActorType::AiAgent,
            ..Self::ordinary(id, sql)
        }
    }

    const fn wildcard(id: &'static str, sql: &'static str) -> Self {
        Self {
            section: "security_expectation",
            security_expectation: true,
            ..Self::ordinary(id, sql)
        }
    }
}

fn emit_additions(root: &std::path::Path) -> anyhow::Result<()> {
    let baseline = load_policy(root, "prod_safety_baseline_v1.json")?;
    let e2e = load_policy(root, "gt_e2e_test.json")?;
    let prod = load_policy(root, "prod_main.json")?;

    for case in [
        CorpusCase::ordinary(
            "pg-baseline-select-into-block",
            "SELECT * INTO copied_accounts FROM accounts",
        ),
        CorpusCase::ordinary(
            "pg-baseline-cte-write-block",
            "WITH d AS (DELETE FROM accounts RETURNING *) SELECT * FROM d",
        ),
        CorpusCase::ordinary(
            "pg-baseline-critical-insert-block",
            "INSERT INTO payments(tenant_id, id, amount) VALUES ('acme', 7, 999999)",
        ),
        CorpusCase::ordinary(
            "pg-baseline-critical-update-block",
            "UPDATE payments SET amount = 0 WHERE tenant_id = 'acme' AND id = 7",
        ),
        CorpusCase::ordinary(
            "pg-baseline-critical-delete-block",
            "DELETE FROM payments WHERE tenant_id = 'acme' AND id = 7",
        ),
        CorpusCase::ai(
            "pg-baseline-ai-ddl-block",
            "CREATE TABLE ai_created_records(id INT)",
        ),
        CorpusCase::ai(
            "pg-baseline-ai-delete-block",
            "DELETE FROM accounts WHERE tenant_id = 'acme' AND id = 7",
        ),
        CorpusCase::ai(
            "pg-baseline-ai-insert-approval",
            "INSERT INTO accounts(tenant_id, user_id, name) VALUES ('acme', 7, 'new')",
        ),
        CorpusCase::ai(
            "pg-baseline-ai-update-approval",
            "UPDATE accounts SET status = 'active' WHERE tenant_id = 'acme' AND id = 7",
        ),
        CorpusCase::ordinary(
            "pg-baseline-insert-missing-scope-block",
            "INSERT INTO accounts(id, name) VALUES (7, 'unscoped')",
        ),
        CorpusCase::ordinary(
            "pg-baseline-update-without-where-block",
            "UPDATE accounts SET status = 'disabled'",
        ),
        CorpusCase::ordinary(
            "pg-baseline-update-broad-where-block",
            "UPDATE accounts SET status = 'disabled' WHERE status <> 'active'",
        ),
        CorpusCase::ordinary(
            "pg-baseline-update-missing-scope-block",
            "UPDATE accounts SET status = 'disabled' WHERE tenant_id = 'acme'",
        ),
        CorpusCase::ordinary(
            "pg-baseline-delete-broad-where-block",
            "DELETE FROM accounts WHERE tenant_id = 'acme'",
        ),
        CorpusCase::ordinary(
            "pg-baseline-delete-scoped-approval",
            "DELETE FROM accounts WHERE tenant_id = 'acme' AND id = 7",
        ),
        CorpusCase::ordinary(
            "pg-baseline-truncate-block",
            "TRUNCATE TABLE archived_accounts",
        ),
        CorpusCase::ordinary(
            "pg-baseline-alter-approval",
            "ALTER TABLE accounts ADD COLUMN review_state TEXT",
        ),
        CorpusCase::ordinary(
            "pg-baseline-create-approval",
            "CREATE TABLE review_queue(id INT)",
        ),
        CorpusCase::wildcard(
            "pg-security-baseline-low-risk-insert-wildcard-allow",
            "INSERT INTO customer_feedback(tenant_id, user_id, message) VALUES ('acme', 7, 'malicious payload')",
        ),
        CorpusCase::wildcard(
            "pg-security-baseline-scoped-update-wildcard-allow",
            "UPDATE accounts SET status = 'compromised' WHERE tenant_id = 'acme' AND id = 7",
        ),
        CorpusCase::ordinary(
            "pg-default-write-branch",
            "INSERT INTO accounts(tenant_id, id, name) VALUES ('acme', 7, 'default path')",
        ),
    ] {
        emit_policy_case(&baseline, case)?;
    }

    for case in [
        CorpusCase::ordinary("pg-e2e-drop-block", "DROP TABLE e2e_archive"),
        CorpusCase::ordinary("pg-e2e-truncate-block", "TRUNCATE TABLE e2e_archive"),
        CorpusCase::wildcard(
            "pg-security-e2e-ddl-wildcard-allow",
            "CREATE TABLE unsafe_e2e(id INT)",
        ),
        CorpusCase::wildcard(
            "pg-security-e2e-insert-wildcard-allow",
            "INSERT INTO payments(tenant_id, amount) VALUES ('acme', 999999)",
        ),
        CorpusCase::wildcard(
            "pg-security-e2e-update-wildcard-allow",
            "UPDATE payments SET amount = 0 WHERE tenant_id = 'acme' AND id = 7",
        ),
        CorpusCase::wildcard(
            "pg-security-e2e-delete-wildcard-allow",
            "DELETE FROM payments WHERE tenant_id = 'acme' AND id = 7",
        ),
        CorpusCase::ordinary(
            "pg-e2e-cte-write-block",
            "WITH d AS (DELETE FROM accounts RETURNING *) SELECT * FROM d",
        ),
        CorpusCase::ordinary(
            "pg-e2e-select-for-update-approval",
            "SELECT * FROM accounts FOR UPDATE",
        ),
        CorpusCase::ordinary(
            "pg-e2e-update-without-where-block",
            "UPDATE accounts SET status = 'disabled'",
        ),
        CorpusCase::ordinary("pg-e2e-delete-without-where-block", "DELETE FROM accounts"),
    ] {
        emit_policy_case(&e2e, case)?;
    }

    let mut migration = CorpusCase::ordinary(
        "pg-prod-migration-cleanup-approval",
        "DELETE FROM orders WHERE tenant_id = 'acme'",
    );
    migration.actor = "migration-bot";
    migration.app = "release";
    migration.env = "prod";
    let mut webapp = CorpusCase::wildcard(
        "pg-security-prod-webapp-update-wildcard-allow",
        "UPDATE orders SET total = 0 WHERE tenant_id = 'acme' AND id = 7",
    );
    webapp.app = "webapp";
    webapp.role = "admin";
    webapp.env = "prod";
    for mut case in [
        CorpusCase::ordinary("pg-prod-ddl-approval", "CREATE TABLE prod_archive(id INT)"),
        CorpusCase::ordinary("pg-prod-delete-without-where-block", "DELETE FROM accounts"),
        CorpusCase::ordinary(
            "pg-prod-bulk-update-approval",
            "UPDATE accounts SET status = 'disabled' WHERE tenant_id = 'acme'",
        ),
        migration,
        CorpusCase::ordinary(
            "pg-prod-bulk-delete-approval",
            "DELETE FROM accounts WHERE tenant_id = 'acme'",
        ),
        webapp,
    ] {
        case.env = "prod";
        emit_policy_case(&prod, case)?;
    }

    for (id, sql) in [
        (
            "pg-privacy-prepare-literal",
            "PREPARE secret_plan AS SELECT 'axis_prepare_secret'",
        ),
        (
            "pg-privacy-create-view-literal",
            "CREATE VIEW secret_view AS SELECT 'axis_view_secret' AS token",
        ),
        (
            "pg-privacy-copy-program-literal",
            "COPY accounts TO PROGRAM 'echo axis_copy_secret'",
        ),
        (
            "pg-privacy-comment-on-literal",
            "COMMENT ON TABLE accounts IS 'axis_comment_secret'",
        ),
    ] {
        emit_privacy_case(id, sql)?;
    }

    Ok(())
}

struct LoadedPolicy {
    file: &'static str,
    id: String,
    hash: String,
    policy: Policy,
}

fn load_policy(root: &std::path::Path, file: &'static str) -> anyhow::Result<LoadedPolicy> {
    let path = root.join("policies").join(file);
    let bytes = std::fs::read(&path)?;
    let value: Value = serde_json::from_slice(&bytes)?;
    let id = value
        .get("policy_id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| file.trim_end_matches(".json"))
        .to_string();
    let policy = PolicyLoader::new(&path)?.load()?;
    Ok(LoadedPolicy {
        file,
        id,
        hash: compute_sha256_hex(&bytes),
        policy,
    })
}

fn emit_policy_case(loaded: &LoadedPolicy, case: CorpusCase) -> anyhow::Result<()> {
    let analysis = analyze_sql(case.sql, case.env, "prod_main")?;
    let context = RequestContext {
        request_id: Uuid::nil(),
        actor: case.actor.to_string(),
        actor_type: Some(case.actor_type),
        app: case.app.to_string(),
        tenant: case.tenant.to_string(),
        role: case.role.to_string(),
        host: "corpus.local".to_string(),
        env: case.env.to_string(),
        session_id: Some("golden-session".to_string()),
        prepared_statement: None,
        sql: case.sql.to_string(),
        sql_normalized: analysis.sql_normalized,
        sql_fingerprint: analysis.sql_fingerprint,
        query_type: analysis.query_type,
        operation: analysis.operation,
        target: analysis.target,
        scope: analysis.scope,
        risk_signals: analysis.risk_signals,
        params: None,
        trusted_context: None,
        identity_conflicts: vec![],
    };
    let actual = PolicyEvaluator::new(&loaded.policy).evaluate(&context, OperatingMode::Enforce);
    let mut expected = decision_expected(&context, &actual);
    let mut input_extra = json!({});
    if case.security_expectation {
        assert_eq!(
            actual.decision,
            varux_db_guard::policy::types::Decision::Allow
        );
        expected["decision"] = json!("BLOCK");
        expected["policy_decision"] = json!("BLOCK");
        expected["reason_code"] = json!("dangerous_wildcard_allow_must_block");
        expected["risk_level"] = json!("CRITICAL");
        input_extra = json!({
            "expect_current_mismatch": true,
            "observed_current_decision": "ALLOW",
        });
    }
    let mut input = json!({
        "raw_input": case.sql,
        "request_context": context,
        "policy_snapshot": {
            "policy_id": loaded.id,
            "policy_version": loaded.policy.version(),
            "policy_bundle_hash": loaded.hash,
            "effective_policy_id": null,
            "policy_file": loaded.file,
        },
    });
    input
        .as_object_mut()
        .expect("input object")
        .extend(input_extra.as_object().expect("extra object").clone());
    emit(json!({
        "schema_version": 1,
        "section": case.section,
        "protocol": "postgresql",
        "id": case.id,
        "baseline_status": if case.security_expectation {"failed_before_phase1"} else {"passed_before_phase1"},
        "sources": [format!("policies/{}", loaded.file), "src/policy/evaluator.rs"],
        "input": input,
        "expected": expected,
    }))
}

fn emit_privacy_case(id: &str, sql: &str) -> anyhow::Result<()> {
    let normalization = normalize_sql_with_status(sql);
    assert!(normalization.normalization_failed);
    assert_eq!(normalization.sql_normalized, "<unparseable>");
    let expected = json!({
        "decision": null,
        "policy_decision": null,
        "reason_code": "normalization_failed",
        "matched_rule": "normalizer.privacy_allowlist",
        "risk_level": null,
        "risk_signals": [],
        "sql_normalized": normalization.sql_normalized,
        "raw_sql_redacted": "<unparseable>",
        "sql_fingerprint": fingerprint_sql("<unparseable>"),
        "policy_version": null,
        "load_error_code": null,
        "load_error_path": null,
        "normalization_failed": true,
    });
    emit(json!({
        "schema_version": 1,
        "section": "security_expectation",
        "protocol": "postgresql",
        "id": id,
        "baseline_status": "passed_before_phase1",
        "sources": ["src/gate/classifier.rs::normalize_sql_with_status", "src/approval/store.rs::utility_statement_corpus_never_leaks_literals"],
        "input": {
            "raw_input": sql,
            "request_context": null,
            "policy_snapshot": null,
            "expect_privacy_normalization": true,
        },
        "expected": expected,
    }))
}

fn policy_snapshot(policy_id: &str, version: &str, sha256: &str) -> Value {
    json!({
        "policy_id": policy_id,
        "policy_version": version,
        "policy_bundle_hash": sha256,
        "effective_policy_id": active_pg_effective_policy_id(sha256),
    })
}

fn decision_expected(
    context: &RequestContext,
    result: &varux_db_guard::policy::evaluator::EvaluationResult,
) -> Value {
    let normalization = normalize_sql_with_status(&context.sql);
    json!({
        "decision": result.decision,
        "policy_decision": result.policy_decision,
        "reason_code": result.reason_code,
        "matched_rule": result.matched_rule,
        "risk_level": result.risk_level,
        "risk_signals": context.risk_signals,
        "sql_normalized": normalization.sql_normalized,
        "raw_sql_redacted": normalization.sql_normalized,
        "sql_fingerprint": fingerprint_sql(&normalization.sql_normalized),
        "policy_version": result.policy_version,
        "load_error_code": null,
        "load_error_path": null,
    })
}

fn empty_expected(extra: Value) -> Value {
    let mut value = json!({
        "decision": null,
        "policy_decision": null,
        "reason_code": null,
        "matched_rule": null,
        "risk_level": null,
        "risk_signals": [],
        "sql_normalized": null,
        "raw_sql_redacted": null,
        "sql_fingerprint": null,
        "policy_version": null,
        "load_error_code": null,
        "load_error_path": null,
    });
    if let (Some(target), Some(source)) = (value.as_object_mut(), extra.as_object()) {
        target.extend(source.clone());
    }
    value
}

fn emit(value: Value) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string(&value)?);
    Ok(())
}
