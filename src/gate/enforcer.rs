use std::sync::Arc;

use chrono::{TimeDelta, Utc};

use crate::approval::store::ApprovalStore;
use crate::audit::logger::{
    approval_created_event, decision_made_event, execution_failed_event, execution_unknown_event,
    query_blocked_event, query_executed_event, AuditLogger, AUDIT_STORAGE_UNAVAILABLE,
    EXECUTION_RESULT_UNKNOWN, RESULT_EVIDENCE_COMMIT_FAILED,
};
use crate::db::postgres::{DbExecutionErrorKind, QueryExecutor};
use crate::gate::classifier::QueryType;
use crate::gate::types::RequestContext;
use crate::policy::evaluator::{Decision, EvaluationResult};
use crate::policy::manifest::ActivePolicy;
use crate::policy::types::{DecisionExplain, RiskLevel};

pub enum EnforcementOutcome {
    Executed {
        rows: Vec<serde_json::Value>,
        row_count: u64,
    },
    Blocked {
        decision: Decision,
        reason_code: String,
        explain: DecisionExplain,
    },
    ExecutionUnknown {
        reason_code: String,
        explain: DecisionExplain,
    },
    DbPoolExhausted {
        reason_code: String,
        explain: DecisionExplain,
        acquire_timeout_ms: u64,
    },
    DbTimeout {
        reason_code: String,
        explain: DecisionExplain,
        timeout_ms: u64,
        execution_state: &'static str,
    },
    ExecutionConfirmedEvidenceFailed {
        row_count: u64,
        explain: DecisionExplain,
    },
    ApprovalRequired {
        approval_id: String,
        reason_code: String,
        explain: DecisionExplain,
    },
}

pub struct Enforcer {
    db_executor: Arc<dyn QueryExecutor>,
    audit_logger: Arc<AuditLogger>,
    approval_store: Arc<ApprovalStore>,
    policy: Arc<ActivePolicy>,
}

impl Enforcer {
    pub fn new(
        db_executor: Arc<dyn QueryExecutor>,
        audit_logger: Arc<AuditLogger>,
        approval_store: Arc<ApprovalStore>,
        policy: Arc<ActivePolicy>,
    ) -> Self {
        Self {
            db_executor,
            audit_logger,
            approval_store,
            policy,
        }
    }

    pub async fn enforce(
        &self,
        context: &RequestContext,
        evaluation: EvaluationResult,
    ) -> anyhow::Result<EnforcementOutcome> {
        let protected_write = requires_durable_evidence(context);
        let evaluation_explain = evaluation.explain();
        if let Err(error) = self
            .audit_logger
            .log(decision_made_event(context, &evaluation))
        {
            tracing::warn!(
                error = %error,
                request_id = %context.request_id,
                "audit WAL decision evidence commit failed"
            );
            if protected_write {
                let explain = operational_explain(
                    context,
                    evaluation_explain.policy_version.as_str(),
                    Decision::Block,
                    AUDIT_STORAGE_UNAVAILABLE,
                    "audit.evidence_required",
                    RiskLevel::Critical,
                    "Protected write blocked because durable audit evidence could not be written.",
                );
                return Ok(EnforcementOutcome::Blocked {
                    decision: Decision::Block,
                    reason_code: AUDIT_STORAGE_UNAVAILABLE.to_string(),
                    explain,
                });
            }
            return Err(error);
        }

        match evaluation.decision {
            Decision::Allow => match self.db_executor.execute(&context.sql).await {
                Ok((rows, row_count)) => {
                    if let Err(error) = self.audit_logger.log(query_executed_event(
                        context,
                        Decision::Allow,
                        evaluation.policy_decision,
                        &evaluation.reason_code,
                        self.policy.version(),
                        &evaluation_explain,
                        row_count,
                    )) {
                        tracing::warn!(
                            error = %error,
                            request_id = %context.request_id,
                            "audit WAL execution success evidence commit failed"
                        );
                        self.audit_logger
                            .record_result_evidence_commit_failure(context, &error.to_string());
                        let explain = operational_explain(
                            context,
                            evaluation_explain.policy_version.as_str(),
                            Decision::Allow,
                            RESULT_EVIDENCE_COMMIT_FAILED,
                            "audit.result_evidence_commit",
                            RiskLevel::Critical,
                            "PostgreSQL execution was confirmed, but durable result evidence failed to commit.",
                        );
                        return Ok(EnforcementOutcome::ExecutionConfirmedEvidenceFailed {
                            row_count,
                            explain,
                        });
                    }
                    Ok(EnforcementOutcome::Executed { rows, row_count })
                }
                Err(error) => match error.kind() {
                    DbExecutionErrorKind::NotForwarded => {
                        let reason_code = "db_execution_error".to_string();
                        let explain = operational_explain(
                            context,
                            evaluation_explain.policy_version.as_str(),
                            Decision::Block,
                            &reason_code,
                            "execution.db_error",
                            evaluation_explain.risk_level,
                            "Database execution failed before forwarding or confirmation.",
                        );
                        let _ = self.audit_logger.log(execution_failed_event(
                            context,
                            Decision::Block,
                            evaluation.policy_decision,
                            &reason_code,
                            self.policy.version(),
                            &explain,
                            &error.to_string(),
                        ));
                        Ok(EnforcementOutcome::Blocked {
                            decision: Decision::Block,
                            reason_code,
                            explain,
                        })
                    }
                    DbExecutionErrorKind::PoolExhausted => {
                        let reason_code = "db_pool_exhausted".to_string();
                        let explain = operational_explain(
                            context,
                            evaluation_explain.policy_version.as_str(),
                            Decision::Block,
                            &reason_code,
                            "execution.db_pool_exhausted",
                            RiskLevel::Critical,
                            "Database connection pool was exhausted before query forwarding.",
                        );
                        let _ = self.audit_logger.log(execution_failed_event(
                            context,
                            Decision::Block,
                            evaluation.policy_decision,
                            &reason_code,
                            self.policy.version(),
                            &explain,
                            &error.to_string(),
                        ));
                        Ok(EnforcementOutcome::DbPoolExhausted {
                            reason_code,
                            explain,
                            acquire_timeout_ms: error.acquire_timeout_ms().unwrap_or(0),
                        })
                    }
                    DbExecutionErrorKind::Timeout => {
                        let reason_code = "db_timeout".to_string();
                        let explain = operational_explain(
                            context,
                            evaluation_explain.policy_version.as_str(),
                            Decision::Allow,
                            &reason_code,
                            "execution.db_timeout",
                            RiskLevel::Critical,
                            "Database operation timed out; execution state is unknown.",
                        );
                        let _ = self.audit_logger.log(execution_unknown_event(
                            context,
                            Decision::Allow,
                            evaluation.policy_decision,
                            self.policy.version(),
                            &explain,
                            &error.to_string(),
                        ));
                        Ok(EnforcementOutcome::DbTimeout {
                            reason_code,
                            explain,
                            timeout_ms: error.timeout_ms().unwrap_or(0),
                            execution_state: "unknown",
                        })
                    }
                    DbExecutionErrorKind::Unknown => {
                        let explain = operational_explain(
                            context,
                            evaluation_explain.policy_version.as_str(),
                            Decision::Allow,
                            EXECUTION_RESULT_UNKNOWN,
                            "execution.result_unknown",
                            RiskLevel::Critical,
                            "Execution result is unknown after database connection failure.",
                        );
                        let _ = self.audit_logger.log(execution_unknown_event(
                            context,
                            Decision::Allow,
                            evaluation.policy_decision,
                            self.policy.version(),
                            &explain,
                            &error.to_string(),
                        ));
                        Ok(EnforcementOutcome::ExecutionUnknown {
                            reason_code: EXECUTION_RESULT_UNKNOWN.to_string(),
                            explain,
                        })
                    }
                },
            },
            Decision::Block => {
                if let Err(error) = self.audit_logger.log(query_blocked_event(
                    context,
                    Decision::Block,
                    evaluation.policy_decision,
                    &evaluation.reason_code,
                    self.policy.version(),
                    &evaluation_explain,
                    403,
                )) {
                    tracing::warn!(
                        error = %error,
                        request_id = %context.request_id,
                        "audit WAL block evidence commit failed"
                    );
                    if protected_write {
                        let explain = operational_explain(
                            context,
                            evaluation_explain.policy_version.as_str(),
                            Decision::Block,
                            AUDIT_STORAGE_UNAVAILABLE,
                            "audit.evidence_required",
                            RiskLevel::Critical,
                            "Protected write blocked because durable audit evidence could not be written.",
                        );
                        return Ok(EnforcementOutcome::Blocked {
                            decision: Decision::Block,
                            reason_code: AUDIT_STORAGE_UNAVAILABLE.to_string(),
                            explain,
                        });
                    }
                    return Err(error);
                }
                Ok(EnforcementOutcome::Blocked {
                    decision: Decision::Block,
                    reason_code: evaluation.reason_code,
                    explain: evaluation_explain,
                })
            }
            Decision::RequireApproval => {
                let approval_policy = evaluation.approval.clone().unwrap_or_default();
                let approval_id = ApprovalStore::new_approval_id();
                let expires_at = (Utc::now()
                    + TimeDelta::seconds(self.approval_store.ttl_seconds()))
                .to_rfc3339();
                let created_audit_event_id = match self.audit_logger.log(approval_created_event(
                    context,
                    &approval_id,
                    &evaluation,
                    &expires_at,
                )) {
                    Ok(event_id) => event_id,
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            request_id = %context.request_id,
                            approval_id = %approval_id,
                            "audit WAL approval creation evidence commit failed"
                        );
                        if protected_write {
                            let explain = operational_explain(
                                context,
                                evaluation_explain.policy_version.as_str(),
                                Decision::Block,
                                AUDIT_STORAGE_UNAVAILABLE,
                                "audit.evidence_required",
                                RiskLevel::Critical,
                                "Protected write blocked because durable audit evidence could not be written.",
                            );
                            return Ok(EnforcementOutcome::Blocked {
                                decision: Decision::Block,
                                reason_code: AUDIT_STORAGE_UNAVAILABLE.to_string(),
                                explain,
                            });
                        }
                        return Err(error);
                    }
                };
                let approval = self.approval_store.create_with_audit_id(
                    approval_id,
                    context,
                    &evaluation_explain,
                    approval_policy,
                    Some(created_audit_event_id),
                )?;
                Ok(EnforcementOutcome::ApprovalRequired {
                    approval_id: approval.approval_id,
                    reason_code: evaluation.reason_code,
                    explain: evaluation_explain,
                })
            }
        }
    }
}

pub fn requires_durable_evidence(context: &RequestContext) -> bool {
    !matches!(context.query_type, QueryType::Read) || context.operation.is_write_path()
}

fn operational_explain(
    context: &RequestContext,
    policy_version: &str,
    decision: Decision,
    reason_code: &str,
    matched_rule: &str,
    risk_level: RiskLevel,
    explanation: &str,
) -> DecisionExplain {
    DecisionExplain::new(
        decision,
        reason_code,
        matched_rule,
        policy_version,
        risk_level,
        explanation,
        context.classification_summary(),
    )
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use anyhow::anyhow;
    use serde_json::json;
    use uuid::Uuid;

    use super::{EnforcementOutcome, Enforcer};
    use crate::approval::store::ApprovalStore;
    use crate::audit::logger::{
        AuditIntegrityHealth, AuditLogger, AUDIT_STORAGE_UNAVAILABLE, EXECUTION_RESULT_UNKNOWN,
        RESULT_EVIDENCE_COMMIT_FAILED,
    };
    use crate::audit::verifier::test_support::{read_events, temp_audit_log};
    use crate::config::OperatingMode;
    use crate::db::postgres::{DbExecutionError, QueryExecutionFuture, QueryExecutor};
    use crate::gate::classifier::analyze_sql;
    use crate::gate::types::{ActorType, RequestContext};
    use crate::policy::evaluator::{Decision, EvaluationResult};
    use crate::policy::loader::{ApprovalPolicy, Policy, PolicyDefaults};
    use crate::policy::manifest::{ActivePolicy, ActivePolicyMetadata};
    use crate::policy::types::{DecisionClassification, RiskLevel};

    #[derive(Clone, Copy)]
    enum FakeResult {
        Succeed,
        Unknown,
    }

    struct RecordingExecutor {
        wal_path: PathBuf,
        result: FakeResult,
        calls: Mutex<usize>,
        observed_wal_events: Mutex<Vec<usize>>,
    }

    impl RecordingExecutor {
        fn new(wal_path: PathBuf, result: FakeResult) -> Self {
            Self {
                wal_path,
                result,
                calls: Mutex::new(0),
                observed_wal_events: Mutex::new(Vec::new()),
            }
        }

        fn call_count(&self) -> usize {
            *self.calls.lock().unwrap()
        }

        fn observed_wal_events(&self) -> Vec<usize> {
            self.observed_wal_events.lock().unwrap().clone()
        }
    }

    impl QueryExecutor for RecordingExecutor {
        fn execute<'a>(&'a self, _sql: &'a str) -> QueryExecutionFuture<'a> {
            Box::pin(async move {
                *self.calls.lock().unwrap() += 1;
                self.observed_wal_events
                    .lock()
                    .unwrap()
                    .push(wal_event_count(&self.wal_path));

                match self.result {
                    FakeResult::Succeed => Ok((vec![json!({"ok": "1"})], 1)),
                    FakeResult::Unknown => Err(DbExecutionError::unknown(anyhow!(
                        "connection closed after PostgreSQL may have received the query"
                    ))),
                }
            })
        }
    }

    #[tokio::test]
    async fn allow_protected_write_executes_after_wal_decision_commit() {
        let fixture = enforcer_fixture(FakeResult::Succeed);
        let context = write_context("UPDATE accounts SET name = 'alice' WHERE id = 1");

        let outcome = fixture
            .enforcer
            .enforce(&context, allow_evaluation())
            .await
            .expect("enforce");

        assert!(matches!(outcome, EnforcementOutcome::Executed { .. }));
        assert_eq!(fixture.executor.call_count(), 1);
        assert_eq!(fixture.executor.observed_wal_events(), vec![1]);

        let events = read_events(&fixture.wal_path);
        assert_eq!(events[0]["event_type"], "decision_made");
        assert_eq!(events[1]["event_type"], "execution_succeeded");
    }

    #[tokio::test]
    async fn wal_commit_failure_blocks_protected_write_before_db_call() {
        let fixture = enforcer_fixture(FakeResult::Succeed);
        fixture.audit_logger.set_fail_commits(true);
        let context = write_context("DELETE FROM accounts WHERE id = 1");

        let outcome = fixture
            .enforcer
            .enforce(&context, allow_evaluation())
            .await
            .expect("enforce");

        match outcome {
            EnforcementOutcome::Blocked {
                decision,
                reason_code,
                ..
            } => {
                assert_eq!(decision, Decision::Block);
                assert_eq!(reason_code, AUDIT_STORAGE_UNAVAILABLE);
            }
            _ => panic!("expected block outcome"),
        }
        assert_eq!(fixture.executor.call_count(), 0);
        assert!(read_events(&fixture.wal_path).is_empty());
    }

    #[tokio::test]
    async fn confirmed_execution_result_evidence_failure_is_explicit() {
        let fixture = enforcer_fixture(FakeResult::Succeed);
        fixture.audit_logger.set_fail_after_successful_commits(1);
        let context = write_context("UPDATE accounts SET name = 'alice' WHERE id = 1");

        let outcome = fixture
            .enforcer
            .enforce(&context, allow_evaluation())
            .await
            .expect("enforce");

        assert!(matches!(
            outcome,
            EnforcementOutcome::ExecutionConfirmedEvidenceFailed {
                row_count: 1,
                ref explain,
            } if explain.reason_code == RESULT_EVIDENCE_COMMIT_FAILED
        ));
        assert_eq!(fixture.executor.call_count(), 1);
        assert_eq!(fixture.executor.observed_wal_events(), vec![1]);

        let events = read_events(&fixture.wal_path);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["event_type"], "decision_made");

        let health = fixture.audit_logger.integrity_snapshot();
        assert_eq!(health.health, AuditIntegrityHealth::Critical);
        let failure = health.last_failure.expect("last integrity failure");
        assert_eq!(failure.reason_code, RESULT_EVIDENCE_COMMIT_FAILED);
        assert_eq!(failure.request_id, context.request_id.to_string());
    }

    #[tokio::test]
    async fn ambiguous_db_result_records_execution_unknown() {
        let fixture = enforcer_fixture(FakeResult::Unknown);
        let context = write_context("UPDATE accounts SET name = 'alice' WHERE id = 1");

        let outcome = fixture
            .enforcer
            .enforce(&context, allow_evaluation())
            .await
            .expect("enforce");

        assert!(matches!(
            outcome,
            EnforcementOutcome::ExecutionUnknown { reason_code, .. }
                if reason_code == EXECUTION_RESULT_UNKNOWN
        ));
        assert_eq!(fixture.executor.call_count(), 1);
        assert_eq!(fixture.executor.observed_wal_events(), vec![1]);

        let events = read_events(&fixture.wal_path);
        assert_eq!(events[0]["event_type"], "decision_made");
        assert_eq!(events[1]["event_type"], "execution_unknown");
        assert_eq!(events[1]["reason_code"], EXECUTION_RESULT_UNKNOWN);
    }

    struct EnforcerFixture {
        enforcer: Enforcer,
        audit_logger: Arc<AuditLogger>,
        executor: Arc<RecordingExecutor>,
        wal_path: PathBuf,
        _wal_log: crate::audit::verifier::test_support::TempAuditLog,
        _approval_log: crate::audit::verifier::test_support::TempAuditLog,
    }

    fn enforcer_fixture(result: FakeResult) -> EnforcerFixture {
        let wal_log = temp_audit_log();
        let approval_log = temp_audit_log();
        let audit_logger = Arc::new(AuditLogger::new(&wal_log.path).expect("audit logger"));
        let approval_store =
            Arc::new(ApprovalStore::new(&approval_log.path).expect("approval store"));
        let policy = Arc::new(test_active_policy(test_policy()));
        let executor = Arc::new(RecordingExecutor::new(wal_log.path.clone(), result));
        let enforcer = Enforcer::new(
            executor.clone(),
            audit_logger.clone(),
            approval_store,
            policy,
        );

        EnforcerFixture {
            enforcer,
            audit_logger,
            executor,
            wal_path: wal_log.path.clone(),
            _wal_log: wal_log,
            _approval_log: approval_log,
        }
    }

    fn wal_event_count(path: &Path) -> usize {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count()
    }

    fn write_context(sql: &str) -> RequestContext {
        let analysis = analyze_sql(sql, "prod", "prod_main").expect("analyze SQL");
        RequestContext {
            request_id: Uuid::new_v4(),
            actor: "alice".to_string(),
            actor_type: Some(ActorType::Human),
            app: "unit-test".to_string(),
            tenant: "tenant-a".to_string(),
            role: "dba".to_string(),
            host: "localhost".to_string(),
            env: "prod".to_string(),
            session_id: None,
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
            identity_conflicts: Vec::new(),
        }
    }

    fn allow_evaluation() -> EvaluationResult {
        EvaluationResult {
            decision: Decision::Allow,
            policy_decision: Decision::Allow,
            reason_code: "policy_allow".to_string(),
            policy_version: "test-policy-v1".to_string(),
            policy_id: None,
            policy_sha256: None,
            effective_policy_id: None,
            matched_rule: "unit.allow".to_string(),
            risk_level: RiskLevel::Medium,
            explanation: "Unit test allow decision.".to_string(),
            classification: DecisionClassification::default(),
            risk_tags: vec![],
            matched_rule_id: None,
            approval: None,
            operating_mode: OperatingMode::Enforce,
        }
    }

    fn test_policy() -> Policy {
        Policy {
            schema_version: "1".to_string(),
            policy_version: "test-policy-v1".to_string(),
            defaults: PolicyDefaults {
                read: Some(Decision::Allow),
                write: Decision::Allow,
                ddl: Decision::RequireApproval,
            },
            write_rules: vec![],
            risk_tags: vec![],
        }
    }

    fn test_active_policy(policy: Policy) -> ActivePolicy {
        let version = policy.version().to_string();
        ActivePolicy {
            policy,
            metadata: ActivePolicyMetadata {
                manifest_version: 1,
                policy_id: "test-policy".to_string(),
                policy_version: version,
                policy_path: PathBuf::from("test-policy.json"),
                policy_sha256: "test-sha256".to_string(),
                loaded_at: chrono::Utc::now(),
                loaded_from_manifest: PathBuf::from("test-manifest.json"),
                environment: Some("test".to_string()),
                previous_policy_version: None,
                rollback_policy: None,
                rollback_sha256: None,
            },
        }
    }

    #[allow(
        dead_code,
        reason = "test-only approval fixture documents the fail-closed outcome shape and is excluded from production builds"
    )]
    fn require_approval_evaluation() -> EvaluationResult {
        EvaluationResult {
            decision: Decision::RequireApproval,
            policy_decision: Decision::RequireApproval,
            reason_code: "write_requires_approval".to_string(),
            policy_version: "test-policy-v1".to_string(),
            policy_id: None,
            policy_sha256: None,
            effective_policy_id: None,
            matched_rule: "unit.approval".to_string(),
            risk_level: RiskLevel::High,
            explanation: "Unit test approval decision.".to_string(),
            classification: DecisionClassification::default(),
            risk_tags: vec![],
            matched_rule_id: None,
            approval: Some(ApprovalPolicy::default()),
            operating_mode: OperatingMode::Enforce,
        }
    }
}
