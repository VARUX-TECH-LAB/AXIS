use axis_contract::{
    ActorType, Decision, LegacyRequestContext, OperatingMode, Operation, QueryType, ScopeEstimate,
    SqlTarget,
};
use axis_policy::evaluator::PolicyEvaluator;
use axis_policy::gate::{mint, EvaluatedDecision, MintError, PermitEpochs, PermitSession};
use axis_policy::loader::Policy;

const EPOCHS: PermitEpochs = PermitEpochs {
    policy: 7,
    session_state: 11,
};

fn context() -> LegacyRequestContext {
    LegacyRequestContext {
        request_id: uuid::Uuid::nil(),
        actor: "alice".into(),
        actor_type: Some(ActorType::Human),
        app: "gate-test".into(),
        tenant: "tenant-a".into(),
        role: "developer".into(),
        host: "localhost".into(),
        env: "prod".into(),
        session_id: Some("session-a".into()),
        prepared_statement: None,
        sql: "SELECT 1".into(),
        sql_normalized: "select 1".into(),
        sql_fingerprint: "test-fingerprint".into(),
        query_type: QueryType::Read,
        operation: Operation::Read,
        target: SqlTarget::default(),
        scope: ScopeEstimate::Single,
        risk_signals: vec![],
        params: None,
        trusted_context: None,
        identity_conflicts: vec![],
    }
}

fn policy(read: Decision) -> Policy {
    serde_json::from_value(serde_json::json!({
        "schema_version": "1.0",
        "policy_version": "gate-test-v1",
        "defaults": {"read": read, "write": "BLOCK", "ddl": "REQUIRE_APPROVAL"},
        "write_rules": []
    }))
    .unwrap()
}

fn evaluate(read: Decision) -> EvaluatedDecision {
    PolicyEvaluator::new(&policy(read)).evaluate_for_gate(
        &context(),
        OperatingMode::Enforce,
        EPOCHS,
    )
}

#[test]
fn allow_mints_verbatim_bytes_and_bound_metadata_with_increasing_sequence() {
    let mut session = PermitSession::new("session-a", EPOCHS);
    for (i, bytes) in [vec![0, 0xff, 0x03, b'\r', b'\n'], vec![], vec![0; 1024]]
        .into_iter()
        .enumerate()
    {
        let decision = evaluate(Decision::Allow);
        let digest = decision.content_digest().unwrap();
        let original_ptr = bytes.as_ptr();
        let expected = bytes.clone();
        let permit = mint(decision, bytes, &mut session).unwrap();
        assert_eq!(permit.session_id(), "session-a");
        assert_eq!(permit.seq(), i as u64 + 1);
        assert_eq!(permit.epochs(), EPOCHS);
        assert_eq!(permit.decision_digest(), &digest);
        let forwarded = permit.into_bytes();
        assert_eq!(forwarded, expected);
        assert_eq!(forwarded.as_ptr(), original_ptr);
    }
}

#[test]
fn block_approval_and_tightened_results_never_mint_or_advance_sequence() {
    let mut session = PermitSession::new("session-a", EPOCHS);
    for read in [Decision::Block, Decision::RequireApproval] {
        assert!(matches!(
            mint(evaluate(read), vec![1], &mut session),
            Err(MintError::NotAllowed(actual)) if actual == read
        ));
    }
    for read in [Decision::Allow, Decision::RequireApproval, Decision::Block] {
        let original = evaluate(read);
        let digest = original.content_digest().unwrap();
        let tightened = original.tighten_to_deny("adapter invariant");
        assert_eq!(tightened.result().decision, Decision::Block);
        assert_eq!(tightened.result().policy_decision, read);
        assert_eq!(tightened.result().reason_code, "adapter invariant");
        assert!(tightened.result().approval.is_none());
        assert_eq!(tightened.epochs(), EPOCHS);
        assert_ne!(tightened.content_digest().unwrap(), digest);
        let tightened = tightened.tighten_to_deny("second invariant");
        assert_eq!(tightened.result().decision, Decision::Block);
        assert!(matches!(
            mint(tightened, vec![1], &mut session),
            Err(MintError::NotAllowed(Decision::Block))
        ));
    }
    assert_eq!(
        mint(evaluate(Decision::Allow), vec![], &mut session)
            .unwrap()
            .seq(),
        1
    );
}

#[test]
fn either_epoch_mismatch_rejects_mint() {
    for epochs in [
        PermitEpochs {
            policy: 8,
            ..EPOCHS
        },
        PermitEpochs {
            session_state: 12,
            ..EPOCHS
        },
    ] {
        let mut session = PermitSession::new("session-a", epochs);
        assert!(matches!(
            mint(evaluate(Decision::Allow), vec![], &mut session),
            Err(MintError::EpochMismatch)
        ));
        let matching = PolicyEvaluator::new(&policy(Decision::Allow)).evaluate_for_gate(
            &context(),
            OperatingMode::Enforce,
            epochs,
        );
        assert_eq!(mint(matching, vec![], &mut session).unwrap().seq(), 1);
    }
}

#[test]
fn digest_is_stable_and_covers_result_content_and_both_epochs() {
    let policy = policy(Decision::Allow);
    let evaluator = PolicyEvaluator::new(&policy);
    let baseline = evaluate(Decision::Allow).content_digest().unwrap();
    assert_eq!(
        baseline,
        evaluate(Decision::Allow).content_digest().unwrap()
    );
    let mut changed_context = context();
    changed_context.target.table = Some("different_table".into());
    for (context, epochs) in [
        (changed_context, EPOCHS),
        (
            context(),
            PermitEpochs {
                policy: 8,
                ..EPOCHS
            },
        ),
        (
            context(),
            PermitEpochs {
                session_state: 12,
                ..EPOCHS
            },
        ),
    ] {
        let changed = evaluator.evaluate_for_gate(&context, OperatingMode::Enforce, epochs);
        assert_ne!(changed.content_digest().unwrap(), baseline);
    }
}

#[test]
fn sealing_preserves_existing_evaluation_in_every_mode() {
    let policy = policy(Decision::RequireApproval);
    let evaluator = PolicyEvaluator::new(&policy);
    for mode in [
        OperatingMode::Enforce,
        OperatingMode::Shadow,
        OperatingMode::ApprovalFirst,
        OperatingMode::EmergencyBypass,
    ] {
        let existing = evaluator.evaluate(&context(), mode);
        let sealed = evaluator.evaluate_for_gate(&context(), mode, EPOCHS);
        assert_eq!(
            serde_json::to_value(&existing).unwrap(),
            serde_json::to_value(sealed.result()).unwrap()
        );
        let mut session = PermitSession::new("session-a", EPOCHS);
        assert_eq!(
            mint(sealed, vec![], &mut session).is_ok(),
            existing.decision == Decision::Allow
        );
    }
}

fn receipt(bytes: &[u8], session: &str) -> axis_audit::ApprovalReceipt {
    use sha2::{Digest, Sha256};
    let dir = std::env::temp_dir().join(format!("axis-mint-approved-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let logger = axis_audit::AuditLogger::new(&dir.join("audit.wal")).unwrap();
    let mut event: axis_audit::AuditEvent = serde_json::from_str(
        include_str!("../../../tests/fixtures/audit-historical-v0/audit.log")
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    event.event_type = axis_audit::AuditEventType::MysqlProtocolEvent;
    event.session_id = Some(session.into());
    event.payload = serde_json::json!({"event_type":"ApprovalGranted", "approval_outcome":"approved", "operator_identity":"fixture.operator", "jti":"fixture-jti", "wire_hash":format!("{:x}",Sha256::digest(bytes))});
    let receipt = logger.commit_approval(event, session).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    receipt
}
#[test]
fn approved_mint_checks_wire_session_decision_and_epochs_without_advancing_on_failure() {
    use axis_policy::gate::mint_approved;
    let bytes = vec![3, 0, 255, 1];
    let mut session = PermitSession::new("session-a", EPOCHS);
    assert!(matches!(
        mint_approved(
            evaluate(Decision::RequireApproval),
            receipt(&bytes, "session-b"),
            bytes.clone(),
            &mut session
        ),
        Err(MintError::SessionMismatch)
    ));
    assert!(matches!(
        mint_approved(
            evaluate(Decision::RequireApproval),
            receipt(&[9], "session-a"),
            bytes.clone(),
            &mut session
        ),
        Err(MintError::WireHashMismatch)
    ));
    for decision in [Decision::Block, Decision::Allow] {
        assert!(
            matches!(mint_approved(evaluate(decision),receipt(&bytes,"session-a"),bytes.clone(),&mut session),Err(MintError::NotApproval(actual)) if actual == decision)
        );
    }
    let mut stale_session = PermitSession::new(
        "session-a",
        PermitEpochs {
            policy: 8,
            ..EPOCHS
        },
    );
    assert!(matches!(
        mint_approved(
            evaluate(Decision::RequireApproval),
            receipt(&bytes, "session-a"),
            bytes.clone(),
            &mut stale_session
        ),
        Err(MintError::EpochMismatch)
    ));
    let decision = evaluate(Decision::RequireApproval);
    let digest = decision.content_digest().unwrap();
    let ptr = bytes.as_ptr();
    let permit =
        mint_approved(decision, receipt(&bytes, "session-a"), bytes, &mut session).unwrap();
    assert_eq!(permit.seq(), 1);
    assert_eq!(permit.session_id(), "session-a");
    assert_eq!(permit.decision_digest(), &digest);
    assert_eq!(permit.epochs(), EPOCHS);
    let bytes = permit.into_bytes();
    assert_eq!(bytes, [3, 0, 255, 1]);
    assert_eq!(bytes.as_ptr(), ptr);
}

#[test]
fn salted_approval_receipt_binds_exact_bytes_and_salt() {
    use axis_policy::gate::mint_approved_with_salt;
    let salt = [17; 32];
    let bytes = b"SELECT 4711".to_vec();
    let committed = [salt.as_slice(), bytes.as_slice()].concat();
    let mut session = PermitSession::new("session-a", EPOCHS);
    for (wire, selected_salt) in [(b"SELECT 4712".to_vec(), salt), (bytes.clone(), [18; 32])] {
        assert!(matches!(
            mint_approved_with_salt(
                evaluate(Decision::RequireApproval),
                receipt(&committed, "session-a"),
                wire,
                &mut session,
                Some(&selected_salt)
            ),
            Err(MintError::WireHashMismatch)
        ));
    }
    let permit = mint_approved_with_salt(
        evaluate(Decision::RequireApproval),
        receipt(&committed, "session-a"),
        bytes.clone(),
        &mut session,
        Some(&salt),
    )
    .unwrap();
    assert_eq!(permit.seq(), 1);
    assert_eq!(permit.into_bytes(), bytes);
    println!("R1 salted_receipt exact_bytes=true wrong_bytes=rejected wrong_salt=rejected");
}
