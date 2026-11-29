use axis_contract::{
    ActorType as ContractActorType, Decision as ContractDecision,
    LegacyRequestContext as ContractRequestContext, OperatingMode as ContractOperatingMode,
    Operation as ContractOperation,
};
use varux_db_guard::config::OperatingMode;
use varux_db_guard::gate::classifier::{Operation, QueryType, ScopeEstimate, SqlTarget};
use varux_db_guard::gate::types::{ActorType, RequestContext};
use varux_db_guard::policy::types::Decision;

#[test]
fn legacy_postgres_paths_reexport_the_canonical_types() {
    let operation: ContractOperation = Operation::Update;
    let decision: ContractDecision = Decision::RequireApproval;
    let actor_type: ContractActorType = ActorType::AiAgent;
    let operating_mode: ContractOperatingMode = OperatingMode::Enforce;
    let request_context_identity: fn(RequestContext) -> ContractRequestContext = |value| value;

    assert!(operation.is_write_path());
    assert!(decision.is_blocking());
    assert_eq!(decision.as_str(), "REQUIRE_APPROVAL");
    assert_eq!(actor_type, ContractActorType::AiAgent);
    assert!(matches!(operating_mode, ContractOperatingMode::Enforce));
    let _ = request_context_identity;
    assert_eq!(
        serde_json::to_string(&decision).unwrap(),
        r#""REQUIRE_APPROVAL""#
    );
    assert_eq!(
        serde_json::from_str::<Decision>(r#""APPROVAL_REQUIRED""#).unwrap(),
        Decision::RequireApproval
    );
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
