use axis_identity::{
    mint_operator_identity_proof_for_test, verify_operator_identity_proof, VerifiedOperatorIdentity,
};
use protocol_mysql::approval::ApprovalPayload;

pub fn verified(payload: &ApprovalPayload) -> VerifiedOperatorIdentity {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let audience = payload.nonce.to_string();
    let proof = mint_operator_identity_proof_for_test(
        "fixture.operator",
        &audience,
        now + 60,
        "fixture-identity-secret",
    );
    verify_operator_identity_proof(
        Some(&proof),
        Some("fixture-identity-secret"),
        &audience,
        now,
    )
    .unwrap()
}
