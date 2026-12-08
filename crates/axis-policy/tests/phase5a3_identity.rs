use axis_policy::effective_policy::{
    active_mysql_effective_policy_id, active_pg_effective_policy_id, compute_effective_policy_id,
    AXIS_DECISION_ENGINE_VERSION, AXIS_MYSQL_INVARIANT_VERSION, AXIS_PG_INVARIANT_VERSION,
};

#[test]
fn protocol_identity_tracks_mysql_history_and_pg_function_gate() {
    assert_eq!(AXIS_DECISION_ENGINE_VERSION, "axis-decision-engine/1");
    assert_eq!(AXIS_PG_INVARIANT_VERSION, "protocol-pg-invariants/5");
    assert_eq!(AXIS_MYSQL_INVARIANT_VERSION, "protocol-mysql-invariants/10");
    assert_eq!(axis_contract::IR_VERSION, "2");
    let pg_before = compute_effective_policy_id(
        "bundle",
        &["protocol-pg-invariants/3"],
        "axis-decision-engine/1",
        "0",
    );
    let mysql_before = compute_effective_policy_id(
        "bundle",
        &["protocol-mysql-invariants/4"],
        "axis-decision-engine/1",
        "1",
    );
    let pg_after = active_pg_effective_policy_id("bundle");
    let mysql_after = active_mysql_effective_policy_id("bundle");
    println!("pg_before={pg_before} pg_after={pg_after} mysql_before={mysql_before} mysql_after={mysql_after}");
    assert_ne!(pg_before, pg_after);
    assert_eq!(
        pg_after,
        compute_effective_policy_id(
            "bundle",
            &["protocol-pg-invariants/5"],
            "axis-decision-engine/1",
            "1"
        )
    );
    assert_ne!(mysql_before, mysql_after);
    let mysql_before_transport = compute_effective_policy_id(
        "bundle",
        &["protocol-mysql-invariants/5"],
        "axis-decision-engine/1",
        "2",
    );
    assert_ne!(mysql_before_transport, mysql_after);
    println!("phase6_transport mysql_before={mysql_before_transport} mysql_after={mysql_after} historical_pg_version=protocol-pg-invariants/1");
    let mysql_before_fields = compute_effective_policy_id(
        "bundle",
        &["protocol-mysql-invariants/6"],
        "axis-decision-engine/1",
        "2",
    );
    assert_ne!(mysql_before_fields, mysql_after);
    println!("phase5b3_fields mysql_before={mysql_before_fields} mysql_after={mysql_after} historical_pg_version=protocol-pg-invariants/1");
}
