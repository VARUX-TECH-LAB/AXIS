use std::time::Duration;

use axis_contract::{Decision, TargetKind, UnknownReason};
use mysql_async::prelude::Queryable;
use protocol_mysql::com_query::{decide_com_query_with_catalog, ComQueryDecision};
use protocol_mysql::engine_metadata::{EngineMetadataResolver, EngineSafetyConfig};
use protocol_mysql::policy_bridge::{MysqlPolicyEngine, MysqlPolicyOptions, MysqlPolicyRuntime};
use protocol_mysql::tap::{relay_session, TapConfig};
use protocol_mysql::MySqlSessionState;
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

fn port() -> u16 {
    std::env::var("AXIS_PHASE5A1_MYSQL_PORT")
        .unwrap()
        .parse()
        .unwrap()
}

fn config(user: &str, password: &str) -> EngineSafetyConfig {
    EngineSafetyConfig {
        introspection_user: Some(user.into()),
        introspection_password: Some(password.into()),
        ..Default::default()
    }
}

fn meta_config() -> EngineSafetyConfig {
    config("phase5a1_meta", "phase5a1_meta_fixture")
}

fn permissive() -> MysqlPolicyRuntime {
    let policy = json!({
        "schema_version": "1.0",
        "policy_version": "phase5a1-permissive",
        "defaults": {"read": "ALLOW", "write": "ALLOW", "ddl": "ALLOW"},
        "write_rules": []
    });
    MysqlPolicyRuntime::from_engine(
        MysqlPolicyEngine::from_bytes(&serde_json::to_vec(&policy).unwrap()).unwrap(),
    )
}

async fn decide(
    resolver: &EngineMetadataResolver,
    policy: &MysqlPolicyRuntime,
    session: &MySqlSessionState,
    sql: &str,
) -> ComQueryDecision {
    let payload = [b"\x03".as_slice(), sql.as_bytes()].concat();
    decide_com_query_with_catalog(
        &payload,
        session,
        policy,
        &MysqlPolicyOptions::default(),
        Some(resolver),
    )
    .await
    .unwrap()
}

fn session() -> MySqlSessionState {
    MySqlSessionState {
        active_database: Some("prod_main".into()),
        ..Default::default()
    }
}

fn explain(label: &str, decision: &ComQueryDecision) -> Vec<UnknownReason> {
    println!(
        "{label} {}",
        serde_json::to_string(&decision.statement_decisions).unwrap()
    );
    decision.statement_decisions[0]
        .effects
        .unknown()
        .iter()
        .map(|item| item.reason)
        .collect()
}

#[tokio::test]
#[ignore = "requires disposable MySQL fixture at AXIS_PHASE5A1_MYSQL_PORT"]
async fn phase5a1_live_base_view_trigger_and_visibility() {
    use UnknownReason::{
        CatalogUnavailable, DependencyClosureNotQueried, TriggerDependency, ViewResolutionRequired,
    };

    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), port(), &meta_config());
    let policy = permissive();
    let session = session();
    let base = decide(&resolver, &policy, &session, "SELECT * FROM accounts").await;
    assert_eq!(base.decision, Decision::Allow);
    assert!(explain("base_table", &base).is_empty());
    assert_eq!(
        base.statement_decisions[0]
            .effects
            .effects()
            .first()
            .unwrap()
            .target
            .kind,
        TargetKind::Table
    );
    let view = decide(&resolver, &policy, &session, "SELECT * FROM accounts_v").await;
    assert_eq!(view.decision, Decision::RequireApproval);
    assert_eq!(explain("view", &view), [ViewResolutionRequired]);
    assert_eq!(
        view.statement_decisions[0]
            .effects
            .effects()
            .first()
            .unwrap()
            .target
            .kind,
        TargetKind::View
    );

    let write = decide(
        &resolver,
        &policy,
        &session,
        "INSERT INTO with_trigger VALUES (1)",
    )
    .await;
    assert_eq!(write.decision, Decision::RequireApproval);
    let reasons = explain("visible_trigger", &write);
    assert!(reasons.contains(&TriggerDependency));
    assert!(!reasons.contains(&CatalogUnavailable));

    let limited = EngineMetadataResolver::new(
        "127.0.0.1".into(),
        port(),
        &config("phase5a1_read", "phase5a1_read_fixture"),
    );
    let hidden = decide(
        &limited,
        &policy,
        &session,
        "INSERT INTO with_trigger VALUES (1)",
    )
    .await;
    let reasons = explain("visibility_unproven", &hidden);
    assert_eq!(hidden.decision, Decision::RequireApproval);
    assert!(reasons.contains(&TriggerDependency));
    assert!(reasons.contains(&DependencyClosureNotQueried));
    assert!(!reasons.contains(&CatalogUnavailable));

    let absent = decide(&resolver, &policy, &session, "SELECT * FROM missing").await;
    assert_eq!(absent.decision, Decision::RequireApproval);
    let reasons = explain("no_catalog_row", &absent);
    assert!(reasons.contains(&ViewResolutionRequired));
    assert!(!reasons.contains(&CatalogUnavailable));

    let mixed = decide(
        &resolver,
        &policy,
        &session,
        "SELECT * FROM accounts JOIN accounts_v USING (id)",
    )
    .await;
    assert_eq!(mixed.decision, Decision::RequireApproval);
    assert_eq!(explain("mixed_targets", &mixed), [ViewResolutionRequired]);
    let kinds: Vec<_> = mixed.statement_decisions[0]
        .effects
        .effects()
        .iter()
        .map(|pair| pair.target.kind)
        .collect();
    assert!(kinds.contains(&TargetKind::Table) && kinds.contains(&TargetKind::View));
}

#[tokio::test]
#[ignore = "requires disposable MySQL fixture at AXIS_PHASE5A1_MYSQL_PORT"]
async fn phase5a1_live_fresh_write_observes_new_trigger() {
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), port(), &meta_config());
    let policy = permissive();
    let session = session();
    let sql = "INSERT INTO switch_table VALUES (1)";
    let before = decide(&resolver, &policy, &session, sql).await;
    let reasons = explain("fresh_before_ddl", &before);
    assert_eq!(reasons, [UnknownReason::DependencyClosureNotQueried]);

    let url = format!(
        "mysql://phase5a1_meta:phase5a1_meta_fixture@127.0.0.1:{}/prod_main",
        port()
    );
    let mut admin = mysql_async::Conn::new(mysql_async::Opts::from_url(&url).unwrap())
        .await
        .unwrap();
    admin.query_drop("CREATE TRIGGER switch_added BEFORE INSERT ON switch_table FOR EACH ROW SET NEW.id = ABS(NEW.id)").await.unwrap();
    let after = decide(&resolver, &policy, &session, sql).await;
    admin.query_drop("DROP TRIGGER switch_added").await.unwrap();
    admin.disconnect().await.unwrap();
    assert!(explain("fresh_after_ddl", &after).contains(&UnknownReason::TriggerDependency));
    assert_eq!(resolver.stats().introspection_queries, 2);
    println!(
        "introspection_queries={}",
        resolver.stats().introspection_queries
    );
}

#[tokio::test]
#[ignore = "requires disposable MySQL fixture at AXIS_PHASE5A1_MYSQL_PORT"]
async fn phase5a1_live_wire_allows_base_table_without_approval() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (review_tx, mut reviews) = mpsc::channel(2);
    let (events, _received) = mpsc::channel(64);
    let config = TapConfig {
        approval_review_tx: Some(review_tx),
        engine_safety: meta_config(),
        mysql_policy: permissive(),
        log_events: false,
        ..TapConfig::default()
    };
    let relay = tokio::spawn(async move {
        let client = listener.accept().await.unwrap().0;
        let upstream = TcpStream::connect(("127.0.0.1", port())).await.unwrap();
        relay_session(client, upstream, config, events)
            .await
            .unwrap();
    });
    let url = format!("mysql://phase5a1_read:phase5a1_read_fixture@{address}/prod_main");
    let query = async {
        let mut conn = mysql_async::Conn::new(mysql_async::Opts::from_url(&url).unwrap())
            .await
            .unwrap();
        let rows: Vec<i32> = conn.query("SELECT id FROM accounts").await.unwrap();
        conn.disconnect().await.unwrap();
        rows
    };
    let rows = tokio::select! {
        result = timeout(Duration::from_secs(5), query) => result.unwrap(),
        Some(request) = reviews.recv() => panic!("unexpected approval: {:?}", request.payload),
    };
    assert_eq!(rows, [1]);
    println!("wire_rows={rows:?} approval_requests=0");
    relay.abort();
}

#[tokio::test]
#[ignore = "requires disposable MySQL fixture at AXIS_PHASE5A1_MYSQL_PORT"]
async fn phase5a1_live_golden_unknown_inventory() {
    let resolver = EngineMetadataResolver::new("127.0.0.1".into(), port(), &meta_config());
    let policy = MysqlPolicyRuntime::default();
    for line in
        include_str!("../../../tests/fixtures/golden-decision-corpus/decisions.jsonl").lines()
    {
        let row: Value = serde_json::from_str(line).unwrap();
        if row["protocol"] != "mysql" {
            continue;
        }
        let input = &row["input"];
        let scope = &input["request_context"];
        let session = MySqlSessionState {
            charset_client: scope["charset_client"].as_u64().unwrap() as u8,
            active_database: Some(scope["default_db"].as_str().unwrap().to_owned()),
            ..Default::default()
        };
        let decision = decide(
            &resolver,
            &policy,
            &session,
            input["raw_input"].as_str().unwrap(),
        )
        .await;
        for item in decision.statement_decisions {
            let reasons: Vec<_> = item.effects.unknown().iter().map(|u| u.reason).collect();
            println!(
                "CORPUS {}",
                json!({"id":row["id"], "index":item.statement_index,
                "decision":item.decision, "reasons":reasons})
            );
        }
    }
}
