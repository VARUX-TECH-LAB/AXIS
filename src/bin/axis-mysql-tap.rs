//! MySQL listener composed with the existing application-owned signed AuditLogger.
//! Usage: axis-mysql-tap [listen] [upstream] [wal] [signing-key]
//! Approval TTY uses the existing AXIS_OPERATOR_IDENTITY_SECRET proof mechanism.

use protocol_mysql::approval::{ApprovalOutcome, ApprovalReview};
use protocol_mysql::tap::{MySqlTapListener, TapConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    dotenvy::dotenv().ok();
    let listen = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:3308".into());
    let upstream = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "127.0.0.1:3307".into());
    let approval_review_tx = if std::env::var("AXIS_MYSQL_APPROVAL_TTY").as_deref() == Ok("1") {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(review) = rx.recv().await {
                if !review_terminal(&review).await {
                    break;
                }
            }
        });
        Some(tx)
    } else {
        None
    };
    let wal = std::env::args()
        .nth(3)
        .unwrap_or_else(|| "data/mysql-audit/audit.wal".into());
    let key = std::env::args()
        .nth(4)
        .or_else(|| std::env::var("AXIS_AUDIT_SIGNING_KEY_PATH").ok())
        .ok_or("AXIS_AUDIT_SIGNING_KEY_PATH or signing-key argument is required")?;
    let logger = std::sync::Arc::new(
        varux_db_guard::audit::logger::AuditLogger::with_projection_and_signing_key_path(
            std::path::Path::new(&wal),
            None,
            std::path::Path::new(&key),
        )?,
    );
    let audit = varux_db_guard::audit::mysql_transport::MysqlSignedAudit::new(
        logger,
        1024,
        std::time::Duration::from_secs(2),
    );
    let health = audit.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            tick.tick().await;
            eprintln!(
                "MYSQL_AUDIT_HEALTH {}",
                serde_json::to_string(&health.snapshot()).expect("health serializes")
            );
        }
    });
    let config = TapConfig {
        audit_sink: Some(audit),
        approval_review_tx,
        log_events: true,
        ..Default::default()
    };
    let (tx, mut rx) = tokio::sync::mpsc::channel::<protocol_mysql::observed_event::ObservedEvent>(
        config.event_channel_capacity,
    );
    let listener = MySqlTapListener::new(listen.clone(), upstream.clone(), config);
    tokio::spawn(async move {
        let mut n = 0u64;
        while let Some(ev) = rx.recv().await {
            n += 1;
            println!("EVT#{n} {}", ev.to_json());
        }
    });
    eprintln!("MYSQL-SIGNED-TAP listening on {listen} -> {upstream}");
    if let Err(e) = listener.run(tx).await {
        eprintln!("MYSQL-SIGNED-TAP stopped: {e}");
    }
    Ok(())
}

async fn review_terminal(review: &ApprovalReview) -> bool {
    eprintln!("{review}");
    eprintln!("Identity proof audience: {}", review.identity_audience());
    eprintln!("Enter decision (approve/reject), operator identity, then identity proof JWT on separate lines.");
    let Ok(Ok((decision, identity, proof))) = tokio::task::spawn_blocking(|| {
        let mut values = Vec::new();
        for _ in 0..3 {
            let mut line = String::new();
            if std::io::stdin().read_line(&mut line)? == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
            }
            values.push(line.trim().to_owned());
        }
        Ok::<_, std::io::Error>((values.remove(0), values.remove(0), values.remove(0)))
    })
    .await
    else {
        return false;
    };
    let secret = std::env::var("AXIS_OPERATOR_IDENTITY_SECRET").ok();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let verified = match axis_identity::verify_operator_identity_proof(
        Some(&proof),
        secret.as_deref(),
        &review.identity_audience(),
        now,
    ) {
        Ok(proof) => proof,
        Err(error) => {
            eprintln!("{}", error.audit_reason());
            return true;
        }
    };
    let outcome = if decision == "approve" {
        ApprovalOutcome::Approved
    } else {
        ApprovalOutcome::Rejected
    };
    if !review
        .resolve(&review.payload.token(), outcome, &identity, verified)
        .await
    {
        eprintln!("Approval expired, already resolved, or not durably audited.");
    }
    true
}
