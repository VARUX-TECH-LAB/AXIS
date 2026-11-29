//! Bounded MySQL -> existing signed WAL transport. No protocol payload changes.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use protocol_mysql::audit::AuditEvent as MysqlEvent;
use protocol_mysql::audit_transport::{AuditCommit, MysqlAuditRecord, MysqlAuditSink};
use serde::Serialize;
use serde_json::Value;
use tokio::sync::oneshot;

use super::logger::{create_audit_event, AuditEvent, AuditEventType, AuditLogger};
use crate::gate::classifier::{Operation, QueryType, ScopeEstimate, SqlTarget};
use crate::gate::types::RequestContext;

const GAP_REASON: &str = "mysql_audit_transport_gap";

#[derive(Debug)]
struct Gap {
    count: Option<u64>,
    first: String,
    last: String,
}

#[derive(Default)]
struct State {
    lost: AtomicU64,
    critical_failures: AtomicU64,
    full_observations: AtomicU64,
    full_approvals: AtomicU64,
    writer_failures: AtomicU64,
    persisted: AtomicU64,
    gaps: AtomicU64,
    pending: Mutex<Option<Gap>>,
}

impl State {
    fn lost(&self, critical: bool, cause: &str) {
        let now = Utc::now().to_rfc3339();
        self.lost.fetch_add(1, Ordering::Relaxed);
        if critical {
            self.critical_failures.fetch_add(1, Ordering::Relaxed);
        }
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match &mut *pending {
            Some(gap) => {
                gap.count = gap.count.and_then(|n| n.checked_add(1));
                gap.last = now;
            }
            None => {
                *pending = Some(Gap {
                    count: Some(1),
                    first: now.clone(),
                    last: now,
                })
            }
        }
        drop(pending);
        // Rate-limit the hot-path alarm; counters and the host's periodic health signal remain available.
        let total = self.lost.load(Ordering::Relaxed);
        if critical || total.is_power_of_two() {
            tracing::error!(target: "axis_mysql_audit_transport", critical, cause, lost_total = total, "mysql audit transport loss");
        }
    }

    fn uncertain(&self, cause: &str) {
        let now = Utc::now().to_rfc3339();
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match &mut *pending {
            Some(gap) => {
                gap.count = None;
                gap.last = now;
            }
            None => {
                *pending = Some(Gap {
                    count: None,
                    first: now.clone(),
                    last: now,
                })
            }
        }
        drop(pending);
        tracing::error!(target: "axis_mysql_audit_transport", cause, "mysql audit loss count unknown");
    }

    fn restore(&self, mut gap: Gap) {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(newer) = pending.take() {
            gap.count = gap
                .count
                .zip(newer.count)
                .and_then(|(a, b)| a.checked_add(b));
            gap.last = newer.last;
        }
        *pending = Some(gap);
    }
}

#[derive(Debug, Serialize)]
pub struct MysqlAuditTransportSnapshot {
    pub lost_events: u64,
    pub critical_failures: u64,
    pub full_observations: u64,
    pub full_approvals: u64,
    pub writer_failures: u64,
    pub persisted_events: u64,
    pub persisted_gaps: u64,
    pub pending_gap: bool,
}

enum Message {
    Event(Box<AuditEvent>, Option<oneshot::Sender<Result<(), String>>>),
    Flush(oneshot::Sender<Result<(), String>>),
}

pub struct MysqlSignedAudit {
    tx: mpsc::SyncSender<Message>,
    state: Arc<State>,
    context: RequestContext,
    confirmation_timeout: Duration,
}

impl std::fmt::Debug for MysqlSignedAudit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MysqlSignedAudit")
            .field("health", &self.snapshot())
            .finish()
    }
}

impl MysqlSignedAudit {
    pub fn new(
        logger: Arc<AuditLogger>,
        capacity: usize,
        confirmation_timeout: Duration,
    ) -> Arc<Self> {
        let (tx, rx) = mpsc::sync_channel::<Message>(capacity.max(1));
        let state = Arc::new(State::default());
        let context = transport_context();
        let worker_state = state.clone();
        let worker_context = context.clone();
        std::thread::spawn(move || loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(Message::Event(event, confirmation)) => {
                    let result =
                        flush_gap(&logger, &worker_state, &worker_context).and_then(|()| {
                            logger
                                .log(*event)
                                .map(|_| ())
                                .map_err(|error| error.to_string())
                        });
                    match &result {
                        Ok(()) => {
                            worker_state.persisted.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(error) => {
                            worker_state.writer_failures.fetch_add(1, Ordering::Relaxed);
                            worker_state.lost(confirmation.is_some(), error);
                        }
                    }
                    if let Some(tx) = confirmation {
                        let _ = tx.send(result);
                    }
                }
                Ok(Message::Flush(confirmation)) => {
                    let _ = confirmation.send(flush_gap(&logger, &worker_state, &worker_context));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Err(error) = flush_gap(&logger, &worker_state, &worker_context) {
                        tracing::error!(target: "axis_mysql_audit_transport", %error, "mysql audit gap still unwritable");
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if let Err(error) = flush_gap(&logger, &worker_state, &worker_context) {
                        tracing::error!(target: "axis_mysql_audit_transport", %error, "mysql audit transport stopped with unwritten gap");
                    }
                    break;
                }
            }
        });
        Arc::new(Self {
            tx,
            state,
            context,
            confirmation_timeout,
        })
    }

    pub fn snapshot(&self) -> MysqlAuditTransportSnapshot {
        MysqlAuditTransportSnapshot {
            lost_events: self.state.lost.load(Ordering::Relaxed),
            critical_failures: self.state.critical_failures.load(Ordering::Relaxed),
            full_observations: self.state.full_observations.load(Ordering::Relaxed),
            full_approvals: self.state.full_approvals.load(Ordering::Relaxed),
            writer_failures: self.state.writer_failures.load(Ordering::Relaxed),
            persisted_events: self.state.persisted.load(Ordering::Relaxed),
            persisted_gaps: self.state.gaps.load(Ordering::Relaxed),
            pending_gap: self
                .state
                .pending
                .lock()
                .map(|gap| gap.is_some())
                .unwrap_or(true),
        }
    }

    fn wrap(&self, record: MysqlAuditRecord) -> AuditEvent {
        let (kind, payload) = match record {
            MysqlAuditRecord::Protocol(event) => (
                AuditEventType::MysqlProtocolEvent,
                serde_json::to_value(event).expect("mysql event serializes"),
            ),
            MysqlAuditRecord::Observed(event) => (
                AuditEventType::MysqlObservedEvent,
                serde_json::to_value(event).expect("mysql observation serializes"),
            ),
        };
        create_audit_event(
            &self.context,
            kind,
            None,
            None,
            None,
            None,
            None,
            vec![],
            payload,
        )
    }

    pub async fn flush(&self) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .try_send(Message::Flush(tx))
            .map_err(|error| error.to_string())?;
        tokio::time::timeout(self.confirmation_timeout, rx)
            .await
            .map_err(|_| "mysql_audit_confirmation_timeout".to_owned())?
            .map_err(|_| "mysql_audit_writer_stopped".to_owned())?
    }
}

impl MysqlAuditSink for MysqlSignedAudit {
    fn observe(&self, event: MysqlAuditRecord) -> Result<(), String> {
        self.tx
            .try_send(Message::Event(Box::new(self.wrap(event)), None))
            .map_err(|error| {
                let disconnected = matches!(error, mpsc::TrySendError::Disconnected(_));
                if matches!(error, mpsc::TrySendError::Full(_)) {
                    self.state.full_observations.fetch_add(1, Ordering::Relaxed);
                }
                let cause = error.to_string();
                self.state.lost(false, &cause);
                if disconnected {
                    self.state.uncertain(&cause);
                }
                cause
            })
    }

    fn commit(&self, event: MysqlEvent) -> AuditCommit<'_> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            self.tx
                .try_send(Message::Event(
                    Box::new(self.wrap(MysqlAuditRecord::Protocol(event))),
                    Some(tx),
                ))
                .map_err(|error| {
                    let disconnected = matches!(error, mpsc::TrySendError::Disconnected(_));
                    if matches!(error, mpsc::TrySendError::Full(_)) {
                        self.state.full_approvals.fetch_add(1, Ordering::Relaxed);
                    }
                    let cause = error.to_string();
                    self.state.lost(true, &cause);
                    if disconnected {
                        self.state.uncertain(&cause);
                    }
                    cause
                })?;
            match tokio::time::timeout(self.confirmation_timeout, rx).await {
                Ok(Ok(result)) => result,
                Ok(Err(_)) => {
                    self.state.critical_failures.fetch_add(1, Ordering::Relaxed);
                    self.state.uncertain("writer stopped before confirmation");
                    Err("mysql_audit_writer_stopped".to_owned())
                }
                Err(_) => {
                    self.state.critical_failures.fetch_add(1, Ordering::Relaxed);
                    self.state
                        .uncertain("durable commit confirmation timed out");
                    Err("mysql_audit_confirmation_timeout".to_owned())
                }
            }
        })
    }
}

fn flush_gap(logger: &AuditLogger, state: &State, context: &RequestContext) -> Result<(), String> {
    let Some(gap) = state
        .pending
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .take()
    else {
        return Ok(());
    };
    let count = gap
        .count
        .map(|n| n.to_string())
        .unwrap_or_else(|| "unknown".to_owned());
    let mut event = create_audit_event(
        context,
        AuditEventType::MysqlAuditGap,
        None,
        None,
        Some(GAP_REASON.to_owned()),
        None,
        None,
        vec![],
        Value::Null,
    );
    event.reason = Some(format!("dropped_events={count}; window_start={}; window_end={}; count_scope=process_local; prior_process_losses=unknown", gap.first, gap.last));
    match logger.log(event) {
        Ok(_) => {
            state.gaps.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        Err(error) => {
            state.restore(gap);
            Err(error.to_string())
        }
    }
}

fn transport_context() -> RequestContext {
    RequestContext {
        request_id: uuid::Uuid::new_v4(),
        actor: "mysql-relay".into(),
        actor_type: None,
        app: "mysql-tap".into(),
        tenant: String::new(),
        role: String::new(),
        host: String::new(),
        env: "mysql".into(),
        session_id: None,
        prepared_statement: None,
        sql: String::new(),
        sql_normalized: String::new(),
        sql_fingerprint: String::new(),
        query_type: QueryType::Read,
        operation: Operation::Read,
        target: SqlTarget {
            db: None,
            schema: None,
            table: None,
        },
        scope: ScopeEstimate::Unknown,
        risk_signals: vec![],
        params: None,
        trusted_context: None,
        identity_conflicts: vec![],
    }
}
