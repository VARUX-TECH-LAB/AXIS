//! Bounded MySQL -> existing signed WAL transport. No protocol payload changes.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use crate::audit::AuditEvent as MysqlEvent;
use crate::audit_transport::{AuditCommit, MysqlAuditRecord, MysqlAuditSink};
use chrono::Utc;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::oneshot;

use axis_audit::{ApprovalReceipt, AuditEvent, AuditEventType, AuditLogger};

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
    Approval(
        Box<AuditEvent>,
        String,
        oneshot::Sender<Result<ApprovalReceipt, String>>,
    ),
    Flush(oneshot::Sender<Result<(), String>>),
}

pub struct MysqlSignedAudit {
    tx: mpsc::SyncSender<Message>,
    state: Arc<State>,
    template: AuditEvent,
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
        template: AuditEvent,
        // Optional data-only notification to the binary's checkpoint scheduler.
        // There is no acknowledgement and it cannot issue a receipt.
        post_wal_observer: Option<mpsc::Sender<AuditEvent>>,
        capacity: usize,
        confirmation_timeout: Duration,
    ) -> Arc<Self> {
        let (tx, rx) = mpsc::sync_channel::<Message>(capacity.max(1));
        let state = Arc::new(State::default());
        let worker_state = state.clone();
        let worker_template = template.clone();
        std::thread::spawn(move || loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(Message::Event(event, confirmation)) => {
                    let result = flush_gap(
                        &logger,
                        &worker_state,
                        &worker_template,
                        post_wal_observer.as_ref(),
                    )
                    .and_then(|()| {
                        logger
                            .commit_event(*event)
                            .map(|committed| {
                                if let Some(observer) = &post_wal_observer {
                                    let _ = observer.send(committed);
                                }
                            })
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
                Ok(Message::Approval(event, session_id, confirmation)) => {
                    let result = flush_gap(
                        &logger,
                        &worker_state,
                        &worker_template,
                        post_wal_observer.as_ref(),
                    )
                    .and_then(|()| {
                        logger
                            .commit_approval(*event, &session_id)
                            .map_err(|e| e.to_string())
                    });
                    match &result {
                        Ok(_) => {
                            worker_state.persisted.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(error) => {
                            worker_state.writer_failures.fetch_add(1, Ordering::Relaxed);
                            worker_state.lost(true, error);
                        }
                    }
                    // A timeout or cancelled caller may leave an approval in WAL.
                    // Disclose it from the concrete writer, after the late commit.
                    if let Err(Ok(receipt)) = confirmation.send(result) {
                        let mut event = fresh_event(&worker_template);
                        event.event_type = AuditEventType::ApprovalExecutionFailed;
                        event.session_id = Some(receipt.session_id().to_owned());
                        event.reason_code = Some("approval_execution_not_attempted".to_owned());
                        event.payload = serde_json::json!({"approval_event_hash": receipt.event_hash(), "wire_hash": receipt.wire_hash(), "reason": "approval acknowledgement receiver gone; execution not attempted"});
                        if let Err(error) = logger.commit_event(event) {
                            worker_state.lost(true, &error.to_string());
                        }
                    }
                }
                Ok(Message::Flush(confirmation)) => {
                    let _ = confirmation.send(flush_gap(
                        &logger,
                        &worker_state,
                        &worker_template,
                        post_wal_observer.as_ref(),
                    ));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Err(error) = flush_gap(
                        &logger,
                        &worker_state,
                        &worker_template,
                        post_wal_observer.as_ref(),
                    ) {
                        tracing::error!(target: "axis_mysql_audit_transport", %error, "mysql audit gap still unwritable");
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if let Err(error) = flush_gap(
                        &logger,
                        &worker_state,
                        &worker_template,
                        post_wal_observer.as_ref(),
                    ) {
                        tracing::error!(target: "axis_mysql_audit_transport", %error, "mysql audit transport stopped with unwritten gap");
                    }
                    break;
                }
            }
        });
        Arc::new(Self {
            tx,
            state,
            template,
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
        let failure = matches!(
            &record,
            MysqlAuditRecord::Protocol(MysqlEvent::ApprovalExecutionFailed { .. })
        );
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
        let mut wrapped = fresh_event(&self.template);
        wrapped.event_type = if failure {
            AuditEventType::ApprovalExecutionFailed
        } else {
            kind
        };
        wrapped.payload = payload;
        wrapped
    }

    /// Receipt-producing path has a concrete WAL owner, never a sink trait.
    pub async fn commit_approved(
        &self,
        event: MysqlEvent,
        session_id: &str,
    ) -> Result<ApprovalReceipt, String> {
        let mut event = self.wrap(MysqlAuditRecord::Protocol(event));
        event.session_id = Some(session_id.to_owned());
        let (tx, rx) = oneshot::channel();
        self.tx
            .try_send(Message::Approval(
                Box::new(event),
                session_id.to_owned(),
                tx,
            ))
            .map_err(|error| {
                if matches!(error, mpsc::TrySendError::Full(_)) {
                    self.state.full_approvals.fetch_add(1, Ordering::Relaxed);
                }
                let cause = error.to_string();
                self.state.lost(true, &cause);
                if matches!(error, mpsc::TrySendError::Disconnected(_)) {
                    self.state.uncertain(&cause);
                }
                cause
            })?;
        match tokio::time::timeout(self.confirmation_timeout, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => {
                self.state.critical_failures.fetch_add(1, Ordering::Relaxed);
                self.state.uncertain("writer stopped before confirmation");
                Err("mysql_audit_writer_stopped".into())
            }
            Err(_) => {
                self.state.critical_failures.fetch_add(1, Ordering::Relaxed);
                self.state
                    .uncertain("durable commit confirmation timed out");
                Err("mysql_audit_confirmation_timeout".into())
            }
        }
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
}

impl MysqlSignedAudit {
    pub fn commit(&self, event: MysqlEvent) -> AuditCommit<'_> {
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

fn flush_gap(
    logger: &AuditLogger,
    state: &State,
    template: &AuditEvent,
    observer: Option<&mpsc::Sender<AuditEvent>>,
) -> Result<(), String> {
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
    let mut event = fresh_event(template);
    event.event_type = AuditEventType::MysqlAuditGap;
    event.reason_code = Some(GAP_REASON.to_owned());
    event.payload = Value::Null;
    event.reason = Some(format!("dropped_events={count}; window_start={}; window_end={}; count_scope=process_local; prior_process_losses=unknown", gap.first, gap.last));
    match logger.commit_event(event) {
        Ok(committed) => {
            if let Some(observer) = observer {
                let _ = observer.send(committed);
            }
            state.gaps.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        Err(error) => {
            state.restore(gap);
            Err(error.to_string())
        }
    }
}

fn fresh_event(template: &AuditEvent) -> AuditEvent {
    let mut event = template.clone();
    event.event_id = uuid::Uuid::new_v4().to_string();
    event.occurred_at = Utc::now().to_rfc3339();
    event.timestamp = event.occurred_at.clone();
    event.recorded_at = Utc::now().to_rfc3339();
    event
}

#[cfg(test)]
mod receipt_channel_tests {
    use super::*;

    fn unserviced() -> (MysqlSignedAudit, mpsc::Receiver<Message>) {
        let template: AuditEvent = serde_json::from_str(
            include_str!("../../../tests/fixtures/audit-historical-v0/audit.log")
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        let (tx, rx) = mpsc::sync_channel(1);
        (
            MysqlSignedAudit {
                tx,
                state: Arc::new(State::default()),
                template,
                confirmation_timeout: Duration::from_millis(10),
            },
            rx,
        )
    }
    fn event() -> MysqlEvent {
        MysqlEvent::ApprovalGranted {
            approval_id: 42,
            hold_ms: 0,
            upstream_bytes_before_forward: 0,
            evidence: None,
        }
    }
    #[tokio::test]
    async fn queue_full_writer_stopped_and_timeout_return_no_receipt() {
        // Real bounded channels, deliberately without a receiving writer. They
        // cannot manufacture an acknowledgement or an ApprovalReceipt.
        let (audit, rx) = unserviced();
        let (confirmation, _receiver) = oneshot::channel();
        audit.tx.try_send(Message::Flush(confirmation)).unwrap();
        assert!(audit.commit_approved(event(), "session-a").await.is_err());
        assert_eq!(audit.snapshot().full_approvals, 1);
        drop(rx);
        assert!(audit.commit_approved(event(), "session-a").await.is_err());
        let (audit, _rx) = unserviced();
        assert_eq!(
            audit
                .commit_approved(event(), "session-a")
                .await
                .unwrap_err(),
            "mysql_audit_confirmation_timeout"
        );
        assert_eq!(audit.snapshot().critical_failures, 1);
    }
}
