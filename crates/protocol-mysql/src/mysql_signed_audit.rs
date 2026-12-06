//! Bounded MySQL -> existing signed WAL transport. No protocol payload changes.
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
    sequences: Option<std::collections::BTreeMap<String, std::collections::BTreeSet<u64>>>,
}

#[derive(Default)]
struct State {
    #[cfg(any(test, feature = "test-support"))]
    approval_delay_ms: AtomicU64,
    closing: AtomicBool,
    started: AtomicBool,
    start_acknowledged: AtomicBool,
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
    fn lost(&self, critical: bool, cause: &str, sequence: Option<(String, u64)>) {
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
                    sequences: Some(Default::default()),
                })
            }
        }
        if let (Some(gap), Some((session, seq))) = (pending.as_mut(), sequence) {
            if let Some(sequences) = gap.sequences.as_mut() {
                sequences.entry(session).or_default().insert(seq);
                if sequences.values().map(|set| set.len()).sum::<usize>() > 4096 {
                    gap.sequences = None;
                }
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
                gap.sequences = None;
                gap.last = now;
            }
            None => {
                *pending = Some(Gap {
                    count: None,
                    first: now.clone(),
                    last: now,
                    sequences: None,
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
            gap.sequences = match (gap.sequences.take(), newer.sequences) {
                (Some(mut old), Some(new)) => {
                    for (session, sequences) in new {
                        old.entry(session).or_default().extend(sequences);
                    }
                    if old.values().map(|set| set.len()).sum::<usize>() <= 4096 {
                        Some(old)
                    } else {
                        None
                    }
                }
                _ => None,
            };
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
    Start(oneshot::Sender<Result<(), String>>),
    Close(
        axis_audit::RunFlushReceipt,
        oneshot::Sender<Result<(), String>>,
    ),
    Flush(oneshot::Sender<Result<axis_audit::RunFlushReceipt, String>>),
}

pub struct MysqlSignedAudit {
    tx: mpsc::SyncSender<Message>,
    state: Arc<State>,
    template: AuditEvent,
    confirmation_timeout: Duration,
    run_id: String,
    digest_salt: crate::digest::AuditDigestSalt,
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
        let mut worker_template = template.clone();
        let run_id = uuid::Uuid::new_v4().to_string();
        let digest_salt = crate::digest::AuditDigestSalt::default();
        worker_template.payload = serde_json::json!({"run_id": run_id, "mysql_digest_salt": digest_salt.hex(), "mysql_digest_algorithm": "sha256(salt||bytes)"});
        let worker_run_id = run_id.clone();
        std::thread::spawn(move || loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(Message::Event(event, confirmation)) => {
                    let sequence = event_sequence(&event);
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
                            worker_state.lost(confirmation.is_some(), error, sequence);
                        }
                    }
                    if let Some(tx) = confirmation {
                        let _ = tx.send(result);
                    }
                }
                Ok(Message::Approval(event, session_id, confirmation)) => {
                    #[cfg(any(test, feature = "test-support"))]
                    std::thread::sleep(Duration::from_millis(
                        worker_state.approval_delay_ms.load(Ordering::Acquire),
                    ));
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
                            worker_state.lost(true, error, None);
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
                            worker_state.lost(true, &error.to_string(), None);
                        }
                    }
                }
                Ok(Message::Start(confirmation)) => {
                    let result = logger
                        .start_run(&worker_template, &worker_run_id)
                        .map(|events| {
                            if let Some(observer) = &post_wal_observer {
                                for event in events {
                                    let _ = observer.send(event);
                                }
                            }
                        })
                        .map_err(|error| error.to_string());
                    let _ = confirmation.send(result);
                }
                Ok(Message::Close(receipt, confirmation)) => {
                    let result = logger
                        .close_run(&worker_template, receipt)
                        .map(|event| {
                            if let Some(observer) = &post_wal_observer {
                                let _ = observer.send(event);
                            }
                        })
                        .map_err(|error| error.to_string());
                    let _ = confirmation.send(result);
                }
                Ok(Message::Flush(confirmation)) => {
                    let result = flush_gap(
                        &logger,
                        &worker_state,
                        &worker_template,
                        post_wal_observer.as_ref(),
                    )
                    .and_then(|()| {
                        logger
                            .flush_for_run(&worker_run_id)
                            .map_err(|error| error.to_string())
                    });
                    let _ = confirmation.send(result);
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
            run_id,
            digest_salt,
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
        if let Some(fields) = wrapped.payload.as_object_mut() {
            fields.insert("run_id".into(), Value::String(self.run_id.clone()));
            if let Some(session_id) = fields.get("session_id").and_then(Value::as_str) {
                wrapped.session_id = Some(session_id.to_owned());
            }
        }
        wrapped
    }

    /// Receipt-producing path has a concrete WAL owner, never a sink trait.
    pub async fn commit_approved(
        &self,
        event: MysqlEvent,
        session_id: &str,
    ) -> Result<ApprovalReceipt, String> {
        if self.state.closing.load(Ordering::Acquire) {
            return Err("audit run closing".to_owned());
        }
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
                self.state.lost(true, &cause, None);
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

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_approval_delay_for_test(&self, millis: u64) {
        self.state
            .approval_delay_ms
            .store(millis, Ordering::Release);
    }

    pub fn digest_salt(&self) -> &crate::digest::AuditDigestSalt {
        &self.digest_salt
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    pub async fn start_run(&self) -> Result<(), String> {
        if self.state.started.swap(true, Ordering::AcqRel) {
            return Err("audit run already started".to_owned());
        }
        let (tx, rx) = oneshot::channel();
        self.tx
            .try_send(Message::Start(tx))
            .map_err(|e| e.to_string())?;
        let result = tokio::time::timeout(self.confirmation_timeout, rx)
            .await
            .map_err(|_| "run start acknowledgement timeout".to_owned())?
            .map_err(|_| "run start writer stopped".to_owned())?;
        if result.is_ok() {
            self.state.start_acknowledged.store(true, Ordering::Release);
        }
        result
    }

    pub async fn close_run(&self) -> Result<(), String> {
        if !self.state.start_acknowledged.load(Ordering::Acquire) {
            return Err("audit run not started".to_owned());
        }
        self.state.closing.store(true, Ordering::Release);
        // The clean-close message cannot be constructed before this concrete
        // flush acknowledgement has actually crossed the channel.
        let receipt = self.flush_receipt().await?;
        let (tx, rx) = oneshot::channel();
        self.tx
            .try_send(Message::Close(receipt, tx))
            .map_err(|e| e.to_string())?;
        tokio::time::timeout(self.confirmation_timeout, rx)
            .await
            .map_err(|_| "run close acknowledgement timeout".to_owned())?
            .map_err(|_| "run close writer stopped".to_owned())?
    }

    pub async fn flush(&self) -> Result<(), String> {
        self.flush_receipt().await.map(|_| ())
    }

    async fn flush_receipt(&self) -> Result<axis_audit::RunFlushReceipt, String> {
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
        if self.state.closing.load(Ordering::Acquire) {
            return Err("audit run closing".to_owned());
        }
        self.tx
            .try_send(Message::Event(Box::new(self.wrap(event)), None))
            .map_err(|error| {
                let disconnected = matches!(error, mpsc::TrySendError::Disconnected(_));
                if matches!(error, mpsc::TrySendError::Full(_)) {
                    self.state.full_observations.fetch_add(1, Ordering::Relaxed);
                }
                let cause = error.to_string();
                self.state.lost(false, &cause, submission_sequence(&error));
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
                    self.state.lost(true, &cause, None);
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

fn event_sequence(event: &AuditEvent) -> Option<(String, u64)> {
    if event.payload["event_type"] != "PermitDecision"
        && event.payload["event_type"] != "ControlCommandDecision"
    {
        return None;
    }
    Some((
        event.payload["session_id"].as_str()?.to_owned(),
        event.payload["permit_seq"].as_u64()?,
    ))
}
fn submission_sequence(error: &mpsc::TrySendError<Message>) -> Option<(String, u64)> {
    match error {
        mpsc::TrySendError::Full(Message::Event(event, _))
        | mpsc::TrySendError::Disconnected(Message::Event(event, _)) => event_sequence(event),
        _ => None,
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
    let mut ranges = Vec::new();
    if let Some(sessions) = &gap.sequences {
        for (session, sequences) in sessions {
            let mut range: Option<(u64, u64)> = None;
            for seq in sequences {
                match range {
                    Some((start, end)) if end.checked_add(1) == Some(*seq) => {
                        range = Some((start, *seq))
                    }
                    Some((start, end)) => {
                        ranges.push(serde_json::json!({"session_id": session, "start_seq": start, "end_seq": end}));
                        range = Some((*seq, *seq));
                    }
                    None => range = Some((*seq, *seq)),
                }
            }
            if let Some((start, end)) = range {
                ranges.push(
                    serde_json::json!({"session_id": session, "start_seq": start, "end_seq": end}),
                );
            }
        }
    }
    event.payload = serde_json::json!({"run_id": template.payload["run_id"], "lost_events": gap.count.map_or(Value::String("unknown".into()), Value::from), "permit_sequence_ranges": if gap.sequences.is_some() { Value::Array(ranges) } else { Value::String("unknown".into()) }});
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
                run_id: "unserviced-run".into(),
                digest_salt: Default::default(),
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
    #[test]
    fn block_observation_queue_loss_is_noncritical() {
        let (audit, _rx) = unserviced();
        let blocked = || {
            MysqlAuditRecord::Protocol(MysqlEvent::StatementBlocked {
                session_id: "test".into(),
                command: "COM_QUERY".into(),
                decision: "BLOCK".into(),
                reason_code: "default.block_write".into(),
                wire_hash: "a".repeat(64),
                sql_masked: "insert into t values ( ? )".into(),
                active_database: None,
            })
        };
        assert!(audit.observe(blocked()).is_ok());
        assert!(audit.observe(blocked()).is_err());
        assert_eq!(audit.snapshot().lost_events, 1);
        assert_eq!(audit.snapshot().full_observations, 1);
        assert_eq!(audit.snapshot().critical_failures, 0);
        println!("R3 queue_full lost_events=1 full_observations=1 critical_failures=0");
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
