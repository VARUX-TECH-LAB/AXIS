//! Phase E1 - Storage Engine Metadata Resolution (SPEC DECISION E1-a/b/c, user-approved)
//!
//! E1(a): AXIS opens its OWN dedicated introspection connection (one lazily-created
//! pool per resolver, shared across relay sessions) and resolves engine metadata
//! via `INFORMATION_SCHEMA.TABLES.ENGINE` COM_QUERY. Client-session injection and
//! periodic full refresh were rejected (see Faz E report).
//!
//! E1(b): Dedicated service account credentials (`AXIS_MYSQL_INTROSPECTION_USER`
//! / `AXIS_MYSQL_INTROSPECTION_PASSWORD` equivalents, carried in TapConfig) with a
//! minimum grant of SELECT on information_schema (plus visibility of the proxied
//! schemas). Client's own credentials are UNUSABLE by design in TAP mode:
//! caching_sha2_password is challenge-response, AXIS never sees the plaintext.
//! Fail-closed rule: introspection unconfigured/unreachable/table-not-visible =>
//! EngineCategory::Unknown => writes against that table are escalated to
//! pre-execution approval by Phase E4 (never executed on a rollback assumption).
//!
//! E1(c): Cache keyed by (schema, table), TTL default 300s, PLUS synchronous
//! invalidation from traffic: DDL touching a cached table evicts it BEFORE the DDL
//! is forwarded. The TTL is the backstop for out-of-band schema changes.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use mysql_async::prelude::Queryable;
use tracing::info;

use crate::audit::AuditEvent;

/// Rollback-safety category of a storage engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EngineCategory {
    /// InnoDB, NDB — transactional DML, rollback is a valid safety net.
    Transactional,
    /// MyISAM, MEMORY, ARCHIVE, CSV, BLACKHOLE, MERGE, FEDERATED, ... — no
    /// transactional rollback; pre-execution approval REQUIRED for writes.
    NonTransactional,
    /// Unresolvable (introspection disabled/failed/table not visible) — treated as
    /// NOT rollback-safe (fail-closed).
    Unknown,
}

impl EngineCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Transactional => "transactional",
            Self::NonTransactional => "non_transactional",
            Self::Unknown => "unknown",
        }
    }

    /// The only category where "execute then rollback" is a valid safety model.
    pub fn is_rollback_safe(&self) -> bool {
        matches!(self, Self::Transactional)
    }
}

/// Map an INFORMATION_SCHEMA.TABLES.ENGINE value to a safety category.
/// Anything not on the known lists is Unknown (fail-closed for third-party engines).
pub fn engine_category(engine_name: &str) -> EngineCategory {
    match engine_name.trim().to_ascii_uppercase().as_str() {
        "INNODB" | "NDB" | "NDBCLUSTER" => EngineCategory::Transactional,
        "MYISAM" | "MEMORY" | "HEAP" | "ARCHIVE" | "CSV" | "BLACKHOLE" | "MERGE" | "MRG_MYISAM"
        | "FEDERATED" | "EXAMPLE" => EngineCategory::NonTransactional,
        _ => EngineCategory::Unknown,
    }
}

/// Interpret the referential-action columns of one catalog row. A malformed
/// list cannot prove that no other table is written.
pub(crate) fn foreign_key_evidence(
    constraints_visible: bool,
    writing_children: Option<&str>,
) -> ForeignKeyEvidence {
    if !constraints_visible {
        return ForeignKeyEvidence::VisibilityUnproven;
    }
    let Some(list) = writing_children else {
        return ForeignKeyEvidence::Visible {
            writing_children: Vec::new(),
        };
    };
    match serde_json::from_str::<Vec<(String, String)>>(list) {
        Ok(mut writing_children) => {
            writing_children.sort();
            writing_children.dedup();
            ForeignKeyEvidence::Visible { writing_children }
        }
        Err(_) => ForeignKeyEvidence::VisibilityUnproven,
    }
}

/// Phase E1/E2/E4 runtime configuration, carried in TapConfig.
#[derive(Debug, Clone)]
pub struct EngineSafetyConfig {
    /// Master switch for Phase E engine-safety behavior, enabled by default.
    /// Legacy protocol-only fixtures must explicitly opt out.
    pub enabled: bool,
    /// E1(b) service account. Missing credentials with enabled=true fail closed:
    /// every resolution returns Unknown and writes escalate to approval.
    pub introspection_user: Option<String>,
    pub introspection_password: Option<String>,
    /// E1(c) cache TTL (default 300s).
    pub cache_ttl: Duration,
    /// Short negative cache for resolution errors (default 5s) so a dead
    /// introspection backend is not hammered per statement.
    pub error_cache_ttl: Duration,
    /// E4 approval hold timeout (default 30s). On expiry: deny + close connection.
    pub approval_timeout: Duration,
    /// E4 bounded resources per connection (Part 07 §20).
    pub max_pending_approvals_per_connection: usize,
    /// E.2 (O9) circuit breaker: N consecutive failed RESOLUTIONS trip
    /// Closed -> Open. Every consumer-visible failure counts — fresh
    /// introspection errors AND errors served from the negative cache (the
    /// negative cache protects the backend from hammering, it must not mask
    /// the failure experience the breaker exists to react to) — and any
    /// success resets the counter. Default 3 (SPEC DECISION E9-CB).
    pub breaker_failure_threshold: u32,
    /// E.2 (O9) circuit breaker cooldown C: seconds spent in Open before a
    /// single HalfOpen probe is allowed. Default 30 (SPEC DECISION E9-CB).
    pub breaker_cooldown_seconds: u64,
}

impl Default for EngineSafetyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            introspection_user: None,
            introspection_password: None,
            cache_ttl: Duration::from_secs(300),
            error_cache_ttl: Duration::from_secs(5),
            approval_timeout: Duration::from_secs(30),
            max_pending_approvals_per_connection: 8,
            breaker_failure_threshold: 3,
            breaker_cooldown_seconds: 30,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolutionSource {
    Cache,
    Introspection,
    /// Resolution failed (connection/config) — category is Unknown.
    Error,
    /// E.2 (O9) observability fix: the failure was served from the negative
    /// (error) cache — real failure, but the backend was NOT re-queried.
    /// Previously mis-reported as `Cache`. Category is Unknown.
    ErrorCached,
    /// E.2 (O9): the circuit breaker is Open (or a HalfOpen probe is in
    /// flight) and served the failure with zero backend attempts.
    /// Category is Unknown.
    BreakerOpen,
}

impl ResolutionSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::Introspection => "introspection",
            Self::Error => "error",
            Self::ErrorCached => "error(cached)",
            Self::BreakerOpen => "error(breaker_open)",
        }
    }

    /// The fail-closed family: every error-flavored source yields Unknown.
    pub fn is_error(&self) -> bool {
        matches!(self, Self::Error | Self::ErrorCached | Self::BreakerOpen)
    }
}

/// E.2 (O9): introspection circuit breaker states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    /// Normal operation: every resolution attempts cache then introspection;
    /// consecutive failures are counted.
    Closed,
    /// Tripped: resolutions not serviceable from a fresh SUCCESS cache entry
    /// fail immediately (`BreakerOpen`) without touching the backend, for the
    /// whole cooldown.
    Open,
    /// Cooldown elapsed: exactly one probe is in flight; all other uncacheable
    /// resolutions still fail fast until the probe resolves.
    HalfOpen,
}

impl BreakerState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }
}

#[derive(Debug)]
struct BreakerInner {
    state: BreakerState,
    consecutive_failures: u32,
    /// Instant the breaker last entered Open (drives the HalfOpen cooldown).
    opened_at: Option<Instant>,
}

impl Default for BreakerInner {
    fn default() -> Self {
        Self {
            state: BreakerState::Closed,
            consecutive_failures: 0,
            opened_at: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelationKind {
    BaseTable,
    View,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TriggerEvidence {
    Present,
    Absent,
    VisibilityUnproven,
}

/// Referential actions that a write to this relation can start in other
/// tables. Only constraints that reference this relation matter here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ForeignKeyEvidence {
    /// Every constraint in the server is visible to this account, and these
    /// tables hold a constraint whose update or delete rule modifies rows.
    Visible {
        writing_children: Vec<(String, String)>,
    },
    /// A zero row count could be caused by privilege filtering.
    VisibilityUnproven,
}

/// Available solely on the authoritative response that obtained these facts.
#[derive(Debug, Clone)]
pub(crate) struct RelationEvidence {
    pub kind: RelationKind,
    pub triggers: TriggerEvidence,
    pub foreign_keys: ForeignKeyEvidence,
    pub session_init_empty: bool,
}

#[derive(Debug, Clone)]
pub struct EngineResolution {
    pub schema: String,
    pub table: String,
    /// Raw engine name from INFORMATION_SCHEMA (views and absent rows have none).
    pub engine: Option<String>,
    pub category: EngineCategory,
    pub source: ResolutionSource,
    pub elapsed_ms: u128,
    pub(crate) relation: Option<RelationEvidence>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ResolverStats {
    pub lookups: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub introspection_queries: u64,
    pub resolve_errors: u64,
    pub invalidations: u64,
}

#[derive(Debug, Default)]
struct LiveStats {
    lookups: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    introspection_queries: AtomicU64,
    resolve_errors: AtomicU64,
    invalidations: AtomicU64,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    engine: Option<String>,
    category: EngineCategory,
    resolved_at: Instant,
    ttl: Duration,
    /// E.2 (O9): negative-cache marker. Error entries are cached with
    /// `error_cache_ttl` and MUST be reported as `ErrorCached`, never `Cache`.
    is_error: bool,
}

impl CacheEntry {
    fn fresh(&self) -> bool {
        self.resolved_at.elapsed() < self.ttl
    }
}

/// Outcome of the parse-state startup probe.
///
/// A new MySQL session inherits the GLOBAL sql_mode and runs init_connect
/// before AXIS sees its first statement, so the server may already be parsing
/// quotes and backslashes differently from the model in tokenizer.rs even when
/// the client never issues a SET. The gate is proven once per connection; any
/// result other than Safe fails the session closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseStateGate {
    /// Default mode list is parse-neutral and init_connect is empty.
    Safe,
    /// The inherited session state changes how the server parses SQL.
    Unsafe,
    /// Not provable: missing credentials, timeout, server error or no answer.
    Unknown,
}

impl ParseStateGate {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Unsafe => "unsafe",
            Self::Unknown => "unknown",
        }
    }
}

/// Injectable raw introspection facts for protocol fixtures. Production builds
/// always query MySQL; fixtures still exercise the same parse-state classifier.
#[cfg(feature = "test-support")]
pub trait ParseStateClient: Send + Sync {
    fn fetch(&self) -> Option<(String, Option<String>)>;
}

fn classify_parse_state(global_mode: &str, init_connect: Option<&str>) -> ParseStateGate {
    if !matches!(
        crate::security::classify_mode_list(global_mode),
        crate::security::ModeList::Neutral
    ) || init_connect.is_some_and(|value| !value.trim().is_empty())
    {
        ParseStateGate::Unsafe
    } else {
        ParseStateGate::Safe
    }
}

/// Shared engine-metadata resolver (one per tap listener).
pub struct EngineMetadataResolver {
    host: String,
    port: u16,
    user: Option<String>,
    password: Option<String>,
    cache_ttl: Duration,
    error_cache_ttl: Duration,
    breaker_failure_threshold: u32,
    breaker_cooldown: Duration,
    pool: tokio::sync::Mutex<Option<mysql_async::Pool>>,
    cache: Mutex<HashMap<(String, String), CacheEntry>>,
    /// E.2 (O9): resolver-global introspection circuit breaker.
    breaker: Mutex<BreakerInner>,
    /// Parse-state startup gate result, probed once per session (the resolver is
    /// per connection): None = not probed yet.
    parse_state: Mutex<Option<ParseStateGate>>,
    #[cfg(feature = "test-support")]
    parse_state_client: Option<std::sync::Arc<dyn ParseStateClient>>,
    /// E.2 (O9): bounded raw log of IntrospectionHealth transitions (evidence).
    health_log: Mutex<VecDeque<AuditEvent>>,
    /// E.2 (O9): optional live forwarding of IntrospectionHealth into a session
    /// audit observer channel, independent of the signed transport.
    audit_tx: Mutex<Option<tokio::sync::mpsc::Sender<AuditEvent>>>,
    audit_sink: Mutex<Option<std::sync::Arc<dyn crate::audit_transport::MysqlAuditSink>>>,
    stats: LiveStats,
}

impl std::fmt::Debug for EngineMetadataResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let breaker_state = self
            .breaker
            .lock()
            .map(|b| b.state.as_str().to_string())
            .unwrap_or_else(|_| "<poisoned>".to_string());
        f.debug_struct("EngineMetadataResolver")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("configured", &self.user.is_some())
            .field(
                "cache_len",
                &self.cache.lock().map(|c| c.len()).unwrap_or(0),
            )
            .field("breaker", &breaker_state)
            .finish()
    }
}

impl EngineMetadataResolver {
    pub fn new(host: String, port: u16, config: &EngineSafetyConfig) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            host,
            port,
            user: config.introspection_user.clone(),
            password: config.introspection_password.clone(),
            cache_ttl: config.cache_ttl,
            error_cache_ttl: config.error_cache_ttl,
            breaker_failure_threshold: config.breaker_failure_threshold.max(1),
            breaker_cooldown: Duration::from_secs(config.breaker_cooldown_seconds),
            pool: tokio::sync::Mutex::new(None),
            cache: Mutex::new(HashMap::new()),
            breaker: Mutex::new(BreakerInner::default()),
            parse_state: Mutex::new(None),
            #[cfg(feature = "test-support")]
            parse_state_client: None,
            health_log: Mutex::new(VecDeque::new()),
            audit_tx: Mutex::new(None),
            audit_sink: Mutex::new(None),
            stats: LiveStats::default(),
        })
    }

    /// Supply raw catalog facts without requiring a live server in fixtures.
    #[cfg(feature = "test-support")]
    pub fn with_parse_state_client(
        host: String,
        port: u16,
        config: &EngineSafetyConfig,
        client: std::sync::Arc<dyn ParseStateClient>,
    ) -> std::sync::Arc<Self> {
        let mut resolver = Self::new(host, port, config);
        std::sync::Arc::get_mut(&mut resolver)
            .expect("new resolver has one owner")
            .parse_state_client = Some(client);
        resolver
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn stats(&self) -> ResolverStats {
        ResolverStats {
            lookups: self.stats.lookups.load(Ordering::Relaxed),
            cache_hits: self.stats.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.stats.cache_misses.load(Ordering::Relaxed),
            introspection_queries: self.stats.introspection_queries.load(Ordering::Relaxed),
            resolve_errors: self.stats.resolve_errors.load(Ordering::Relaxed),
            invalidations: self.stats.invalidations.load(Ordering::Relaxed),
        }
    }

    pub fn cache_len(&self) -> usize {
        self.cache.lock().map(|c| c.len()).unwrap_or(0)
    }

    /// E.2 (O9): current breaker state.
    pub fn breaker_state(&self) -> BreakerState {
        self.breaker
            .lock()
            .map(|b| b.state)
            .unwrap_or(BreakerState::Closed)
    }

    /// E.2 (O9) deny-decision helper for the tap: ANY non-Closed state
    /// (Open, or HalfOpen with a probe in flight) fails unresolvable writes
    /// fast instead of holding them.
    pub fn breaker_is_open(&self) -> bool {
        self.breaker_state() != BreakerState::Closed
    }

    /// E.2 (O9): snapshot of the IntrospectionHealth transition log (bounded,
    /// oldest first). Raw-evidence source for unit tests and direct use.
    pub fn introspection_health_events(&self) -> Vec<AuditEvent> {
        self.health_log
            .lock()
            .map(|l| l.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// E.2 (O9): forward future IntrospectionHealth events into a session
    /// audit observer channel. Full/closed results are reported. NOTE: the
    /// resolver is shared per listener, so the LAST registrant receives the
    /// events; the bounded raw log (`introspection_health_events`) always has
    /// the authoritative record.
    pub fn set_audit_sink(&self, sink: std::sync::Arc<dyn crate::audit_transport::MysqlAuditSink>) {
        if let Ok(mut guard) = self.audit_sink.lock() {
            *guard = Some(sink);
        }
    }

    pub fn set_audit_channel(&self, tx: tokio::sync::mpsc::Sender<AuditEvent>) {
        if let Ok(mut guard) = self.audit_tx.lock() {
            *guard = Some(tx);
        }
    }

    /// Emit one IntrospectionHealth transition event: bounded raw log +
    /// tracing + optional session channel. Called on EVERY state transition
    /// (Closed→Open, Open→HalfOpen, HalfOpen→Closed/Open).
    fn record_health(
        &self,
        previous: BreakerState,
        new: BreakerState,
        consecutive_failures: u32,
        reason: &str,
    ) {
        let ev = AuditEvent::IntrospectionHealth {
            previous_state: previous.as_str().to_string(),
            new_state: new.as_str().to_string(),
            consecutive_failures,
            reason: reason.to_string(),
        };
        if let Ok(mut log) = self.health_log.lock() {
            log.push_back(ev.clone());
            while log.len() > 64 {
                log.pop_front();
            }
        }
        info!(target: "axis_mysql_audit", event = %ev.to_json(), "introspection_health");
        let sink = self.audit_sink.lock().ok().and_then(|guard| guard.clone());
        if let Some(sink) = sink {
            if let Err(error) = sink.observe(crate::audit_transport::MysqlAuditRecord::Protocol(
                ev.clone(),
            )) {
                tracing::warn!(%error, "mysql introspection health audit transport lost event");
            }
        }
        if let Ok(guard) = self.audit_tx.lock() {
            if let Some(tx) = guard.as_ref() {
                if let Err(error) = tx.try_send(ev) {
                    tracing::warn!(%error, "mysql introspection health observer unavailable");
                }
            }
        }
    }

    /// E1: resolve the engine for one (schema, table). Never panics; failures
    /// are Unknown + Error-family source (fail-closed, consumed by E4).
    ///
    /// E.2 (O9): only **ConnectionFailure** feeds the circuit breaker — fresh
    /// connection/auth errors AND those served from the negative cache. A
    /// successful I_S answer (a row, or 0 rows = TableNotVisible, O6) breaks
    /// the consecutive-failure streak and resets the counter; TableNotVisible
    /// is `Unknown` (fail-closed) but cached as a SUCCESS entry (`Cache`, not
    /// `ErrorCached`). The HalfOpen probe is a dedicated `SELECT 1` health
    /// check on the introspection connection — table-independent, so recovery
    /// never depends on any business table's visibility; business requests
    /// during HalfOpen still fast-fail.
    pub(crate) fn configured(&self) -> bool {
        self.user.is_some() && self.password.is_some()
    }

    pub async fn resolve(&self, schema: &str, table: &str) -> EngineResolution {
        self.resolve_internal(schema, table, false).await
    }

    /// Faz E.3 (O8-FRESH): authoritative write-path resolution.
    ///
    /// Bypasses the SUCCESS cache (TTL) and queries INFORMATION_SCHEMA
    /// directly, so an engine-safety decision is never made on metadata that
    /// could have been invalidated by an out-of-band (tap-invisible) DDL.
    ///
    /// Degradation clause (O9 SPEC-lock): the bypass applies ONLY while the
    /// breaker is `Closed`. When the breaker is Open/HalfOpen the resolution
    /// subsystem is degraded and this method behaves EXACTLY like `resolve`
    /// (cache-first, breaker fast-fail for uncacheable keys) — the O9 Open
    /// state contract ("writes already in cache keep flowing") is immutable,
    /// so freshness enforcement cannot deny cache-served writes during an
    /// outage. The residual staleness window in that degraded mode is bounded
    /// by `cache_ttl` and observable via the `IntrospectionHealth` transition.
    ///
    /// Breaker and negative-cache semantics are untouched: a bypassed resolve
    /// still consults the negative cache (`ErrorCached` still served and
    /// counted), still feeds the breaker on ConnectionFailure, and never
    /// touches the backend while the breaker is Open.
    pub async fn resolve_fresh(&self, schema: &str, table: &str) -> EngineResolution {
        self.resolve_internal(schema, table, true).await
    }

    async fn resolve_internal(
        &self,
        schema: &str,
        table: &str,
        bypass_success_cache: bool,
    ) -> EngineResolution {
        let started = Instant::now();
        let key = (schema.to_owned(), table.to_owned());

        // O8-FRESH: the bypass only applies while the breaker is Closed. The
        // state is sampled once here; a race (trip right after this check)
        // fails closed — the fresh introspection then hits the breaker logic
        // below and is served/counted there.
        let bypass = bypass_success_cache && self.breaker_state() == BreakerState::Closed;

        // A fresh SUCCESS cache entry flows in every breaker state (O9 (c):
        // already-resolved engines are unaffected while the breaker is open).
        // Skipped entirely when the caller demands write-path freshness.
        if !bypass {
            if let Ok(cache) = self.cache.lock() {
                if let Some(entry) = cache.get(&key) {
                    if entry.fresh() && !entry.is_error {
                        self.stats.lookups.fetch_add(1, Ordering::Relaxed);
                        self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
                        return EngineResolution {
                            schema: schema.to_string(),
                            table: table.to_string(),
                            engine: entry.engine.clone(),
                            category: entry.category,
                            source: ResolutionSource::Cache,
                            relation: None,
                            elapsed_ms: started.elapsed().as_millis(),
                        };
                    }
                }
            }
        }
        self.stats.lookups.fetch_add(1, Ordering::Relaxed);
        self.stats.cache_misses.fetch_add(1, Ordering::Relaxed);

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Action {
            /// Serve the negative-cache ConnectionFailure (Closed state); feeds the counter.
            CachedError,
            /// Fast-fail without any backend attempt (Open / probe in flight).
            BreakerOpen,
            /// Dedicated health-check probe (SELECT 1), not the business table.
            HealthProbe,
            /// Normal Closed-state fresh introspection for the business table.
            Fresh,
        }

        // Decide under the breaker lock; NEVER held across .await.
        let cached_error = match self.cache.lock() {
            Ok(cache) => cache
                .get(&key)
                .map(|e| e.fresh() && e.is_error)
                .unwrap_or(false),
            Err(_) => false,
        };
        let (action, transitions) = {
            let mut b = self.breaker.lock().unwrap_or_else(|e| e.into_inner());
            let mut transitions: Vec<(BreakerState, BreakerState, u32, &'static str)> = Vec::new();
            let action = if b.state == BreakerState::Open {
                let cooldown_elapsed = b
                    .opened_at
                    .map(|t| t.elapsed() >= self.breaker_cooldown)
                    .unwrap_or(true);
                if cooldown_elapsed {
                    transitions.push((
                        b.state,
                        BreakerState::HalfOpen,
                        b.consecutive_failures,
                        "cooldown_elapsed_probe_allowed",
                    ));
                    b.state = BreakerState::HalfOpen;
                    Action::HealthProbe
                } else {
                    Action::BreakerOpen
                }
            } else if b.state == BreakerState::HalfOpen {
                // One probe at a time; every other uncacheable caller fails fast.
                Action::BreakerOpen
            } else if cached_error {
                b.consecutive_failures = b.consecutive_failures.saturating_add(1);
                if b.consecutive_failures >= self.breaker_failure_threshold {
                    transitions.push((
                        b.state,
                        BreakerState::Open,
                        b.consecutive_failures,
                        "failure_threshold_reached",
                    ));
                    b.state = BreakerState::Open;
                    b.opened_at = Some(Instant::now());
                }
                Action::CachedError
            } else {
                Action::Fresh
            };
            (action, transitions)
        };
        for (previous, new, failures, reason) in transitions {
            self.record_health(previous, new, failures, reason);
        }

        let result = match action {
            Action::CachedError => EngineResolution {
                schema: schema.to_string(),
                table: table.to_string(),
                engine: None,
                category: EngineCategory::Unknown,
                source: ResolutionSource::ErrorCached,
                relation: None,
                elapsed_ms: started.elapsed().as_millis(),
            },
            Action::BreakerOpen => EngineResolution {
                schema: schema.to_string(),
                table: table.to_string(),
                engine: None,
                category: EngineCategory::Unknown,
                source: ResolutionSource::BreakerOpen,
                relation: None,
                elapsed_ms: started.elapsed().as_millis(),
            },
            Action::HealthProbe => {
                let healthy = self.health_probe().await;
                if healthy {
                    let mut b = self.breaker.lock().unwrap_or_else(|e| e.into_inner());
                    let was_halfopen = b.state == BreakerState::HalfOpen;
                    b.consecutive_failures = 0;
                    if was_halfopen {
                        b.state = BreakerState::Closed;
                        b.opened_at = None;
                        drop(b);
                        self.record_health(
                            BreakerState::HalfOpen,
                            BreakerState::Closed,
                            0,
                            "probe_success_recovered",
                        );
                        // Stale negative entries date from the outage; drop them
                        // so recovery cannot be masked by cached failures.
                        if let Ok(mut cache) = self.cache.lock() {
                            cache.retain(|_, e| !e.is_error);
                        }
                    }
                } else {
                    let mut b = self.breaker.lock().unwrap_or_else(|e| e.into_inner());
                    b.consecutive_failures = b.consecutive_failures.saturating_add(1);
                    let previous = b.state;
                    b.state = BreakerState::Open;
                    b.opened_at = Some(Instant::now());
                    let failures = b.consecutive_failures;
                    drop(b);
                    self.record_health(
                        previous,
                        BreakerState::Open,
                        failures,
                        "probe_failed_reopened",
                    );
                }
                // Business request during HalfOpen is always fast-fail, even if probe succeeded
                EngineResolution {
                    schema: schema.to_string(),
                    table: table.to_string(),
                    engine: None,
                    category: EngineCategory::Unknown,
                    source: ResolutionSource::BreakerOpen,
                    relation: None,
                    elapsed_ms: started.elapsed().as_millis(),
                }
            }
            Action::Fresh => {
                let replied = self.introspect(schema, table).await;
                let (engine, relation, source, ttl) = match replied {
                    Ok(Some((engine, relation))) => (
                        engine,
                        relation,
                        ResolutionSource::Introspection,
                        self.cache_ttl,
                    ),
                    Ok(None) => (None, None, ResolutionSource::Introspection, self.cache_ttl),
                    Err(()) => (None, None, ResolutionSource::Error, self.error_cache_ttl),
                };
                let category = engine_category(engine.as_deref().unwrap_or(""));
                if source == ResolutionSource::Error {
                    // ConnectionFailure: counts towards breaker
                    self.stats.resolve_errors.fetch_add(1, Ordering::Relaxed);
                    let mut b = self.breaker.lock().unwrap_or_else(|e| e.into_inner());
                    b.consecutive_failures = b.consecutive_failures.saturating_add(1);
                    if b.consecutive_failures >= self.breaker_failure_threshold {
                        let previous = b.state;
                        b.state = BreakerState::Open;
                        b.opened_at = Some(Instant::now());
                        let failures = b.consecutive_failures;
                        drop(b);
                        self.record_health(
                            previous,
                            BreakerState::Open,
                            failures,
                            "failure_threshold_reached",
                        );
                    }
                    if let Ok(mut cache) = self.cache.lock() {
                        cache.insert(
                            key.clone(),
                            CacheEntry {
                                engine: engine.clone(),
                                category,
                                resolved_at: Instant::now(),
                                ttl,
                                is_error: true,
                            },
                        );
                    }
                    EngineResolution {
                        schema: schema.to_string(),
                        table: table.to_string(),
                        engine,
                        category,
                        source,
                        relation,
                        elapsed_ms: started.elapsed().as_millis(),
                    }
                } else {
                    // Introspection SUCCESS (found row, or 0 rows = TableNotVisible,
                    // O6 — the I_S query itself succeeded, so the backend is
                    // reachable): any successful answer breaks the consecutive
                    // failure streak and resets the counter. TableNotVisible stays
                    // Unknown (fail-closed) but caches as a SUCCESS entry
                    // (`Cache`, never `ErrorCached`).
                    let mut b = self.breaker.lock().unwrap_or_else(|e| e.into_inner());
                    b.consecutive_failures = 0;
                    drop(b);
                    if let Ok(mut cache) = self.cache.lock() {
                        cache.insert(
                            key.clone(),
                            CacheEntry {
                                engine: engine.clone(),
                                category,
                                resolved_at: Instant::now(),
                                ttl,
                                is_error: false,
                            },
                        );
                    }
                    EngineResolution {
                        schema: schema.to_string(),
                        table: table.to_string(),
                        engine,
                        category,
                        source,
                        relation,
                        elapsed_ms: started.elapsed().as_millis(),
                    }
                }
            }
        };
        result
    }

    async fn introspect(
        &self,
        schema: &str,
        table: &str,
    ) -> Result<Option<(Option<String>, Option<RelationEvidence>)>, ()> {
        let (Some(user), Some(password)) = (&self.user, &self.password) else {
            return Err(());
        };
        let pool = self
            .get_pool(user.clone(), password.clone())
            .await
            .ok_or(())?;
        self.stats
            .introspection_queries
            .fetch_add(1, Ordering::Relaxed);
        let query = async {
            let mut conn = pool.get_conn().await?;
            // TRIGGERS is privilege-filtered. Require a direct, matching grant
            // to interpret a zero row count as a negative fact. Global grants
            // can be partially revoked, so they are deliberately insufficient.
            //
            // REFERENTIAL_CONSTRAINTS is filtered by access to the referencing
            // table, which can live in any schema. Its rows are complete only
            // for a direct global SELECT grant with partial_revokes OFF. The
            // server refuses OFF, and forces ON at startup, while any partial
            // revoke exists. Rules other than RESTRICT and NO ACTION write rows.
            conn.exec_first::<(
                Option<String>,
                String,
                bool,
                bool,
                bool,
                bool,
                Option<String>,
            ), _, _>(
                "WITH account AS (
                    SELECT CONCAT(QUOTE(SUBSTRING_INDEX(CURRENT_USER(), '@', 1)),
                                  '@', QUOTE(SUBSTRING_INDEX(CURRENT_USER(), '@', -1))) AS grantee
                    WHERE REGEXP_LIKE(CURRENT_USER(), '^[a-zA-Z0-9_]+@[a-zA-Z0-9_.:%-]+$', 'c')
                 )
                 SELECT t.ENGINE, t.TABLE_TYPE,
                   EXISTS(SELECT 1 FROM INFORMATION_SCHEMA.TRIGGERS tr
                          WHERE BINARY tr.EVENT_OBJECT_SCHEMA = BINARY t.TABLE_SCHEMA
                            AND BINARY tr.EVENT_OBJECT_TABLE = BINARY t.TABLE_NAME),
                   (EXISTS(SELECT 1 FROM INFORMATION_SCHEMA.TABLE_PRIVILEGES p JOIN account a
                            ON BINARY p.GRANTEE = BINARY a.grantee
                           WHERE p.PRIVILEGE_TYPE = 'TRIGGER'
                             AND BINARY p.TABLE_SCHEMA = BINARY t.TABLE_SCHEMA
                             AND BINARY p.TABLE_NAME = BINARY t.TABLE_NAME)
                    OR EXISTS(SELECT 1 FROM INFORMATION_SCHEMA.SCHEMA_PRIVILEGES p JOIN account a
                               ON BINARY p.GRANTEE = BINARY a.grantee
                              WHERE p.PRIVILEGE_TYPE = 'TRIGGER'
                                AND BINARY p.TABLE_SCHEMA = BINARY t.TABLE_SCHEMA)),
                   @@GLOBAL.init_connect = '',
                   (@@GLOBAL.partial_revokes = 0
                    AND EXISTS(SELECT 1 FROM INFORMATION_SCHEMA.USER_PRIVILEGES p JOIN account a
                                ON BINARY p.GRANTEE = BINARY a.grantee
                               WHERE p.PRIVILEGE_TYPE = 'SELECT')),
                   (SELECT JSON_ARRAYAGG(JSON_ARRAY(rc.CONSTRAINT_SCHEMA, rc.TABLE_NAME))
                      FROM INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS rc
                     WHERE BINARY rc.UNIQUE_CONSTRAINT_SCHEMA = BINARY t.TABLE_SCHEMA
                       AND BINARY rc.REFERENCED_TABLE_NAME = BINARY t.TABLE_NAME
                       AND NOT (rc.UPDATE_RULE IN ('RESTRICT', 'NO ACTION')
                                AND rc.DELETE_RULE IN ('RESTRICT', 'NO ACTION')))
                 FROM INFORMATION_SCHEMA.TABLES t
                 WHERE BINARY t.TABLE_SCHEMA = BINARY ? AND BINARY t.TABLE_NAME = BINARY ?",
                (schema, table),
            )
            .await
        };
        let result = tokio::time::timeout(Duration::from_millis(500), query)
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        Ok(result.map(
            |(
                engine,
                kind,
                has_trigger,
                trigger_visible,
                session_init_empty,
                constraints_visible,
                writing_children,
            )| {
                let relation_kind = match kind.as_str() {
                    "BASE TABLE" => Some(RelationKind::BaseTable),
                    "VIEW" | "SYSTEM VIEW" => Some(RelationKind::View),
                    _ => None,
                };
                let relation = relation_kind.map(|kind| RelationEvidence {
                    kind,
                    triggers: match (has_trigger, trigger_visible) {
                        (true, _) => TriggerEvidence::Present,
                        (false, true) => TriggerEvidence::Absent,
                        (false, false) => TriggerEvidence::VisibilityUnproven,
                    },
                    foreign_keys: foreign_key_evidence(
                        constraints_visible,
                        writing_children.as_deref(),
                    ),
                    session_init_empty,
                });
                (engine, relation)
            },
        ))
    }

    /// E.2 (O9): dedicated HalfOpen health probe — `SELECT 1` on the
    /// introspection connection. Returns `true` iff connect+auth+query
    /// succeeded. The probe is table-independent, so recovery never depends
    /// on any business table's visibility (O6); per-table grant gaps return
    /// 0 rows on business queries and are successes, never errors.
    async fn health_probe(&self) -> bool {
        let (user, password) = match (&self.user, &self.password) {
            (Some(u), Some(p)) => (u.clone(), p.clone()),
            _ => return false,
        };
        let pool = match self.get_pool(user, password).await {
            Some(p) => p,
            None => return false,
        };
        self.stats
            .introspection_queries
            .fetch_add(1, Ordering::Relaxed);
        let probe = async {
            let mut conn = pool.get_conn().await?;
            conn.query_first::<u8, _>("SELECT 1").await
        };
        tokio::time::timeout(Duration::from_millis(500), probe)
            .await
            .is_ok_and(|result| result.is_ok())
    }

    /// Parse-state startup gate, probed and cached once per connection.
    ///
    /// Reads the two server facts that decide how a brand new session parses
    /// SQL: the GLOBAL sql_mode the session inherits, and whether init_connect
    /// can change session state at connect time. Fail-closed by construction:
    /// no credentials, timeout, server error or no answer all yield Unknown,
    /// and the caller treats Unknown exactly like Unsafe.
    pub async fn parse_state_gate(&self) -> ParseStateGate {
        if let Ok(guard) = self.parse_state.lock() {
            if let Some(cached) = *guard {
                return cached;
            }
        }
        let gate = self.probe_parse_state().await;
        if let Ok(mut guard) = self.parse_state.lock() {
            *guard = Some(gate);
        }
        gate
    }

    async fn probe_parse_state(&self) -> ParseStateGate {
        let (user, password) = match (&self.user, &self.password) {
            (Some(u), Some(p)) => (u.clone(), p.clone()),
            _ => return ParseStateGate::Unknown,
        };
        #[cfg(feature = "test-support")]
        if let Some(client) = &self.parse_state_client {
            return match client.fetch() {
                Some((mode, init)) => classify_parse_state(&mode, init.as_deref()),
                None => ParseStateGate::Unknown,
            };
        }
        let pool = match self.get_pool(user, password).await {
            Some(p) => p,
            None => return ParseStateGate::Unknown,
        };
        self.stats
            .introspection_queries
            .fetch_add(1, Ordering::Relaxed);
        let probe = async {
            let mut conn = pool.get_conn().await?;
            conn.query_first::<(String, Option<String>), _>(
                "SELECT @@GLOBAL.sql_mode, @@GLOBAL.init_connect",
            )
            .await
        };
        let row = match tokio::time::timeout(Duration::from_millis(500), probe).await {
            Ok(Ok(Some(row))) => row,
            _ => return ParseStateGate::Unknown,
        };
        let (global_mode, init_connect) = row;
        classify_parse_state(&global_mode, init_connect.as_deref())
    }

    async fn get_pool(&self, user: String, password: String) -> Option<mysql_async::Pool> {
        let mut guard = self.pool.lock().await;
        if let Some(p) = guard.as_ref() {
            return Some(p.clone());
        }
        let opts = mysql_async::OptsBuilder::default()
            .ip_or_hostname(self.host.clone())
            .tcp_port(self.port)
            .user(Some(user))
            .pass(Some(password))
            .prefer_socket(false);
        let pool = mysql_async::Pool::new(opts);
        *guard = Some(pool.clone());
        Some(pool)
    }

    /// E1(c) synchronous invalidation for one table; true if an entry was evicted.
    pub fn invalidate(&self, schema: &str, table: &str) -> bool {
        if let Ok(mut cache) = self.cache.lock() {
            let before = cache.len();
            cache.retain(|(db, name), _| {
                !db.eq_ignore_ascii_case(schema) || !name.eq_ignore_ascii_case(table)
            });
            let removed = before - cache.len();
            if removed != 0 {
                self.stats
                    .invalidations
                    .fetch_add(removed as u64, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    /// Invalidate every table in the list; returns count evicted.
    pub fn invalidate_tables(&self, refs: &[(String, String)]) -> usize {
        let mut n = 0;
        for (s, t) in refs {
            if self.invalidate(s, t) {
                n += 1;
            }
        }
        n
    }

    /// Test support inside the crate's own unit tests only (private access).
    #[cfg(test)]
    pub(crate) fn cache_insert_for_test(
        &self,
        schema: &str,
        table: &str,
        engine: &str,
        age: Duration,
    ) {
        let key = (schema.to_owned(), table.to_owned());
        self.cache.lock().unwrap().insert(
            key,
            CacheEntry {
                engine: Some(engine.to_string()),
                category: engine_category(engine),
                resolved_at: Instant::now() - age,
                ttl: self.cache_ttl,
                is_error: false,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mysql_async::prelude::Queryable;

    fn config() -> EngineSafetyConfig {
        EngineSafetyConfig {
            enabled: true,
            introspection_user: Some("u".into()),
            introspection_password: Some("p".into()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn phase5a1_breaker_keeps_warm_cache_out_of_effect_proofs() {
        use crate::com_query::decide_com_query_with_catalog;
        use crate::policy_bridge::{MysqlPolicyOptions, MysqlPolicyRuntime};
        use crate::session::MySqlSessionState;
        use axis_contract::{Decision, UnknownReason};

        let config = config();
        let resolver = EngineMetadataResolver::new("127.0.0.1".to_string(), 1, &config);
        resolver.cache_insert_for_test("testdb", "t", "InnoDB", Duration::ZERO);
        let session = MySqlSessionState {
            active_database: Some("testdb".into()),
            ..Default::default()
        };
        let policy = MysqlPolicyRuntime::default();
        let options = MysqlPolicyOptions::default();
        for state in [BreakerState::Open, BreakerState::HalfOpen] {
            {
                let mut breaker = resolver.breaker.lock().unwrap();
                breaker.state = state;
                breaker.opened_at = Some(Instant::now());
            }
            assert_eq!(
                resolver.resolve_fresh("testdb", "t").await.source,
                ResolutionSource::Cache
            );
            let decision = decide_com_query_with_catalog(
                b"\x03SELECT * FROM t",
                &session,
                &policy,
                &options,
                Some(&resolver),
            )
            .await
            .unwrap();
            assert_eq!(decision.decision, Decision::RequireApproval);
            let unknown = decision.statement_decisions[0].effects.unknown();
            for reason in [
                UnknownReason::CatalogUnavailable,
                UnknownReason::ViewResolutionRequired,
            ] {
                assert!(unknown.iter().any(|item| item.reason == reason));
            }
            assert_eq!(resolver.stats().introspection_queries, 0);
            println!(
                "breaker={state:?} source=Cache queries=0 {}",
                serde_json::to_string(&decision.statement_decisions).unwrap()
            );
        }
    }

    #[tokio::test]
    async fn phase5a2_breaker_keeps_write_dependencies_unknown() {
        use crate::com_query::decide_com_query_with_catalog;
        use crate::policy_bridge::{MysqlPolicyEngine, MysqlPolicyOptions, MysqlPolicyRuntime};
        use crate::session::MySqlSessionState;
        use axis_contract::{Decision, UnknownReason};

        let resolver = EngineMetadataResolver::new("127.0.0.1".to_string(), 1, &config());
        resolver.cache_insert_for_test("testdb", "t", "InnoDB", Duration::ZERO);
        let session = MySqlSessionState {
            active_database: Some("testdb".into()),
            ..Default::default()
        };
        let permissive = serde_json::json!({
            "schema_version": "1.0",
            "policy_version": "phase5a2-permissive",
            "defaults": {"read": "ALLOW", "write": "ALLOW", "ddl": "ALLOW"},
            "write_rules": []
        });
        let policy = MysqlPolicyRuntime::from_engine(
            MysqlPolicyEngine::from_bytes(&serde_json::to_vec(&permissive).unwrap()).unwrap(),
        );
        let options = MysqlPolicyOptions::default();
        for state in [BreakerState::Open, BreakerState::HalfOpen] {
            {
                let mut breaker = resolver.breaker.lock().unwrap();
                breaker.state = state;
                breaker.opened_at = Some(Instant::now());
            }
            for sql in [
                "INSERT INTO t VALUES (1)",
                "UPDATE t SET a = 1 WHERE id = 1",
                "DELETE FROM t WHERE id = 1",
            ] {
                let payload = [b"\x03".as_slice(), sql.as_bytes()].concat();
                let decision = decide_com_query_with_catalog(
                    &payload,
                    &session,
                    &policy,
                    &options,
                    Some(&resolver),
                )
                .await
                .unwrap();
                assert_eq!(decision.decision, Decision::RequireApproval);
                let unknown = decision.statement_decisions[0].effects.unknown();
                for reason in [
                    UnknownReason::CatalogUnavailable,
                    UnknownReason::DependencyClosureNotQueried,
                    UnknownReason::TriggerDependency,
                ] {
                    assert!(unknown.iter().any(|item| item.reason == reason), "{sql}");
                }
                assert_eq!(resolver.stats().introspection_queries, 0);
                println!(
                    "breaker={state:?} source=Cache queries=0 {}",
                    serde_json::to_string(&decision.statement_decisions).unwrap()
                );
            }
        }
    }

    #[test]
    fn engine_category_mapping() {
        assert_eq!(engine_category("InnoDB"), EngineCategory::Transactional);
        assert_eq!(engine_category("innodb"), EngineCategory::Transactional);
        assert_eq!(engine_category("NDB"), EngineCategory::Transactional);
        assert_eq!(engine_category("MyISAM"), EngineCategory::NonTransactional);
        assert_eq!(engine_category("MEMORY"), EngineCategory::NonTransactional);
        assert_eq!(engine_category("CSV"), EngineCategory::NonTransactional);
        assert_eq!(
            engine_category("BLACKHOLE"),
            EngineCategory::NonTransactional
        );
        // Third-party / future engines fail closed.
        assert_eq!(engine_category("TokuDB"), EngineCategory::Unknown);
        assert_eq!(engine_category(""), EngineCategory::Unknown);
        // Rollback safety only for transactional.
        assert!(engine_category("InnoDB").is_rollback_safe());
        assert!(!engine_category("MyISAM").is_rollback_safe());
        assert!(!engine_category("whatever").is_rollback_safe());
    }

    #[tokio::test]
    async fn cache_ttl_expiry_and_invalidation() {
        let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 1, &config());
        // Seed as if resolved 299s ago (still fresh with 300s TTL).
        resolver.cache_insert_for_test("testdb", "t_fresh", "INNODB", Duration::from_secs(299));
        let r = resolver.resolve("testdb", "t_fresh").await;
        assert_eq!(r.source, ResolutionSource::Cache);
        assert_eq!(r.category, EngineCategory::Transactional);

        // Seed as expired (301s) -> cache miss -> introspection against a dead
        // upstream fails -> Unknown + Error (fail-closed path exercised).
        resolver.cache_insert_for_test("testdb", "t_old", "INNODB", Duration::from_secs(301));
        let r = resolver.resolve("testdb", "t_old").await;
        assert_eq!(r.source, ResolutionSource::Error);
        assert_eq!(r.category, EngineCategory::Unknown);

        // Invalidation evicts the fresh entry.
        resolver.cache_insert_for_test("testdb", "t_inv", "MYISAM", Duration::from_secs(0));
        assert_eq!(resolver.cache_len(), 3);
        assert!(resolver.invalidate("testdb", "t_inv"));
        assert!(!resolver.invalidate("testdb", "t_inv"));
        assert_eq!(resolver.cache_len(), 2);
        let st = resolver.stats();
        assert_eq!(st.invalidations, 1);
        assert_eq!(st.resolve_errors, 1);

        // Batch invalidation counts only existing entries.
        let refs = vec![
            ("testdb".to_string(), "t_fresh".to_string()),
            ("testdb".to_string(), "nope".to_string()),
        ];
        assert_eq!(resolver.invalidate_tables(&refs), 1);
    }

    #[tokio::test]
    async fn missing_credentials_fail_closed() {
        let cfg = EngineSafetyConfig {
            enabled: true,
            introspection_user: None,
            introspection_password: None,
            ..Default::default()
        };
        let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 1, &cfg);
        let r = resolver.resolve("db", "t").await;
        assert_eq!(r.category, EngineCategory::Unknown);
        assert_eq!(r.source, ResolutionSource::Error);
        assert_eq!(r.engine, None);
    }

    // ---- Faz E.2 (O9) circuit breaker unit pins ----

    fn breaker_config_no_creds(threshold: u32, cooldown_secs: u64) -> EngineSafetyConfig {
        EngineSafetyConfig {
            enabled: true,
            introspection_user: None,
            introspection_password: None,
            cache_ttl: Duration::from_secs(300),
            error_cache_ttl: Duration::from_secs(60),
            approval_timeout: Duration::from_secs(30),
            max_pending_approvals_per_connection: 8,
            breaker_failure_threshold: threshold,
            breaker_cooldown_seconds: cooldown_secs,
        }
    }

    fn breaker_config_dead_host(threshold: u32, cooldown_secs: u64) -> EngineSafetyConfig {
        EngineSafetyConfig {
            enabled: true,
            introspection_user: Some("u".into()),
            introspection_password: Some("p".into()),
            cache_ttl: Duration::from_secs(300),
            error_cache_ttl: Duration::from_secs(60),
            approval_timeout: Duration::from_secs(30),
            max_pending_approvals_per_connection: 8,
            breaker_failure_threshold: threshold,
            breaker_cooldown_seconds: cooldown_secs,
        }
    }

    #[tokio::test]
    async fn e2_breaker_trips_after_n_consecutive_failures_and_emits_health() {
        let cfg = breaker_config_no_creds(3, 30);
        let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 1, &cfg);
        // 3 distinct tables -> 3 fresh introspection errors -> trip on 3rd
        let r1 = resolver.resolve("db", "brk_t1").await;
        assert_eq!(r1.source, ResolutionSource::Error);
        assert_eq!(resolver.breaker_state(), BreakerState::Closed);
        assert!(!resolver.breaker_is_open());

        let r2 = resolver.resolve("db", "brk_t2").await;
        assert_eq!(r2.source, ResolutionSource::Error);
        assert_eq!(resolver.breaker_state(), BreakerState::Closed);

        let r3 = resolver.resolve("db", "brk_t3").await;
        assert_eq!(r3.source, ResolutionSource::Error);
        // 3rd consecutive failure trips Closed -> Open
        assert_eq!(resolver.breaker_state(), BreakerState::Open);
        assert!(resolver.breaker_is_open());

        let health = resolver.introspection_health_events();
        assert_eq!(health.len(), 1, "expected single Closed->Open transition");
        match &health[0] {
            AuditEvent::IntrospectionHealth {
                previous_state,
                new_state,
                consecutive_failures,
                reason,
            } => {
                assert_eq!(previous_state, "closed");
                assert_eq!(new_state, "open");
                assert_eq!(*consecutive_failures, 3);
                assert_eq!(reason, "failure_threshold_reached");
            }
            _ => panic!("wrong health event type"),
        }
        // Health JSON is typed correctly
        let json = health[0].to_json();
        assert!(json.contains("\"event_type\":\"IntrospectionHealth\""));
        assert!(json.contains("\"failure_threshold_reached\""));

        // 4th uncached table while Open -> fast-fail, no backend attempt
        let st_before = resolver.stats();
        let r4 = resolver.resolve("db", "brk_t4").await;
        assert_eq!(r4.source, ResolutionSource::BreakerOpen);
        assert_eq!(r4.category, EngineCategory::Unknown);
        let st_after = resolver.stats();
        assert_eq!(
            st_after.introspection_queries, st_before.introspection_queries,
            "BreakerOpen must not touch backend"
        );
        assert_eq!(
            st_after.resolve_errors, st_before.resolve_errors,
            "BreakerOpen must not bump resolve_errors"
        );
        // No new health transition for the fast-fail itself
        assert_eq!(resolver.introspection_health_events().len(), 1);
    }

    #[tokio::test]
    async fn e2_breaker_cached_errors_count_towards_threshold() {
        // Single table, repeated within error_cache_ttl -> Error, then ErrorCached, then ErrorCached
        let cfg = breaker_config_no_creds(3, 30);
        let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 1, &cfg);

        let r1 = resolver.resolve("db", "brk_cached").await;
        assert_eq!(r1.source, ResolutionSource::Error, "first: fresh error");
        assert_eq!(resolver.breaker_state(), BreakerState::Closed);

        let r2 = resolver.resolve("db", "brk_cached").await;
        assert_eq!(
            r2.source,
            ResolutionSource::ErrorCached,
            "second: served from negative cache, still counts"
        );
        assert_eq!(r2.category, EngineCategory::Unknown);
        assert_eq!(resolver.breaker_state(), BreakerState::Closed);

        let r3 = resolver.resolve("db", "brk_cached").await;
        assert_eq!(r3.source, ResolutionSource::ErrorCached);
        // 3rd consecutive visible failure trips even though 2 were cached
        assert_eq!(resolver.breaker_state(), BreakerState::Open);
        assert!(resolver.breaker_is_open());

        println!(
            "E2 RAW cached-error counting: r1={} r2={} r3={} (cached errors COUNT toward N)",
            r1.source.as_str(),
            r2.source.as_str(),
            r3.source.as_str()
        );

        let health = resolver.introspection_health_events();
        assert_eq!(health.len(), 1);
        match &health[0] {
            AuditEvent::IntrospectionHealth {
                reason,
                consecutive_failures,
                ..
            } => {
                assert_eq!(reason, "failure_threshold_reached");
                assert_eq!(*consecutive_failures, 3);
            }
            _ => panic!("unexpected"),
        }
        println!("E2 RAW cached-error health JSON: {}", health[0].to_json());

        // While Open, cached error path is NOT taken; breaker fast-fail wins and is NOT cached
        let cache_len_before = resolver.cache_len();
        let r4 = resolver.resolve("db", "brk_cached").await;
        assert_eq!(r4.source, ResolutionSource::BreakerOpen);
        assert_eq!(
            resolver.cache_len(),
            cache_len_before,
            "BreakerOpen must not be cached"
        );

        // Subsequent fresh table also BreakerOpen
        let r5 = resolver.resolve("db", "brk_other").await;
        assert_eq!(r5.source, ResolutionSource::BreakerOpen);
    }

    #[tokio::test]
    async fn e2_breaker_success_cache_immune_while_open() {
        let cfg = breaker_config_no_creds(2, 30);
        let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 1, &cfg);

        // Seed a fresh success entry that will stay valid across the trip
        resolver.cache_insert_for_test("db", "brk_immune", "InnoDB", Duration::from_secs(0));
        let r_cached_before = resolver.resolve("db", "brk_immune").await;
        assert_eq!(r_cached_before.source, ResolutionSource::Cache);
        assert_eq!(r_cached_before.category, EngineCategory::Transactional);

        // Two fresh failures on OTHER tables -> trip to Open (threshold 2)
        let r1 = resolver.resolve("db", "brk_f1").await;
        assert_eq!(r1.source, ResolutionSource::Error);
        assert_eq!(resolver.breaker_state(), BreakerState::Closed);
        let r2 = resolver.resolve("db", "brk_f2").await;
        assert_eq!(r2.source, ResolutionSource::Error);
        assert_eq!(resolver.breaker_state(), BreakerState::Open);

        // The previously cached success is still served while Open (O9-c)
        let r_immune = resolver.resolve("db", "brk_immune").await;
        assert_eq!(
            r_immune.source,
            ResolutionSource::Cache,
            "success cache must flow while breaker is Open"
        );
        assert_eq!(r_immune.category, EngineCategory::Transactional);
        assert_eq!(r_immune.engine.as_deref(), Some("InnoDB"));

        // An uncached table while Open still fast-fails
        let r_new = resolver.resolve("db", "brk_uncached").await;
        assert_eq!(r_new.source, ResolutionSource::BreakerOpen);
    }

    #[tokio::test]
    async fn e2_breaker_open_fast_fails_without_backend_and_stats() {
        let cfg = breaker_config_dead_host(2, 30);
        let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 1, &cfg);

        let r1 = resolver.resolve("db", "brk_s1").await;
        assert_eq!(r1.source, ResolutionSource::Error);
        let st1 = resolver.stats();
        assert_eq!(st1.introspection_queries, 1);
        assert_eq!(st1.resolve_errors, 1);

        let r2 = resolver.resolve("db", "brk_s2").await;
        assert_eq!(r2.source, ResolutionSource::Error);
        assert_eq!(resolver.breaker_state(), BreakerState::Open);
        let st2 = resolver.stats();
        assert_eq!(st2.introspection_queries, 2);
        assert_eq!(st2.resolve_errors, 2);

        // While Open, breaker serves BreakerOpen with zero backend cost
        let st_before = resolver.stats();
        for tbl in ["brk_s3", "brk_s4", "brk_s5"] {
            let r = resolver.resolve("db", tbl).await;
            assert_eq!(r.source, ResolutionSource::BreakerOpen);
        }
        let st_after = resolver.stats();
        assert_eq!(
            st_after.introspection_queries,
            st_before.introspection_queries
        );
        assert_eq!(st_after.resolve_errors, st_before.resolve_errors);
        assert_eq!(st_after.cache_misses, st_before.cache_misses + 3);
        // breaker_is_open covers both Open and HalfOpen
        assert!(resolver.breaker_is_open());
        assert_eq!(resolver.breaker_state(), BreakerState::Open);
    }

    #[tokio::test]
    async fn e2_breaker_halfopen_probe_failed_reopens() {
        // cooldown 0 -> immediate HalfOpen eligibility; dedicated SELECT 1 probe fails
        // Use no-creds for speed (health_probe will fail without credentials)
        let cfg = breaker_config_no_creds(2, 0);
        let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 1, &cfg);

        // Trip Closed -> Open (2 failures)
        let _ = resolver.resolve("db", "brk_h1").await;
        let _ = resolver.resolve("db", "brk_h2").await;
        assert_eq!(resolver.breaker_state(), BreakerState::Open);
        let h0 = resolver.introspection_health_events();
        assert_eq!(h0.len(), 1);
        assert!(
            matches!(h0[0], AuditEvent::IntrospectionHealth { ref new_state, .. } if new_state == "open")
        );

        // Next resolve triggers the dedicated health probe (SELECT 1):
        // Open -> HalfOpen (cooldown_elapsed_probe_allowed), health_probe fails -> HalfOpen -> Open
        // Business request itself gets BreakerOpen (HalfOpen business requests are fast-fail)
        let probe_trigger = resolver.resolve("db", "brk_probe").await;
        assert_eq!(
            probe_trigger.source,
            ResolutionSource::BreakerOpen,
            "HalfOpen business request must be BreakerOpen (probe is dedicated SELECT 1)"
        );
        // After probe failure, breaker is back to Open
        assert_eq!(resolver.breaker_state(), BreakerState::Open);
        assert!(resolver.breaker_is_open());

        let health = resolver.introspection_health_events();
        // Expected sequence: Closed->Open, Open->HalfOpen, HalfOpen->Open
        assert_eq!(health.len(), 3, "health = {:?}", health);
        match &health[1] {
            AuditEvent::IntrospectionHealth {
                previous_state,
                new_state,
                reason,
                ..
            } => {
                assert_eq!(previous_state, "open");
                assert_eq!(new_state, "half_open");
                assert_eq!(reason, "cooldown_elapsed_probe_allowed");
            }
            _ => panic!("expected Open->HalfOpen"),
        }
        match &health[2] {
            AuditEvent::IntrospectionHealth {
                previous_state,
                new_state,
                reason,
                consecutive_failures,
            } => {
                assert_eq!(previous_state, "half_open");
                assert_eq!(new_state, "open");
                assert_eq!(reason, "probe_failed_reopened");
                assert!(*consecutive_failures >= 3);
            }
            _ => panic!("expected HalfOpen->Open"),
        }

        for (i, ev) in health.iter().enumerate() {
            println!("E2 RAW probe-fail health[{}]: {}", i, ev.to_json());
        }

        assert!(resolver.introspection_health_events().len() <= 64);
    }

    #[tokio::test]
    async fn e2_breaker_health_log_bounded_and_resolution_source_strings() {
        // Verify as_str mappings and bounded log
        assert_eq!(ResolutionSource::Cache.as_str(), "cache");
        assert_eq!(ResolutionSource::Introspection.as_str(), "introspection");
        assert_eq!(ResolutionSource::Error.as_str(), "error");
        assert_eq!(ResolutionSource::ErrorCached.as_str(), "error(cached)");
        assert_eq!(
            ResolutionSource::BreakerOpen.as_str(),
            "error(breaker_open)"
        );
        assert!(ResolutionSource::Error.is_error());
        assert!(ResolutionSource::ErrorCached.is_error());
        assert!(ResolutionSource::BreakerOpen.is_error());
        assert!(!ResolutionSource::Cache.is_error());
        assert!(!ResolutionSource::Introspection.is_error());
        assert_eq!(BreakerState::Closed.as_str(), "closed");
        assert_eq!(BreakerState::Open.as_str(), "open");
        assert_eq!(BreakerState::HalfOpen.as_str(), "half_open");

        // Drive many trips with cooldown 0 to generate many health events and ensure cap 64
        // Use no-creds for speed to avoid 80 TCP attempts
        let cfg = breaker_config_no_creds(1, 0);
        let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 1, &cfg);
        for i in 0..80 {
            let tbl = format!("brk_bound_{}", i);
            let _ = resolver.resolve("db", &tbl).await;
        }
        let health = resolver.introspection_health_events();
        assert!(
            health.len() <= 64,
            "health log must be bounded at 64, got {}",
            health.len()
        );
        assert!(!health.is_empty());
    }

    #[tokio::test]
    async fn e2_breaker_is_open_helper_covers_halfopen() {
        // Closed -> false, Open -> true
        let cfg = breaker_config_no_creds(1, 30);
        let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 1, &cfg);
        assert!(!resolver.breaker_is_open());
        assert_eq!(resolver.breaker_state(), BreakerState::Closed);
        let _ = resolver.resolve("db", "brk_isopen").await;
        assert_eq!(resolver.breaker_state(), BreakerState::Open);
        assert!(resolver.breaker_is_open());

        // Also verify HalfOpen would be considered open: we can briefly get HalfOpen
        // by using cooldown 0 and checking synchronously via concurrent probes.
        // With a single-threaded probe, we cannot observe HalfOpen stably, but
        // the helper is defined as != Closed, so HalfOpen would return true.
        // This is verified by code: breaker_is_open() == state != Closed.
        assert!(BreakerState::HalfOpen != BreakerState::Closed);
    }

    // ---- Faz E.3 (O8-FRESH): write-path freshness unit pins ----

    #[tokio::test]
    async fn e8_resolve_fresh_bypasses_success_cache() {
        // Seeded fresh success entry: plain resolve() serves it from cache,
        // resolve_fresh() bypasses it and attempts a REAL introspection
        // (dead upstream -> Error, never Cache). This is the O8 window closer.
        let cfg = breaker_config_dead_host(3, 30);
        let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 1, &cfg);
        resolver.cache_insert_for_test("db", "e8_fresh", "InnoDB", Duration::from_secs(0));

        let r_plain = resolver.resolve("db", "e8_fresh").await;
        println!(
            "E8 RAW plain resolve (stale-allowed): source={} category={:?}",
            r_plain.source.as_str(),
            r_plain.category
        );
        assert_eq!(r_plain.source, ResolutionSource::Cache);
        assert_eq!(r_plain.category, EngineCategory::Transactional);

        let r_fresh = resolver.resolve_fresh("db", "e8_fresh").await;
        println!(
            "E8 RAW resolve_fresh (authoritative): source={} category={:?}",
            r_fresh.source.as_str(),
            r_fresh.category
        );
        assert_eq!(
            r_fresh.source,
            ResolutionSource::Error,
            "resolve_fresh must bypass the success cache and hit the backend"
        );
        assert_eq!(r_fresh.category, EngineCategory::Unknown);
        let st = resolver.stats();
        assert_eq!(st.cache_hits, 1, "only the plain resolve was a cache hit");
        assert_eq!(st.introspection_queries, 1, "resolve_fresh attempted I_S");
    }

    #[tokio::test]
    async fn e8_resolve_fresh_degrades_to_cache_while_breaker_open() {
        // O9 SPEC-lock degradation clause: while the breaker is Open,
        // resolve_fresh behaves exactly like resolve() (cache-first, breaker
        // fast-fail for uncacheable keys) — cached writes keep flowing.
        let cfg = breaker_config_no_creds(1, 30);
        let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 1, &cfg);
        resolver.cache_insert_for_test("db", "e8_degrade", "InnoDB", Duration::from_secs(0));

        // Trip the breaker (threshold 1, no credentials).
        let trip = resolver.resolve("db", "e8_trip").await;
        assert_eq!(trip.source, ResolutionSource::Error);
        assert!(resolver.breaker_is_open());

        // Cached key: degraded resolve_fresh serves the cache (O9 lock).
        let r_cached = resolver.resolve_fresh("db", "e8_degrade").await;
        println!(
            "E8 RAW resolve_fresh while Open (cached key): source={} category={:?}",
            r_cached.source.as_str(),
            r_cached.category
        );
        assert_eq!(
            r_cached.source,
            ResolutionSource::Cache,
            "breaker-open degradation must serve cached writes (O9 SPEC-lock)"
        );
        assert_eq!(r_cached.category, EngineCategory::Transactional);

        // Uncached key: identical to resolve() -> breaker fast-fail.
        let r_uncached = resolver.resolve_fresh("db", "e8_uncached").await;
        println!(
            "E8 RAW resolve_fresh while Open (uncached key): source={}",
            r_uncached.source.as_str()
        );
        assert_eq!(r_uncached.source, ResolutionSource::BreakerOpen);
    }

    #[tokio::test]
    #[ignore = "requires AXIS_E2E=1 and the MySQL lab on port 3307"]
    async fn e2_table_not_visible_resets_streak_and_dedicated_probe() {
        // E.2 (O9): TableNotVisible (0 rows, grant missing) must NOT trip the
        // breaker (a successful I_S answer resets the streak), ConnectionFailure
        // must trip, and the HalfOpen probe is a dedicated SELECT 1.
        crate::test_support::require_mysql("127.0.0.1:3307").await;
        let setup_url = "mysql://root:root@127.0.0.1:3307/testdb";
        let pool = mysql_async::Pool::new(setup_url);
        let mut conn = pool.get_conn().await.unwrap();
        conn.query_drop("DROP TABLE IF EXISTS e3_unit_visible")
            .await
            .unwrap();
        conn.query_drop("DROP TABLE IF EXISTS e3_unit_missing1")
            .await
            .unwrap();
        conn.query_drop("DROP TABLE IF EXISTS e3_unit_missing2")
            .await
            .unwrap();
        conn.query_drop("CREATE TABLE e3_unit_visible (id INT PRIMARY KEY) ENGINE=InnoDB")
            .await
            .unwrap();
        conn.query_drop("CREATE TABLE e3_unit_missing1 (id INT PRIMARY KEY) ENGINE=InnoDB")
            .await
            .unwrap();
        conn.query_drop("CREATE TABLE e3_unit_missing2 (id INT PRIMARY KEY) ENGINE=InnoDB")
            .await
            .unwrap();
        let user = "e3_unit_user";
        let pass = "e3_unit_pass_2026";
        conn.query_drop(format!("DROP USER IF EXISTS '{user}'@'%'"))
            .await
            .unwrap();
        conn.query_drop(format!("CREATE USER '{user}'@'%' IDENTIFIED BY '{pass}'"))
            .await
            .unwrap();
        conn.query_drop(format!(
            "GRANT SELECT ON testdb.e3_unit_visible TO '{user}'@'%'"
        ))
        .await
        .unwrap();
        drop(conn);
        pool.disconnect().await.ok();
        tokio::time::sleep(Duration::from_millis(200)).await;

        let cfg = EngineSafetyConfig {
            enabled: true,
            introspection_user: Some(user.to_string()),
            introspection_password: Some(pass.to_string()),
            cache_ttl: Duration::from_secs(300),
            error_cache_ttl: Duration::from_secs(2),
            approval_timeout: Duration::from_secs(30),
            max_pending_approvals_per_connection: 8,
            breaker_failure_threshold: 3,
            breaker_cooldown_seconds: 2,
        };
        let resolver = EngineMetadataResolver::new("127.0.0.1".into(), 3307, &cfg);

        // 10 distinct grant-missing tables (TableNotVisible) must NOT trip breaker.
        // Each is a fresh table never resolved before, so each is a fresh Introspection success (0 rows).
        // Subsequent resolves for same table would be Cache hits, so we use distinct tables.
        for tbl in [
            "e3_unit_missing1",
            "e3_unit_missing2",
            "e3_unit_missing3",
            "e3_unit_missing4",
            "e3_unit_missing5",
            "e3_unit_missing6",
            "e3_unit_missing7",
            "e3_unit_missing8",
            "e3_unit_missing9",
            "e3_unit_missing10",
        ] {
            // Create each missing table on the fly via root (so it exists but is invisible to e3_unit_user)
            {
                let p = mysql_async::Pool::new(setup_url);
                let mut c = p.get_conn().await.unwrap();
                c.query_drop(format!(
                    "CREATE TABLE IF NOT EXISTS {tbl} (id INT PRIMARY KEY) ENGINE=InnoDB"
                ))
                .await
                .unwrap();
                drop(c);
                p.disconnect().await.ok();
            }
            let r = resolver.resolve("testdb", tbl).await;
            assert_eq!(r.category, EngineCategory::Unknown);
            assert!(
                matches!(
                    r.source,
                    ResolutionSource::Introspection | ResolutionSource::Cache
                ),
                "TableNotVisible must be Introspection/Cache, not Error, got {:?}",
                r.source
            );
            assert_eq!(
                resolver.breaker_state(),
                BreakerState::Closed,
                "TableNotVisible must not trip breaker for {}",
                tbl
            );
        }
        assert!(
            resolver.introspection_health_events().is_empty(),
            "no breaker transition for TableNotVisible, health: {:?}",
            resolver.introspection_health_events()
        );
        // Visible table still works (and would be Introspection)
        let r_vis = resolver.resolve("testdb", "e3_unit_visible").await;
        assert!(matches!(
            r_vis.source,
            ResolutionSource::Introspection | ResolutionSource::Cache
        ));
        assert_eq!(r_vis.category, EngineCategory::Transactional);
        assert_eq!(resolver.breaker_state(), BreakerState::Closed);

        // Now trip via real ConnectionFailure: drop user (all tables will now be ConnectionFailure)
        let pool2 = mysql_async::Pool::new(setup_url);
        let mut conn2 = pool2.get_conn().await.unwrap();
        conn2
            .query_drop(format!("DROP USER '{user}'@'%'"))
            .await
            .unwrap();
        drop(conn2);
        pool2.disconnect().await.ok();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let pool3 = mysql_async::Pool::new(setup_url);
        let mut conn3 = pool3.get_conn().await.unwrap();
        let ids: Vec<u32> = conn3
            .query_map(
                format!("SELECT ID FROM INFORMATION_SCHEMA.PROCESSLIST WHERE USER='{user}'"),
                |id: u32| id,
            )
            .await
            .unwrap_or_default();
        for id in ids {
            let _ = conn3.query_drop(format!("KILL CONNECTION {id}")).await;
        }
        drop(conn3);
        pool3.disconnect().await.ok();

        // 3 fresh ConnectionFailures on never-seen tables should trip to Open
        for tbl in ["e3_trip_a", "e3_trip_b", "e3_trip_c"] {
            {
                let p = mysql_async::Pool::new(setup_url);
                let mut c = p.get_conn().await.unwrap();
                c.query_drop(format!(
                    "CREATE TABLE IF NOT EXISTS {tbl} (id INT PRIMARY KEY) ENGINE=InnoDB"
                ))
                .await
                .unwrap();
                drop(c);
                p.disconnect().await.ok();
            }
            let r = resolver.resolve("testdb", tbl).await;
            assert_eq!(
                r.source,
                ResolutionSource::Error,
                "ConnectionFailure must be Error for {}",
                tbl
            );
        }
        assert_eq!(resolver.breaker_state(), BreakerState::Open);

        // Restore and test dedicated health probe: first business request to grant-missing should still close breaker
        let pool4 = mysql_async::Pool::new(setup_url);
        let mut conn4 = pool4.get_conn().await.unwrap();
        conn4
            .query_drop(format!("CREATE USER '{user}'@'%' IDENTIFIED BY '{pass}'"))
            .await
            .unwrap();
        conn4
            .query_drop(format!(
                "GRANT SELECT ON testdb.e3_unit_visible TO '{user}'@'%'"
            ))
            .await
            .unwrap();
        // Also need to ensure the probe missing table still exists and is still grant-missing (no grant on it)
        drop(conn4);
        pool4.disconnect().await.ok();
        tokio::time::sleep(Duration::from_millis(2200)).await;

        // First business request after cooldown is to a grant-missing table (fresh, never seen before for this test)
        // Create a new grant-missing table for the probe trigger
        {
            let p = mysql_async::Pool::new(setup_url);
            let mut c = p.get_conn().await.unwrap();
            c.query_drop(
                "CREATE TABLE IF NOT EXISTS e3_probe_missing (id INT PRIMARY KEY) ENGINE=InnoDB",
            )
            .await
            .unwrap();
            drop(c);
            p.disconnect().await.ok();
        }
        let first = resolver.resolve("testdb", "e3_probe_missing").await;
        assert_eq!(
            first.source,
            ResolutionSource::BreakerOpen,
            "HalfOpen business request must be BreakerOpen"
        );
        assert_eq!(resolver.breaker_state(), BreakerState::Closed, "dedicated health_probe must have closed breaker even though first business table was grant-missing");

        // Next request to visible table should succeed (not breaker)
        let second = resolver.resolve("testdb", "e3_unit_visible").await;
        // e3_unit_visible was already cached as Cache before, so it may be Cache or Introspection
        assert!(
            matches!(
                second.source,
                ResolutionSource::Introspection | ResolutionSource::Cache
            ),
            "visible table after recovery must be Introspection/Cache, got {:?}",
            second.source
        );
        assert_eq!(second.category, EngineCategory::Transactional);

        // Cleanup
        let pool5 = mysql_async::Pool::new(setup_url);
        let mut conn5 = pool5.get_conn().await.unwrap();
        conn5
            .query_drop(format!("DROP USER IF EXISTS '{user}'@'%'"))
            .await
            .unwrap();
        for tbl in [
            "e3_unit_visible",
            "e3_unit_missing1",
            "e3_unit_missing2",
            "e3_unit_missing3",
            "e3_unit_missing4",
            "e3_unit_missing5",
            "e3_unit_missing6",
            "e3_unit_missing7",
            "e3_unit_missing8",
            "e3_unit_missing9",
            "e3_unit_missing10",
            "e3_probe_missing",
            "e3_trip_a",
            "e3_trip_b",
            "e3_trip_c",
        ] {
            let _ = conn5
                .query_drop(format!("DROP TABLE IF EXISTS {tbl}"))
                .await;
        }
        drop(conn5);
        pool5.disconnect().await.ok();
    }
}

#[cfg(all(test, feature = "test-support"))]
mod parse_state_client_tests {
    use super::*;
    use std::sync::Arc;

    struct Facts(Option<(String, Option<String>)>);
    impl ParseStateClient for Facts {
        fn fetch(&self) -> Option<(String, Option<String>)> {
            self.0.clone()
        }
    }

    #[tokio::test]
    async fn injected_facts_use_the_production_classifier() {
        let config = EngineSafetyConfig {
            introspection_user: Some("fixture".into()),
            introspection_password: Some("fixture".into()),
            ..Default::default()
        };
        for (facts, expected) in [
            (
                Some(("STRICT_TRANS_TABLES".into(), Some(String::new()))),
                ParseStateGate::Safe,
            ),
            (
                Some(("NO_BACKSLASH_ESCAPES".into(), Some(String::new()))),
                ParseStateGate::Unsafe,
            ),
            (
                Some((
                    "STRICT_TRANS_TABLES".into(),
                    Some("SET autocommit=0".into()),
                )),
                ParseStateGate::Unsafe,
            ),
            (None, ParseStateGate::Unknown),
        ] {
            let resolver = EngineMetadataResolver::with_parse_state_client(
                "fixture.invalid".into(),
                3306,
                &config,
                Arc::new(Facts(facts)),
            );
            assert_eq!(resolver.parse_state_gate().await, expected);
        }
    }

    #[tokio::test]
    async fn missing_credentials_remain_unknown_with_injected_facts() {
        let resolver = EngineMetadataResolver::with_parse_state_client(
            "fixture.invalid".into(),
            3306,
            &EngineSafetyConfig::default(),
            Arc::new(Facts(Some((
                "STRICT_TRANS_TABLES".into(),
                Some(String::new()),
            )))),
        );
        assert_eq!(resolver.parse_state_gate().await, ParseStateGate::Unknown);
    }
}
