//! Phase 8B-1b PostgreSQL catalog resolver (shadow mode).
//!
//! Takes the parse-tree `EffectSet` from 8B-1a plus a catalog snapshot and
//! produces a refined EffectSet: relkind classification, trigger/rule/RLS
//! facts, transitive FK + inheritance write closure, native-routine shadowing
//! detection and SECURITY DEFINER evidence.
//!
//! This module is NOT wired into any production decision path. Production
//! decisions continue to come from `analyze_sql` until the 8B-1c cutover.
//! The resolver only ever tightens or clears catalog-derived unknowns from
//! authoritative catalog reads; a failed, timed-out or unavailable catalog
//! read adds `CatalogUnavailable` and leaves every input unknown intact.
//!
//! Freshness and breaker follow the MySQL O8/O9 patterns
//! (`crates/protocol-mysql/src/catalog_effects.rs`,
//! `crates/protocol-mysql/src/engine_metadata.rs`): statements carrying write
//! effects are resolved from a snapshot queried during that statement, while
//! read-only statements may reuse a TTL snapshot; circuit-breaking is
//! resolver-global (one catalog connection), not per relation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use axis_contract::{
    Effect, EffectPair, EffectSet, EffectSource, TargetKind, Unknown, UnknownReason,
    UnknownSeverity,
};

use crate::gate::pg_functions::{classify, FunctionClass};

pub type RelationKey = (String, String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerInfo {
    pub tgname: String,
    pub funcname: String,
}

/// FK edge from a written parent to a child table its referential actions can
/// write. `del`/`upd` carry `pg_constraint.confdeltype`/`confupdtype`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FkChild {
    pub child: RelationKey,
    pub del: char,
    pub upd: char,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationInfo {
    /// `pg_class.relkind`: 'r' table, 'p' partitioned table, 'v' view,
    /// 'm' materialized view, 'f' foreign table, others kept opaque.
    pub relkind: char,
    pub relrowsecurity: bool,
    pub relforcerowsecurity: bool,
    /// Non-internal, enabled triggers (`pg_trigger`, tgisinternal = false,
    /// tgenabled <> 'D').
    pub triggers: Vec<TriggerInfo>,
    /// Non-`_RETURN` rewrite rule names (`pg_rewrite`).
    pub write_rules: Vec<String>,
    /// Direct `pg_inherits` children (partitions and inheritance children).
    pub inherit_children: Vec<RelationKey>,
    /// FK children reached by CASCADE / SET NULL / SET DEFAULT actions.
    pub fk_children: Vec<FkChild>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogErrorKind {
    NotConfigured,
    Connection,
    Timeout,
    Query,
    /// E.2 (O9) fast-fail family: the breaker refused the backend entirely.
    BreakerOpen,
}

/// One authoritative (or cached) view of the catalog facts the resolver needs
/// for a single statement. `fresh` means the data was queried during this
/// statement; `complete` means no needed lookup was skipped at the deadline.
#[derive(Debug, Clone, Default)]
pub struct CatalogSnapshot {
    pub relations: BTreeMap<RelationKey, RelationInfo>,
    /// Allowlisted native names that also exist outside `pg_catalog` in the
    /// session search_path (any overload shadows the builtin resolution).
    pub shadowed_native_names: BTreeSet<String>,
    /// (schema, name) of SECURITY DEFINER routines in the search_path.
    pub security_definer_routines: BTreeSet<RelationKey>,
    pub fresh: bool,
    pub complete: bool,
    pub error: Option<CatalogErrorKind>,
}

impl CatalogSnapshot {
    pub fn unavailable(error: CatalogErrorKind) -> Self {
        Self {
            error: Some(error),
            ..Default::default()
        }
    }

    pub fn is_available(&self) -> bool {
        self.error.is_none()
    }
}

/// Unqualified routine names found in the parse tree, bucketed by the closed
/// function gate's classification. The 8B-1a extractor leaves no trace of
/// Native calls in the EffectSet, so the shadow check needs this scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutineCandidates {
    pub native_unqualified: BTreeSet<String>,
    pub opaque_unqualified: BTreeSet<String>,
}

/// Collect unqualified `FuncCall` names from the parse tree. Unparseable SQL
/// yields no candidates; the extractor already marks it with a blocking
/// unknown, and the resolver never relaxes anything for such statements.
pub fn scan_routine_candidates(sql: &str) -> RoutineCandidates {
    fn collect(value: &Value, out: &mut RoutineCandidates) {
        match value {
            Value::Object(fields) => {
                if let Some(call) = fields.get("FuncCall") {
                    if let Some(parts) = funcname_strings(call) {
                        if parts.len() == 1 {
                            match classify(&parts) {
                                FunctionClass::Native => {
                                    out.native_unqualified.insert(parts[0].clone());
                                }
                                FunctionClass::Opaque => {
                                    out.opaque_unqualified.insert(parts[0].clone());
                                }
                                // Red names are already blocking in the IR;
                                // SessionConfig is handled by the GUC rules.
                                _ => {}
                            }
                        }
                    }
                }
                for payload in fields.values() {
                    collect(payload, out);
                }
            }
            Value::Array(items) => {
                for item in items {
                    collect(item, out);
                }
            }
            _ => {}
        }
    }
    fn funcname_strings(call: &Value) -> Option<Vec<String>> {
        let raw = call.get("funcname")?;
        let items = raw
            .get("items")
            .and_then(Value::as_array)
            .or_else(|| raw.as_array())?;
        let parts: Option<Vec<String>> = items
            .iter()
            .map(|item| {
                item.pointer("/node/String/sval")
                    .or_else(|| item.pointer("/String/sval"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .collect();
        parts
    }

    let mut out = RoutineCandidates::default();
    let parsed = pg_query::parse(sql).ok();
    if let Some(parsed) = parsed.filter(|p| p.protobuf.stmts.len() == 1) {
        let Some(node) = parsed.protobuf.stmts[0]
            .stmt
            .as_ref()
            .and_then(|stmt| stmt.node.as_ref())
        else {
            return out;
        };
        if let Ok(ast) = serde_json::to_value(node) {
            collect(&ast, &mut out);
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct CatalogRequest {
    pub targets: Vec<RelationKey>,
    pub candidates: RoutineCandidates,
    pub search_path: Vec<String>,
    pub session_role: Option<String>,
    pub deadline: Instant,
}

#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    #[error("catalog account not configured")]
    NotConfigured,
    #[error("catalog connection failed: {0}")]
    Connection(String),
    #[error("catalog query timed out")]
    Timeout,
    #[error("catalog query failed: {0}")]
    Query(String),
}

impl CatalogError {
    pub fn kind(&self) -> CatalogErrorKind {
        match self {
            Self::NotConfigured => CatalogErrorKind::NotConfigured,
            Self::Connection(_) => CatalogErrorKind::Connection,
            Self::Timeout => CatalogErrorKind::Timeout,
            Self::Query(_) => CatalogErrorKind::Query,
        }
    }
}

pub trait CatalogClient: Send + Sync {
    /// Read-only catalog fetch for the requested relations and routine names.
    fn fetch(&self, request: &CatalogRequest) -> Result<CatalogSnapshot, CatalogError>;
    /// HalfOpen recovery probe (relation-independent, mirrors the MySQL
    /// `SELECT 1` health probe).
    fn probe(&self) -> Result<(), CatalogError>;
}

#[derive(Debug, Clone)]
pub struct CatalogConfig {
    /// TTL for read-only snapshot reuse. 300s mirrors the MySQL introspection
    /// cache default (engine_metadata.rs `cache_ttl`); a cached snapshot can
    /// still clear read-side unknowns (see `apply_catalog`) but write-path
    /// statements always bypass the cache. Shadow mode only until 8B-1c.
    pub read_cache_ttl: Duration,
    /// Per-statement deadline for the whole catalog fetch. MySQL's catalog
    /// snapshot uses a 500ms budget (catalog_effects.rs); kept identical.
    pub statement_budget: Duration,
    /// E.2 (O9) pattern: N consecutive failed catalog resolutions trip the
    /// breaker Closed -> Open. Every fetch error counts (connection, timeout,
    /// query and not-configured), any success resets the counter.
    pub breaker_failure_threshold: u32,
    /// Seconds spent in Open before one HalfOpen probe is allowed.
    pub breaker_cooldown: Duration,
    /// Session search_path used for shadowing and SECURITY DEFINER lookups.
    pub search_path: Vec<String>,
    /// Only a backend session signal (or explicit test fixture) proves a path.
    pub search_path_known: bool,
    pub session_role: Option<String>,
    /// Negative test switches (section 7 of 8B-1b). Defaults are all on.
    pub shadow_check: bool,
    pub fk_closure: bool,
    pub inheritance_closure: bool,
}

impl Default for CatalogConfig {
    fn default() -> Self {
        Self {
            read_cache_ttl: Duration::from_secs(300),
            statement_budget: Duration::from_millis(500),
            breaker_failure_threshold: 3,
            breaker_cooldown: Duration::from_secs(30),
            search_path: vec!["public".to_string()],
            search_path_known: true,
            session_role: None,
            shadow_check: true,
            fk_closure: true,
            inheritance_closure: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

impl BreakerState {
    pub fn as_str(self) -> &'static str {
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
    opened_at: Option<Instant>,
    probe_in_flight: bool,
    /// Test-only: failures counted since construction (observability for the
    /// unit tests; mirrors the MySQL stats counter).
    trips: u32,
}

impl Default for BreakerInner {
    fn default() -> Self {
        Self {
            state: BreakerState::Closed,
            consecutive_failures: 0,
            opened_at: None,
            probe_in_flight: false,
            trips: 0,
        }
    }
}

#[derive(Debug)]
struct CacheEntry {
    fetched_at: Instant,
    snapshot: CatalogSnapshot,
}

#[derive(Debug, Default)]
struct ResolverInner {
    breaker: BreakerInner,
    cache: BTreeMap<(Vec<RelationKey>, Vec<String>), CacheEntry>,
    fetches: u32,
    breaker_refusals: u32,
}

pub struct CatalogResolver {
    client: Option<Arc<dyn CatalogClient>>,
    config: CatalogConfig,
    inner: Arc<Mutex<ResolverInner>>,
}

impl CatalogResolver {
    pub fn new(client: Option<Box<dyn CatalogClient>>, config: CatalogConfig) -> Self {
        Self {
            client: client.map(Arc::from),
            config,
            inner: Arc::new(Mutex::new(ResolverInner::default())),
        }
    }

    /// Resolve using this connected session's ParameterStatus, never the
    /// introspection connection's defaults. Cache and breaker remain shared;
    /// role and ordered path are part of the cache identity below.
    pub fn resolve_for_session(
        &self,
        sql: &str,
        effects: &EffectSet,
        parameter_status: Option<&str>,
        role: Option<&str>,
    ) -> Resolution {
        let path = parameter_status.and_then(|value| parse_session_search_path(value, role));
        let mut config = self.config.clone();
        config.search_path_known = path.is_some() && role.is_some();
        config.search_path = path.unwrap_or_default();
        config.session_role = role.map(str::to_owned);
        Self {
            client: self.client.clone(),
            config,
            inner: self.inner.clone(),
        }
        .resolve(sql, effects)
    }

    pub fn config(&self) -> &CatalogConfig {
        &self.config
    }

    pub fn breaker_state(&self) -> BreakerState {
        self.inner
            .lock()
            .expect("catalog breaker lock")
            .breaker
            .state
    }

    /// Test/observability counters.
    pub fn stats(&self) -> (u32, u32, u32) {
        let inner = self.inner.lock().expect("catalog breaker lock");
        (inner.fetches, inner.breaker_refusals, inner.breaker.trips)
    }

    /// Resolve the 8B-1a EffectSet against the catalog. Never contacts the
    /// catalog when the statement carries no catalog-dependent unknown, and
    /// never relaxes the decision floor on any failure path.
    pub fn resolve(&self, sql: &str, effects: &EffectSet) -> Resolution {
        let has_writes = effects
            .effects()
            .iter()
            .any(|pair| pair.effect == Effect::Write);
        let targets = relation_targets(effects);
        let candidates = scan_routine_candidates(sql);
        // Catalog work is needed for unknown-clearing targets AND for the
        // shadowing / SECURITY DEFINER scans (an all-native SELECT carries no
        // unknown but can still be shadowed by a user routine).
        let needs_catalog = !targets.is_empty()
            || !candidates.native_unqualified.is_empty()
            || !candidates.opaque_unqualified.is_empty()
            || effects.unknown().iter().any(|item| {
                matches!(
                    item.reason,
                    UnknownReason::ViewResolutionRequired
                        | UnknownReason::TriggerDependency
                        | UnknownReason::DependencyClosureNotQueried
                )
            });
        if !needs_catalog {
            return Resolution {
                effects: clone_with_source(effects, EffectSource::ParseTree),
                evidence: Vec::new(),
                cleared: BTreeMap::new(),
                added: BTreeMap::new(),
                catalog_failed: false,
            };
        }

        let mut identity: Vec<String> = candidates.native_unqualified.iter().cloned().collect();
        identity.extend(
            candidates
                .opaque_unqualified
                .iter()
                .map(|name| format!("opaque:{name}")),
        );
        identity.push(format!(
            "path:{:?}:{}:{:?}",
            self.config.search_path, self.config.search_path_known, self.config.session_role
        ));
        let cache_key = (targets.clone(), identity);

        // O8-FRESH pattern: write-effect statements bypass the cache so an
        // out-of-band DDL cannot leave stale write-path facts.
        let snapshot = if has_writes {
            None
        } else {
            self.cached_snapshot(&cache_key)
        };

        let snapshot = match snapshot {
            Some(snapshot) => snapshot,
            None => self
                .fetch_snapshot(&targets, &candidates, &cache_key, has_writes)
                .unwrap_or_else(CatalogSnapshot::unavailable),
        };
        apply_catalog(effects, &snapshot, &candidates, &self.config, has_writes)
    }

    fn cached_snapshot(&self, key: &(Vec<RelationKey>, Vec<String>)) -> Option<CatalogSnapshot> {
        let inner = self.inner.lock().expect("catalog cache lock");
        let entry = inner.cache.get(key)?;
        if entry.fetched_at.elapsed() >= self.config.read_cache_ttl {
            return None;
        }
        let mut snapshot = entry.snapshot.clone();
        snapshot.fresh = false;
        Some(snapshot)
    }

    /// Breaker-gated catalog fetch (O9 pattern). Failure paths never produce
    /// a partial clearing: the error kind is reported to the caller, which
    /// substitutes an unavailable snapshot, and `apply_catalog` only adds
    /// `CatalogUnavailable`.
    fn fetch_snapshot(
        &self,
        targets: &[RelationKey],
        candidates: &RoutineCandidates,
        cache_key: &(Vec<RelationKey>, Vec<String>),
        has_writes: bool,
    ) -> Result<CatalogSnapshot, CatalogErrorKind> {
        let Some(client) = self.client.as_ref() else {
            self.record_failure();
            return Err(CatalogErrorKind::NotConfigured);
        };
        let gate = {
            let mut inner = self.inner.lock().expect("catalog breaker lock");
            self.sample_action(&mut inner)
        };
        match gate {
            FetchAction::FastFail => {
                let mut inner = self.inner.lock().expect("catalog breaker lock");
                inner.breaker_refusals += 1;
                return Err(CatalogErrorKind::BreakerOpen);
            }
            FetchAction::Probe => {
                let result = client.probe();
                self.record_outcome(result.is_ok(), true);
                // Probe round: caller fails closed; the outcome only moves
                // the breaker state.
                return Err(CatalogErrorKind::BreakerOpen);
            }
            FetchAction::Fetch => {}
        }

        let request = CatalogRequest {
            targets: targets.to_vec(),
            candidates: candidates.clone(),
            search_path: if self.config.search_path_known {
                self.config.search_path.clone()
            } else {
                Vec::new()
            },
            session_role: self.config.session_role.clone(),
            deadline: Instant::now() + self.config.statement_budget,
        };
        let result = client.fetch(&request);
        self.record_outcome(result.is_ok(), false);
        match result {
            Ok(mut snapshot) => {
                snapshot.fresh = true;
                if !has_writes {
                    let mut inner = self.inner.lock().expect("catalog cache lock");
                    inner.cache.insert(
                        cache_key.clone(),
                        CacheEntry {
                            fetched_at: Instant::now(),
                            snapshot: snapshot.clone(),
                        },
                    );
                }
                Ok(snapshot)
            }
            Err(error) => Err(error.kind()),
        }
    }

    /// Decide under the breaker lock which action the current state allows.
    /// Cooldown elapsed -> one HalfOpen probe; probe in flight -> fast-fail.
    fn sample_action(&self, inner: &mut ResolverInner) -> FetchAction {
        let breaker = &mut inner.breaker;
        match breaker.state {
            BreakerState::Closed => FetchAction::Fetch,
            BreakerState::Open => {
                let elapsed = breaker
                    .opened_at
                    .map(|opened| opened.elapsed() >= self.config.breaker_cooldown)
                    .unwrap_or(true);
                if elapsed {
                    breaker.state = BreakerState::HalfOpen;
                    breaker.probe_in_flight = true;
                    FetchAction::Probe
                } else {
                    FetchAction::FastFail
                }
            }
            BreakerState::HalfOpen => {
                if breaker.probe_in_flight {
                    FetchAction::FastFail
                } else {
                    breaker.probe_in_flight = true;
                    FetchAction::Probe
                }
            }
        }
    }

    fn record_failure(&self) {
        let mut inner = self.inner.lock().expect("catalog breaker lock");
        Self::count_failure(
            &mut inner.breaker,
            self.config.breaker_failure_threshold.max(1),
        );
    }

    fn record_outcome(&self, ok: bool, is_probe: bool) {
        let mut inner = self.inner.lock().expect("catalog breaker lock");
        inner.fetches += 1;
        if ok {
            inner.breaker.state = BreakerState::Closed;
            inner.breaker.consecutive_failures = 0;
            inner.breaker.opened_at = None;
            inner.breaker.probe_in_flight = false;
        } else if is_probe {
            inner.breaker.state = BreakerState::Open;
            inner.breaker.opened_at = Some(Instant::now());
            inner.breaker.trips += 1;
            inner.breaker.probe_in_flight = false;
        } else {
            Self::count_failure(
                &mut inner.breaker,
                self.config.breaker_failure_threshold.max(1),
            );
        }
    }

    fn count_failure(breaker: &mut BreakerInner, threshold: u32) {
        breaker.consecutive_failures += 1;
        if breaker.consecutive_failures >= threshold {
            breaker.state = BreakerState::Open;
            breaker.opened_at = Some(Instant::now());
            breaker.trips += 1;
            breaker.probe_in_flight = false;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FetchAction {
    Fetch,
    Probe,
    FastFail,
}

#[derive(Debug, Clone)]
pub struct Resolution {
    pub effects: EffectSet,
    pub evidence: Vec<String>,
    /// Catalog-derived unknowns removed, by reason.
    pub cleared: BTreeMap<&'static str, usize>,
    /// Facts added, by category: `rewrite_rule`, `routine_shadowing`,
    /// `catalog_unavailable`, `write_pair_added`.
    pub added: BTreeMap<&'static str, usize>,
    pub catalog_failed: bool,
}

fn relation_targets(effects: &EffectSet) -> Vec<RelationKey> {
    let mut out = BTreeSet::new();
    for pair in effects.effects() {
        let target = &pair.target;
        if target.kind == TargetKind::Relation
            && matches!(pair.effect, Effect::Read | Effect::Write)
        {
            if let Some(name) = &target.name {
                out.insert((target.schema.clone().unwrap_or_default(), name.clone()));
            }
        }
    }
    out.into_iter().collect()
}

/// Parse the backend GUC list. pg_catalog is implicit first only when not
/// explicitly positioned. pg_temp cannot be mapped to another backend's
/// private namespace by an introspection connection: fail closed.
pub fn parse_session_search_path(value: &str, role: Option<&str>) -> Option<Vec<String>> {
    let parsed = pg_query::parse(&format!("SET search_path TO {value}")).ok()?;
    if parsed.protobuf.stmts.len() != 1 {
        return None;
    }
    let ast = serde_json::to_value(parsed.protobuf.stmts[0].stmt.as_ref()?.node.as_ref()?).ok()?;
    let setting = ast.get("VariableSetStmt")?;
    if setting.get("name")?.as_str()? != "search_path" {
        return None;
    }
    let mut parts: Vec<String> = setting
        .get("args")?
        .as_array()?
        .iter()
        .map(|arg| {
            arg.pointer("/node/AConst/val/Sval/sval")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect::<Option<_>>()?;
    if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    for part in &mut parts {
        if part == "$user" {
            *part = role?.to_string();
        }
        if part == "pg_temp" || part.starts_with("pg_temp_") {
            return None;
        }
    }
    if !parts.iter().any(|p| p == "pg_catalog") {
        parts.insert(0, "pg_catalog".into());
    }
    Some(parts)
}

fn clone_with_source(set: &EffectSet, source: EffectSource) -> EffectSet {
    EffectSet::from_parts(set.effects().clone(), set.unknown().clone(), source)
}

fn fk_action_writes(c: char) -> bool {
    // a = NO ACTION, r = RESTRICT: no referential write to the child.
    matches!(c, 'c' | 'n' | 'd')
}

/// Walk the write closure (FK + inheritance children, transitively) from a
/// root. Mirrors MySQL 5a.2 decision (a): every table reached by a
/// CASCADE / SET NULL / SET DEFAULT referential action, and every
/// inheritance/partition child that stores rows of the written parent, is an
/// additional Write target. `Err(gap)` means the snapshot cannot prove the
/// closure and the dependency unknown must stay.
fn write_closure(
    snapshot: &CatalogSnapshot,
    root: &RelationKey,
    config: &CatalogConfig,
) -> Result<BTreeSet<RelationKey>, ()> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![root.clone()];
    while let Some(key) = stack.pop() {
        if !seen.insert(key.clone()) {
            continue;
        }
        let Some(info) = snapshot.relations.get(&key) else {
            return Err(());
        };
        if !matches!(info.relkind, 'r' | 'p') {
            // A closure node that is not a proven row-storing relation leaves
            // the write effect unproven.
            return Err(());
        }
        if config.inheritance_closure {
            for child in &info.inherit_children {
                stack.push(child.clone());
            }
        }
        if config.fk_closure {
            for edge in &info.fk_children {
                if fk_action_writes(edge.del) || fk_action_writes(edge.upd) {
                    stack.push(edge.child.clone());
                }
            }
        }
    }
    Ok(seen)
}

/// Inheritance-only closure (read side): a parent scan reads every child's
/// rows, so the read dependency is only established when all children are
/// known relations.
fn inherit_closure(
    snapshot: &CatalogSnapshot,
    root: &RelationKey,
) -> Result<BTreeSet<RelationKey>, ()> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![root.clone()];
    while let Some(key) = stack.pop() {
        if !seen.insert(key.clone()) {
            continue;
        }
        let Some(info) = snapshot.relations.get(&key) else {
            return Err(());
        };
        if !matches!(info.relkind, 'r' | 'p') {
            // A foreign child is not a proven local read dependency.
            return Err(());
        }
        for child in &info.inherit_children {
            stack.push(child.clone());
        }
    }
    Ok(seen)
}

fn set_pair_kind(pairs: &mut BTreeSet<EffectPair>, before: &EffectPair, kind: TargetKind) {
    pairs.remove(before);
    let mut updated = before.clone();
    updated.target.kind = kind;
    pairs.insert(updated);
}

/// Pure function over (parse-tree EffectSet, snapshot, routine candidates).
pub fn apply_catalog(
    effects: &EffectSet,
    snapshot: &CatalogSnapshot,
    candidates: &RoutineCandidates,
    config: &CatalogConfig,
    has_writes: bool,
) -> Resolution {
    let mut evidence = Vec::new();
    let mut cleared: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut added: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut pairs: BTreeSet<EffectPair> = effects.effects().clone();
    let mut unknown: BTreeSet<Unknown> = effects.unknown().clone();

    if !snapshot.is_available() {
        let inserted = unknown.insert(Unknown {
            reason: UnknownReason::CatalogUnavailable,
            severity: UnknownSeverity::Approval,
        });
        if inserted {
            *added.entry("catalog_unavailable").or_default() += 1;
        }
        evidence.push(format!(
            "catalog_unavailable: {:?}",
            snapshot.error.unwrap_or(CatalogErrorKind::Query)
        ));
        return Resolution {
            effects: EffectSet::from_parts(pairs, unknown, EffectSource::Catalog),
            evidence,
            cleared,
            added,
            catalog_failed: true,
        };
    }

    let needs_path = pairs
        .iter()
        .any(|pair| pair.target.kind == TargetKind::Relation && pair.target.schema.is_none())
        || !candidates.native_unqualified.is_empty()
        || !candidates.opaque_unqualified.is_empty();
    if !config.search_path_known && needs_path {
        unknown.insert(Unknown {
            reason: UnknownReason::SearchPathUnknown,
            severity: UnknownSeverity::Approval,
        });
        *added.entry("search_path_unknown").or_default() += 1;
        evidence.push("session search_path unknown; no unqualified binding is proven".into());
    }
    if config.search_path_known {
        pairs = pairs
            .into_iter()
            .map(|mut pair| {
                if pair.target.kind == TargetKind::Relation && pair.target.schema.is_none() {
                    if let Some(name) = &pair.target.name {
                        if let Some(schema) = config.search_path.iter().find(|schema| {
                            snapshot
                                .relations
                                .contains_key(&(schema.to_string(), name.clone()))
                        }) {
                            pair.target.schema = Some(schema.clone());
                        }
                    }
                }
                pair
            })
            .collect();
    }

    // A cached snapshot may serve read-side facts only; write-path facts
    // always come from this statement (has_writes implies snapshot.fresh via
    // the resolver's fetch policy, re-checked defensively here).
    let write_facts_usable = snapshot.fresh || !has_writes;

    // 1. relkind classification (r/p -> Table, v/m -> View, f -> stays
    //    Relation + Unknown). Targets not found in the catalog keep their
    //    unknowns (a missing relation is not proof of anything).
    let relation_pairs: Vec<EffectPair> = pairs
        .iter()
        .filter(|pair| {
            pair.target.kind == TargetKind::Relation
                && matches!(pair.effect, Effect::Read | Effect::Write)
        })
        .cloned()
        .collect();

    let mut all_known_base = true;
    let mut known: BTreeMap<RelationKey, (bool /* is_write */, bool /* is_read */)> =
        BTreeMap::new();
    for pair in &relation_pairs {
        let key = (
            pair.target.schema.clone().unwrap_or_default(),
            pair.target.name.clone().unwrap_or_default(),
        );
        let Some(info) = snapshot.relations.get(&key) else {
            all_known_base = false;
            evidence.push(format!("relation {}.{}: not_in_catalog", key.0, key.1));
            continue;
        };
        let entry = known.entry(key.clone()).or_insert((false, false));
        entry.0 |= pair.effect == Effect::Write;
        entry.1 |= pair.effect == Effect::Read;
        match info.relkind {
            'r' | 'p' => {
                set_pair_kind(&mut pairs, pair, TargetKind::Table);
                if info.relkind == 'p' {
                    evidence.push(format!("relkind {}.{}: p partitioned_table", key.0, key.1));
                }
            }
            'v' | 'm' => {
                all_known_base = false;
                set_pair_kind(&mut pairs, pair, TargetKind::View);
                evidence.push(format!(
                    "relkind {}.{}: {} (view body not expanded in 8B-1b)",
                    key.0, key.1, info.relkind
                ));
            }
            'f' => {
                all_known_base = false;
                evidence.push(format!(
                    "relkind {}.{}: f foreign_table (unknown kept)",
                    key.0, key.1
                ));
            }
            other => {
                all_known_base = false;
                evidence.push(format!(
                    "relkind {}.{}: {other:?} (unknown kept)",
                    key.0, key.1
                ));
            }
        }
        if info.relrowsecurity || info.relforcerowsecurity {
            evidence.push(format!(
                "rls {}.{}: relrowsecurity={} relforcerowsecurity={} (evidence only, no decision effect)",
                key.0, key.1, info.relrowsecurity, info.relforcerowsecurity
            ));
        }
    }

    // 2. ViewResolutionRequired: cleared only when every relation target is
    //    a proven base/partitioned table with a complete catalog answer.
    if all_known_base
        && snapshot.complete
        && unknown_remove(&mut unknown, UnknownReason::ViewResolutionRequired)
    {
        *cleared.entry("view_resolution_required").or_default() += 1;
    }

    let write_keys: Vec<RelationKey> = known
        .iter()
        .filter(|(_, (is_write, _))| *is_write)
        .map(|(key, _)| key.clone())
        .collect();
    // 5. Transitive write closure (FK referential actions + inheritance /
    //    partitions) and the read-side inheritance closure. Every reached
    //    table becomes an additional Write pair; any gap keeps
    //    DependencyClosureNotQueried.
    let mut closure_ok = true;
    let mut additions: BTreeSet<RelationKey> = BTreeSet::new();
    if write_facts_usable && snapshot.complete {
        for key in &write_keys {
            if !known.get(key).is_some_and(|flags| flags.0) {
                continue;
            }
            // A disabled closure switch is a deliberate proof gap: the
            // dependency unknown must stay (negative-control semantics).
            if !config.fk_closure || !config.inheritance_closure {
                closure_ok = false;
                evidence.push(format!(
                    "closure {}.{}: disabled by switch (unknown kept)",
                    key.0, key.1
                ));
                continue;
            }
            match write_closure(snapshot, key, config) {
                Ok(closure) => {
                    for reached in closure {
                        if &reached != key {
                            if let Some(info) = snapshot.relations.get(&reached) {
                                if matches!(info.relkind, 'r' | 'p') {
                                    additions.insert(reached);
                                } else {
                                    closure_ok = false;
                                }
                            } else {
                                closure_ok = false;
                            }
                        }
                    }
                    if let Some(info) = snapshot.relations.get(key) {
                        for edge in &info.fk_children {
                            if fk_action_writes(edge.del) || fk_action_writes(edge.upd) {
                                evidence.push(format!(
                                    "fk {}.{} -> {}.{} ON DELETE {} ON UPDATE {}",
                                    key.0, key.1, edge.child.0, edge.child.1, edge.del, edge.upd
                                ));
                            }
                        }
                    }
                }
                Err(()) => {
                    closure_ok = false;
                    evidence.push(format!(
                        "fk_closure {}.{}: gap (unknown kept)",
                        key.0, key.1
                    ));
                }
            }
        }
        for (key, (_, is_read)) in &known {
            if !*is_read {
                continue;
            }
            if !config.inheritance_closure {
                closure_ok = false;
                continue;
            }
            if inherit_closure(snapshot, key).is_err() {
                closure_ok = false;
                evidence.push(format!(
                    "inherit_closure {}.{}: gap (unknown kept)",
                    key.0, key.1
                ));
            } else if let Some(info) = snapshot.relations.get(key) {
                for child in &info.inherit_children {
                    evidence.push(format!(
                        "inherits {}.{} -> {}.{}",
                        key.0, key.1, child.0, child.1
                    ));
                }
            }
        }
    } else if !write_keys.is_empty() {
        closure_ok = false;
    }

    for reached in &additions {
        let pair = EffectPair {
            target: axis_contract::Target {
                kind: TargetKind::Table,
                db: effects.effects().iter().find_map(|p| p.target.db.clone()),
                schema: Some(reached.0.clone()),
                name: Some(reached.1.clone()),
            },
            effect: Effect::Write,
        };
        if pairs.insert(pair) {
            *added.entry("write_pair_added").or_default() += 1;
            evidence.push(format!("write_closure + {}.{}", reached.0, reached.1));
        }
    }

    // Closure must precede trigger/rule checks: a child written by a
    // referential action has the same proof requirements as the SQL target.
    let closure_write_keys: BTreeSet<RelationKey> =
        write_keys.iter().chain(additions.iter()).cloned().collect();

    let all_writes_base = relation_pairs
        .iter()
        .filter(|pair| pair.effect == Effect::Write)
        .all(|pair| {
            let key = (
                pair.target.schema.clone().unwrap_or_default(),
                pair.target.name.clone().unwrap_or_default(),
            );
            matches!(
                snapshot.relations.get(&key).map(|info| info.relkind),
                Some('r') | Some('p')
            )
        });
    if write_facts_usable && snapshot.complete && all_writes_base && closure_ok {
        let mut any_trigger = false;
        for key in &closure_write_keys {
            if let Some(info) = snapshot.relations.get(key) {
                for trigger in &info.triggers {
                    any_trigger = true;
                    evidence.push(format!(
                        "trigger {}.{}: {} fn={}",
                        key.0, key.1, trigger.tgname, trigger.funcname
                    ));
                }
            }
        }
        if !any_trigger && unknown_remove(&mut unknown, UnknownReason::TriggerDependency) {
            *cleared.entry("trigger_dependency").or_default() += 1;
        }
    }

    // 4. Rewrite rules: any non-_RETURN rule on a write target keeps the
    //    statement unknown (DO INSTEAD rewrites the statement outright).
    // Check every reachable write relation, including FK and inheritance children.
    if write_facts_usable {
        for key in &closure_write_keys {
            if let Some(info) = snapshot.relations.get(key) {
                for rule in &info.write_rules {
                    evidence.push(format!("rule {}.{}: {} (non-_RETURN)", key.0, key.1, rule));
                    let inserted = unknown.insert(Unknown {
                        reason: UnknownReason::RewriteRule,
                        severity: UnknownSeverity::Approval,
                    });
                    if inserted {
                        *added.entry("rewrite_rule").or_default() += 1;
                    }
                }
            }
        }
    }

    // 6. DependencyClosureNotQueried: cleared only when every relation
    //    target is a proven base table with a complete closure and the
    //    statement carries no DDL (DDL dependency sets stay out of scope
    //    until the view-body work in 8B-1c).
    let has_ddl = pairs.iter().any(|pair| pair.effect == Effect::Ddl);
    if all_known_base
        && closure_ok
        && write_facts_usable
        && snapshot.complete
        && !has_ddl
        && unknown_remove(&mut unknown, UnknownReason::DependencyClosureNotQueried)
    {
        *cleared.entry("dependency_closure_not_queried").or_default() += 1;
    }

    // 7. Native routine shadowing (PHASE8B0 live probe): an unqualified
    //    allowlisted native name that also exists outside pg_catalog in the
    //    search_path is Opaque — the call may bind to the user routine.
    if config.shadow_check {
        let mut shadowed: Vec<&String> = candidates
            .native_unqualified
            .iter()
            .filter(|name| snapshot.shadowed_native_names.contains(name.as_str()))
            .collect();
        shadowed.sort();
        for name in shadowed {
            evidence.push(format!(
                "routine_shadowing {name}: user-defined overload in search_path {:?}",
                config.search_path
            ));
            let inserted = unknown.insert(Unknown {
                reason: UnknownReason::RoutineShadowing,
                severity: UnknownSeverity::Approval,
            });
            if inserted {
                *added.entry("routine_shadowing").or_default() += 1;
            }
        }
    }

    // 8. SECURITY DEFINER evidence for opaque routine names (no decision
    //    change in 8B-1b; floor already REQUIRE_APPROVAL via the opaque
    //    StoredRoutineBody unknown).
    for (schema, name) in &snapshot.security_definer_routines {
        if candidates.opaque_unqualified.contains(name) {
            evidence.push(format!("security_definer {schema}.{name}"));
        }
    }

    Resolution {
        effects: EffectSet::from_parts(pairs, unknown, EffectSource::Catalog),
        evidence,
        cleared,
        added,
        catalog_failed: false,
    }
}

fn unknown_remove(unknown: &mut BTreeSet<Unknown>, reason: UnknownReason) -> bool {
    let Some(item) = unknown.iter().find(|item| item.reason == reason).copied() else {
        return false;
    };
    unknown.remove(&item)
}

// ---------------------------------------------------------------------------
// Live catalog client: dedicated read-only introspection account over a
// PostgreSQL connection (Unix socket in the shadow harness). Credentials are
// supplied at runtime; nothing is committed to the repository.
// ---------------------------------------------------------------------------

const SQL_SEED: &str = "
SELECT c.oid, n.nspname, c.relname, c.relkind, c.relrowsecurity, c.relforcerowsecurity
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN (SELECT * FROM unnest($1::text[], $2::text[])) q(q_nsp, q_rel)
  ON (q.q_nsp = n.nspname OR (q.q_nsp = '' AND n.nspname = ANY($3::text[])))
 AND q.q_rel = c.relname";

const SQL_WALK: &str = "
WITH RECURSIVE edge(parent_oid, child_oid) AS (
    SELECT i.inhparent, i.inhrelid FROM pg_inherits i
    UNION ALL
    SELECT f.confrelid, f.conrelid
    FROM pg_constraint f
    WHERE f.contype = 'f'
      AND (f.confdeltype IN ('c','n','d') OR f.confupdtype IN ('c','n','d'))
),
walk(oid) AS (
    SELECT oid FROM unnest($1::oid[]) AS s(oid)
    UNION
    SELECT e.child_oid FROM walk w JOIN edge e ON e.parent_oid = w.oid
)
SELECT DISTINCT w.oid FROM walk w";

const SQL_CLASSES: &str = "
SELECT c.oid, n.nspname, c.relname, c.relkind, c.relrowsecurity, c.relforcerowsecurity
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.oid = ANY($1::oid[])";

const SQL_INHERITS: &str = "
SELECT i.inhparent, cn.nspname, cc.relname
FROM pg_inherits i
JOIN pg_class cc ON cc.oid = i.inhrelid
JOIN pg_namespace cn ON cn.oid = cc.relnamespace
WHERE i.inhparent = ANY($1::oid[]) AND i.inhrelid = ANY($1::oid[])";

const SQL_FK: &str = "
SELECT f.confrelid, cn.nspname, cc.relname, f.confdeltype, f.confupdtype
FROM pg_constraint f
JOIN pg_class cc ON cc.oid = f.conrelid
JOIN pg_namespace cn ON cn.oid = cc.relnamespace
WHERE f.contype = 'f'
  AND f.confrelid = ANY($1::oid[]) AND f.conrelid = ANY($1::oid[])
  AND (f.confdeltype IN ('c','n','d') OR f.confupdtype IN ('c','n','d'))";

const SQL_TRIGGERS: &str = "
SELECT t.tgrelid, t.tgname, p.proname
FROM pg_trigger t
JOIN pg_proc p ON p.oid = t.tgfoid
WHERE t.tgrelid = ANY($1::oid[]) AND NOT t.tgisinternal AND t.tgenabled <> 'D'";

const SQL_RULES: &str = "
SELECT r.ev_class, r.rulename
FROM pg_rewrite r
WHERE r.ev_class = ANY($1::oid[]) AND r.rulename <> '_RETURN'";

const SQL_SHADOWED: &str = "
SELECT DISTINCT p.proname
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = ANY($1::text[]) AND n.nspname <> 'pg_catalog'
  AND p.proname = ANY($2::text[])";

const SQL_SECDEF: &str = "
SELECT DISTINCT n.nspname, p.proname
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = ANY($1::text[]) AND p.prosecdef AND p.proname = ANY($2::text[])";

fn timed_out(deadline: Instant) -> bool {
    Instant::now() >= deadline
}

/// tokio-postgres based read-only catalog client. Each fetch opens a
/// dedicated connection (Unix socket round-trips are cheap and a per-call
/// connection keeps the resolver free of session state); the connection
/// session sets a statement_timeout aligned with the request deadline.
pub struct PgIntrospectionClient {
    conninfo: String,
}

impl PgIntrospectionClient {
    pub fn new(conninfo: String) -> Self {
        Self { conninfo }
    }
}

impl CatalogClient for PgIntrospectionClient {
    fn fetch(&self, request: &CatalogRequest) -> Result<CatalogSnapshot, CatalogError> {
        let deadline = request.deadline;
        let conninfo = self.conninfo.clone();
        let targets = request.targets.clone();
        let natives: Vec<String> = request
            .candidates
            .native_unqualified
            .iter()
            .cloned()
            .collect();
        let opaques: Vec<String> = request
            .candidates
            .opaque_unqualified
            .iter()
            .cloned()
            .collect();
        let search_path = request.search_path.clone();
        let session_role = request.session_role.clone();
        // The query futures need a runtime; tests already own one, so run the
        // whole fetch on a dedicated thread with its own current-thread
        // runtime instead of re-entering an existing one.
        thread::scope(|scope| {
            scope
                .spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|e| CatalogError::Connection(e.to_string()))?;
                    rt.block_on(fetch_blocking(
                        &conninfo,
                        &targets,
                        &natives,
                        &opaques,
                        &search_path,
                        session_role.as_deref(),
                        deadline,
                    ))
                })
                .join()
                .map_err(|_| CatalogError::Connection("catalog worker panicked".to_string()))?
        })
    }

    fn probe(&self) -> Result<(), CatalogError> {
        let conninfo = self.conninfo.clone();
        thread::scope(|scope| {
            scope
                .spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|e| CatalogError::Connection(e.to_string()))?;
                    rt.block_on(async {
                        let (client, connection) =
                            tokio_postgres::connect(&conninfo, tokio_postgres::NoTls)
                                .await
                                .map_err(|e| CatalogError::Connection(e.to_string()))?;
                        let handle = tokio::spawn(async move {
                            let _ = connection.await;
                        });
                        let row = client
                            .query_one("SELECT 1", &[])
                            .await
                            .map_err(|e| CatalogError::Connection(e.to_string()))?;
                        let one: i32 = row.get(0);
                        drop(handle);
                        if one == 1 {
                            Ok(())
                        } else {
                            Err(CatalogError::Query("probe returned != 1".to_string()))
                        }
                    })
                })
                .join()
                .map_err(|_| CatalogError::Connection("probe worker panicked".to_string()))?
        })
    }
}

async fn fetch_blocking(
    conninfo: &str,
    targets: &[RelationKey],
    natives: &[String],
    opaques: &[String],
    search_path: &[String],
    session_role: Option<&str>,
    deadline: Instant,
) -> Result<CatalogSnapshot, CatalogError> {
    let (client, connection) = tokio_postgres::connect(conninfo, tokio_postgres::NoTls)
        .await
        .map_err(|e| CatalogError::Connection(e.to_string()))?;
    let handle = tokio::spawn(async move {
        let _ = connection.await;
    });
    let result = fetch_queries(
        &client,
        targets,
        natives,
        opaques,
        search_path,
        session_role,
        deadline,
    )
    .await;
    drop(handle);
    result
}

async fn fetch_queries(
    client: &tokio_postgres::Client,
    targets: &[RelationKey],
    natives: &[String],
    opaques: &[String],
    search_path: &[String],
    session_role: Option<&str>,
    deadline: Instant,
) -> Result<CatalogSnapshot, CatalogError> {
    client
        .simple_query(&format!(
            "SET search_path = pg_catalog; SET statement_timeout = '{}ms'",
            deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .max(1)
        ))
        .await
        .map_err(|e| CatalogError::Query(e.to_string()))?;

    // Expand/parse the connected role's signal before entering this client.
    // Schema USAGE belongs to that role, not to the introspection account.
    let visible_path: Vec<String> = if let Some(role) = session_role {
        client.query("SELECT p.name FROM unnest($1::text[]) WITH ORDINALITY p(name,ord) JOIN pg_namespace n ON n.nspname=p.name WHERE has_schema_privilege($2::text,n.oid,'USAGE') ORDER BY p.ord", &[&search_path, &role])
            .await.map_err(|e| CatalogError::Query(e.to_string()))?
            .iter().map(|row| row.get(0)).collect()
    } else {
        search_path.to_vec()
    };
    let search_path = visible_path.as_slice();
    let mut snapshot = CatalogSnapshot::default();
    if !targets.is_empty() {
        let nsps: Vec<&str> = targets.iter().map(|t| t.0.as_str()).collect();
        let rels: Vec<&str> = targets.iter().map(|t| t.1.as_str()).collect();
        let rows = client
            .query(SQL_SEED, &[&nsps, &rels, &search_path])
            .await
            .map_err(|e| CatalogError::Query(e.to_string()))?;
        let mut oids: Vec<u32> = Vec::new();
        let mut key_by_oid: BTreeMap<u32, RelationKey> = BTreeMap::new();
        for row in &rows {
            let oid: u32 = row.get(0);
            let schema: String = row.get(1);
            let name: String = row.get(2);
            let kind: i8 = row.get(3);
            oids.push(oid);
            key_by_oid.insert(oid, (schema.clone(), name.clone()));
            snapshot.relations.insert(
                (schema, name),
                RelationInfo {
                    relkind: char::from(kind as u8),
                    relrowsecurity: row.get(4),
                    relforcerowsecurity: row.get(5),
                    triggers: Vec::new(),
                    write_rules: Vec::new(),
                    inherit_children: Vec::new(),
                    fk_children: Vec::new(),
                },
            );
        }
        if timed_out(deadline) {
            return Ok(CatalogSnapshot {
                complete: false,
                ..snapshot
            });
        }

        // Transitive closure (inheritance + writing FK actions).
        let walk_rows = client
            .query(SQL_WALK, &[&oids])
            .await
            .map_err(|e| CatalogError::Query(e.to_string()))?;
        for row in &walk_rows {
            let oid: u32 = row.get(0);
            if !key_by_oid.contains_key(&oid) {
                oids.push(oid);
            }
        }
        let class_rows = client
            .query(SQL_CLASSES, &[&oids])
            .await
            .map_err(|e| CatalogError::Query(e.to_string()))?;
        for row in &class_rows {
            let oid: u32 = row.get(0);
            let schema: String = row.get(1);
            let name: String = row.get(2);
            let kind: i8 = row.get(3);
            key_by_oid.insert(oid, (schema.clone(), name.clone()));
            snapshot
                .relations
                .entry((schema, name))
                .or_insert(RelationInfo {
                    relkind: char::from(kind as u8),
                    relrowsecurity: row.get(4),
                    relforcerowsecurity: row.get(5),
                    triggers: Vec::new(),
                    write_rules: Vec::new(),
                    inherit_children: Vec::new(),
                    fk_children: Vec::new(),
                });
        }

        let inherit_rows = client
            .query(SQL_INHERITS, &[&oids])
            .await
            .map_err(|e| CatalogError::Query(e.to_string()))?;
        for row in &inherit_rows {
            let parent: u32 = row.get(0);
            let child = (row.get::<_, String>(1), row.get::<_, String>(2));
            if let Some(Some(info)) = key_by_oid
                .get(&parent)
                .map(|k| snapshot.relations.get_mut(k))
            {
                info.inherit_children.push(child);
            }
        }

        let fk_rows = client
            .query(SQL_FK, &[&oids])
            .await
            .map_err(|e| CatalogError::Query(e.to_string()))?;
        for row in &fk_rows {
            let parent: u32 = row.get(0);
            let child = (row.get::<_, String>(1), row.get::<_, String>(2));
            let del: i8 = row.get(3);
            let upd: i8 = row.get(4);
            if let Some(Some(info)) = key_by_oid
                .get(&parent)
                .map(|k| snapshot.relations.get_mut(k))
            {
                info.fk_children.push(FkChild {
                    child,
                    del: char::from(del as u8),
                    upd: char::from(upd as u8),
                });
            }
        }

        let trigger_rows = client
            .query(SQL_TRIGGERS, &[&oids])
            .await
            .map_err(|e| CatalogError::Query(e.to_string()))?;
        for row in &trigger_rows {
            let rel: u32 = row.get(0);
            let tgname: String = row.get(1);
            let funcname: String = row.get(2);
            if let Some(Some(info)) = key_by_oid.get(&rel).map(|k| snapshot.relations.get_mut(k)) {
                info.triggers.push(TriggerInfo { tgname, funcname });
            }
        }

        let rule_rows = client
            .query(SQL_RULES, &[&oids])
            .await
            .map_err(|e| CatalogError::Query(e.to_string()))?;
        for row in &rule_rows {
            let rel: u32 = row.get(0);
            let rulename: String = row.get(1);
            if let Some(Some(info)) = key_by_oid.get(&rel).map(|k| snapshot.relations.get_mut(k)) {
                info.write_rules.push(rulename);
            }
        }
    }

    if !natives.is_empty() {
        let rows = client
            .query(SQL_SHADOWED, &[&search_path, &natives])
            .await
            .map_err(|e| CatalogError::Query(e.to_string()))?;
        for row in rows {
            let name: String = row.get(0);
            snapshot.shadowed_native_names.insert(name);
        }
    }
    if !opaques.is_empty() {
        let rows = client
            .query(SQL_SECDEF, &[&search_path, &opaques])
            .await
            .map_err(|e| CatalogError::Query(e.to_string()))?;
        for row in rows {
            let schema: String = row.get(0);
            let name: String = row.get(1);
            snapshot.security_definer_routines.insert((schema, name));
        }
    }

    snapshot.complete = !timed_out(deadline);
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axis_contract::{Target, UnknownReason, UnknownSeverity};

    fn base() -> RelationInfo {
        RelationInfo {
            relkind: 'r',
            relrowsecurity: false,
            relforcerowsecurity: false,
            triggers: Vec::new(),
            write_rules: Vec::new(),
            inherit_children: Vec::new(),
            fk_children: Vec::new(),
        }
    }

    fn read_set(names: &[&str]) -> EffectSet {
        let mut pairs = BTreeSet::new();
        for name in names {
            pairs.insert(EffectPair {
                target: Target {
                    kind: TargetKind::Relation,
                    db: Some("prod_main".into()),
                    schema: Some("public".into()),
                    name: Some((*name).into()),
                },
                effect: Effect::Read,
            });
        }
        EffectSet::from_parts(
            pairs,
            BTreeSet::from([
                Unknown {
                    reason: UnknownReason::ViewResolutionRequired,
                    severity: UnknownSeverity::Approval,
                },
                Unknown {
                    reason: UnknownReason::DependencyClosureNotQueried,
                    severity: UnknownSeverity::Approval,
                },
            ]),
            EffectSource::ParseTree,
        )
    }

    fn write_set(names: &[&str]) -> EffectSet {
        let mut pairs = BTreeSet::new();
        for name in names {
            pairs.insert(EffectPair {
                target: Target {
                    kind: TargetKind::Relation,
                    db: Some("prod_main".into()),
                    schema: Some("public".into()),
                    name: Some((*name).into()),
                },
                effect: Effect::Write,
            });
        }
        EffectSet::from_parts(
            pairs,
            BTreeSet::from([
                Unknown {
                    reason: UnknownReason::ViewResolutionRequired,
                    severity: UnknownSeverity::Approval,
                },
                Unknown {
                    reason: UnknownReason::DependencyClosureNotQueried,
                    severity: UnknownSeverity::Approval,
                },
                Unknown {
                    reason: UnknownReason::TriggerDependency,
                    severity: UnknownSeverity::Approval,
                },
            ]),
            EffectSource::ParseTree,
        )
    }

    fn reasons(set: &EffectSet) -> Vec<UnknownReason> {
        set.unknown().iter().map(|u| u.reason).collect()
    }

    fn config() -> CatalogConfig {
        CatalogConfig {
            read_cache_ttl: Duration::from_secs(0),
            ..Default::default()
        }
    }

    fn empty_candidates() -> RoutineCandidates {
        RoutineCandidates::default()
    }

    #[test]
    fn base_table_read_clears_catalog_unknowns_to_allow() {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        snapshot
            .relations
            .insert(("public".into(), "accounts".into()), base());
        let res = apply_catalog(
            &read_set(&["accounts"]),
            &snapshot,
            &empty_candidates(),
            &config(),
            false,
        );
        assert!(
            reasons(&res.effects).is_empty(),
            "{:?}",
            reasons(&res.effects)
        );
        assert_eq!(res.effects.decision_floor(), axis_contract::Decision::Allow);
        assert_eq!(res.cleared["view_resolution_required"], 1);
        assert_eq!(res.cleared["dependency_closure_not_queried"], 1);
        let pair = res.effects.effects().iter().next().unwrap();
        assert_eq!(pair.target.kind, TargetKind::Table);
        assert_eq!(res.effects.source, EffectSource::Catalog);
    }

    #[test]
    fn view_and_matview_keep_resolution_unknown_and_retag_kind() {
        for kind in ['v', 'm'] {
            let mut snapshot = CatalogSnapshot {
                fresh: true,
                complete: true,
                ..CatalogSnapshot::default()
            };
            let mut info = base();
            info.relkind = kind;
            snapshot
                .relations
                .insert(("public".into(), "v_watch".into()), info);
            let res = apply_catalog(
                &read_set(&["v_watch"]),
                &snapshot,
                &empty_candidates(),
                &config(),
                false,
            );
            assert!(reasons(&res.effects).contains(&UnknownReason::ViewResolutionRequired));
            assert_eq!(
                res.effects.decision_floor(),
                axis_contract::Decision::RequireApproval
            );
            assert_eq!(
                res.effects.effects().iter().next().unwrap().target.kind,
                TargetKind::View
            );
        }
    }

    #[test]
    fn foreign_table_and_missing_relations_keep_unknown() {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        let mut info = base();
        info.relkind = 'f';
        snapshot
            .relations
            .insert(("public".into(), "fdw_t".into()), info);
        let res = apply_catalog(
            &read_set(&["fdw_t", "ghost"]),
            &snapshot,
            &empty_candidates(),
            &config(),
            false,
        );
        assert!(reasons(&res.effects).contains(&UnknownReason::ViewResolutionRequired));
        assert_eq!(
            res.effects.decision_floor(),
            axis_contract::Decision::RequireApproval
        );
        assert!(res
            .evidence
            .iter()
            .any(|e| e.contains("fdw_t: f foreign_table")));
        assert!(res
            .evidence
            .iter()
            .any(|e| e.contains("ghost: not_in_catalog")));
    }

    #[test]
    fn trigger_keeps_dependency_unknown_with_function_evidence() {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        let mut info = base();
        info.triggers.push(TriggerInfo {
            tgname: "trg_audit".into(),
            funcname: "audit_fn".into(),
        });
        snapshot
            .relations
            .insert(("public".into(), "audit_log".into()), info);
        let res = apply_catalog(
            &write_set(&["audit_log"]),
            &snapshot,
            &empty_candidates(),
            &config(),
            true,
        );
        assert!(reasons(&res.effects).contains(&UnknownReason::TriggerDependency));
        assert!(res
            .evidence
            .iter()
            .any(|e| e.contains("trg_audit") && e.contains("fn=audit_fn")));
    }

    #[test]
    fn write_without_triggers_clears_trigger_unknown() {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        snapshot
            .relations
            .insert(("public".into(), "accounts".into()), base());
        let res = apply_catalog(
            &write_set(&["accounts"]),
            &snapshot,
            &empty_candidates(),
            &config(),
            true,
        );
        assert!(!reasons(&res.effects).contains(&UnknownReason::TriggerDependency));
        assert_eq!(res.effects.decision_floor(), axis_contract::Decision::Allow);
    }

    #[test]
    fn rewrite_rule_on_write_target_adds_unknown() {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        let mut info = base();
        info.write_rules.push("r_ins".into());
        snapshot
            .relations
            .insert(("public".into(), "rule_t".into()), info);
        let res = apply_catalog(
            &write_set(&["rule_t"]),
            &snapshot,
            &empty_candidates(),
            &config(),
            true,
        );
        assert!(reasons(&res.effects).contains(&UnknownReason::RewriteRule));
        assert_eq!(res.added["rewrite_rule"], 1);
        assert_eq!(
            res.effects.decision_floor(),
            axis_contract::Decision::RequireApproval
        );
    }

    #[test]
    fn fk_cascade_closure_adds_transitive_write_pairs() {
        // order_head <- order_line <- order_note: deleting order_head
        // cascades two levels down.
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        let mut head = base();
        head.fk_children.push(FkChild {
            child: ("public".into(), "order_line".into()),
            del: 'c',
            upd: 'a',
        });
        let mut line = base();
        line.fk_children.push(FkChild {
            child: ("public".into(), "order_note".into()),
            del: 'c',
            upd: 'c',
        });
        let note = base();
        snapshot
            .relations
            .insert(("public".into(), "order_head".into()), head);
        snapshot
            .relations
            .insert(("public".into(), "order_line".into()), line);
        snapshot
            .relations
            .insert(("public".into(), "order_note".into()), note);
        let res = apply_catalog(
            &write_set(&["order_head"]),
            &snapshot,
            &empty_candidates(),
            &config(),
            true,
        );
        let written: BTreeSet<String> = res
            .effects
            .effects()
            .iter()
            .filter(|p| p.effect == Effect::Write)
            .map(|p| p.target.name.clone().unwrap_or_default())
            .collect();
        assert_eq!(
            written,
            BTreeSet::from([
                "order_head".to_string(),
                "order_line".to_string(),
                "order_note".to_string()
            ])
        );
        assert_eq!(res.added["write_pair_added"], 2);
        assert!(!reasons(&res.effects).contains(&UnknownReason::DependencyClosureNotQueried));
    }

    #[test]
    fn fk_restrict_adds_no_effect() {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        let mut head = base();
        head.fk_children.push(FkChild {
            child: ("public".into(), "order_line".into()),
            del: 'a',
            upd: 'r',
        });
        snapshot
            .relations
            .insert(("public".into(), "order_head".into()), head);
        snapshot
            .relations
            .insert(("public".into(), "order_line".into()), base());
        let res = apply_catalog(
            &write_set(&["order_head"]),
            &snapshot,
            &empty_candidates(),
            &config(),
            true,
        );
        assert_eq!(
            res.effects
                .effects()
                .iter()
                .filter(|p| p.effect == Effect::Write)
                .count(),
            1
        );
    }

    #[test]
    fn fk_closure_gap_keeps_dependency_unknown() {
        // order_head -> order_line, but order_line is absent from the
        // snapshot: the closure is unproven.
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        let mut head = base();
        head.fk_children.push(FkChild {
            child: ("public".into(), "order_line".into()),
            del: 'n',
            upd: 'd',
        });
        snapshot
            .relations
            .insert(("public".into(), "order_head".into()), head);
        let res = apply_catalog(
            &write_set(&["order_head"]),
            &snapshot,
            &empty_candidates(),
            &config(),
            true,
        );
        assert!(reasons(&res.effects).contains(&UnknownReason::DependencyClosureNotQueried));
        assert_eq!(
            res.effects.decision_floor(),
            axis_contract::Decision::RequireApproval
        );
    }

    #[test]
    fn inheritance_children_added_to_write_closure() {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        let mut parent = base();
        parent.relkind = 'p';
        parent
            .inherit_children
            .push(("public".into(), "part_q1".into()));
        parent
            .inherit_children
            .push(("public".into(), "part_q2".into()));
        snapshot
            .relations
            .insert(("public".into(), "part_parent".into()), parent);
        snapshot
            .relations
            .insert(("public".into(), "part_q1".into()), base());
        snapshot
            .relations
            .insert(("public".into(), "part_q2".into()), base());
        let res = apply_catalog(
            &write_set(&["part_parent"]),
            &snapshot,
            &empty_candidates(),
            &config(),
            true,
        );
        assert_eq!(res.added["write_pair_added"], 2);
        assert!(!reasons(&res.effects).contains(&UnknownReason::DependencyClosureNotQueried));
    }

    #[test]
    fn rls_is_evidence_only() {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        let mut info = base();
        info.relrowsecurity = true;
        info.relforcerowsecurity = true;
        snapshot
            .relations
            .insert(("public".into(), "secret".into()), info);
        let res = apply_catalog(
            &read_set(&["secret"]),
            &snapshot,
            &empty_candidates(),
            &config(),
            false,
        );
        assert!(res
            .evidence
            .iter()
            .any(|e| e.starts_with("rls public.secret") && e.contains("relforcerowsecurity=true")));
        assert_eq!(res.effects.decision_floor(), axis_contract::Decision::Allow);
    }

    #[test]
    fn shadowed_native_name_becomes_opaque_unknown() {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        snapshot
            .relations
            .insert(("public".into(), "accounts".into()), base());
        snapshot.shadowed_native_names.insert("lower".into());
        let mut candidates = RoutineCandidates::default();
        candidates.native_unqualified.insert("lower".into());
        let res = apply_catalog(
            &read_set(&["accounts"]),
            &snapshot,
            &candidates,
            &config(),
            false,
        );
        assert!(reasons(&res.effects).contains(&UnknownReason::RoutineShadowing));
        assert_eq!(
            res.effects.decision_floor(),
            axis_contract::Decision::RequireApproval
        );
        assert!(res
            .evidence
            .iter()
            .any(|e| e.contains("routine_shadowing lower")));
    }

    #[test]
    fn security_definer_records_evidence_for_opaque_call() {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        snapshot
            .relations
            .insert(("public".into(), "accounts".into()), base());
        snapshot
            .security_definer_routines
            .insert(("public".into(), "purge_accounts".into()));
        let mut candidates = RoutineCandidates::default();
        candidates
            .opaque_unqualified
            .insert("purge_accounts".into());
        let res = apply_catalog(
            &read_set(&["accounts"]),
            &snapshot,
            &candidates,
            &config(),
            false,
        );
        assert!(res
            .evidence
            .iter()
            .any(|e| e == "security_definer public.purge_accounts"));
    }

    #[test]
    fn unavailable_catalog_never_clears_and_adds_catalog_unavailable() {
        let snapshot = CatalogSnapshot::unavailable(CatalogErrorKind::Connection);
        let res = apply_catalog(
            &write_set(&["accounts"]),
            &snapshot,
            &empty_candidates(),
            &config(),
            true,
        );
        let set = &res.effects;
        for reason in [
            UnknownReason::ViewResolutionRequired,
            UnknownReason::TriggerDependency,
            UnknownReason::DependencyClosureNotQueried,
            UnknownReason::CatalogUnavailable,
        ] {
            assert!(reasons(set).contains(&reason), "missing {reason:?}");
        }
        assert_eq!(
            set.decision_floor(),
            axis_contract::Decision::RequireApproval
        );
        assert!(res.catalog_failed);
        // kinds untouched
        assert!(set
            .effects()
            .iter()
            .all(|p| p.target.kind == TargetKind::Relation));
    }

    #[test]
    fn cached_snapshot_never_touches_write_facts() {
        // Defensive: a cached (non-fresh) snapshot on a write statement keeps
        // every write-side unknown (fetch policy should prevent this state;
        // apply must fail closed if it ever occurs).
        let mut snapshot = CatalogSnapshot {
            fresh: false,
            complete: true,
            ..CatalogSnapshot::default()
        };
        let mut info = base();
        info.triggers.push(TriggerInfo {
            tgname: "trg".into(),
            funcname: "f".into(),
        });
        snapshot
            .relations
            .insert(("public".into(), "accounts".into()), info);
        let res = apply_catalog(
            &write_set(&["accounts"]),
            &snapshot,
            &empty_candidates(),
            &config(),
            true,
        );
        assert!(reasons(&res.effects).contains(&UnknownReason::TriggerDependency));
        assert!(reasons(&res.effects).contains(&UnknownReason::DependencyClosureNotQueried));
    }

    #[test]
    fn ddl_targets_keep_dependency_unknown() {
        let mut pairs = BTreeSet::new();
        pairs.insert(EffectPair {
            target: Target {
                kind: TargetKind::Relation,
                db: Some("prod_main".into()),
                schema: Some("public".into()),
                name: Some("accounts".into()),
            },
            effect: Effect::Ddl,
        });
        let set = EffectSet::from_parts(
            pairs,
            BTreeSet::from([Unknown {
                reason: UnknownReason::DependencyClosureNotQueried,
                severity: UnknownSeverity::Approval,
            }]),
            EffectSource::ParseTree,
        );
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        snapshot
            .relations
            .insert(("public".into(), "accounts".into()), base());
        let res = apply_catalog(&set, &snapshot, &empty_candidates(), &config(), false);
        assert!(reasons(&res.effects).contains(&UnknownReason::DependencyClosureNotQueried));
    }

    #[test]
    fn blocking_unknowns_are_never_removed() {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        snapshot
            .relations
            .insert(("public".into(), "accounts".into()), base());
        let mut set = read_set(&["accounts"]);
        set.add_unknown(UnknownReason::DynamicSql, UnknownSeverity::Block);
        let res = apply_catalog(&set, &snapshot, &empty_candidates(), &config(), false);
        assert!(reasons(&res.effects).contains(&UnknownReason::DynamicSql));
        assert_eq!(res.effects.decision_floor(), axis_contract::Decision::Block);
    }

    struct FakeClient {
        outcomes: Mutex<Vec<Result<CatalogSnapshot, CatalogError>>>,
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        probes: std::sync::Mutex<usize>,
    }

    impl FakeClient {
        fn new(results: Vec<Result<CatalogSnapshot, CatalogError>>) -> Self {
            Self {
                outcomes: Mutex::new(results.into_iter().rev().collect()),
                calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                probes: Mutex::new(0),
            }
        }
    }

    impl CatalogClient for FakeClient {
        fn fetch(&self, _request: &CatalogRequest) -> Result<CatalogSnapshot, CatalogError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let next = self.outcomes.lock().unwrap().pop();
            match next {
                Some(result) => result,
                None => Ok(CatalogSnapshot::default()),
            }
        }
        fn probe(&self) -> Result<(), CatalogError> {
            *self.probes.lock().unwrap() += 1;
            Ok(())
        }
    }

    #[test]
    fn breaker_trips_on_consecutive_failures_and_fast_fails() {
        let err = || Err::<CatalogSnapshot, CatalogError>(CatalogError::Connection("x".into()));
        let client = FakeClient::new(vec![err(), err(), err(), Ok(CatalogSnapshot::default())]);
        let calls = client.calls.clone();
        let resolver = CatalogResolver::new(
            Some(Box::new(client)),
            CatalogConfig {
                read_cache_ttl: Duration::from_secs(0),
                breaker_failure_threshold: 3,
                breaker_cooldown: Duration::from_millis(50),
                ..Default::default()
            },
        );
        let set = write_set(&["accounts"]);
        for _ in 0..3 {
            let res = resolver.resolve("UPDATE accounts SET x=1", &set);
            assert!(res.catalog_failed);
        }
        assert_eq!(resolver.breaker_state(), BreakerState::Open);
        let (fetches_before, refusals_before, _) = resolver.stats();
        let res = resolver.resolve("UPDATE accounts SET x=1", &set);
        assert!(res.catalog_failed);
        let (fetches_after, refusals_after, _) = resolver.stats();
        assert_eq!(
            fetches_after, fetches_before,
            "open breaker must not hit backend"
        );
        assert_eq!(refusals_after, refusals_before + 1);
        // Cooldown elapsed -> HalfOpen probe, then Closed, then a fresh fetch
        // succeeds and clears nothing (empty snapshot) but stops failing.
        thread::sleep(Duration::from_millis(60));
        let res = resolver.resolve("UPDATE accounts SET x=1", &set);
        assert!(
            res.catalog_failed,
            "probe round still fails closed for caller"
        );
        assert_eq!(resolver.breaker_state(), BreakerState::Closed);
        let res = resolver.resolve("UPDATE accounts SET x=1", &set);
        assert!(!res.catalog_failed);
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            4,
            "backend must be touched exactly once per allowed fetch"
        );
    }

    #[test]
    fn success_resets_consecutive_failures() {
        let err = || Err::<CatalogSnapshot, CatalogError>(CatalogError::Timeout);
        let client = FakeClient::new(vec![
            err(),
            Ok(CatalogSnapshot::default()),
            err(),
            err(),
            Ok(CatalogSnapshot::default()),
        ]);
        let resolver = CatalogResolver::new(
            Some(Box::new(client)),
            CatalogConfig {
                read_cache_ttl: Duration::from_secs(0),
                breaker_failure_threshold: 3,
                ..Default::default()
            },
        );
        let set = write_set(&["accounts"]);
        for _ in 0..5 {
            resolver.resolve("UPDATE accounts SET x=1", &set);
        }
        assert_eq!(resolver.breaker_state(), BreakerState::Closed);
    }

    #[test]
    fn unconfigured_client_is_catalog_unavailable() {
        let resolver = CatalogResolver::new(None, config());
        let res = resolver.resolve("UPDATE accounts SET x=1", &write_set(&["accounts"]));
        assert!(res.catalog_failed);
        assert!(reasons(&res.effects).contains(&UnknownReason::CatalogUnavailable));
        assert_eq!(
            res.effects.decision_floor(),
            axis_contract::Decision::RequireApproval
        );
    }

    #[test]
    fn read_only_statements_reuse_ttl_snapshot() {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        snapshot
            .relations
            .insert(("public".into(), "accounts".into()), base());
        let client = FakeClient::new(vec![Ok(snapshot)]);
        let calls = client.calls.clone();
        let resolver = CatalogResolver::new(
            Some(Box::new(client)),
            CatalogConfig {
                read_cache_ttl: Duration::from_secs(60),
                ..Default::default()
            },
        );
        let set = read_set(&["accounts"]);
        let first = resolver.resolve("SELECT * FROM accounts", &set);
        assert_eq!(
            first.effects.decision_floor(),
            axis_contract::Decision::Allow
        );
        let second = resolver.resolve("SELECT * FROM accounts", &set);
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "TTL snapshot must be reused"
        );
        // Cached snapshot: read-side clearing is allowed by design (documented
        // in CatalogConfig::read_cache_ttl), write-side facts never are.
        assert_eq!(
            second.effects.decision_floor(),
            axis_contract::Decision::Allow
        );
    }

    #[test]
    fn shadow_check_switch_can_be_disabled_for_negative_control() {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        snapshot
            .relations
            .insert(("public".into(), "accounts".into()), base());
        snapshot.shadowed_native_names.insert("lower".into());
        let mut candidates = RoutineCandidates::default();
        candidates.native_unqualified.insert("lower".into());
        let off = CatalogConfig {
            shadow_check: false,
            ..config()
        };
        let res = apply_catalog(
            &read_set(&["accounts"]),
            &snapshot,
            &candidates,
            &off,
            false,
        );
        assert!(!reasons(&res.effects).contains(&UnknownReason::RoutineShadowing));
    }

    #[test]
    fn fk_closure_switch_off_breaks_cascade_pairs() {
        let mut snapshot = CatalogSnapshot {
            fresh: true,
            complete: true,
            ..CatalogSnapshot::default()
        };
        let mut head = base();
        head.fk_children.push(FkChild {
            child: ("public".into(), "order_line".into()),
            del: 'c',
            upd: 'a',
        });
        snapshot
            .relations
            .insert(("public".into(), "order_head".into()), head);
        snapshot
            .relations
            .insert(("public".into(), "order_line".into()), base());
        let off = CatalogConfig {
            fk_closure: false,
            ..config()
        };
        let res = apply_catalog(
            &write_set(&["order_head"]),
            &snapshot,
            &empty_candidates(),
            &off,
            true,
        );
        assert_eq!(
            res.effects
                .effects()
                .iter()
                .filter(|p| p.effect == Effect::Write)
                .count(),
            1
        );
    }

    #[test]
    fn scan_finds_unqualified_native_and_opaque_names() {
        let candidates = scan_routine_candidates(
            "SELECT lower('X'), purge_accounts(), pg_catalog.lower('X'), public.lower('X')",
        );
        assert!(candidates.native_unqualified.contains("lower"));
        assert!(candidates.opaque_unqualified.contains("purge_accounts"));
        assert!(!candidates.opaque_unqualified.contains("public"));
    }

    #[test]
    fn scan_ignores_multi_statement_and_unparseable_sql() {
        let empty = scan_routine_candidates("SELECT lower('x'); SELECT upper('y')");
        assert!(empty.native_unqualified.is_empty());
        let broken = scan_routine_candidates("SELECT FROM WHERE ((");
        assert!(broken.native_unqualified.is_empty());
    }
}
