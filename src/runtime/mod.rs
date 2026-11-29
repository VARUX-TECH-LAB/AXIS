pub mod logs;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::Serialize;

use crate::config::RuntimeConfig;
use crate::errors::{AxisErrorCategory, AxisErrorCode, AxisErrorSeverity};
use crate::policy::evaluator::Decision;

#[derive(Default)]
pub struct RuntimeMetrics {
    total_requests: AtomicU64,
    query_requests: AtomicU64,
    rate_limited: AtomicU64,
    request_timeouts: AtomicU64,
    db_timeouts: AtomicU64,
    pool_acquire_failures: AtomicU64,
    decisions_allow: AtomicU64,
    decisions_block: AtomicU64,
    decisions_approval: AtomicU64,
    errors_total: AtomicU64,
    error_counts: Mutex<RuntimeErrorCounters>,
    prometheus: Mutex<PrometheusCounters>,
}

pub const REQUEST_LATENCY_BUCKETS_SECONDS: [f64; 10] = [
    0.005, 0.010, 0.025, 0.050, 0.100, 0.250, 0.500, 1.0, 2.5, 5.0,
];

#[derive(Debug, Default)]
struct PrometheusCounters {
    decisions_by_rule: BTreeMap<(String, String), u64>,
    request_latency_bucket_counts: [u64; REQUEST_LATENCY_BUCKETS_SECONDS.len()],
    request_latency_count: u64,
    request_latency_sum_micros: u64,
    audit_verification_performed: bool,
    last_chain_verified: bool,
}

#[derive(Debug, Clone)]
pub struct PrometheusMetricsSnapshot {
    pub decisions_by_rule: BTreeMap<(String, String), u64>,
    pub request_latency_bucket_counts: [u64; REQUEST_LATENCY_BUCKETS_SECONDS.len()],
    pub request_latency_count: u64,
    pub request_latency_sum_seconds: f64,
    pub audit_verification_performed: bool,
    pub last_chain_verified: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeMetricsSnapshot {
    pub total: u64,
    pub query: u64,
    pub rate_limited: u64,
    pub timeouts: u64,
    pub db_timeouts: u64,
    pub pool_acquire_failures: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeDecisionMetricsSnapshot {
    pub allow: u64,
    pub block: u64,
    pub approval: u64,
}

#[derive(Debug, Default)]
struct RuntimeErrorCounters {
    by_code: BTreeMap<String, u64>,
    by_category: BTreeMap<String, u64>,
    by_severity: BTreeMap<String, u64>,
    last_error_at: Option<String>,
    last_security_critical_error_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeErrorMetricsSnapshot {
    pub total: u64,
    pub by_code: BTreeMap<String, u64>,
    pub by_category: BTreeMap<String, u64>,
    pub by_severity: BTreeMap<String, u64>,
    pub last_error_at: Option<String>,
    pub last_security_critical_error_at: Option<String>,
}

impl RuntimeMetrics {
    pub fn record_request(&self) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_query_request(&self) {
        self.query_requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_rate_limited(&self) {
        self.rate_limited.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_request_timeout(&self) {
        self.request_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_db_timeout(&self) {
        self.db_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_pool_acquire_failure(&self) {
        self.pool_acquire_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_decision(&self, decision: Decision) {
        match decision {
            Decision::Allow => self.decisions_allow.fetch_add(1, Ordering::Relaxed),
            Decision::Block => self.decisions_block.fetch_add(1, Ordering::Relaxed),
            Decision::RequireApproval => self.decisions_approval.fetch_add(1, Ordering::Relaxed),
        };
    }

    pub fn record_decision_with_rule(&self, decision: Decision, matched_rule: &str) {
        self.record_decision(decision);
        let decision = match decision {
            Decision::Allow => "allow",
            Decision::Block => "block",
            Decision::RequireApproval => "require_approval",
        };
        let mut counters = self
            .prometheus
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *counters
            .decisions_by_rule
            .entry((decision.to_string(), matched_rule.to_string()))
            .or_insert(0) += 1;
    }

    pub fn record_request_latency(&self, elapsed: Duration) {
        let seconds = elapsed.as_secs_f64();
        let mut counters = self
            .prometheus
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        for (index, upper_bound) in REQUEST_LATENCY_BUCKETS_SECONDS.iter().enumerate() {
            if seconds <= *upper_bound {
                counters.request_latency_bucket_counts[index] += 1;
            }
        }
        counters.request_latency_count += 1;
        counters.request_latency_sum_micros = counters
            .request_latency_sum_micros
            .saturating_add(elapsed.as_micros().min(u128::from(u64::MAX)) as u64);
    }

    pub fn record_audit_verification(&self, chain_verified: bool) {
        let mut counters = self
            .prometheus
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        counters.audit_verification_performed = true;
        counters.last_chain_verified = chain_verified;
    }

    pub fn prometheus_snapshot(&self) -> PrometheusMetricsSnapshot {
        let counters = self
            .prometheus
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        PrometheusMetricsSnapshot {
            decisions_by_rule: counters.decisions_by_rule.clone(),
            request_latency_bucket_counts: counters.request_latency_bucket_counts,
            request_latency_count: counters.request_latency_count,
            request_latency_sum_seconds: counters.request_latency_sum_micros as f64 / 1_000_000.0,
            audit_verification_performed: counters.audit_verification_performed,
            last_chain_verified: counters.last_chain_verified,
        }
    }

    pub fn record_error(&self, code: AxisErrorCode) {
        self.errors_total.fetch_add(1, Ordering::Relaxed);
        let mut counters = self
            .error_counts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *counters
            .by_code
            .entry(code.as_str().to_string())
            .or_insert(0) += 1;
        *counters
            .by_category
            .entry(code.category().as_str().to_string())
            .or_insert(0) += 1;
        *counters
            .by_severity
            .entry(code.severity().as_str().to_string())
            .or_insert(0) += 1;
        let now = Utc::now().to_rfc3339();
        counters.last_error_at = Some(now.clone());
        if code.severity() == AxisErrorSeverity::SecurityCritical {
            counters.last_security_critical_error_at = Some(now);
        }
    }

    #[allow(
        dead_code,
        reason = "structured error-part recording is a public metrics compatibility helper and cannot suppress request failures"
    )]
    pub fn record_error_parts(
        &self,
        code: &str,
        category: AxisErrorCategory,
        severity: AxisErrorSeverity,
    ) {
        self.errors_total.fetch_add(1, Ordering::Relaxed);
        let mut counters = self
            .error_counts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *counters.by_code.entry(code.to_string()).or_insert(0) += 1;
        *counters
            .by_category
            .entry(category.as_str().to_string())
            .or_insert(0) += 1;
        *counters
            .by_severity
            .entry(severity.as_str().to_string())
            .or_insert(0) += 1;
        let now = Utc::now().to_rfc3339();
        counters.last_error_at = Some(now.clone());
        if severity == AxisErrorSeverity::SecurityCritical {
            counters.last_security_critical_error_at = Some(now);
        }
    }

    pub fn requests_snapshot(&self) -> RuntimeMetricsSnapshot {
        RuntimeMetricsSnapshot {
            total: self.total_requests.load(Ordering::Relaxed),
            query: self.query_requests.load(Ordering::Relaxed),
            rate_limited: self.rate_limited.load(Ordering::Relaxed),
            timeouts: self.request_timeouts.load(Ordering::Relaxed),
            db_timeouts: self.db_timeouts.load(Ordering::Relaxed),
            pool_acquire_failures: self.pool_acquire_failures.load(Ordering::Relaxed),
        }
    }

    pub fn decisions_snapshot(&self) -> RuntimeDecisionMetricsSnapshot {
        RuntimeDecisionMetricsSnapshot {
            allow: self.decisions_allow.load(Ordering::Relaxed),
            block: self.decisions_block.load(Ordering::Relaxed),
            approval: self.decisions_approval.load(Ordering::Relaxed),
        }
    }

    pub fn errors_snapshot(&self) -> RuntimeErrorMetricsSnapshot {
        let counters = self
            .error_counts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        RuntimeErrorMetricsSnapshot {
            total: self.errors_total.load(Ordering::Relaxed),
            by_code: counters.by_code.clone(),
            by_category: counters.by_category.clone(),
            by_severity: counters.by_severity.clone(),
            last_error_at: counters.last_error_at.clone(),
            last_security_critical_error_at: counters.last_security_critical_error_at.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum RateLimitDecision {
    Allowed,
    Limited { retry_after_seconds: u64 },
}

#[derive(Debug)]
struct RateLimitBucket {
    tokens: f64,
    last_refill: Instant,
}

#[derive(Debug, Default)]
pub struct RateLimiter {
    buckets: Mutex<HashMap<String, RateLimitBucket>>,
}

impl RateLimiter {
    pub fn check(&self, key: impl Into<String>, config: &RuntimeConfig) -> RateLimitDecision {
        if !config.rate_limit_enabled {
            return RateLimitDecision::Allowed;
        }

        let key = key.into();
        let now = Instant::now();
        let capacity = config.rate_limit_burst as f64;
        let refill_per_second = config.rate_limit_requests_per_minute as f64 / 60.0;
        let mut buckets = self.buckets.lock().unwrap();
        if buckets.len() > 10_000 {
            buckets.retain(|_, bucket| {
                now.duration_since(bucket.last_refill) < Duration::from_secs(600)
            });
        }

        let bucket = buckets.entry(key).or_insert_with(|| RateLimitBucket {
            tokens: capacity,
            last_refill: now,
        });
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * refill_per_second).min(capacity);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            RateLimitDecision::Allowed
        } else {
            let needed = 1.0 - bucket.tokens;
            let retry_after_seconds = (needed / refill_per_second).ceil().max(1.0) as u64;
            RateLimitDecision::Limited {
                retry_after_seconds,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{RateLimitDecision, RateLimiter};
    use crate::config::{RuntimeConfig, RuntimeProfile};

    fn test_config() -> RuntimeConfig {
        RuntimeConfig {
            profile: RuntimeProfile::Local,
            request_timeout_ms: 10_000,
            db_query_timeout_ms: 8_000,
            db_connect_timeout_ms: 5_000,
            db_pool_max_connections: 10,
            db_pool_acquire_timeout_ms: 3_000,
            max_body_bytes: 1_048_576,
            max_sql_bytes: 262_144,
            rate_limit_enabled: true,
            rate_limit_requests_per_minute: 60,
            rate_limit_burst: 2,
            audit_export_requires_operator: false,
        }
    }

    #[test]
    fn rate_limiter_allows_burst_then_limits() {
        let limiter = RateLimiter::default();
        let config = test_config();

        assert_eq!(
            limiter.check("actor:alice", &config),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check("actor:alice", &config),
            RateLimitDecision::Allowed
        );
        assert!(matches!(
            limiter.check("actor:alice", &config),
            RateLimitDecision::Limited { .. }
        ));
    }
}
