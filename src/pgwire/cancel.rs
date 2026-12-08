use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use getrandom::getrandom;
use sha2::{Digest, Sha256};
use tokio::time::timeout;

use crate::pgwire::forwarder::{BackendTransport, UpstreamChannel};
use crate::pgwire::upstream::PgwireUpstreamConnector;
use crate::pgwire::upstream_permit::mint_cancel;

use crate::pgwire::forwarder::BackendFrame;
use crate::pgwire::interceptor::{StartupPacket, CANCEL_REQUEST_CODE};

pub const CANCEL_MAPPING_TTL: Duration = Duration::from_secs(24 * 60 * 60);
pub const CANCEL_DUPLICATE_WINDOW: Duration = Duration::from_millis(250);
pub const CANCEL_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(1);
pub const CANCEL_RATE_LIMIT_PER_SOURCE: u32 = 128;
pub const CANCEL_BACKEND_TIMEOUT: Duration = Duration::from_millis(200);
pub const CANCEL_DRAIN_TIMEOUT: Duration = Duration::from_millis(150);
pub const CANCEL_RESPONSE_FLOOR: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CancelKey {
    pub process_id: i32,
    pub secret_key: i32,
}

impl CancelKey {
    pub fn fingerprint(self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.process_id.to_be_bytes());
        hasher.update(self.secret_key.to_be_bytes());
        let digest = hasher.finalize();
        digest[..12]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

#[derive(Debug, Clone)]
pub struct CancelRegistration {
    pub proxy_key: CancelKey,
    pub proxy_key_fingerprint: String,
}

#[derive(Debug, Clone)]
pub struct CancelTarget {
    pub proxy_key: CancelKey,
    pub proxy_key_fingerprint: String,
    pub backend_key: CancelKey,
    pub backend_addr: String,
    pub session_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelRejectReason {
    UnknownKey,
    Expired,
    SessionClosed,
    RateLimited,
}

impl CancelRejectReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::UnknownKey => "unknown_key",
            Self::Expired => "expired_mapping",
            Self::SessionClosed => "session_closed",
            Self::RateLimited => "source_rate_limited",
        }
    }
}

#[derive(Debug, Clone)]
pub enum CancelResolution {
    Forward(CancelTarget),
    DuplicateSuppressed(CancelTarget),
    Rejected(CancelRejectReason),
}

#[derive(Debug)]
struct CancelEntryState {
    active: bool,
    last_cancel_attempt: Option<Instant>,
}

#[derive(Debug)]
struct CancelEntry {
    target: CancelTarget,
    expires_at: Instant,
    state: Mutex<CancelEntryState>,
}

#[derive(Debug)]
struct RateWindow {
    started_at: Instant,
    attempts: u32,
}

#[derive(Debug)]
pub struct CancelRegistry {
    entries: RwLock<HashMap<CancelKey, Arc<CancelEntry>>>,
    rate_windows: Mutex<HashMap<IpAddr, RateWindow>>,
    ttl: Duration,
    duplicate_window: Duration,
    rate_limit_window: Duration,
    rate_limit_per_source: u32,
}

impl Default for CancelRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelRegistry {
    pub fn new() -> Self {
        Self::with_limits(
            CANCEL_MAPPING_TTL,
            CANCEL_DUPLICATE_WINDOW,
            CANCEL_RATE_LIMIT_WINDOW,
            CANCEL_RATE_LIMIT_PER_SOURCE,
        )
    }

    pub fn with_limits(
        ttl: Duration,
        duplicate_window: Duration,
        rate_limit_window: Duration,
        rate_limit_per_source: u32,
    ) -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            rate_windows: Mutex::new(HashMap::new()),
            ttl,
            duplicate_window,
            rate_limit_window,
            rate_limit_per_source,
        }
    }

    pub fn register(
        &self,
        backend_key: CancelKey,
        backend_addr: String,
        session_id: String,
    ) -> io::Result<CancelRegistration> {
        self.purge_expired();
        let mut entries = self
            .entries
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        for _ in 0..16 {
            let proxy_key = random_proxy_key()?;
            if proxy_key == backend_key || entries.contains_key(&proxy_key) {
                continue;
            }
            let proxy_key_fingerprint = proxy_key.fingerprint();
            let target = CancelTarget {
                proxy_key,
                proxy_key_fingerprint: proxy_key_fingerprint.clone(),
                backend_key,
                backend_addr,
                session_id,
            };
            entries.insert(
                proxy_key,
                Arc::new(CancelEntry {
                    target,
                    expires_at: Instant::now() + self.ttl,
                    state: Mutex::new(CancelEntryState {
                        active: true,
                        last_cancel_attempt: None,
                    }),
                }),
            );
            return Ok(CancelRegistration {
                proxy_key,
                proxy_key_fingerprint,
            });
        }

        Err(io::Error::other(
            "unable to allocate a unique PostgreSQL cancel key",
        ))
    }

    pub fn resolve(&self, proxy_key: CancelKey, source_ip: IpAddr) -> CancelResolution {
        if !self.allow_source_attempt(source_ip) {
            return CancelResolution::Rejected(CancelRejectReason::RateLimited);
        }

        let now = Instant::now();
        let entry = self
            .entries
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&proxy_key)
            .cloned();
        let Some(entry) = entry else {
            self.purge_expired();
            return CancelResolution::Rejected(CancelRejectReason::UnknownKey);
        };

        let mut state = entry
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !state.active {
            return CancelResolution::Rejected(CancelRejectReason::SessionClosed);
        }
        if entry.expires_at <= now {
            state.active = false;
            drop(state);
            self.remove_entry(proxy_key);
            return CancelResolution::Rejected(CancelRejectReason::Expired);
        }
        if state
            .last_cancel_attempt
            .is_some_and(|previous| now.duration_since(previous) < self.duplicate_window)
        {
            return CancelResolution::DuplicateSuppressed(entry.target.clone());
        }
        state.last_cancel_attempt = Some(now);
        CancelResolution::Forward(entry.target.clone())
    }

    pub fn is_active(&self, proxy_key: CancelKey) -> bool {
        let entry = self
            .entries
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&proxy_key)
            .cloned();
        entry.is_some_and(|entry| {
            let state = entry
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.active && entry.expires_at > Instant::now()
        })
    }

    pub fn unregister(&self, proxy_key: CancelKey) {
        self.remove_entry(proxy_key);
    }

    pub fn purge_expired(&self) {
        let now = Instant::now();
        let mut entries = self
            .entries
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.retain(|_, entry| {
            if entry.expires_at > now {
                return true;
            }
            entry
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .active = false;
            false
        });
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn remove_entry(&self, proxy_key: CancelKey) {
        let entry = self
            .entries
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&proxy_key);
        if let Some(entry) = entry {
            entry
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .active = false;
        }
    }

    fn allow_source_attempt(&self, source_ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut windows = self
            .rate_windows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        windows.retain(|_, window| {
            now.duration_since(window.started_at) < self.rate_limit_window.saturating_mul(2)
        });
        let window = windows.entry(source_ip).or_insert(RateWindow {
            started_at: now,
            attempts: 0,
        });
        if now.duration_since(window.started_at) >= self.rate_limit_window {
            window.started_at = now;
            window.attempts = 0;
        }
        if window.attempts >= self.rate_limit_per_source {
            return false;
        }
        window.attempts += 1;
        true
    }
}

pub fn parse_backend_key_data(frame: &BackendFrame) -> io::Result<Option<CancelKey>> {
    if frame.tag != b'K' {
        return Ok(None);
    }
    if frame.payload.len() != 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid PostgreSQL BackendKeyData payload length",
        ));
    }
    Ok(Some(CancelKey {
        process_id: i32::from_be_bytes(frame.payload[0..4].try_into().expect("pid length")),
        secret_key: i32::from_be_bytes(frame.payload[4..8].try_into().expect("secret length")),
    }))
}

pub fn build_backend_key_data(key: CancelKey) -> Vec<u8> {
    let mut frame = Vec::with_capacity(13);
    frame.push(b'K');
    frame.extend_from_slice(&12i32.to_be_bytes());
    frame.extend_from_slice(&key.process_id.to_be_bytes());
    frame.extend_from_slice(&key.secret_key.to_be_bytes());
    frame
}

pub fn parse_cancel_request(packet: &StartupPacket) -> io::Result<CancelKey> {
    if packet.protocol_or_code != CANCEL_REQUEST_CODE || packet.raw.len() != 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid PostgreSQL CancelRequest packet",
        ));
    }
    Ok(CancelKey {
        process_id: i32::from_be_bytes(packet.raw[8..12].try_into().expect("pid length")),
        secret_key: i32::from_be_bytes(packet.raw[12..16].try_into().expect("secret length")),
    })
}

pub fn build_cancel_request(key: CancelKey) -> Vec<u8> {
    let mut packet = Vec::with_capacity(16);
    packet.extend_from_slice(&16i32.to_be_bytes());
    packet.extend_from_slice(&CANCEL_REQUEST_CODE.to_be_bytes());
    packet.extend_from_slice(&key.process_id.to_be_bytes());
    packet.extend_from_slice(&key.secret_key.to_be_bytes());
    packet
}

pub async fn forward_cancel_to_backend(
    target: &CancelTarget,
    connector: &PgwireUpstreamConnector,
) -> io::Result<()> {
    timeout(CANCEL_BACKEND_TIMEOUT, async {
        // The cancel socket uses the same channel type as the session, so the
        // repository has exactly one PostgreSQL writer. The CancelRequest is
        // built inside the permit from the registry's backend key; no caller
        // supplied bytes can reach this socket.
        let mut channel = UpstreamChannel::connect(connector, target.session_id.clone()).await?;
        let permit = mint_cancel(target.backend_key, channel.permits())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
        channel.send(permit).await?;
        // Drain inbound data FIRST: PostgreSQL's cancel handler will
        // acknowledge the CancelRequest and close. Consume all remaining
        // bytes before we signal our intent to tear down, so the peer
        // has nothing pending in its send buffer when it sees our FIN.
        // THEN send TLS close_notify / TCP FIN; with the receive buffer
        // already empty this produces a clean FIN instead of an RST.
        let _ = channel.shutdown_and_drain(CANCEL_DRAIN_TIMEOUT).await;
        Ok(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "backend CancelRequest timed out"))?
}

fn random_proxy_key() -> io::Result<CancelKey> {
    loop {
        let mut bytes = [0u8; 8];
        getrandom(&mut bytes).map_err(|error| {
            io::Error::other(format!("secure cancel-key generation failed: {error}"))
        })?;
        let process_id = i32::from_be_bytes(bytes[0..4].try_into().expect("pid length")) & i32::MAX;
        let secret_key = i32::from_be_bytes(bytes[4..8].try_into().expect("secret length"));
        if process_id != 0 && secret_key != 0 {
            return Ok(CancelKey {
                process_id,
                secret_key,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::thread;

    use super::*;

    const SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    #[test]
    fn backend_key_mapping_uses_distinct_proxy_key_and_resolves_real_target() {
        let registry = CancelRegistry::new();
        let backend_key = CancelKey {
            process_id: 4321,
            secret_key: 9876,
        };
        let registration = registry
            .register(
                backend_key,
                "127.0.0.1:5432".to_string(),
                "session-1".to_string(),
            )
            .expect("register cancel mapping");

        assert_ne!(registration.proxy_key, backend_key);
        assert_eq!(registry.len(), 1);
        let CancelResolution::Forward(target) = registry.resolve(registration.proxy_key, SOURCE)
        else {
            panic!("registered key must resolve");
        };
        assert_eq!(target.backend_key, backend_key);
        assert_eq!(target.backend_addr, "127.0.0.1:5432");
        assert_eq!(target.session_id, "session-1");
    }

    #[test]
    fn unregister_invalidates_mapping_and_reclaims_entry() {
        let registry = CancelRegistry::new();
        let registration = registry
            .register(
                CancelKey {
                    process_id: 10,
                    secret_key: 20,
                },
                "127.0.0.1:5432".to_string(),
                "session-2".to_string(),
            )
            .expect("register cancel mapping");

        registry.unregister(registration.proxy_key);

        assert!(registry.is_empty());
        assert!(matches!(
            registry.resolve(registration.proxy_key, SOURCE),
            CancelResolution::Rejected(CancelRejectReason::UnknownKey)
        ));
    }

    #[test]
    fn expired_mapping_is_rejected_and_removed() {
        let registry = CancelRegistry::with_limits(
            Duration::from_millis(1),
            CANCEL_DUPLICATE_WINDOW,
            CANCEL_RATE_LIMIT_WINDOW,
            CANCEL_RATE_LIMIT_PER_SOURCE,
        );
        let registration = registry
            .register(
                CancelKey {
                    process_id: 30,
                    secret_key: 40,
                },
                "127.0.0.1:5432".to_string(),
                "session-3".to_string(),
            )
            .expect("register cancel mapping");
        thread::sleep(Duration::from_millis(5));

        assert!(matches!(
            registry.resolve(registration.proxy_key, SOURCE),
            CancelResolution::Rejected(CancelRejectReason::Expired)
        ));
        assert!(registry.is_empty());
    }

    #[test]
    fn duplicate_cancel_is_suppressed_but_later_cancel_is_allowed() {
        let registry = CancelRegistry::with_limits(
            CANCEL_MAPPING_TTL,
            Duration::from_millis(5),
            CANCEL_RATE_LIMIT_WINDOW,
            CANCEL_RATE_LIMIT_PER_SOURCE,
        );
        let registration = registry
            .register(
                CancelKey {
                    process_id: 50,
                    secret_key: 60,
                },
                "127.0.0.1:5432".to_string(),
                "session-4".to_string(),
            )
            .expect("register cancel mapping");

        assert!(matches!(
            registry.resolve(registration.proxy_key, SOURCE),
            CancelResolution::Forward(_)
        ));
        assert!(matches!(
            registry.resolve(registration.proxy_key, SOURCE),
            CancelResolution::DuplicateSuppressed(_)
        ));
        thread::sleep(Duration::from_millis(10));
        assert!(matches!(
            registry.resolve(registration.proxy_key, SOURCE),
            CancelResolution::Forward(_)
        ));
    }

    #[test]
    fn source_rate_limit_rejects_excess_guesses() {
        let registry = CancelRegistry::with_limits(
            CANCEL_MAPPING_TTL,
            CANCEL_DUPLICATE_WINDOW,
            Duration::from_secs(60),
            2,
        );
        let guessed = CancelKey {
            process_id: 70,
            secret_key: 80,
        };

        assert!(matches!(
            registry.resolve(guessed, SOURCE),
            CancelResolution::Rejected(CancelRejectReason::UnknownKey)
        ));
        assert!(matches!(
            registry.resolve(guessed, SOURCE),
            CancelResolution::Rejected(CancelRejectReason::UnknownKey)
        ));
        assert!(matches!(
            registry.resolve(guessed, SOURCE),
            CancelResolution::Rejected(CancelRejectReason::RateLimited)
        ));
    }

    #[test]
    fn backend_and_cancel_packets_round_trip_exact_keys() {
        let key = CancelKey {
            process_id: 12345,
            secret_key: -67890,
        };
        let backend_raw = build_backend_key_data(key);
        let backend_frame = BackendFrame {
            tag: b'K',
            payload: backend_raw[5..].to_vec(),
            raw: backend_raw,
        };
        assert_eq!(parse_backend_key_data(&backend_frame).unwrap(), Some(key));

        let raw = build_cancel_request(key);
        let packet = StartupPacket {
            raw,
            protocol_or_code: CANCEL_REQUEST_CODE,
            params: Default::default(),
        };
        assert_eq!(parse_cancel_request(&packet).unwrap(), key);
    }
}
