//! Brute-force / lockout hardening for the browser login surface
//! (`/authorize`, `/register`, `/settings`) — issue #44.
//!
//! - Per-client-IP rate limit + exponential backoff after repeated failures
//!   ([`LoginGuard`]). Deliberately NO global ceiling: a shared bucket lets one
//!   attacker lock every admin out. Memory is bounded instead (`MAX_ENTRIES`).
//! - Client IP resolution ([`NetConfig::client_ip`]): socket peer by default;
//!   `X-Forwarded-For` is honoured only when the peer is in
//!   `BSMCP_TRUSTED_PROXIES`, taking the right-most untrusted hop.
//! - `/settings` kill switch + IP allowlist ([`NetConfig`]).
//! - Secret-free audit events ([`audit`]).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use sha2::{Digest, Sha256};

/// Max attempts (any outcome) per IP per minute.
const WINDOW: Duration = Duration::from_secs(60);
/// Consecutive failures before the first block.
const FAIL_THRESHOLD: u32 = 5;
/// First block length; doubles per further failure.
const BACKOFF_BASE: Duration = Duration::from_secs(30);
const BACKOFF_CAP: Duration = Duration::from_secs(15 * 60);
/// Entries idle longer than this are dropped (must exceed BACKOFF_CAP).
const IDLE_TTL: Duration = Duration::from_secs(60 * 60);
const MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

/// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) -> plain IPv4, so dual-stack sockets
/// match IPv4 rules.
fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

fn bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(v4) => (u32::from(v4) as u128, 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    }
}

impl Cidr {
    /// `1.2.3.4`, `10.0.0.0/8`, `fd00::/8`. A bare address is a host route.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr = normalize(
            a.parse::<IpAddr>()
                .map_err(|_| format!("invalid IP/CIDR '{s}'"))?,
        );
        let max = bits(addr).1;
        let prefix = match p {
            None => max,
            Some(p) => {
                let n: u8 = p.parse().map_err(|_| format!("invalid prefix in '{s}'"))?;
                if n > max {
                    return Err(format!("prefix out of range in '{s}'"));
                }
                n
            }
        };
        Ok(Self { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = normalize(ip);
        let ((a, aw), (b, bw)) = (bits(self.addr), bits(ip));
        if aw != bw {
            return false;
        }
        if self.prefix == 0 {
            return true;
        }
        let shift = u32::from(aw - self.prefix);
        (a >> shift) == (b >> shift)
    }
}

fn parse_list(raw: &str, var: &str) -> Result<Vec<Cidr>, String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Cidr::parse(s).map_err(|e| format!("{var}: {e}")))
        .collect()
}

/// Network-facing security config, resolved once at startup.
#[derive(Debug, Clone)]
pub struct NetConfig {
    trusted_proxies: Vec<Cidr>,
    settings_enabled: bool,
    settings_allowed: Vec<Cidr>,
}

impl Default for NetConfig {
    /// Backward-compatible defaults: socket peer only, settings on, no allowlist.
    fn default() -> Self {
        Self {
            trusted_proxies: vec![],
            settings_enabled: true,
            settings_allowed: vec![],
        }
    }
}

impl NetConfig {
    /// Any malformed value is an error (caller refuses to start) — never
    /// silently falls back to a more permissive setting.
    pub fn from_vars(
        trusted_proxies: Option<&str>,
        settings_enabled: Option<&str>,
        settings_allowed_ips: Option<&str>,
    ) -> Result<Self, String> {
        let settings_enabled = match settings_enabled.map(|s| s.trim().to_ascii_lowercase()) {
            None => true,
            Some(s) if s.is_empty() || s == "true" || s == "1" => true,
            Some(s) if s == "false" || s == "0" => false,
            Some(s) => {
                return Err(format!(
                    "BSMCP_SETTINGS_ENABLED: expected true/false, got '{s}'"
                ))
            }
        };
        Ok(Self {
            trusted_proxies: parse_list(trusted_proxies.unwrap_or(""), "BSMCP_TRUSTED_PROXIES")?,
            settings_enabled,
            settings_allowed: parse_list(
                settings_allowed_ips.unwrap_or(""),
                "BSMCP_SETTINGS_ALLOWED_IPS",
            )?,
        })
    }

    pub fn from_env() -> Result<Self, String> {
        let get = |k| std::env::var(k).ok();
        Self::from_vars(
            get("BSMCP_TRUSTED_PROXIES").as_deref(),
            get("BSMCP_SETTINGS_ENABLED").as_deref(),
            get("BSMCP_SETTINGS_ALLOWED_IPS").as_deref(),
        )
    }

    fn is_trusted(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|c| c.contains(ip))
    }

    /// Socket peer, unless the peer is a trusted proxy: then the right-most
    /// `X-Forwarded-For` hop that is not itself trusted. The left-most entry
    /// is client-controlled and never used. An unparsable hop stops the walk
    /// (fail closed to the last good address).
    pub fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let mut current = normalize(peer);
        if !self.is_trusted(current) {
            return current;
        }
        let xff = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join(",");
        for hop in xff.rsplit(',') {
            let Ok(ip) = hop.trim().parse::<IpAddr>() else {
                break;
            };
            current = normalize(ip);
            if !self.is_trusted(current) {
                break;
            }
        }
        current
    }

    pub fn settings_enabled(&self) -> bool {
        self.settings_enabled
    }

    /// Empty allowlist = everyone allowed (default).
    pub fn settings_ip_allowed(&self, ip: IpAddr) -> bool {
        self.settings_allowed.is_empty() || self.settings_allowed.iter().any(|c| c.contains(ip))
    }
}

/// Rate-limit bucket key: IPv4 as is, IPv6 collapsed to its /64 so rotating
/// host bits inside one allocation does not dodge the limit.
fn bucket(ip: IpAddr) -> IpAddr {
    match normalize(ip) {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1))),
        v4 => v4,
    }
}

struct Entry {
    window_start: Instant,
    count: u32,
    fails: u32,
    blocked_until: Option<Instant>,
    last_seen: Instant,
}

/// Per-IP attempt limiter with failure backoff. Bounded; no global ceiling.
pub struct LoginGuard {
    max_per_window: u32,
    map: Mutex<HashMap<IpAddr, Entry>>,
}

impl LoginGuard {
    pub fn new(max_per_window: u32) -> Self {
        Self {
            max_per_window,
            map: Mutex::new(HashMap::new()),
        }
    }

    /// Count an attempt. `Err(retry_after)` when blocked or over the window limit.
    pub fn check(&self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        let key = bucket(ip);
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(&key) && map.len() >= MAX_ENTRIES {
            map.retain(|_, e| now.saturating_duration_since(e.last_seen) < IDLE_TTL);
            if map.len() >= MAX_ENTRIES {
                // Still full: drop the least recently seen entry.
                if let Some(oldest) = map.iter().min_by_key(|(_, e)| e.last_seen).map(|(k, _)| *k) {
                    map.remove(&oldest);
                }
            }
        }
        let e = map.entry(key).or_insert(Entry {
            window_start: now,
            count: 0,
            fails: 0,
            blocked_until: None,
            last_seen: now,
        });
        e.last_seen = now;
        if let Some(until) = e.blocked_until {
            if until > now {
                return Err(until - now);
            }
            e.blocked_until = None;
        }
        if now.saturating_duration_since(e.window_start) >= WINDOW {
            e.window_start = now;
            e.count = 0;
        }
        if e.count >= self.max_per_window {
            return Err(WINDOW.saturating_sub(now.saturating_duration_since(e.window_start)));
        }
        e.count += 1;
        Ok(())
    }

    /// Record a rejected credential. Returns the new block length if this
    /// failure started/extended a block.
    pub fn record_failure(&self, ip: IpAddr, now: Instant) -> Option<Duration> {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let e = map.get_mut(&bucket(ip))?;
        e.fails = e.fails.saturating_add(1);
        if e.fails < FAIL_THRESHOLD {
            return None;
        }
        let exp = (e.fails - FAIL_THRESHOLD).min(16);
        let d = BACKOFF_BASE.saturating_mul(1u32 << exp).min(BACKOFF_CAP);
        e.blocked_until = Some(now + d);
        Some(d)
    }

    pub fn record_success(&self, ip: IpAddr) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = map.get_mut(&bucket(ip)) {
            e.fails = 0;
            e.blocked_until = None;
        }
    }

    pub fn cleanup(&self, now: Instant) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, e| now.saturating_duration_since(e.last_seen) < IDLE_TTL);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.lock().unwrap().len()
    }
}

/// `Retry-After` value (whole seconds, rounded up, at least 1).
pub fn retry_after_secs(d: Duration) -> String {
    d.as_secs()
        .saturating_add(u64::from(d.subsec_nanos() > 0))
        .max(1)
        .to_string()
}

/// Structured audit event. Takes the token *id* only to log a short hash for
/// correlation; the secret is never an input.
pub fn audit(flow: &str, outcome: &str, reason: &str, ip: IpAddr, token_id: Option<&str>) {
    let token_ref = token_id
        .map(|t| {
            Sha256::digest(t.as_bytes())[..4]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        })
        .unwrap_or_default();
    tracing::warn!(
        target: "bsmcp_audit",
        flow, outcome, reason, ip = %ip, token_ref = %token_ref,
        "login_audit"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn xff(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_str(v).unwrap());
        h
    }

    #[test]
    fn one_ip_exhausting_limit_does_not_block_another() {
        let g = LoginGuard::new(3);
        let now = Instant::now();
        for _ in 0..3 {
            assert!(g.check(ip("203.0.113.1"), now).is_ok());
        }
        assert!(g.check(ip("203.0.113.1"), now).is_err());
        assert!(g.check(ip("203.0.113.2"), now).is_ok());
    }

    #[test]
    fn window_resets_after_a_minute() {
        let g = LoginGuard::new(1);
        let now = Instant::now();
        assert!(g.check(ip("203.0.113.1"), now).is_ok());
        assert!(g.check(ip("203.0.113.1"), now).is_err());
        assert!(g.check(ip("203.0.113.1"), now + WINDOW).is_ok());
    }

    #[test]
    fn ipv6_same_64_shares_bucket_other_64_does_not() {
        let g = LoginGuard::new(1);
        let now = Instant::now();
        assert!(g.check(ip("2001:db8:1:2::1"), now).is_ok());
        assert!(g.check(ip("2001:db8:1:2:ffff::9"), now).is_err());
        assert!(g.check(ip("2001:db8:1:3::1"), now).is_ok());
    }

    #[test]
    fn backoff_grows_then_resets_on_success() {
        let g = LoginGuard::new(1000);
        let a = ip("198.51.100.7");
        let now = Instant::now();
        for _ in 0..FAIL_THRESHOLD - 1 {
            g.check(a, now).unwrap();
            assert_eq!(g.record_failure(a, now), None);
        }
        g.check(a, now).unwrap();
        let first = g.record_failure(a, now).unwrap();
        assert_eq!(first, BACKOFF_BASE);
        let retry = g.check(a, now).unwrap_err();
        assert!(retry <= first && retry > Duration::ZERO);
        // After the block expires a further failure doubles it.
        let later = now + first + Duration::from_secs(1);
        g.check(a, later).unwrap();
        let second = g.record_failure(a, later).unwrap();
        assert_eq!(second, first * 2);
        assert!(second <= BACKOFF_CAP);
        // Success clears the block and the counter.
        g.record_success(a);
        assert!(g.check(a, later).is_ok());
        assert_eq!(g.record_failure(a, later), None);
    }

    #[test]
    fn backoff_is_capped() {
        let g = LoginGuard::new(1000);
        let a = ip("198.51.100.8");
        let now = Instant::now();
        g.check(a, now).unwrap();
        let mut d = Duration::ZERO;
        for _ in 0..40 {
            d = g.record_failure(a, now).unwrap_or(d);
        }
        assert_eq!(d, BACKOFF_CAP);
    }

    #[test]
    fn map_stays_bounded_under_many_ips() {
        let g = LoginGuard::new(5);
        let now = Instant::now();
        for i in 0..(MAX_ENTRIES as u32 + 500) {
            let a = IpAddr::from(std::net::Ipv4Addr::from(0x0A00_0000 + i));
            let _ = g.check(a, now + Duration::from_millis(u64::from(i)));
        }
        assert!(g.len() <= MAX_ENTRIES);
        g.cleanup(now + IDLE_TTL * 2);
        assert_eq!(g.len(), 0);
    }

    #[test]
    fn xff_ignored_by_default() {
        let n = NetConfig::default();
        let got = n.client_ip(ip("203.0.113.9"), &xff("1.1.1.1"));
        assert_eq!(got, ip("203.0.113.9"));
    }

    #[test]
    fn xff_from_untrusted_peer_cannot_change_key() {
        let n = NetConfig::from_vars(Some("10.0.0.0/8"), None, None).unwrap();
        let got = n.client_ip(ip("203.0.113.9"), &xff("10.0.0.1, 1.1.1.1"));
        assert_eq!(got, ip("203.0.113.9"));
    }

    #[test]
    fn xff_from_trusted_proxy_takes_rightmost_untrusted_hop() {
        let n = NetConfig::from_vars(Some("10.0.0.0/8, 192.168.1.5"), None, None).unwrap();
        // Left-most (6.6.6.6) is attacker-supplied; 198.51.100.4 is what the
        // trusted edge proxy actually saw.
        let h = xff("6.6.6.6, 198.51.100.4, 10.1.1.1");
        assert_eq!(n.client_ip(ip("192.168.1.5"), &h), ip("198.51.100.4"));
        // Trusted peer, no header -> peer.
        assert_eq!(
            n.client_ip(ip("10.0.0.2"), &HeaderMap::new()),
            ip("10.0.0.2")
        );
        // Garbage hop -> fail closed to last good address.
        assert_eq!(
            n.client_ip(ip("10.0.0.2"), &xff("1.2.3.4, nope")),
            ip("10.0.0.2")
        );
    }

    #[test]
    fn allowlist_allows_and_denies() {
        let n = NetConfig::from_vars(None, None, Some("192.168.0.0/16, 2001:db8::/32")).unwrap();
        assert!(n.settings_ip_allowed(ip("192.168.4.4")));
        assert!(n.settings_ip_allowed(ip("2001:db8::5")));
        assert!(n.settings_ip_allowed(ip("::ffff:192.168.4.4")));
        assert!(!n.settings_ip_allowed(ip("8.8.8.8")));
        assert!(NetConfig::default().settings_ip_allowed(ip("8.8.8.8")));
    }

    #[test]
    fn malformed_config_is_an_error() {
        for bad in ["10.0.0.0/33", "nope", "10.0.0.0/x", "1.2.3.4/-1", "::1/129"] {
            assert!(
                NetConfig::from_vars(None, None, Some(bad)).is_err(),
                "{bad}"
            );
            assert!(
                NetConfig::from_vars(Some(bad), None, None).is_err(),
                "{bad}"
            );
        }
        assert!(NetConfig::from_vars(None, Some("maybe"), None).is_err());
    }

    #[test]
    fn settings_enabled_flag() {
        assert!(NetConfig::default().settings_enabled());
        assert!(!NetConfig::from_vars(None, Some("false"), None)
            .unwrap()
            .settings_enabled());
        assert!(NetConfig::from_vars(None, Some("true"), None)
            .unwrap()
            .settings_enabled());
    }

    #[test]
    fn retry_after_rounds_up() {
        assert_eq!(retry_after_secs(Duration::from_millis(1)), "1");
        assert_eq!(retry_after_secs(Duration::from_millis(1500)), "2");
    }

    #[derive(Clone, Default)]
    struct Buf(std::sync::Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buf {
        type Writer = Buf;
        fn make_writer(&'a self) -> Buf {
            self.clone()
        }
    }

    #[test]
    fn audit_logs_ip_outcome_reason_but_no_token_id() {
        let buf = Buf::default();
        let sub = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(sub, || {
            audit(
                "settings",
                "failure",
                "invalid_credentials",
                ip("203.0.113.9"),
                Some("TOKEN-ID-SENTINEL"),
            );
        });
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("203.0.113.9"), "{out}");
        assert!(
            out.contains("failure") && out.contains("invalid_credentials"),
            "{out}"
        );
        assert!(!out.contains("TOKEN-ID-SENTINEL"), "{out}");
    }
}
