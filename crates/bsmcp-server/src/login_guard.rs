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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use sha2::{Digest, Sha256};

/// Max attempts (any outcome) per IP per minute.
const WINDOW: Duration = Duration::from_secs(60);
/// Consecutive failures before the first block.
pub(crate) const FAIL_THRESHOLD: u32 = 5;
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
                .map_err(|_| "invalid IP/CIDR entry".to_string())?,
        );
        let max = bits(addr).1;
        let prefix = match p {
            None => max,
            Some(p) => {
                let n: u8 = p.parse().map_err(|_| "invalid CIDR prefix".to_string())?;
                if n > max {
                    return Err("CIDR prefix out of range".to_string());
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

/// A blank/whitespace value is treated as unset (empty list). A non-blank
/// value that yields no entries (e.g. `,`) is an error: it was meant to
/// restrict something, so silently allowing everyone would fail open.
fn parse_list(raw: &str, var: &str) -> Result<Vec<Cidr>, String> {
    if raw.trim().is_empty() {
        return Ok(vec![]);
    }
    let list = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Cidr::parse(s).map_err(|e| format!("{var}: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    if list.is_empty() {
        return Err(format!("{var}: no valid entries"));
    }
    Ok(list)
}

/// Network-facing security config, resolved once at startup.
#[derive(Debug, Clone)]
pub struct NetConfig {
    trusted_proxies: Vec<Cidr>,
    settings_enabled: bool,
    settings_allowed: Vec<Cidr>,
    proxy_warned: Arc<AtomicBool>,
}

impl Default for NetConfig {
    /// Backward-compatible defaults: socket peer only, settings on, no allowlist.
    fn default() -> Self {
        Self {
            trusted_proxies: vec![],
            settings_enabled: true,
            settings_allowed: vec![],
            proxy_warned: Arc::new(AtomicBool::new(false)),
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
            Some(_) => return Err("BSMCP_SETTINGS_ENABLED: expected true/false".to_string()),
        };
        Ok(Self {
            trusted_proxies: parse_list(trusted_proxies.unwrap_or(""), "BSMCP_TRUSTED_PROXIES")?,
            settings_enabled,
            settings_allowed: parse_list(
                settings_allowed_ips.unwrap_or(""),
                "BSMCP_SETTINGS_ALLOWED_IPS",
            )?,
            proxy_warned: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Non-UTF-8 values are an error, not "unset". Blank values count as
    /// unset and are logged so the operator sees it.
    pub fn from_env() -> Result<Self, String> {
        let get = |k: &str| -> Result<Option<String>, String> {
            match std::env::var_os(k) {
                None => Ok(None),
                Some(v) => {
                    let v = v
                        .into_string()
                        .map_err(|_| format!("{k}: not valid UTF-8"))?;
                    if v.trim().is_empty() {
                        tracing::info!(var = k, "net_config_blank_value_treated_as_unset");
                    }
                    Ok(Some(v))
                }
            }
        };
        Self::from_vars(
            get("BSMCP_TRUSTED_PROXIES")?.as_deref(),
            get("BSMCP_SETTINGS_ENABLED")?.as_deref(),
            get("BSMCP_SETTINGS_ALLOWED_IPS")?.as_deref(),
        )
    }

    fn is_trusted(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|c| c.contains(ip))
    }

    /// Socket peer, unless the peer is a trusted proxy: then the right-most
    /// `X-Forwarded-For` hop that is not itself trusted. The left-most entry
    /// is client-controlled and never used. An unparsable hop from a trusted
    /// proxy yields [`UNRESOLVED`] (own rate-limit bucket, never allowlisted).
    pub fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let mut current = normalize(peer);
        if !self.is_trusted(current) {
            self.note_unconfigured_proxy(current, headers);
            return current;
        }
        let xff = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join(",");
        if xff.trim().is_empty() {
            return current; // direct hit on the proxy, no forwarded client
        }
        for hop in xff.rsplit(',') {
            let Some(ip) = parse_hop(hop) else {
                return UNRESOLVED;
            };
            current = normalize(ip);
            if !self.is_trusted(current) {
                break;
            }
        }
        current
    }

    /// One-time WARN when a private/loopback peer sends `X-Forwarded-For` but
    /// no trusted proxies are configured: the usual sign of a proxy in front
    /// whose users all share one rate-limit bucket. Returns true when it fired.
    fn note_unconfigured_proxy(&self, peer: IpAddr, headers: &HeaderMap) -> bool {
        if !self.trusted_proxies.is_empty()
            || !headers.contains_key("x-forwarded-for")
            || !is_private(peer)
            || self.proxy_warned.swap(true, Ordering::Relaxed)
        {
            return false;
        }
        tracing::warn!(
            peer = %peer,
            "x_forwarded_for_from_private_peer_but_BSMCP_TRUSTED_PROXIES_unset: all clients behind this proxy share one login rate-limit bucket"
        );
        true
    }

    pub fn settings_enabled(&self) -> bool {
        self.settings_enabled
    }

    /// Empty allowlist = everyone allowed (default). An unresolved client
    /// address is never allowed when an allowlist is set.
    pub fn settings_ip_allowed(&self, ip: IpAddr) -> bool {
        self.settings_allowed.is_empty()
            || (ip != UNRESOLVED && self.settings_allowed.iter().any(|c| c.contains(ip)))
    }
}

/// Stand-in for "a trusted proxy sent an unusable X-Forwarded-For".
pub const UNRESOLVED: IpAddr = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);

/// `1.2.3.4`, `1.2.3.4:80`, `::1`, `[::1]`, `[::1]:80`.
fn parse_hop(h: &str) -> Option<IpAddr> {
    let h = h.trim();
    h.parse::<IpAddr>()
        .ok()
        .or_else(|| h.parse::<std::net::SocketAddr>().ok().map(|a| a.ip()))
        .or_else(|| h.strip_prefix('[')?.strip_suffix(']')?.parse().ok())
}

fn is_private(ip: IpAddr) -> bool {
    match normalize(ip) {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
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
    last_fail: Option<Instant>,
    blocked_until: Option<Instant>,
    last_seen: Instant,
}

impl Entry {
    /// Forget old failures: a slow trickle (one bad login per BACKOFF_CAP)
    /// must not keep an IP -- or everyone behind a shared proxy -- blocked.
    fn decay(&mut self, now: Instant) {
        let blocked = self.blocked_until.is_some_and(|u| u > now);
        if !blocked
            && self
                .last_fail
                .is_some_and(|t| now.saturating_duration_since(t) >= BACKOFF_CAP)
        {
            self.fails = 0;
            self.last_fail = None;
        }
    }
}

/// Per-IP attempt limiter with failure backoff. Bounded; no global ceiling.
pub struct LoginGuard {
    max_per_window: u32,
    map: Mutex<HashMap<IpAddr, Entry>>,
    /// Rejected credentials per wall-clock hour, last 24 h (hour, count). Numbers only.
    fail_hours: Mutex<[(i64, u64); 24]>,
}

/// Counts only (no addresses) for the Statistics page.
#[derive(Default, Debug, PartialEq)]
pub struct GuardStats {
    /// Rejected credentials in roughly the last 24 hours (hourly buckets; resets on restart).
    pub failures_24h: u64,
    pub blocked: usize,
    pub failing: usize,
}

impl LoginGuard {
    pub fn new(max_per_window: u32) -> Self {
        Self {
            max_per_window,
            map: Mutex::new(HashMap::new()),
            fail_hours: Mutex::new([(0, 0); 24]),
        }
    }

    pub fn stats(&self, now: Instant) -> GuardStats {
        let map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        GuardStats {
            failures_24h: self.failures_24h(crate::stats::now_secs()),
            blocked: map
                .values()
                .filter(|e| e.blocked_until.is_some_and(|u| u > now))
                .count(),
            failing: map.values().filter(|e| e.fails > 0).count(),
        }
    }

    fn note_failure(&self, secs: i64) {
        let h = secs.div_euclid(3600);
        let mut g = self.fail_hours.lock().unwrap_or_else(|e| e.into_inner());
        let slot = &mut g[h.rem_euclid(24) as usize];
        if slot.0 != h {
            *slot = (h, 0);
        }
        slot.1 += 1;
    }

    fn failures_24h(&self, secs: i64) -> u64 {
        let h = secs.div_euclid(3600);
        let g = self.fail_hours.lock().unwrap_or_else(|e| e.into_inner());
        g.iter()
            .filter(|(t, _)| *t > h - 24 && *t <= h)
            .map(|(_, n)| n)
            .sum()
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
            last_fail: None,
            blocked_until: None,
            last_seen: now,
        });
        e.last_seen = now;
        e.decay(now);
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
        self.note_failure(crate::stats::now_secs());
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let e = map.get_mut(&bucket(ip))?;
        e.decay(now);
        e.fails = e.fails.saturating_add(1);
        e.last_fail = Some(now);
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
        // Garbage hop from a trusted peer -> unresolved, not the proxy's IP.
        assert_eq!(
            n.client_ip(ip("10.0.0.2"), &xff("1.2.3.4, nope")),
            UNRESOLVED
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
    fn blank_allowlist_is_unset_but_entryless_value_is_an_error() {
        for blank in ["", "  "] {
            let n = NetConfig::from_vars(Some(blank), None, Some(blank)).unwrap();
            assert!(n.settings_ip_allowed(ip("8.8.8.8")), "blank = unset");
        }
        for bad in [",", " , ,"] {
            assert!(
                NetConfig::from_vars(None, None, Some(bad)).is_err(),
                "{bad:?}"
            );
            assert!(
                NetConfig::from_vars(Some(bad), None, None).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn unresolved_client_is_never_allowlisted_and_has_own_bucket() {
        let n =
            NetConfig::from_vars(Some("10.0.0.0/8"), None, Some("10.0.0.0/8,0.0.0.0/0")).unwrap();
        let got = n.client_ip(ip("10.0.0.2"), &xff("nope"));
        assert_eq!(got, UNRESOLVED);
        assert!(!n.settings_ip_allowed(got));
        assert_ne!(bucket(got), bucket(ip("10.0.0.2")));
        assert!(n.settings_ip_allowed(ip("10.0.0.2")));
    }

    #[test]
    fn xff_hops_accept_port_and_bracket_forms_and_multiple_headers() {
        let n = NetConfig::from_vars(Some("10.0.0.0/8"), None, None).unwrap();
        assert_eq!(
            n.client_ip(ip("10.0.0.2"), &xff("198.51.100.4:5555")),
            ip("198.51.100.4")
        );
        assert_eq!(
            n.client_ip(ip("10.0.0.2"), &xff("[2001:db8::1]:443")),
            ip("2001:db8::1")
        );
        assert_eq!(
            n.client_ip(ip("10.0.0.2"), &xff("[2001:db8::1]")),
            ip("2001:db8::1")
        );
        // Two header lines are joined in order; right-most untrusted wins.
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", HeaderValue::from_static("6.6.6.6"));
        h.append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.4, 10.9.9.9"),
        );
        assert_eq!(n.client_ip(ip("10.0.0.2"), &h), ip("198.51.100.4"));
    }

    #[test]
    fn ipv4_mapped_ipv6_shares_the_ipv4_bucket() {
        let g = LoginGuard::new(1);
        let now = Instant::now();
        assert!(g.check(ip("203.0.113.5"), now).is_ok());
        assert!(g.check(ip("::ffff:203.0.113.5"), now).is_err());
    }

    #[test]
    fn failures_decay_so_a_slow_trickle_cannot_keep_a_block_alive() {
        let g = LoginGuard::new(1000);
        let a = ip("198.51.100.9");
        let now = Instant::now();
        for _ in 0..FAIL_THRESHOLD {
            g.check(a, now).unwrap();
            g.record_failure(a, now);
        }
        assert!(g.check(a, now).is_err());
        // One bad login every BACKOFF_CAP: counter resets, no block, no doubling.
        let mut t = now;
        for _ in 0..3 {
            t += BACKOFF_CAP + Duration::from_secs(1);
            g.check(a, t).unwrap();
            assert_eq!(g.record_failure(a, t), None);
        }
        assert!(g.check(a, t).is_ok());
    }

    #[test]
    fn warns_once_for_private_peer_with_xff_and_no_trusted_proxies() {
        let n = NetConfig::default();
        assert!(!n.note_unconfigured_proxy(ip("10.0.0.2"), &HeaderMap::new()));
        assert!(!n.note_unconfigured_proxy(ip("203.0.113.1"), &xff("1.1.1.1")));
        assert!(n.note_unconfigured_proxy(ip("10.0.0.2"), &xff("1.1.1.1")));
        assert!(!n.note_unconfigured_proxy(ip("10.0.0.2"), &xff("1.1.1.1")));
        let configured = NetConfig::from_vars(Some("10.0.0.0/8"), None, None).unwrap();
        assert!(!configured.note_unconfigured_proxy(ip("192.168.0.1"), &xff("1.1.1.1")));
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
    fn failures_are_a_rolling_24h_window() {
        let g = LoginGuard::new(100);
        let t = 1_000_000 * 3600;
        g.note_failure(t);
        g.note_failure(t + 3600);
        assert_eq!(g.failures_24h(t + 3600), 2);
        assert_eq!(g.failures_24h(t + 24 * 3600), 1, "first hour aged out");
        assert_eq!(g.failures_24h(t + 25 * 3600), 0);
        // Same slot, new day: replaced, not added to.
        g.note_failure(t + 24 * 3600);
        assert_eq!(g.failures_24h(t + 24 * 3600), 2);
    }

    #[test]
    fn stats_count_failures_and_blocked_buckets_without_addresses() {
        let g = LoginGuard::new(100);
        let now = Instant::now();
        let a = ip("203.0.113.9");
        for _ in 0..FAIL_THRESHOLD {
            g.check(a, now).unwrap();
            g.record_failure(a, now);
        }
        g.check(ip("203.0.113.10"), now).unwrap();
        g.record_failure(ip("203.0.113.10"), now);
        let s = g.stats(now);
        assert_eq!(
            (s.failures_24h, s.blocked, s.failing),
            (u64::from(FAIL_THRESHOLD) + 1, 1, 2)
        );
        assert_eq!(g.stats(now + BACKOFF_CAP).blocked, 0);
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
        assert!(out.contains("token_ref="), "{out}");
        assert!(
            !out.contains("token_ref= "),
            "token_ref must be non-empty: {out}"
        );
    }
}
