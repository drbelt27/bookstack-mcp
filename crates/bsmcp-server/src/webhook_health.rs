//! Admin "Webhooks" page (issue #50): is BookStack reaching
//! `/webhooks/bookstack`, a self-test of that path, and read-only setup help.
//!
//! State lives in `index_meta` (no tables): `last_webhook_at`,
//! `last_webhook_rejected_at` (status_system), a per-UTC-day accepted counter,
//! `last_delta_changed_at` (written by the worker's delta walk) and
//! `last_selftest` (JSON, written here).

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use bsmcp_common::db::IndexDb;

use crate::admin_ui::{esc, notice, page, redirect, respond, Features};
use crate::sse::AppState;

use crate::{admin_ui, settings_ui};

/// No accepted webhook for this long (but some in the past) means "stale".
pub const STALE_AFTER_SECS: i64 = 7 * 86_400;
/// A rejection only counts as "rejecting" while it is this recent.
pub const REJECT_RECENT_SECS: i64 = 86_400;
/// Delta-walk heuristic window: changes found by the delta walk, and no
/// webhook in the same window, means webhooks are not arriving.
pub const DELTA_WINDOW_SECS: i64 = 86_400;
/// Days of accepted-event counters shown (UTC day buckets).
pub const COUNT_DAYS: i64 = 7;
/// Minimum gap between two self-tests (any admin), a global rate limit.
pub const SELFTEST_COOLDOWN_SECS: i64 = 10;
const SELFTEST_TIMEOUT: Duration = Duration::from_secs(10);
/// The event name that marks a self-test; `handle_webhook` short-circuits it.
pub const SELFTEST_EVENT: &str = "bsmcp_self_test";
const DETAIL_MAX: usize = 160;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Health {
    Working,
    NeverReceived,
    Stale,
    Rejecting,
}

#[derive(Debug, Default, Clone)]
pub struct Snapshot {
    pub now: i64,
    pub last_accepted: Option<i64>,
    pub last_event: String,
    pub last_rejected: Option<i64>,
    pub accepted_today: u64,
    pub accepted_window: u64,
    pub last_delta_changed: Option<i64>,
}

impl Snapshot {
    /// The delta walk found changes in the window while no webhook arrived in it.
    pub fn delta_covering(&self) -> bool {
        self.last_delta_changed
            .is_some_and(|d| self.now - d <= DELTA_WINDOW_SECS)
            && self
                .last_accepted
                .is_none_or(|a| self.now - a > DELTA_WINDOW_SECS)
    }

    pub fn health(&self) -> Health {
        let rejecting = match (self.last_accepted, self.last_rejected) {
            (Some(a), Some(r)) => r > a,
            (None, Some(_)) => true,
            _ => false,
        } && self
            .last_rejected
            .is_some_and(|r| self.now - r <= REJECT_RECENT_SECS);
        if rejecting {
            return Health::Rejecting;
        }
        match self.last_accepted {
            None => Health::NeverReceived,
            Some(a) if self.now - a > STALE_AFTER_SECS || self.delta_covering() => Health::Stale,
            Some(_) => Health::Working,
        }
    }
}

fn day(ts: i64) -> i64 {
    ts.div_euclid(86_400)
}

fn counter_key(day: i64) -> String {
    format!("webhook_accepted_day_{day}")
}

/// Count one accepted real event in today's bucket. Read-modify-write, so
/// two simultaneous events may count once: fine for a health indicator.
pub async fn bump_accepted(db: &dyn IndexDb, now: i64) {
    let key = counter_key(day(now));
    let n: u64 = db
        .get_index_meta(&key)
        .await
        .ok()
        .flatten()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let _ = db.set_index_meta(&key, &(n + 1).to_string()).await;
}
// Day keys are never deleted: IndexDb has no delete, and one tiny row a day
// (about 365 a year) is not worth a trait change. Only COUNT_DAYS are read.

pub async fn load_snapshot(db: &dyn IndexDb, now: i64) -> Snapshot {
    let get = |k: String| async move { db.get_index_meta(&k).await.ok().flatten() };
    let num = |v: Option<String>| v.and_then(|v| v.trim().parse::<i64>().ok());
    let mut s = Snapshot {
        now,
        last_accepted: num(get("last_webhook_at".into()).await),
        last_event: get("last_webhook_event".into()).await.unwrap_or_default(),
        last_rejected: num(get("last_webhook_rejected_at".into()).await),
        last_delta_changed: num(get("last_delta_changed_at".into()).await),
        ..Default::default()
    };
    for d in 0..COUNT_DAYS {
        let n = num(get(counter_key(day(now) - d)).await)
            .unwrap_or(0)
            .max(0) as u64;
        if d == 0 {
            s.accepted_today = n;
        }
        s.accepted_window += n;
    }
    s
}

/// `https://<BSMCP_PUBLIC_DOMAIN>/webhooks/bookstack`, from configuration only.
/// `known_urls` is built from env at startup; its internal `http://` entry is
/// never used because BookStack and the proxy path need the public name.
pub fn public_webhook_url(known_urls: &[String]) -> Option<String> {
    known_urls
        .iter()
        .find(|u| u.starts_with("https://"))
        .map(|u| format!("{u}/webhooks/bookstack"))
}

// --- Self-test ---

#[derive(Debug, PartialEq, Eq)]
pub struct TestOutcome {
    /// accepted | rejected | unreachable | other
    pub outcome: &'static str,
    pub status: Option<u16>,
    /// Escaped at render time, control chars stripped and truncated here.
    pub detail: String,
}

fn clean_detail(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .chars()
        .filter(|c| !c.is_control())
        .take(DETAIL_MAX)
        .collect()
}

pub fn classify_status(status: u16) -> &'static str {
    match status {
        200..=299 => "accepted",
        401 | 403 => "rejected",
        _ => "other",
    }
}

/// POST the marked test event to `url` (fixed by config). No redirects, short
/// timeout; failures are reduced to a category, never the raw error (it
/// carries the URL).
pub async fn run_self_test(url: &str, secret: &str) -> TestOutcome {
    let unreachable = |why: &str| TestOutcome {
        outcome: "unreachable",
        status: None,
        detail: why.to_string(),
    };
    let Ok(client) = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(SELFTEST_TIMEOUT)
        .build()
    else {
        return unreachable("could not build the HTTP client");
    };
    let sent = client
        .post(url)
        .header("X-Webhook-Secret", secret)
        .header(header::CONTENT_TYPE, "application/json")
        .body(format!(r#"{{"event":"{SELFTEST_EVENT}","test":true}}"#))
        .send()
        .await;
    match sent {
        Ok(mut r) => {
            let status = r.status().as_u16();
            let body = r.chunk().await.ok().flatten().unwrap_or_default();
            TestOutcome {
                outcome: classify_status(status),
                status: Some(status),
                detail: clean_detail(&body),
            }
        }
        Err(e) if e.is_timeout() => unreachable("timed out"),
        Err(e) if e.is_connect() => unreachable("connection failed"),
        Err(_) => unreachable("request failed"),
    }
}

async fn store_result(db: &dyn IndexDb, now: i64, o: &TestOutcome) {
    let v = serde_json::json!({"at": now, "outcome": o.outcome, "status": o.status, "detail": o.detail});
    let _ = db.set_index_meta("last_selftest", &v.to_string()).await;
}

fn cooldown_ok(last: i64, now: i64, gap: i64) -> bool {
    now - last >= gap
}

fn what_it_means(outcome: &str) -> &'static str {
    match outcome {
        "accepted" => "The server accepted the test event on its public URL. The secret is right and the path reaches this server. It proves the reverse-proxy path only if your proxy adds X-Webhook-Secret itself; this test sent the header, so it cannot tell.",
        "rejected" => "The request was refused (401/403): the proxy blocks this caller (check the source-address rule) or the proxy's secret does not match BSMCP_WEBHOOK_SECRET.",
        "unreachable" => "The public URL could not be reached from this server: DNS, firewall, TLS, or the proxy is down.",
        _ => "Unexpected response. Check the proxy and server logs.",
    }
}

fn rel(now: i64, ts: i64) -> String {
    let d = (now - ts).max(0);
    match d {
        0..=89 => format!("{d}s ago"),
        90..=5399 => format!("{} min ago", d / 60),
        5400..=129_599 => format!("{} h ago", d / 3600),
        _ => format!("{} days ago", d / 86400),
    }
}

// --- Rendering ---

const PLACEHOLDER: &str = "<YOUR_BSMCP_WEBHOOK_SECRET>";

const NGINX: &str = "location = /webhooks/bookstack {\n  allow 127.0.0.1;\n  allow ::1;\n  deny all;\n  proxy_pass http://127.0.0.1:8080;\n  proxy_set_header X-Webhook-Secret \"<YOUR_BSMCP_WEBHOOK_SECRET>\";\n  proxy_set_header Host $host;\n}";
const CADDY: &str = "@bsmcp_webhook_ok {\n  path /webhooks/bookstack\n  remote_ip 127.0.0.1 ::1\n}\nhandle @bsmcp_webhook_ok {\n  reverse_proxy 127.0.0.1:8080 {\n    header_up X-Webhook-Secret \"<YOUR_BSMCP_WEBHOOK_SECRET>\"\n  }\n}\n@bsmcp_webhook_other path /webhooks/bookstack\nhandle @bsmcp_webhook_other {\n  respond 403\n}";
const APACHE: &str = "<Location \"/webhooks/bookstack\">\n  Require ip 127.0.0.1 ::1\n  RequestHeader set X-Webhook-Secret \"<YOUR_BSMCP_WEBHOOK_SECRET>\"\n</Location>";

fn pre(title: &str, code: &str) -> String {
    format!("<h3>{title}</h3><pre><code>{}</code></pre>", esc(code))
}

fn health_line(s: &Snapshot) -> (&'static str, &'static str, &'static str) {
    match s.health() {
        Health::Working => ("st-succeeded", "Working", "Webhooks are arriving."),
        Health::NeverReceived => (
            "st-none",
            "Never received",
            "No accepted webhook yet. Follow the setup below, then edit a page in BookStack.",
        ),
        Health::Stale => (
            "warn",
            "Stale",
            "No accepted webhook recently. Quiet wiki, or the webhook stopped arriving.",
        ),
        Health::Rejecting => (
            "bad",
            "Rejecting",
            "Webhooks reach the server but are refused: usually the proxy does not add X-Webhook-Secret, or the secret differs.",
        ),
    }
}

/// Page body. `public_url` is the configured webhook URL; `last_test` the
/// stored self-test JSON. Contains no secret: it is never an input.
pub fn render_body(s: &Snapshot, public_url: Option<&str>, last_test: Option<&str>) -> String {
    let (class, label, text) = health_line(s);
    let mut h = String::from("<h1>Webhooks</h1>");
    h.push_str(&format!(
        r#"<p><span class="st {class}">{label}</span> {}</p>"#,
        esc(text)
    ));
    if s.delta_covering() {
        h.push_str(r#"<p class="warn">Webhooks are not arriving, the delta walk is covering for them: it found changed pages in the last 24 h and no webhook was accepted in that time.</p>"#);
    }
    let when = |t: Option<i64>| t.map_or("never".to_string(), |t| rel(s.now, t));
    h.push_str(r#"<h2>Health</h2><table class="kv"><tbody>"#);
    let event = if s.last_event.is_empty() {
        String::new()
    } else {
        format!(" ({})", esc(&s.last_event))
    };
    for (k, v) in [
        ("Last accepted", format!("{}{event}", when(s.last_accepted))),
        ("Last rejected", when(s.last_rejected)),
        ("Accepted today (UTC)", s.accepted_today.to_string()),
        (
            "Accepted, last 7 days (UTC days)",
            s.accepted_window.to_string(),
        ),
        (
            "Delta walk found unseen changes",
            when(s.last_delta_changed),
        ),
    ] {
        h.push_str(&format!(r#"<tr><th scope="row">{k}</th><td>{v}</td></tr>"#));
    }
    h.push_str("</tbody></table>");
    h.push_str(&format!(r#"<p class="help">Stale after {} days without an accepted event, or when the delta walk covers for missing webhooks. Self-test events are recorded separately and never count here.</p>"#, STALE_AFTER_SECS / 86_400));

    h.push_str("<h2>Self-test</h2>");
    match public_url {
        Some(u) => h.push_str(&format!(r#"<p>Sends a marked test event to this server's own public webhook URL (from configuration). It creates no index job.</p><p class="warn">The test sends your real webhook secret in the X-Webhook-Secret header to <code>{}</code>. If BSMCP_PUBLIC_DOMAIN is mistyped or points at a host you do not control, that host receives the secret: check the URL first.</p><form method="post" action="/webhooks/test"><button type="submit">Run self-test</button></form>"#, esc(u))),
        None => h.push_str(r#"<p class="warn">BSMCP_PUBLIC_DOMAIN is not set, so there is no public URL to test.</p>"#),
    }
    if let Some(v) = last_test.and_then(|t| serde_json::from_str::<serde_json::Value>(t).ok()) {
        let outcome = v["outcome"].as_str().unwrap_or("other");
        let status = v["status"]
            .as_u64()
            .map_or(String::new(), |n| format!(" (HTTP {n})"));
        let at = v["at"].as_i64().map_or("-".to_string(), |t| rel(s.now, t));
        h.push_str(&format!(
            r#"<p>Last self-test: <strong>{}</strong>{status}, {at}.</p><p class="sub">{}</p>"#,
            esc(outcome),
            esc(what_it_means(outcome)),
        ));
        let detail = v["detail"].as_str().unwrap_or("");
        if !detail.is_empty() {
            h.push_str(&format!(
                r#"<p class="sub">Response: {}</p>"#,
                esc(&detail.chars().take(DETAIL_MAX).collect::<String>())
            ));
        }
    }

    h.push_str("<h2>Setup</h2>");
    h.push_str(r#"<p>BookStack has no API for webhooks and its form cannot send headers: create it in BookStack (Settings, Webhooks) and let your reverse proxy add the secret header.</p>"#);
    let url = public_url.map_or(
        "https://YOUR-MCP-HOST/webhooks/bookstack (set BSMCP_PUBLIC_DOMAIN to see the exact URL)"
            .to_string(),
        str::to_string,
    );
    h.push_str(&format!(
        r#"<table class="kv"><tbody><tr><th scope="row">Name</th><td><code>BookStack MCP</code></td></tr><tr><th scope="row">Endpoint URL</th><td><code>{}</code></td></tr><tr><th scope="row">Events</th><td>Page Create, Page Update, Page Delete</td></tr><tr><th scope="row">Timeout</th><td>a few seconds</td></tr><tr><th scope="row">Active</th><td>on</td></tr></tbody></table>"#,
        esc(&url)
    ));
    h.push_str(&format!(r#"<p class="warn">/webhooks/bookstack must stay reachable by BookStack even when /settings is restricted by BSMCP_SETTINGS_ALLOWED_IPS: that allowlist does not cover it, so do not apply the same restriction to this path in the proxy.</p><p>Replace <code>{}</code> with your BSMCP_WEBHOOK_SECRET in the proxy file only. Add the header only for requests coming from BookStack (the snippets restrict by source address); see docs/OPERATIONS.md.</p>"#, esc(PLACEHOLDER)));
    h.push_str(&pre("nginx", NGINX));
    h.push_str(&pre("Caddy", CADDY));
    h.push_str(&pre("Apache", APACHE));
    h
}

// --- Handlers ---

async fn gate(state: &AppState, headers: &HeaderMap) -> Option<Response> {
    let feat = Features::of(state);
    if !settings_ui::has_valid_session(headers, &state.settings_sessions).await {
        return Some(admin_ui::unauthorized_session(feat));
    }
    if !feat.webhooks {
        return Some(notice(
            StatusCode::NOT_FOUND,
            feat,
            "Not applicable",
            "<p>Webhooks apply to the BookStack backend with semantic search enabled.</p>",
        ));
    }
    if crate::status_system::session_admin(state, headers).await != Some(true) {
        return Some(admin_ui::forbidden(feat));
    }
    None
}

pub async fn handle_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(r) = gate(&state, &headers).await {
        return r;
    }
    let now = crate::status_system::now();
    let snap = load_snapshot(state.index_db.as_ref(), now).await;
    let last = state
        .index_db
        .get_index_meta("last_selftest")
        .await
        .ok()
        .flatten();
    let body = render_body(
        &snap,
        public_webhook_url(&state.known_urls).as_deref(),
        last.as_deref(),
    );
    respond(
        StatusCode::OK,
        page(
            Some("/webhooks"),
            Features::of(&state),
            "Webhooks",
            "",
            &body,
        ),
    )
}

/// `POST /webhooks/test`: settings session + same Origin + admin, one run at a
/// time, global cooldown. The target comes from configuration only.
pub async fn handle_self_test(State(state): State<AppState>, headers: HeaderMap) -> Response {
    static RUNNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    static LAST_RUN: AtomicI64 = AtomicI64::new(0);
    let feat = Features::of(&state);
    let cookie_ok = settings_ui::has_valid_session(&headers, &state.settings_sessions).await;
    if let Some(r) = admin_ui::mutation_gate(false, cookie_ok, &headers, &state.known_urls, feat) {
        return r;
    }
    if let Some(r) = gate(&state, &headers).await {
        return r;
    }
    let (Some(url), Some(sem)) = (
        public_webhook_url(&state.known_urls),
        state.semantic.as_ref(),
    ) else {
        return notice(
            StatusCode::CONFLICT,
            feat,
            "No public URL",
            "<p>Set BSMCP_PUBLIC_DOMAIN to test the public webhook URL.</p>",
        );
    };
    // Under test, wait instead of answering "Busy": parallel tests share this static.
    let guard = if cfg!(test) {
        Ok(RUNNING.lock().await)
    } else {
        RUNNING.try_lock()
    };
    let Ok(_guard) = guard else {
        return notice(
            StatusCode::TOO_MANY_REQUESTS,
            feat,
            "Busy",
            "<p>A self-test is already running.</p>",
        );
    };
    let now = crate::status_system::now();
    // The statics are shared by parallel tests, so the gap is off under test.
    let gap = if cfg!(test) {
        0
    } else {
        SELFTEST_COOLDOWN_SECS
    };
    if !cooldown_ok(LAST_RUN.load(Ordering::Relaxed), now, gap) {
        return notice(
            StatusCode::TOO_MANY_REQUESTS,
            feat,
            "Too fast",
            &format!("<p>Wait {SELFTEST_COOLDOWN_SECS} seconds between self-tests.</p>"),
        );
    }
    LAST_RUN.store(now, Ordering::Relaxed);
    let o = run_self_test(&url, sem.webhook_secret()).await;
    tracing::info!(outcome = o.outcome, status = ?o.status, "webhook_self_test");
    store_result(state.index_db.as_ref(), now, &o).await;
    redirect("/webhooks")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_ui::test_util::assert_clean;
    use axum::response::IntoResponse;

    const NOW: i64 = 1_800_000_000;

    fn snap(accepted: Option<i64>, rejected: Option<i64>, delta: Option<i64>) -> Snapshot {
        Snapshot {
            now: NOW,
            last_accepted: accepted,
            last_rejected: rejected,
            last_delta_changed: delta,
            ..Default::default()
        }
    }

    #[test]
    fn never_received() {
        assert_eq!(snap(None, None, None).health(), Health::NeverReceived);
    }

    #[test]
    fn working_when_recent_accept() {
        assert_eq!(snap(Some(NOW - 3600), None, None).health(), Health::Working);
    }

    #[test]
    fn stale_after_threshold_not_before() {
        let edge = Some(NOW - STALE_AFTER_SECS);
        assert_eq!(snap(edge, None, None).health(), Health::Working);
        let past = Some(NOW - STALE_AFTER_SECS - 1);
        assert_eq!(snap(past, None, None).health(), Health::Stale);
    }

    #[test]
    fn rejecting_when_newer_rejection_is_recent() {
        assert_eq!(
            snap(Some(NOW - 7200), Some(NOW - 60), None).health(),
            Health::Rejecting
        );
        // Never accepted, only rejected.
        assert_eq!(snap(None, Some(NOW - 60), None).health(), Health::Rejecting);
        // A later accept supersedes the rejection.
        assert_eq!(
            snap(Some(NOW - 10), Some(NOW - 60), None).health(),
            Health::Working
        );
        // An old rejection no longer counts.
        let old = Some(NOW - REJECT_RECENT_SECS - 1);
        assert_eq!(snap(None, old, None).health(), Health::NeverReceived);
    }

    #[test]
    fn delta_walk_covering_for_missing_webhooks_is_stale() {
        // Webhook 2 days ago, delta found changes an hour ago: covering.
        let s = snap(Some(NOW - 2 * 86_400), None, Some(NOW - 3600));
        assert!(s.delta_covering());
        assert_eq!(s.health(), Health::Stale);
        // Webhook inside the window: not covering.
        let s = snap(Some(NOW - 3600), None, Some(NOW - 1800));
        assert!(!s.delta_covering());
        assert_eq!(s.health(), Health::Working);
        // Old delta finding: not covering.
        let s = snap(
            Some(NOW - 2 * 86_400),
            None,
            Some(NOW - DELTA_WINDOW_SECS - 1),
        );
        assert!(!s.delta_covering());
        // Never received + delta changes: covering, state stays "never received".
        let s = snap(None, None, Some(NOW - 60));
        assert!(s.delta_covering());
        assert_eq!(s.health(), Health::NeverReceived);
    }

    #[test]
    fn cooldown_blocks_until_the_gap_has_passed() {
        assert!(!cooldown_ok(NOW, NOW + 9, SELFTEST_COOLDOWN_SECS));
        assert!(cooldown_ok(NOW, NOW + 10, SELFTEST_COOLDOWN_SECS));
    }

    #[test]
    fn status_codes_map_to_outcomes() {
        assert_eq!(classify_status(202), "accepted");
        assert_eq!(classify_status(401), "rejected");
        assert_eq!(classify_status(403), "rejected");
        assert_eq!(classify_status(502), "other");
    }

    #[test]
    fn url_comes_from_public_https_config_only() {
        let urls = vec![
            "http://internal:8080".into(),
            "https://mcp.example.com".into(),
        ];
        assert_eq!(
            public_webhook_url(&urls).as_deref(),
            Some("https://mcp.example.com/webhooks/bookstack")
        );
        assert_eq!(public_webhook_url(&["http://internal:8080".into()]), None);
        assert_eq!(public_webhook_url(&[]), None);
    }

    fn temp_db() -> bsmcp_db_sqlite::SqliteDb {
        let path = std::env::temp_dir().join(format!("bsmcp-wh-{}.db", uuid::Uuid::new_v4()));
        bsmcp_db_sqlite::SqliteDb::open(&path, "test-encryption-key-thirty-two-chars-long")
    }

    #[tokio::test]
    async fn counters_and_snapshot_round_trip_over_the_window() {
        let db = temp_db();
        bump_accepted(&db, NOW).await;
        bump_accepted(&db, NOW).await;
        bump_accepted(&db, NOW - 3 * 86_400).await;
        bump_accepted(&db, NOW - COUNT_DAYS * 86_400).await; // outside window
        db.set_index_meta("last_webhook_at", &(NOW - 5).to_string())
            .await
            .unwrap();
        db.set_index_meta("last_delta_changed_at", "not-a-number")
            .await
            .unwrap();
        let s = load_snapshot(&db, NOW).await;
        assert_eq!((s.accepted_today, s.accepted_window), (2, 3));
        assert_eq!(s.last_accepted, Some(NOW - 5));
        assert_eq!(s.last_delta_changed, None, "garbage is ignored");
    }

    #[test]
    fn page_is_clean_escapes_hostile_values_and_has_no_secret() {
        let secret = "s3cr3t-DISTINCT-0123456789";
        let mut s = snap(Some(NOW - 5), Some(NOW - 1), Some(NOW - 1));
        s.last_event = "<img src=x onerror=alert(1)>".into();
        let test = serde_json::json!({"at": NOW, "outcome": "<b>x</b>", "status": 403,
            "detail": "<script>alert(1)</script>"})
        .to_string();
        let body = render_body(
            &s,
            Some("https://mcp.example.com/webhooks/bookstack"),
            Some(&test),
        );
        let h = page(Some("/webhooks"), Features::ALL, "Webhooks", "", &body);
        assert_clean(&h);
        assert!(!h.contains("<b>x") && !h.contains("<img src=x"));
        assert!(!h.contains(secret));
        assert!(h.contains("&lt;YOUR_BSMCP_WEBHOOK_SECRET&gt;"));
        assert!(h.contains("https://mcp.example.com/webhooks/bookstack"));
        assert!(h.contains("sends your real webhook secret"));
        for name in ["nginx", "Caddy", "Apache", "BSMCP_SETTINGS_ALLOWED_IPS"] {
            assert!(h.contains(name), "{name}");
        }
        // No public domain: no test button, no panic.
        let b = render_body(&s, None, None);
        assert!(!b.contains("/webhooks/test") && b.contains("BSMCP_PUBLIC_DOMAIN"));
    }

    #[test]
    fn snippets_use_only_the_placeholder() {
        for s in [NGINX, CADDY, APACHE] {
            assert!(s.contains(PLACEHOLDER));
        }
    }

    #[test]
    fn detail_is_truncated_and_control_free() {
        let d = clean_detail(&[b'a'; 1000]);
        assert_eq!(d.len(), DETAIL_MAX);
        assert_eq!(clean_detail(b"a\x00b\nc"), "abc");
    }

    /// Stand-in for the public URL: records what it was sent.
    async fn serve(
        status: u16,
        redirect_to: Option<&'static str>,
    ) -> (
        String,
        std::sync::Arc<std::sync::Mutex<Vec<(Option<String>, String)>>>,
    ) {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let s2 = seen.clone();
        let app = axum::Router::new().route(
            "/webhooks/bookstack",
            axum::routing::post(move |h: HeaderMap, body: String| {
                let s2 = s2.clone();
                async move {
                    let sec = h
                        .get("x-webhook-secret")
                        .and_then(|v| v.to_str().ok())
                        .map(String::from);
                    s2.lock().unwrap().push((sec, body));
                    match redirect_to {
                        Some(to) => (StatusCode::FOUND, [(header::LOCATION, to)], String::new())
                            .into_response(),
                        None => (StatusCode::from_u16(status).unwrap(), "body".to_string())
                            .into_response(),
                    }
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/webhooks/bookstack", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (url, seen)
    }

    #[tokio::test]
    async fn self_test_sends_marked_event_with_header_and_maps_results() {
        let (url, seen) = serve(202, None).await;
        let o = run_self_test(&url, "the-secret").await;
        assert_eq!((o.outcome, o.status), ("accepted", Some(202)));
        let got = seen.lock().unwrap().clone();
        assert_eq!(got[0].0.as_deref(), Some("the-secret"));
        assert!(got[0].1.contains(SELFTEST_EVENT));
        let (url, _) = serve(401, None).await;
        assert_eq!(run_self_test(&url, "x").await.outcome, "rejected");
    }

    #[tokio::test]
    async fn self_test_does_not_follow_redirects_and_reports_unreachable() {
        let (target, seen_target) = serve(202, None).await;
        let leaked: &'static str = Box::leak(target.into_boxed_str());
        let (url, _) = serve(302, Some(leaked)).await;
        let o = run_self_test(&url, "the-secret").await;
        assert_eq!((o.outcome, o.status), ("other", Some(302)));
        assert!(seen_target.lock().unwrap().is_empty(), "redirect followed");
        let o = run_self_test("http://127.0.0.1:1/webhooks/bookstack", "x").await;
        assert_eq!((o.outcome, o.status), ("unreachable", None));
        assert!(
            !o.detail.contains("127.0.0.1"),
            "raw error leaked: {}",
            o.detail
        );
    }

    // --- End to end through the real routes ---

    use bsmcp_common::backend::{BackendConfig, BackendKind};
    use bsmcp_common::db::{DbBackend, SemanticDb};
    use std::sync::Arc;

    const SECRET: &str = "distinct-webhook-secret-XYZ-12345";

    struct Env {
        base: String,
        cookie: String,
        db: Arc<bsmcp_db_sqlite::SqliteDb>,
    }

    /// Real `status_routes` + `/webhooks/bookstack` on one listener. The fake
    /// BookStack answers `/api/users` 200 (admin) or 403 (not admin).
    async fn env(kind: BackendKind, admin: bool, token: &str, known: Vec<String>) -> Env {
        let bs = axum::Router::new().route(
            "/api/users",
            axum::routing::get(move || async move {
                if admin {
                    (StatusCode::OK, "{\"data\":[]}")
                } else {
                    (StatusCode::FORBIDDEN, "{}")
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bs_url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, bs).await.unwrap() });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let db = Arc::new(bsmcp_db_sqlite::SqliteDb::open(
            &std::env::temp_dir().join(format!("bsmcp-whe-{}.db", uuid::Uuid::new_v4())),
            "test-encryption-key-thirty-two-chars-long",
        ));
        db.init_semantic_tables().await.unwrap();
        let sem = Arc::new(crate::semantic::SemanticState::new(
            db.clone() as Arc<dyn SemanticDb>,
            db.clone() as Arc<dyn DbBackend>,
            db.clone(),
            "http://127.0.0.1:1".into(),
            SECRET.into(),
        ));
        let mut known = known;
        known.push(base.clone()); // Origin check: same-origin requests pass
        let state = AppState::new(
            BackendConfig::new(kind, &bs_url, None),
            db.clone(),
            db.clone(),
            known,
            None,
            std::path::PathBuf::new(),
            Some(sem),
            Arc::new(bsmcp_common::time::TimezoneConfig::from_env()),
            5,
        );
        let sid =
            settings_ui::issue_settings_session(&state.settings_sessions, token, "s", false).await;
        let app = crate::status_routes(&state)
            .route(
                "/webhooks/bookstack",
                axum::routing::post(crate::handle_webhook),
            )
            .with_state(state);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap()
        });
        Env {
            base,
            cookie: format!("{}={sid}", settings_ui::SETTINGS_COOKIE_NAME),
            db,
        }
    }

    async fn req(
        method: reqwest::Method,
        url: String,
        cookie: Option<&str>,
        origin: Option<&str>,
    ) -> (u16, String) {
        let c = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let mut r = c.request(method, url);
        if let Some(v) = cookie {
            r = r.header("cookie", v);
        }
        if let Some(v) = origin {
            r = r.header("origin", v);
        }
        let r = r.send().await.unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    }

    #[tokio::test]
    async fn self_test_event_creates_no_job_and_is_not_a_real_event() {
        let e = env(BackendKind::BookStack, true, "tok-job", vec![]).await;
        let c = reqwest::Client::new();
        let url = format!("{}/webhooks/bookstack", e.base);
        let o = run_self_test(&url, SECRET).await;
        assert_eq!(o.outcome, "accepted");
        assert!(
            e.db.list_index_jobs(50).await.unwrap().is_empty(),
            "no index job"
        );
        assert_eq!(e.db.get_index_meta("last_webhook_at").await.unwrap(), None);
        assert_eq!(load_snapshot(e.db.as_ref(), NOW).await.accepted_window, 0);
        // A wrong secret on the same URL is rejected (and recorded as such).
        assert_eq!(run_self_test(&url, "wrong").await.outcome, "rejected");
        // A real event is recorded and counted.
        let r = c
            .post(&url)
            .header("x-webhook-secret", SECRET)
            .body(r#"{"event":"page_update","related_item":{"id":7}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 202);
        assert!(e
            .db
            .get_index_meta("last_webhook_at")
            .await
            .unwrap()
            .is_some());
        let now = crate::status_system::now();
        assert_eq!(load_snapshot(e.db.as_ref(), now).await.accepted_today, 1);
    }

    #[tokio::test]
    async fn page_and_self_test_are_admin_only_and_csrf_gated() {
        let known = vec!["https://127.0.0.1:1".to_string()];
        // Not an admin: the page and the POST are refused.
        let e = env(BackendKind::BookStack, false, "tok-na", known.clone()).await;
        let (st, _) = req(
            reqwest::Method::GET,
            format!("{}/webhooks", e.base),
            Some(&e.cookie),
            None,
        )
        .await;
        assert_eq!(st, 403);
        let (st, _) = req(
            reqwest::Method::POST,
            format!("{}/webhooks/test", e.base),
            Some(&e.cookie),
            Some(&e.base),
        )
        .await;
        assert_eq!(st, 403);
        // Anonymous.
        let (st, _) = req(
            reqwest::Method::GET,
            format!("{}/webhooks", e.base),
            None,
            None,
        )
        .await;
        assert_eq!(st, 401);
        let (st, _) = req(
            reqwest::Method::POST,
            format!("{}/webhooks/test", e.base),
            None,
            Some(&e.base),
        )
        .await;
        assert_eq!(st, 401);

        // Admin: CSRF gate first.
        let e = env(BackendKind::BookStack, true, "tok-ad", known).await;
        let post = format!("{}/webhooks/test", e.base);
        for origin in [Some("https://evil.example.com"), None] {
            let (st, _) = req(reqwest::Method::POST, post.clone(), Some(&e.cookie), origin).await;
            assert_eq!(st, 403, "{origin:?}");
        }
        // Same origin: runs against the CONFIGURED url (https://127.0.0.1:1, dead),
        // stores the result, redirects; the page shows it without the raw error/URL.
        let (st, _) = req(
            reqwest::Method::POST,
            post.clone(),
            Some(&e.cookie),
            Some(&e.base),
        )
        .await;
        assert_eq!(st, 303);
        let (st, body) = req(
            reqwest::Method::GET,
            format!("{}/webhooks", e.base),
            Some(&e.cookie),
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert_clean(&body);
        assert!(
            body.contains("unreachable") && body.contains("Never received"),
            "{body}"
        );
        assert!(body.contains("https://127.0.0.1:1/webhooks/bookstack"));
        assert!(!body.contains(SECRET));
        assert!(e.db.list_index_jobs(50).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn stats_and_webhooks_refuse_bearer_alone_even_for_admin() {
        let e = env(BackendKind::BookStack, true, "tok-bear", vec![]).await;
        let c = reqwest::Client::new();
        for path in ["/webhooks", "/stats"] {
            let url = format!("{}{path}", e.base);
            let r = c
                .get(&url)
                .header("authorization", "Bearer id:secret")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 401, "{path} bearer only");
            let (st, _) = req(reqwest::Method::GET, url, Some(&e.cookie), None).await;
            assert_eq!(st, 200, "{path} cookie admin");
        }
    }

    #[tokio::test]
    async fn self_test_target_ignores_request_input() {
        // The only listener is the one a hostile request would point at.
        let (hit_url, seen) = serve(202, None).await;
        let known = vec!["https://127.0.0.1:1".to_string()];
        let e = env(BackendKind::BookStack, true, "tok-ssrf", known).await;
        let c = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let r = c
            .post(format!(
                "{}/webhooks/test?url={hit_url}&target={hit_url}",
                e.base
            ))
            .header("cookie", &e.cookie)
            .header("origin", &e.base)
            .header("x-forwarded-host", "127.0.0.1")
            .header("x-forwarded-proto", "http")
            .body(format!("url={hit_url}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 303);
        assert!(
            seen.lock().unwrap().is_empty(),
            "request input chose the target"
        );
    }

    #[tokio::test]
    async fn libstack_shows_not_applicable_and_hides_nav() {
        let e = env(BackendKind::LibStack, true, "tok-lib", vec![]).await;
        let (st, body) = req(
            reqwest::Method::GET,
            format!("{}/webhooks", e.base),
            Some(&e.cookie),
            None,
        )
        .await;
        assert_eq!(st, 404);
        assert!(body.contains("Not applicable"));
        assert!(!body.contains(r#"href="/webhooks""#), "nav row hidden");
        assert_clean(&body);
        let (st, _) = req(
            reqwest::Method::POST,
            format!("{}/webhooks/test", e.base),
            Some(&e.cookie),
            Some(&e.base),
        )
        .await;
        assert_eq!(st, 404);
    }
}
