//! Admin Statistics page (issue #47) and the in-process search counters
//! behind it.
//!
//! Search counters are numbers only (call count per mode, zero-result count,
//! a fixed latency histogram) in 24 hourly buckets held in memory. Query text
//! and identities are never an input, so none can be stored. They reset on
//! restart (documented trade-off: no schema, identical on SQLite and
//! PostgreSQL). Index/embedder figures come from the existing DB traits.

use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use bsmcp_common::db::IndexDb;
use bsmcp_common::embed_failures::{self, FailedPage};

use crate::admin_ui::{esc, forbidden, page, respond, unauthorized, Features};
use crate::login_guard::GuardStats;
use crate::sse::AppState;
use crate::status_system::{ago, caller_credentials, is_admin};

const HOURS: usize = 24;
const HOUR_SECS: i64 = 3600;
/// Upper bounds (ms) of the latency histogram; one extra slot for overflow.
const LAT_BOUNDS_MS: [u64; 9] = [25, 50, 100, 200, 400, 800, 1600, 3200, 6400];
const LAT_SLOTS: usize = LAT_BOUNDS_MS.len() + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Standard,
    Rerank,
    Precision,
}

#[derive(Clone, Copy, Default)]
struct Bucket {
    hour: i64,
    calls: [u64; 3],
    zero: u64,
    lat: [u64; LAT_SLOTS],
}

#[derive(Default)]
pub struct SearchStats {
    buckets: Mutex<[Bucket; HOURS]>,
}

#[derive(Debug, PartialEq)]
pub struct Snapshot {
    /// standard, rerank, precision
    pub calls: [u64; 3],
    pub total: u64,
    pub zero: u64,
    /// Upper bound of the histogram slot holding the percentile; `u64::MAX` = above the last bound.
    pub p50_ms: Option<u64>,
    pub p95_ms: Option<u64>,
}

impl SearchStats {
    pub fn record(&self, now: i64, kind: Kind, ms: u64, results: usize) {
        let hour = now.div_euclid(HOUR_SECS);
        let mut g = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let b = &mut g[hour.rem_euclid(HOURS as i64) as usize];
        if b.hour != hour {
            *b = Bucket {
                hour,
                ..Bucket::default()
            };
        }
        b.calls[kind as usize] += 1;
        b.zero += u64::from(results == 0);
        let slot = LAT_BOUNDS_MS
            .iter()
            .position(|&u| ms <= u)
            .unwrap_or(LAT_SLOTS - 1);
        b.lat[slot] += 1;
    }

    /// Totals over the last 24 hourly buckets ending at `now`.
    pub fn snapshot(&self, now: i64) -> Snapshot {
        let hour = now.div_euclid(HOUR_SECS);
        let g = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let (mut calls, mut zero, mut lat) = ([0u64; 3], 0, [0u64; LAT_SLOTS]);
        for b in g
            .iter()
            .filter(|b| b.hour > hour - HOURS as i64 && b.hour <= hour)
        {
            (0..3).for_each(|i| calls[i] += b.calls[i]);
            zero += b.zero;
            (0..LAT_SLOTS).for_each(|i| lat[i] += b.lat[i]);
        }
        let total: u64 = calls.iter().sum();
        let pct = |p: u64| {
            if total == 0 {
                return None;
            }
            let rank = (total * p).div_ceil(100).max(1);
            let mut acc = 0;
            for (i, n) in lat.iter().enumerate() {
                acc += n;
                if acc >= rank {
                    return Some(LAT_BOUNDS_MS.get(i).copied().unwrap_or(u64::MAX));
                }
            }
            None
        };
        Snapshot {
            calls,
            total,
            zero,
            p50_ms: pct(50),
            p95_ms: pct(95),
        }
    }
}

pub fn global() -> &'static SearchStats {
    static S: OnceLock<SearchStats> = OnceLock::new();
    S.get_or_init(Default::default)
}

const ADMIN_LOGIN_KEY: &str = "last_admin_login_at";

/// Remember when an admin last opened a settings session: a timestamp only,
/// no identity, address or token. Best effort.
pub async fn record_admin_login(db: &dyn IndexDb) {
    let _ = db
        .set_index_meta(ADMIN_LOGIN_KEY, &now_secs().to_string())
        .await;
}

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// --- Rendering ---

/// Everything the page shows, already fetched. Strings are escaped on render.
pub struct Data {
    pub pages: i64,
    pub chunks: i64,
    pub last_full_walk: Option<String>,
    pub last_delta_walk: Option<String>,
    pub queue_pending: usize,
    pub queue_running: usize,
    pub failed_jobs: usize,
    pub failed_pages: Vec<FailedPage>,
    pub last_admin_login: Option<String>,
    pub embedder: Option<EmbedderInfo>,
    pub recent_errors: Vec<String>,
    /// Embedder process errors from `/health`: (unix time, fixed label), newest first.
    pub embedder_errors: Vec<(i64, String)>,
    pub search: Snapshot,
    pub security: GuardStats,
}

pub struct EmbedderInfo {
    pub provider: String,
    pub model: String,
    pub dims: i64,
    pub batch_size: i64,
    pub state: String,
}

fn kv(label: &str, value: &str) -> String {
    format!(r#"<tr><th scope="row">{label}</th><td class="num">{value}</td></tr>"#)
}

fn ms(v: Option<u64>) -> String {
    match v {
        None => "-".into(),
        Some(u64::MAX) => format!("&gt; {} ms", LAT_BOUNDS_MS[LAT_BOUNDS_MS.len() - 1]),
        Some(n) => format!("&le; {n} ms"),
    }
}

pub fn render_body(d: &Data) -> String {
    let when = |v: &Option<String>| v.as_deref().map(ago).unwrap_or_else(|| "never".into());
    let s = &d.search;
    let zero_rate = if s.total == 0 {
        "-".into()
    } else {
        format!("{:.1}%", s.zero as f64 * 100.0 / s.total as f64)
    };
    let emb = match &d.embedder {
        Some(e) => [
            kv("Provider", &esc(&e.provider)),
            kv("Model", &esc(&e.model)),
            kv("Dimensions", &e.dims.to_string()),
            kv(
                "Batch size in effect",
                &if e.batch_size > 0 {
                    e.batch_size.to_string()
                } else {
                    "-".into()
                },
            ),
            kv("State", &esc(&e.state)),
        ]
        .concat(),
        None => kv("Embedder", r#"<span class="bad">unreachable</span>"#),
    };
    let errors = if d.recent_errors.is_empty() {
        r#"<p class="muted">No recent job errors.</p>"#.to_string()
    } else {
        let items: String = d
            .recent_errors
            .iter()
            .map(|e| format!("<li>{}</li>", esc(e)))
            .collect();
        format!("<h3>Recent job errors</h3><ul>{items}</ul>")
    };
    let embedder_errors = if d.embedder_errors.is_empty() {
        r#"<p class="muted">No embedder errors since it started.</p>"#.to_string()
    } else {
        let items: String = d
            .embedder_errors
            .iter()
            .map(|(at, k)| format!("<li>{}: {}</li>", ago(&at.to_string()), esc(k)))
            .collect();
        format!("<h3>Recent embedder errors (since it started)</h3><ul>{items}</ul>")
    };
    let failed_pages = if d.failed_pages.is_empty() {
        r#"<p class="muted">No pages are failing to embed.</p>"#.to_string()
    } else {
        let items: String = d
            .failed_pages
            .iter()
            .take(10)
            .map(|f| {
                format!(
                    "<li>Page {}: {}, {}</li>",
                    f.page_id,
                    esc(&f.reason),
                    ago(&f.at.to_string())
                )
            })
            .collect();
        format!("<h3>Pages that failed to embed</h3><ul>{items}</ul>")
    };
    let g = &d.security;
    format!(
        r#"<h1>Statistics</h1>
<p class="lede">Operational numbers only. Search counters cover the last 24 hours, count successful calls only (errors are not recorded), are kept in memory and reset on restart; no query text is stored.</p>
<h2>Index</h2>
<table class="kv"><tbody>
{}{}{}{}{}{}{}</tbody></table>
{failed_pages}
<h2>Search (last 24 h, successful calls only)</h2>
<table class="kv"><tbody>
{}{}{}{}{}{}{}</tbody></table>
<h2>Embedder</h2>
<table class="kv"><tbody>{emb}</tbody></table>
{errors}
{embedder_errors}
<h2>Security</h2>
<table class="kv"><tbody>
{}{}{}{}</tbody></table>
<p class="help">Failed logins are an approximate 24 h count (hourly buckets), kept in memory (reset on restart). Throttle figures are a current snapshot per IP bucket. Addresses are not listed. Last admin sign-in is the last admin settings session opened (time only, stored in the database).</p>"#,
        kv("Indexed pages", &d.pages.to_string()),
        kv("Chunks", &d.chunks.to_string()),
        kv("Last full walk", &when(&d.last_full_walk)),
        kv("Last delta walk", &when(&d.last_delta_walk)),
        kv(
            "Queue depth",
            &format!("{} pending, {} running", d.queue_pending, d.queue_running)
        ),
        kv("Failed jobs awaiting retry", &d.failed_jobs.to_string()),
        kv("Pages failing to embed", &d.failed_pages.len().to_string()),
        kv("Calls: standard", &s.calls[0].to_string()),
        kv("Calls: rerank", &s.calls[1].to_string()),
        kv("Calls: precision", &s.calls[2].to_string()),
        kv("Zero-result rate", &zero_rate),
        kv("Latency p50", &ms(s.p50_ms)),
        kv("Latency p95", &ms(s.p95_ms)),
        kv("Total calls", &s.total.to_string()),
        kv("Failed logins (~24 h)", &g.failures_24h.to_string()),
        kv("Last admin sign-in", &when(&d.last_admin_login)),
        kv("IP buckets currently throttled", &g.blocked.to_string()),
        kv("IP buckets with recent failures", &g.failing.to_string()),
    )
}

// --- Handler ---

/// `GET /stats`: admin only; Bearer or settings cookie (same gate as `/status`).
pub async fn handle_stats(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let feat = Features::of(&state);
    if caller_credentials(&state, &headers).await.is_none() {
        return unauthorized(feat);
    }
    if !is_admin(&state, &headers).await {
        return forbidden(feat);
    }
    let Some(sem) = &state.semantic else {
        return forbidden(feat);
    };
    let st = sem.embedding_status().await.unwrap_or_default();
    let meta = |k: &'static str| {
        let db = state.index_db.clone();
        async move { db.get_index_meta(k).await.ok().flatten() }
    };
    let jobs = sem.list_jobs(10).await.unwrap_or_default();
    let index_jobs = state.index_db.list_index_jobs(10).await.unwrap_or_default();
    let count = |s: &str| {
        jobs.iter().filter(|j| j.status == s).count()
            + index_jobs.iter().filter(|j| j.status == s).count()
    };
    let failed_jobs = sem.failed_open_embed_job_count().await
        + state
            .index_db
            .list_failed_open_index_jobs()
            .await
            .map_or(0, |v| v.len());
    let recent_errors = jobs
        .iter()
        .filter_map(|j| j.error.clone())
        .chain(index_jobs.iter().filter_map(|j| j.error.clone()))
        .take(3)
        .map(|e| e.chars().take(200).collect())
        .collect();
    let health = sem.embedder_health().await;
    let embedder_errors = health
        .as_ref()
        .and_then(|h| h.get("recent_errors")?.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|e| {
                    Some((e.get("at")?.as_i64()?, e.get("kind")?.as_str()?.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    let embedder = health.map(|h| {
        let s = |p: &str| h.get(p).and_then(|v| v.as_str()).unwrap_or("-").to_string();
        let i = |p: &str| h.get(p).and_then(|v| v.as_i64()).unwrap_or(0);
        EmbedderInfo {
            provider: s("provider"),
            model: s("model"),
            dims: i("dimensions"),
            batch_size: i("batch_size"),
            state: h
                .pointer("/load/state")
                .and_then(|v| v.as_str())
                .unwrap_or("-")
                .to_string(),
        }
    });
    let data = Data {
        pages: st["total_indexed_pages"].as_i64().unwrap_or(0),
        chunks: st["total_chunks"].as_i64().unwrap_or(0),
        last_full_walk: meta("last_full_walk_at").await,
        last_delta_walk: meta("last_delta_walk_at").await,
        queue_pending: count("pending"),
        queue_running: count("running"),
        failed_jobs,
        failed_pages: meta(embed_failures::META_KEY)
            .await
            .map(|s| embed_failures::live(embed_failures::parse(&s), now_secs()))
            .unwrap_or_default(),
        last_admin_login: meta(ADMIN_LOGIN_KEY).await,
        embedder,
        recent_errors,
        embedder_errors,
        search: global().snapshot(now_secs()),
        security: state.authorize_guard.stats(std::time::Instant::now()),
    };
    respond(
        StatusCode::OK,
        page(Some("/stats"), feat, "Statistics", "", &render_body(&data)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_ui::test_util::assert_clean;
    use bsmcp_common::db::IndexDb;

    const T0: i64 = 1_000_000 * HOUR_SECS;

    #[test]
    fn counts_modes_zero_results_and_percentiles() {
        let s = SearchStats::default();
        for ms in [10, 10, 10, 10, 10, 10, 10, 10, 10, 9000] {
            s.record(T0, Kind::Precision, ms, 1);
        }
        s.record(T0, Kind::Standard, 30, 0);
        s.record(T0, Kind::Rerank, 30, 2);
        let x = s.snapshot(T0 + 5);
        assert_eq!(x.calls, [1, 1, 10]);
        assert_eq!((x.total, x.zero), (12, 1));
        assert_eq!(x.p50_ms, Some(25));
        assert_eq!(
            x.p95_ms,
            Some(u64::MAX),
            "overflow slot reported as above max"
        );
        assert_eq!(SearchStats::default().snapshot(T0).p50_ms, None);
    }

    #[test]
    fn window_rolls_over_after_24_hours_and_bucket_is_reused() {
        let s = SearchStats::default();
        s.record(T0, Kind::Standard, 10, 1);
        s.record(T0 + 3600, Kind::Standard, 10, 1);
        assert_eq!(s.snapshot(T0 + 3600).total, 2);
        // 24 h later the first bucket has aged out, the second has not.
        assert_eq!(s.snapshot(T0 + 24 * 3600).total, 1);
        assert_eq!(s.snapshot(T0 + 25 * 3600).total, 0);
        // Same slot, new hour: old data is replaced, not added to.
        s.record(T0 + 24 * 3600, Kind::Precision, 10, 1);
        let x = s.snapshot(T0 + 24 * 3600);
        assert_eq!((x.calls, x.total), ([1, 0, 1], 2));
    }

    #[test]
    fn storage_is_bounded_and_numeric_only() {
        // `record` takes a mode, a latency and a count: no text can reach the buckets,
        // and a million calls still occupy the same 24 fixed buckets.
        let s = SearchStats::default();
        for i in 0..10_000 {
            s.record(T0 + i, Kind::Standard, 5, 1);
        }
        assert_eq!(s.buckets.lock().unwrap().len(), HOURS);
    }

    fn data() -> Data {
        Data {
            pages: 5,
            chunks: 9,
            last_full_walk: Some("<b>x".into()),
            last_delta_walk: None,
            queue_pending: 1,
            queue_running: 2,
            failed_jobs: 3,
            failed_pages: vec![FailedPage {
                page_id: 38,
                at: 1,
                reason: "<b>payload".into(),
            }],
            last_admin_login: Some("1".into()),
            embedder_errors: vec![(1, "<i>timeout".into())],
            embedder: Some(EmbedderInfo {
                provider: "<script>".into(),
                model: "m".into(),
                dims: 384,
                batch_size: 32,
                state: "ready".into(),
            }),
            recent_errors: vec!["<img src=x onerror=alert(1)>".into()],
            search: SearchStats::default().snapshot(T0),
            security: GuardStats::default(),
        }
    }

    #[test]
    fn page_is_clean_escaped_and_marks_current() {
        let h = page(
            Some("/stats"),
            Features::ALL,
            "Statistics",
            "",
            &render_body(&data()),
        );
        assert_clean(&h);
        assert!(h.contains(r#"href="/stats" aria-current="page""#));
        assert!(h.contains("&lt;script&gt;") && h.contains("&lt;img src=x"));
        assert!(h.contains("Batch size in effect"));
        assert!(h.contains("Page 38: &lt;b&gt;payload"));
        assert!(h.contains("&lt;i&gt;timeout"));
        assert!(h.contains("Pages failing to embed</th><td class=\"num\">1<"));
        assert!(h.contains("Last admin sign-in") && h.contains("Failed logins (~24 h)"));
        let mut d = data();
        d.last_admin_login = None;
        d.failed_pages.clear();
        d.embedder_errors.clear();
        let h = render_body(&d);
        assert!(h.contains("Last admin sign-in</th><td class=\"num\">never"));
        assert!(h.contains("No pages are failing") && h.contains("No embedder errors"));
        // The worker has not reported a batch size (0 or absent): show "-", not 0.
        let mut d = data();
        d.embedder.as_mut().unwrap().batch_size = 0;
        assert!(render_body(&d).contains(r#"Batch size in effect</th><td class="num">-</td>"#));
        let mut d = data();
        d.embedder = None;
        assert!(render_body(&d).contains("unreachable"));
    }

    #[tokio::test]
    async fn admin_login_and_failed_pages_round_trip_on_sqlite() {
        let p = std::env::temp_dir().join(format!("bsmcp-stats-{}.db", uuid::Uuid::new_v4()));
        let db = bsmcp_db_sqlite::SqliteDb::open(&p, "test-encryption-key-thirty-two-chars-long");
        assert_eq!(db.get_index_meta(ADMIN_LOGIN_KEY).await.unwrap(), None);
        record_admin_login(&db).await;
        let t: i64 = db
            .get_index_meta(ADMIN_LOGIN_KEY)
            .await
            .unwrap()
            .unwrap()
            .parse()
            .unwrap();
        assert!(t > 1_700_000_000);
        let list = embed_failures::apply(vec![], &[], &[(7, "OpenAI 413 sk-SECRET".into())], t);
        db.set_index_meta(
            embed_failures::META_KEY,
            &serde_json::to_string(&list).unwrap(),
        )
        .await
        .unwrap();
        let raw = db
            .get_index_meta(embed_failures::META_KEY)
            .await
            .unwrap()
            .unwrap();
        assert!(!raw.contains("SECRET"), "raw error text is never stored");
        assert_eq!(embed_failures::parse(&raw)[0].reason, "payload too large");
    }

    #[tokio::test]
    async fn index_queries_run_on_sqlite() {
        // The page reads only trait methods shared by both backends (no backend SQL here).
        let p = std::env::temp_dir().join(format!("bsmcp-stats-{}.db", uuid::Uuid::new_v4()));
        let db = bsmcp_db_sqlite::SqliteDb::open(&p, "test-encryption-key-thirty-two-chars-long");
        let r = (
            db.get_index_meta("last_full_walk_at").await,
            db.list_failed_open_index_jobs().await,
            db.list_index_jobs(10).await,
        );
        assert!(r.0.is_ok() && r.1.is_ok() && r.2.is_ok());
    }
}
