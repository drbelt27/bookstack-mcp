//! "A newer release exists" notice for the admin UI (issue #49).
//!
//! Notice only: no download, no update, no container control.
//! - Asks the GitHub releases API for the latest release of one hardcoded
//!   repository, at most every `CHECK_INTERVAL` (6 h; 15 min after a failure), and caches the answer
//!   in memory.
//! - Sends nothing about this instance: fixed URL, generic User-Agent.
//! - `BSMCP_UPDATE_CHECK=false` (also `0`, `off`, `no`) turns it off: no task, no request.
//! - Any failure (network, status, garbage JSON) is logged at debug level
//!   without the response body and leaves the cache as it was.

use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use crate::admin_ui::esc;

const API_URL: &str = "https://api.github.com/repos/drbelt27/bookstack-mcp/releases/latest";
/// Release pages must live under this prefix on github.com.
const RELEASE_PATH_PREFIX: &str = "/drbelt27/bookstack-mcp/";
pub const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 3600);
/// Retry sooner after a failure than after a success.
const RETRY_INTERVAL: Duration = Duration::from_secs(15 * 60);
const MAX_ATTEMPTS: u32 = 2;
const MAX_BODY: usize = 256 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Latest {
    pub tag: String,
    pub url: String,
}

pub type Cache = Mutex<Option<Latest>>;

static CACHE: Cache = Mutex::new(None);

/// Enabled unless the variable is set to a "false" value.
pub fn enabled(var: Option<&str>) -> bool {
    !matches!(
        var.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("false" | "0" | "off" | "no")
    )
}

/// `(major, minor, patch, pre-release)` from `1.2.3`, `v1.2.3-rc.1` or `1.2.3+build`.
fn parse_version(v: &str) -> Option<([u64; 3], Option<&str>)> {
    let v = v.trim().trim_start_matches('v');
    let v = v.split('+').next()?; // build metadata never affects precedence
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let mut it = core.split('.').map(|p| p.parse::<u64>().ok());
    let out = [it.next()??, it.next()??, it.next()??];
    it.next().is_none().then_some((out, pre))
}

/// True when `latest` is strictly newer than `current`. A pre-release sorts
/// below its release (`1.0.0-rc1 < 1.0.0`); two pre-releases of the same core
/// compare as plain strings (simplified: `rc10 < rc2`). Unparseable input is "not newer".
pub fn is_newer(latest: &str, current: &str) -> bool {
    let (Some((l, lp)), Some((c, cp))) = (parse_version(latest), parse_version(current)) else {
        return false;
    };
    if l != c {
        return l > c;
    }
    match (lp, cp) {
        (None, Some(_)) => true,
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

/// Pull `tag_name` + `html_url` out of the API JSON. Rejects anything that is
/// not a short plain tag and an https github.com URL inside our repository.
pub fn parse_release(body: &str) -> Option<Latest> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let tag = v.get("tag_name")?.as_str()?;
    let url = v.get("html_url")?.as_str()?;
    let tag_ok = !tag.is_empty()
        && tag.len() <= 64
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'));
    let u = reqwest::Url::parse(url).ok()?;
    let url_ok = u.scheme() == "https"
        && u.host_str() == Some("github.com")
        && u.port().is_none()
        && u.username().is_empty()
        && u.path().starts_with(RELEASE_PATH_PREFIX);
    (tag_ok && url_ok).then(|| Latest {
        tag: tag.to_string(),
        url: u.to_string(),
    })
}

/// One refresh round (up to `MAX_ATTEMPTS` tries). `fetch` returns the response body.
/// Returns whether the cache now holds a valid release. A failure keeps the old value.
pub async fn refresh<F, Fut>(cache: &Cache, fetch: F) -> bool
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<String, String>>,
{
    for attempt in 1..=MAX_ATTEMPTS {
        match fetch().await {
            Ok(body) => match parse_release(&body) {
                Some(l) => {
                    *cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(l);
                    return true;
                }
                None => tracing::debug!(attempt, "update_check_unusable_response"),
            },
            Err(e) => tracing::debug!(attempt, error = %e, "update_check_failed"),
        }
    }
    false
}

/// GET `url`; the body is read in chunks and abandoned at `MAX_BODY`, so a hostile or
/// broken peer cannot make us buffer more than that.
async fn fetch(client: &reqwest::Client, url: &str) -> Result<String, String> {
    let mut r = client
        .get(url)
        .header("accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if !r.status().is_success() {
        // Redirects are disabled on the client, so a 3xx lands here too.
        return Err(format!("status {}", r.status()));
    }
    if r.content_length().is_some_and(|n| n > MAX_BODY as u64) {
        return Err("response too large".into());
    }
    let mut body = Vec::new();
    while let Some(c) = r.chunk().await.map_err(|e| e.without_url().to_string())? {
        if body.len() + c.len() > MAX_BODY {
            return Err("response too large".into());
        }
        body.extend_from_slice(&c);
    }
    String::from_utf8(body).map_err(|_| "not utf-8".into())
}

/// Start the background check unless disabled (no task, no request then).
/// Never panics, never blocks startup. Waits `CHECK_INTERVAL` after a success
/// and `RETRY_INTERVAL` after a failure. Returns whether a task was started.
fn start<F, Fut>(var: Option<&str>, cache: &'static Cache, fetch: F) -> bool
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<String, String>> + Send,
{
    if !enabled(var) {
        return false;
    }
    tokio::spawn(async move {
        loop {
            let wait = if refresh(cache, &fetch).await {
                CHECK_INTERVAL
            } else {
                RETRY_INTERVAL
            };
            tokio::time::sleep(wait).await;
        }
    });
    true
}

pub fn spawn() {
    let var = std::env::var("BSMCP_UPDATE_CHECK").ok();
    if !enabled(var.as_deref()) {
        tracing::info!("update_check_disabled (BSMCP_UPDATE_CHECK=false)");
        return;
    }
    let Ok(client) = reqwest::Client::builder()
        .user_agent("bookstack-mcp-update-check")
        .timeout(Duration::from_secs(10))
        // A redirect could send us to another host: treat it as a failure.
        .redirect(reqwest::redirect::Policy::none())
        .build()
    else {
        return;
    };
    start(var.as_deref(), &CACHE, move || {
        let client = client.clone();
        async move { fetch(&client, API_URL).await }
    });
}

/// Banner HTML for `current` given the cached release; empty when up to date.
pub fn render_banner(latest: Option<&Latest>, current: &str) -> String {
    match latest {
        Some(l) if is_newer(&l.tag, current) => format!(
            r#"<p class="notice" role="status">Version {} is available (running v{}). <a href="{}" rel="noopener noreferrer">Release notes</a>. Update through your deployment tooling.</p>"#,
            esc(&l.tag),
            esc(current),
            esc(&l.url),
        ),
        _ => String::new(),
    }
}

#[cfg(test)]
pub(crate) fn seed_for_test(l: Latest) {
    *CACHE.lock().unwrap() = Some(l);
}

/// Banner for the running version, from the in-memory cache.
pub fn banner() -> String {
    let g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    render_banner(g.as_ref(), env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn semver_comparison() {
        for (l, c, newer) in [
            ("v0.17.0", "0.16.1", true),
            ("0.16.2", "0.16.1", true),
            ("1.0.0", "0.99.99", true),
            ("0.16.1", "0.16.1", false),
            ("0.16.0", "0.16.1", false),
            ("0.10.0", "0.9.0", true), // numeric, not string, comparison
            ("1.0.0", "1.0.0-rc1", true),
            ("1.0.0-rc1", "1.0.0", false),
            ("1.0.0-rc2", "1.0.0-rc1", true),
            ("1.0.0+build5", "1.0.0", false),
            ("garbage", "1.0.0", false),
            ("1.0", "1.0.0", false),
            ("1.0.0.1", "1.0.0", false),
            ("", "1.0.0", false),
        ] {
            assert_eq!(is_newer(l, c), newer, "{l} vs {c}");
        }
    }

    const GOOD: &str = r#"{"tag_name":"v0.17.0","html_url":"https://github.com/drbelt27/bookstack-mcp/releases/tag/v0.17.0","name":"x"}"#;

    #[test]
    fn parses_fixture_and_rejects_missing_or_hostile_fields() {
        let l = parse_release(GOOD).unwrap();
        assert_eq!(l.tag, "v0.17.0");
        assert!(l
            .url
            .starts_with("https://github.com/drbelt27/bookstack-mcp/"));
        let bad_url = |u: &str| format!(r#"{{"tag_name":"v1.0.0","html_url":"{u}"}}"#);
        for body in [
            "".to_string(),
            "not json".into(),
            "[]".into(),
            "{}".into(),
            r#"{"tag_name":"v1.0.0"}"#.into(),
            r#"{"html_url":"https://github.com/drbelt27/bookstack-mcp/x"}"#.into(),
            r#"{"tag_name":5,"html_url":"https://github.com/drbelt27/bookstack-mcp/x"}"#.into(),
            r#"{"tag_name":"<script>alert(1)</script>","html_url":"https://github.com/drbelt27/bookstack-mcp/x"}"#.into(),
            format!(r#"{{"tag_name":"{}","html_url":"https://github.com/drbelt27/bookstack-mcp/x"}}"#, "1".repeat(65)),
            bad_url("http://github.com/drbelt27/bookstack-mcp/x"),
            bad_url("https://evil.example/drbelt27/bookstack-mcp/x"),
            bad_url("https://github.com.evil.example/drbelt27/bookstack-mcp/x"),
            bad_url("https://github.com@evil.example/drbelt27/bookstack-mcp/x"),
            bad_url("https://github.com:8443/drbelt27/bookstack-mcp/x"),
            bad_url("https://github.com/other/repo/releases/tag/v1"),
            bad_url("javascript:alert(1)"),
        ] {
            assert!(parse_release(&body).is_none(), "should reject: {body}");
        }
    }

    #[test]
    fn disabled_values() {
        assert!(enabled(None) && enabled(Some("true")) && enabled(Some("")));
        for v in ["false", "FALSE", " 0 ", "off", "no"] {
            assert!(!enabled(Some(v)), "{v}");
        }
    }

    #[tokio::test]
    async fn refresh_caches_good_answer_retries_then_keeps_old_value_on_failure() {
        let cache: Cache = Mutex::new(None);
        let calls = AtomicU32::new(0);
        // First call fails, second succeeds: bounded retry recovers.
        let ok = refresh(&cache, || async {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Err("boom".to_string())
            } else {
                Ok(GOOD.to_string())
            }
        })
        .await;
        assert!(ok && calls.load(Ordering::SeqCst) == 2);
        // Persistent failure and garbage: exactly MAX_ATTEMPTS tries each, old value kept.
        calls.store(0, Ordering::SeqCst);
        assert!(
            !refresh(&cache, || async {
                calls.fetch_add(1, Ordering::SeqCst);
                Err("down".to_string())
            })
            .await
        );
        assert!(!refresh(&cache, || async { Ok("<html>".to_string()) }).await);
        assert_eq!(calls.load(Ordering::SeqCst), MAX_ATTEMPTS);
        assert_eq!(cache.lock().unwrap().as_ref().unwrap().tag, "v0.17.0");
    }

    #[test]
    fn banner_only_when_newer_and_escapes() {
        let l = parse_release(GOOD).unwrap();
        let b = render_banner(Some(&l), "0.16.1");
        assert!(b.contains("v0.17.0") && b.contains("Release notes") && b.contains("notice"));
        crate::admin_ui::test_util::assert_clean(&b);
        assert_eq!(render_banner(Some(&l), "0.17.0"), "");
        assert_eq!(render_banner(Some(&l), "1.0.0"), "");
        assert_eq!(render_banner(None, "0.1.0"), "");
        // Defence in depth: even a hand-built hostile value is escaped on render.
        let h = Latest {
            tag: "9.0.0-\"><script>x</script>".into(),
            url: "https://github.com/\"><img src=x onerror=alert(1)>".into(),
        };
        let b = render_banner(Some(&h), "1.0.0");
        assert!(
            b.contains("Release notes"),
            "hostile value must still go through the escaper"
        );
        assert!(!b.contains("<script") && !b.contains("<img"));
    }

    fn leaked_cache() -> &'static Cache {
        Box::leak(Box::new(Mutex::new(None)))
    }

    #[tokio::test]
    async fn disabled_setting_makes_no_request_and_enabled_does() {
        let calls = std::sync::Arc::new(AtomicU32::new(0));
        let c = calls.clone();
        let counting = move || {
            let c = c.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(GOOD.to_string())
            }
        };
        assert!(!start(Some("false"), leaked_cache(), counting.clone()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0, "disabled: zero fetches");
        let cache = leaked_cache();
        assert!(start(None, cache, counting));
        for _ in 0..50 {
            if calls.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// Local server: `/big` streams more than MAX_BODY with no Content-Length,
    /// `/bigcl` declares it, `/redir` redirects, `/ok` returns the fixture.
    async fn serve() -> String {
        use axum::{body::Body, response::Redirect, routing::get, Router};
        let app = Router::new()
            .route(
                "/big",
                get(|| async {
                    let chunks = (0..20).map(|_| Ok::<_, std::io::Error>(vec![b'a'; 32 * 1024]));
                    Body::from_stream(futures::stream::iter(chunks))
                }),
            )
            .route("/bigcl", get(|| async { vec![b'a'; MAX_BODY + 1] }))
            .route("/redir", get(|| async { Redirect::temporary("/ok") }))
            .route("/ok", get(|| async { GOOD }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        base
    }

    #[tokio::test]
    async fn fetch_caps_body_and_refuses_redirects() {
        let base = serve().await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        assert_eq!(fetch(&client, &format!("{base}/ok")).await.unwrap(), GOOD);
        for path in ["/big", "/bigcl"] {
            let e = fetch(&client, &format!("{base}{path}")).await.unwrap_err();
            assert!(e.contains("too large"), "{path}: {e}");
        }
        let e = fetch(&client, &format!("{base}/redir")).await.unwrap_err();
        assert!(e.contains("302") || e.contains("307"), "{e}");
    }

    #[test]
    fn banner_is_only_added_to_ok_admin_responses() {
        use crate::admin_ui::{respond, unauthorized, Features};
        seed_for_test(Latest {
            tag: "v999.0.0".into(),
            url: "https://github.com/drbelt27/bookstack-mcp/releases/tag/v999.0.0".into(),
        });
        let text = |r: axum::response::Response| {
            String::from_utf8_lossy(
                &futures::executor::block_on(axum::body::to_bytes(r.into_body(), 1 << 20)).unwrap(),
            )
            .to_string()
        };
        let page = crate::admin_ui::page(None, Features::ALL, "T", "", "<p>x</p>");
        assert!(text(respond(axum::http::StatusCode::OK, page.clone())).contains("v999.0.0"));
        assert!(!text(respond(axum::http::StatusCode::FORBIDDEN, page)).contains("v999.0.0"));
        assert!(!text(unauthorized(Features::ALL)).contains("v999.0.0"));
    }
}
