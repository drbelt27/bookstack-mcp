//! "A newer release exists" notice for the admin UI (issue #49).
//!
//! Notice only: no download, no update, no container control.
//! - Asks the GitHub releases API for the latest release of one hardcoded
//!   repository, at most every `CHECK_INTERVAL` (6 h), and caches the answer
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

async fn fetch_github(client: &reqwest::Client) -> Result<String, String> {
    let r = client
        .get(API_URL)
        .header("accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if !r.status().is_success() {
        return Err(format!("status {}", r.status()));
    }
    let b = r.bytes().await.map_err(|e| e.without_url().to_string())?;
    if b.len() > MAX_BODY {
        return Err("response too large".into());
    }
    String::from_utf8(b.to_vec()).map_err(|_| "not utf-8".into())
}

/// Start the background check unless disabled. Never panics, never blocks startup.
pub fn spawn() {
    if !enabled(std::env::var("BSMCP_UPDATE_CHECK").ok().as_deref()) {
        tracing::info!("update_check_disabled (BSMCP_UPDATE_CHECK=false)");
        return;
    }
    let Ok(client) = reqwest::Client::builder()
        .user_agent("bookstack-mcp-update-check")
        .timeout(Duration::from_secs(10))
        .build()
    else {
        return;
    };
    tokio::spawn(async move {
        loop {
            refresh(&CACHE, || fetch_github(&client)).await;
            tokio::time::sleep(CHECK_INTERVAL).await;
        }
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

    #[test]
    fn page_shows_banner_slot_and_failure_leaves_page_working() {
        // Empty cache (never reached GitHub): the shell renders and has no banner.
        let h = crate::admin_ui::page(None, crate::admin_ui::Features::ALL, "T", "", "<p>x</p>");
        assert!(h.contains("<p>x</p>") && !h.contains("role=\"status\""));
    }
}
