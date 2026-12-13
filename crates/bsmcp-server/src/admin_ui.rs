//! Shared admin shell (issue #46): one layout (left nav + content slot), one
//! stylesheet route, one place that sets the security headers.
//!
//! To add an admin page: append a row to `NAV`, build its body, call
//! `page(...)` then `respond(...)`. Never emit inline `<script>`, `style=` or
//! `on*=` attributes: the CSP forbids them and the tests below fail on them.

use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};

/// What this deployment exposes. A nav row is shown only when its route is
/// actually registered, so the menu never links to a 404.
#[derive(Clone, Copy)]
pub struct Features {
    /// Semantic search on: `/status` and the job routes exist.
    pub semantic: bool,
    /// `BSMCP_SETTINGS_ENABLED`: `/settings` exists.
    pub settings: bool,
    /// Semantic search on and the backend is BookStack: `/webhooks` applies.
    pub webhooks: bool,
}

impl Features {
    #[cfg(test)]
    pub const ALL: Features = Features {
        semantic: true,
        settings: true,
        webhooks: true,
    };

    pub fn of(state: &crate::sse::AppState) -> Self {
        Features {
            semantic: state.semantic.is_some(),
            settings: state.net.settings_enabled(),
            webhooks: state.semantic.is_some()
                && state.backend.kind == bsmcp_common::backend::BackendKind::BookStack,
        }
    }
}

/// (path, label, shown when). Only pages that exist; add a row per new page.
type Shown = fn(&Features) -> bool;
const NAV: &[(&str, &str, Shown)] = &[
    ("/settings", "Settings", |f| f.settings),
    ("/status", "Status", |f| f.semantic),
    ("/stats", "Statistics", |f| f.semantic),
    ("/webhooks", "Webhooks", |f| f.webhooks),
];

const CSS: &str = include_str!("admin.css");

const CSP: &str = "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

const CSP_IMG: &str = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// Full page. `current` is the nav path to mark with `aria-current`;
/// `head` is extra trusted `<head>` markup (e.g. a meta refresh).
pub fn page(current: Option<&str>, feat: Features, title: &str, head: &str, body: &str) -> String {
    let nav: String = NAV
        .iter()
        .filter(|(_, _, shown)| shown(&feat))
        .map(|(path, label, _)| {
            let cur = if current == Some(path) {
                r#" aria-current="page""#
            } else {
                ""
            };
            format!(r#"<li><a href="{path}"{cur}>{label}</a></li>"#)
        })
        .collect();
    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{title} - BookStack MCP</title>
<link rel="stylesheet" href="/assets/admin.css?v={ver}">
{head}
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<div class="shell">
<nav class="side" aria-label="Admin">
<p class="brand">BookStack MCP<small>Admin</small></p>
<ul>{nav}</ul>
</nav>
<main id="main">
{body}
</main>
</div>
</body>
</html>"##,
        title = esc(title),
        ver = env!("CARGO_PKG_VERSION"),
    )
}

/// Headers every authenticated admin response carries (pages, errors, redirects).
const SECURITY_HEADERS: [(header::HeaderName, &str); 5] = [
    (header::CONTENT_SECURITY_POLICY, CSP),
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (header::REFERRER_POLICY, "no-referrer"),
    (header::CACHE_CONTROL, "no-store"),
    (header::X_FRAME_OPTIONS, "DENY"),
];

/// HTML response with the admin security headers.
pub fn respond(status: StatusCode, html: String) -> Response {
    // The update notice goes only on successful (authenticated) pages, never on 401/403 and friends.
    let html = if status == StatusCode::OK {
        html.replacen(
            "<main id=\"main\">\n",
            &format!("<main id=\"main\">\n{}", crate::update_check::banner()),
            1,
        )
    } else {
        html
    };
    (status, SECURITY_HEADERS, Html(html)).into_response()
}

/// Like `respond`, but CSP also allows `img-src 'self'`. Only the 2FA
/// enrolment page uses it (its QR is served from `/2fa/qr`); no `data:` images.
pub fn respond_img(status: StatusCode, html: String) -> Response {
    let mut r = respond(status, html);
    r.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(CSP_IMG),
    );
    r
}

/// Redirect (303) with the admin security headers, notably `no-store`.
pub fn redirect(to: &str) -> Response {
    (
        StatusCode::SEE_OTHER,
        SECURITY_HEADERS,
        [(header::LOCATION, to)],
    )
        .into_response()
}

/// Error/notice page inside the shell. `msg` is trusted HTML (escape dynamic parts).
pub fn notice(status: StatusCode, feat: Features, title: &str, msg: &str) -> Response {
    let body = format!("<h1>{}</h1>{msg}", esc(title));
    respond(status, page(None, feat, title, "", &body))
}

pub fn unauthorized(feat: Features) -> Response {
    let signin = if feat.settings {
        r#" Sign in via <a href="/settings">/settings</a> or send a Bearer token."#
    } else {
        " Send a Bearer token."
    };
    notice(
        StatusCode::UNAUTHORIZED,
        feat,
        "Unauthorized",
        &format!("<p>Authentication is required.{signin}</p>"),
    )
}

/// 401 for the cookie-only pages (`/stats`, `/webhooks`): a Bearer token does
/// not work there, so never suggest one. With settings disabled no cookie can
/// be issued, so say the page is unavailable instead of offering a sign-in.
pub fn unauthorized_session(feat: Features) -> Response {
    let msg = if feat.settings {
        r#"<p>Sign in via <a href="/settings">/settings</a> as an admin to open this page. A Bearer token is not accepted here.</p>"#
    } else {
        "<p>This page needs an admin settings session, and the settings UI is disabled on this server (BSMCP_SETTINGS_ENABLED=false), so it is unavailable.</p>"
    };
    notice(StatusCode::UNAUTHORIZED, feat, "Unauthorized", msg)
}

pub fn forbidden(feat: Features) -> Response {
    notice(
        StatusCode::FORBIDDEN,
        feat,
        "Forbidden",
        "<p>This request was refused (cross-origin, or not an admin).</p>",
    )
}

/// Auth + CSRF gate for state-changing job actions. A Bearer caller is
/// exempt from the Origin check (browsers never attach one cross-site); a
/// cookie-only caller must pass the same Origin check as `POST /settings`.
pub fn mutation_gate(
    bearer_ok: bool,
    cookie_ok: bool,
    headers: &axum::http::HeaderMap,
    known_urls: &[String],
    feat: Features,
) -> Option<Response> {
    if bearer_ok {
        return None;
    }
    if !cookie_ok {
        return Some(unauthorized(feat));
    }
    if !crate::settings_ui::settings_post_origin_allowed(headers, known_urls) {
        return Some(forbidden(feat));
    }
    None
}

/// `GET /assets/admin.css`. Public and versioned by `?v=`, so cache it.
pub async fn handle_css() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        CSS,
    )
        .into_response()
}

#[cfg(test)]
pub(crate) mod test_util {
    /// Attribute names in a tag: a name preceded by whitespace, `/` or a quote
    /// and followed (after optional whitespace) by `=`.
    fn attr_names(tag: &str) -> Vec<String> {
        let b = tag.as_bytes();
        let mut out = Vec::new();
        let mut i = 1;
        while i < b.len() {
            let boundary = matches!(b[i - 1], b' ' | b'\t' | b'\n' | b'\r' | b'/' | b'"' | b'\'');
            if boundary && b[i].is_ascii_alphabetic() {
                let mut j = i;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'-' || b[j] == b'_')
                {
                    j += 1;
                }
                let mut k = j;
                while k < b.len() && b[k].is_ascii_whitespace() {
                    k += 1;
                }
                if b.get(k) == Some(&b'=') {
                    out.push(tag[i..j].to_string());
                }
                i = j;
            } else {
                i += 1;
            }
        }
        out
    }

    /// The hard rules for every admin page: no script, no inline style, no handlers.
    pub fn assert_clean(html: &str) {
        let l = html.to_ascii_lowercase();
        assert!(!l.contains("<script"), "inline script");
        assert!(!l.contains("<style"), "style element");
        // Only inside real tags: escaped text may legitimately mention "onerror=".
        for tag in l
            .split('<')
            .skip(1)
            .map(|t| t.split('>').next().unwrap_or(""))
        {
            for name in attr_names(tag) {
                assert!(name != "style", "inline style attribute in <{tag}>");
                assert!(!name.starts_with("on"), "event handler in <{tag}>");
            }
        }
    }

    #[test]
    fn assert_clean_rejects_bad_markup_and_accepts_escaped_text() {
        let fails = |s: &str| std::panic::catch_unwind(|| assert_clean(s)).is_err();
        for bad in [
            "<script>x</script>",
            "<SCRIPT src=x>",
            "<style>a{}</style>",
            "<p style=\"color:red\">",
            "<p style =\"color:red\">",
            "<p STYLE='x'>",
            "<img src=x onerror=alert(1)>",
            "<img/onerror=alert(1)>",
            "<img\tonerror=alert(1)>",
            "<img\nonerror = alert(1)>",
            "<a href=\"/\"onclick=x>",
        ] {
            assert!(fails(bad), "should reject: {bad:?}");
        }
        for ok in [
            "<p>&lt;img onerror=alert(1)&gt; style=x</p>",
            "<a href=\"/status\" aria-current=\"page\">Status</a>",
            "<textarea placeholder='{\"a\": {\"b\": [1]}}'></textarea>",
        ] {
            assert!(!fails(ok), "should accept: {ok:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::assert_clean;
    use super::*;
    use axum::http::HeaderMap;

    #[test]
    fn shell_is_clean_marks_current_and_hides_status_without_semantic() {
        let h = page(Some("/settings"), Features::ALL, "Settings", "", "<p>x</p>");
        assert_clean(&h);
        assert!(h.contains(r#"<a href="/settings" aria-current="page">"#));
        assert!(h.contains(r#"<a href="/status">"#));
        let no_sem = Features {
            semantic: false,
            settings: true,
            webhooks: false,
        };
        let h = page(Some("/settings"), no_sem, "Settings", "", "");
        assert!(!h.contains("/status") && h.contains("/settings"));
        let h = page(None, Features::ALL, "Error", "", "");
        assert!(!h.contains("aria-current"));
    }

    #[test]
    fn settings_link_hidden_when_settings_disabled() {
        let off = Features {
            semantic: true,
            settings: false,
            webhooks: false,
        };
        let h = page(Some("/status"), off, "Status", "", "");
        assert!(!h.contains("/settings") && h.contains("/status"));
        // The 401 page must not advertise /settings either, nor the nav row.
        let r = unauthorized(off);
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let body = String::from_utf8_lossy(
            &futures::executor::block_on(axum::body::to_bytes(r.into_body(), 1 << 20)).unwrap(),
        )
        .to_string();
        assert!(!body.contains("/settings"), "{body}");
        assert!(body.contains("Bearer"));
        let on = futures::executor::block_on(axum::body::to_bytes(
            unauthorized(Features::ALL).into_body(),
            1 << 20,
        ))
        .unwrap();
        assert!(String::from_utf8_lossy(&on).contains(r#"href="/settings""#));
    }

    #[test]
    fn title_is_escaped() {
        assert!(!page(None, Features::ALL, "<script>", "", "").contains("<script"));
    }

    fn assert_secure(r: &Response) {
        let h = r.headers();
        let csp = h[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(!csp.contains("unsafe-inline"));
        assert!(!csp.contains("img-src"));
        assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("style-src 'self'") && csp.contains("form-action 'self'"));
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
    }

    #[test]
    fn responses_carry_strict_headers() {
        assert_secure(&respond(StatusCode::OK, "x".into()));
    }

    #[test]
    fn redirect_notice_401_and_403_carry_strict_headers() {
        let r = redirect("/status");
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert_eq!(r.headers()[header::LOCATION], "/status");
        assert_secure(&r);
        let r = unauthorized(Features::ALL);
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_secure(&r);
        let r = forbidden(Features::ALL);
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert_secure(&r);
        assert_secure(&notice(StatusCode::GONE, Features::ALL, "Gone", "<p>x</p>"));
    }

    fn headers(origin: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "mcp.example.com".parse().unwrap());
        if let Some(o) = origin {
            h.insert(header::ORIGIN, o.parse().unwrap());
        }
        h
    }

    #[test]
    fn mutation_gate_enforces_origin_for_cookie_callers_only() {
        let urls = vec!["https://mcp.example.com".to_string()];
        // Cookie caller: cross-origin and missing Origin are refused (403, secure headers).
        for origin in [Some("https://evil.example.com"), None] {
            let r = mutation_gate(false, true, &headers(origin), &urls, Features::ALL).unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN);
            assert_secure(&r);
        }
        // Cookie caller, same origin: allowed.
        assert!(mutation_gate(
            false,
            true,
            &headers(Some("https://mcp.example.com")),
            &urls,
            Features::ALL
        )
        .is_none());
        // Bearer caller: allowed with or without an Origin, even a foreign one.
        assert!(mutation_gate(true, false, &headers(None), &urls, Features::ALL).is_none());
        assert!(mutation_gate(
            true,
            true,
            &headers(Some("https://evil.example.com")),
            &urls,
            Features::ALL
        )
        .is_none());
        // No credentials at all: 401 with secure headers.
        let r = mutation_gate(false, false, &headers(None), &urls, Features::ALL).unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_secure(&r);
    }

    #[tokio::test]
    async fn stylesheet_route_serves_css_over_http() {
        let app = axum::Router::new().route("/assets/admin.css", axum::routing::get(handle_css));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let r = reqwest::get(format!("http://{addr}/assets/admin.css?v=1"))
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["content-type"], "text/css; charset=utf-8");
        assert!(r.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("max-age"));
        assert_eq!(r.headers()["x-content-type-options"], "nosniff");
        let body = r.text().await.unwrap();
        assert!(body.contains(":root") && !body.contains("@import") && !body.contains("url("));
    }
}
