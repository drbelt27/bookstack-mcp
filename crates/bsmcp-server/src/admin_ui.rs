//! Shared admin shell (issue #46): one layout (left nav + content slot), one
//! stylesheet route, one place that sets the security headers.
//!
//! To add an admin page: append a row to `NAV`, build its body, call
//! `page(...)` then `respond(...)`. Never emit inline `<script>`, `style=` or
//! `on*=` attributes: the CSP forbids them and the tests below fail on them.

use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};

/// (path, label, needs semantic search enabled). Only pages that exist.
const NAV: &[(&str, &str, bool)] = &[
    ("/settings", "Settings", false),
    ("/status", "Status", true),
];

const CSS: &str = include_str!("admin.css");

const CSP: &str = "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// Full page. `current` is the nav path to mark with `aria-current`;
/// `head` is extra trusted `<head>` markup (e.g. a meta refresh).
pub fn page(current: Option<&str>, semantic: bool, title: &str, head: &str, body: &str) -> String {
    let nav: String = NAV
        .iter()
        .filter(|(_, _, needs_semantic)| semantic || !needs_semantic)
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

/// HTML response with the admin security headers.
pub fn respond(status: StatusCode, html: String) -> Response {
    (
        status,
        [
            (header::CONTENT_SECURITY_POLICY, CSP),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_FRAME_OPTIONS, "DENY"),
        ],
        Html(html),
    )
        .into_response()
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
    /// The hard rules for every admin page: no script, no inline style, no handlers.
    pub fn assert_clean(html: &str) {
        let l = html.to_ascii_lowercase();
        assert!(!l.contains("<script"), "inline script");
        assert!(!l.contains("style="), "inline style attribute");
        assert!(!l.contains("<style"), "style element");
        // Only inside real tags: escaped text may legitimately mention "onerror=".
        for tag in l
            .split('<')
            .skip(1)
            .map(|t| t.split('>').next().unwrap_or(""))
        {
            for (i, _) in tag.match_indices(" on") {
                let rest = &tag.as_bytes()[i + 3..];
                let n = rest.iter().take_while(|c| c.is_ascii_lowercase()).count();
                assert!(
                    !(n > 0 && rest.get(n) == Some(&b'=')),
                    "event handler in <{tag}>"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::assert_clean;
    use super::*;

    #[test]
    fn shell_is_clean_marks_current_and_hides_status_without_semantic() {
        let h = page(Some("/settings"), true, "Settings", "", "<p>x</p>");
        assert_clean(&h);
        assert!(h.contains(r#"<a href="/settings" aria-current="page">"#));
        assert!(h.contains(r#"<a href="/status">"#));
        let h = page(Some("/settings"), false, "Settings", "", "");
        assert!(!h.contains("/status"));
        let h = page(None, true, "Error", "", "");
        assert!(!h.contains("aria-current"));
    }

    #[test]
    fn title_is_escaped() {
        assert!(!page(None, true, "<script>", "", "").contains("<script"));
    }

    #[test]
    fn responses_carry_strict_headers() {
        let r = respond(StatusCode::OK, "x".into());
        let h = r.headers();
        let csp = h[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(!csp.contains("unsafe-inline"));
        assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
    }

    #[tokio::test]
    async fn stylesheet_is_css_and_cacheable() {
        let r = handle_css().await;
        assert_eq!(r.headers()[header::CONTENT_TYPE], "text/css; charset=utf-8");
        assert!(r.headers()[header::CACHE_CONTROL]
            .to_str()
            .unwrap()
            .contains("max-age"));
    }
}
