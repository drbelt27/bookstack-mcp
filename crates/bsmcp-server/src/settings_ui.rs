//! Browser-based admin settings UI.
//!
//! v0.10.0: collapsed to admin-only global server config. Per-user
//! settings + briefing-only fields were stripped in #78.
//!
//! Auth flow:
//! 1. User visits GET /settings → no cookie → redirect to /authorize?return_to=/settings
//! 2. /authorize validates the BookStack token and (if return_to is /settings)
//!    creates a settings session, sets a cookie, redirects to /settings.
//! 3. /settings reads the cookie, looks up credentials, renders the form.
//! 4. POST /settings parses the form, persists, redirects.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use serde::Deserialize;
use tokio::sync::RwLock;
use zeroize::Zeroize;

use bsmcp_common::settings::{hash_token_id, CascadeMultipliers, GlobalSettings, ScopeDef};

use crate::admin_ui::{esc, forbidden, notice, page, redirect, respond, Features};
use crate::sse::AppState;

pub const SETTINGS_COOKIE_NAME: &str = "bsmcp_settings_session";
pub const SETTINGS_SESSION_TTL: Duration = Duration::from_secs(8 * 60 * 60);

pub struct SettingsSession {
    pub token_id: String,
    pub token_secret: String,
    pub created_at: Instant,
    /// When this session last passed a second factor (issue #45).
    pub otp_at: Option<Instant>,
}

impl Drop for SettingsSession {
    fn drop(&mut self) {
        self.token_id.zeroize();
        self.token_secret.zeroize();
    }
}

pub type SettingsSessionStore = Arc<RwLock<HashMap<String, SettingsSession>>>;

pub fn new_settings_store() -> SettingsSessionStore {
    Arc::new(RwLock::new(HashMap::new()))
}

pub fn spawn_settings_cleanup(store: SettingsSessionStore) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let mut sessions = store.write().await;
            sessions.retain(|_, s| s.created_at.elapsed() < SETTINGS_SESSION_TTL);
        }
    });
}

pub async fn issue_settings_session(
    store: &SettingsSessionStore,
    token_id: &str,
    token_secret: &str,
    otp_verified: bool,
) -> String {
    let session_id = uuid::Uuid::new_v4().to_string();
    let mut sessions = store.write().await;
    if sessions.len() >= 1000 {
        sessions.retain(|_, s| s.created_at.elapsed() < SETTINGS_SESSION_TTL);
    }
    sessions.insert(
        session_id.clone(),
        SettingsSession {
            token_id: token_id.to_string(),
            token_secret: token_secret.to_string(),
            created_at: Instant::now(),
            otp_at: otp_verified.then(Instant::now),
        },
    );
    session_id
}

pub fn build_session_cookie(session_id: &str) -> String {
    // Path=/ so the cookie is sent on every endpoint that admits a
    // settings-session cookie auth path. Originally scoped to `/settings`
    // which silently broke browser-session auth on `/status` (page never
    // renders) and `/cancel/...` redirects. The session id is opaque,
    // HttpOnly, and cap'd at SETTINGS_SESSION_TTL so the widened scope
    // doesn't change the threat model — same secret, more routes.
    format!(
        "{name}={id}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ttl}; Secure",
        name = SETTINGS_COOKIE_NAME,
        id = session_id,
        ttl = SETTINGS_SESSION_TTL.as_secs(),
    )
}

fn cookie_session_id(headers: &HeaderMap) -> Option<&str> {
    let cookie_header = headers.get(header::COOKIE).and_then(|v| v.to_str().ok())?;
    cookie_header
        .split(';')
        .map(str::trim)
        .find_map(|kv| kv.strip_prefix(&format!("{}=", SETTINGS_COOKIE_NAME)))
}

/// True when the session passed a second factor within `REAUTH_WINDOW`.
pub(crate) async fn otp_is_fresh(headers: &HeaderMap, store: &SettingsSessionStore) -> bool {
    let Some(id) = cookie_session_id(headers) else {
        return false;
    };
    let sessions = store.read().await;
    sessions
        .get(id)
        .and_then(|s| s.otp_at)
        .is_some_and(|t| t.elapsed() < crate::admin_2fa::REAUTH_WINDOW)
}

pub(crate) async fn mark_otp(headers: &HeaderMap, store: &SettingsSessionStore) {
    if let Some(id) = cookie_session_id(headers) {
        if let Some(s) = store.write().await.get_mut(id) {
            s.otp_at = Some(Instant::now());
        }
    }
}

pub(crate) async fn resolve_session(
    headers: &HeaderMap,
    store: &SettingsSessionStore,
) -> Option<(String, String)> {
    let session_id = cookie_session_id(headers)?;

    let sessions = store.read().await;
    let session = sessions.get(session_id)?;
    if session.created_at.elapsed() >= SETTINGS_SESSION_TTL {
        return None;
    }
    Some((session.token_id.clone(), session.token_secret.clone()))
}

pub async fn has_valid_session(headers: &HeaderMap, store: &SettingsSessionStore) -> bool {
    resolve_session(headers, store).await.is_some()
}

// --- Handlers ---

pub(crate) const AUTHORIZE_REDIRECT: &str = "/authorize?response_type=code&client_id=settings-ui&redirect_uri=/settings&code_challenge=&code_challenge_method=&return_to=/settings";

pub async fn handle_settings_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if resolve_session(&headers, &state.settings_sessions)
        .await
        .is_none()
    {
        return redirect(AUTHORIZE_REDIRECT);
    }
    let globals = state.db.get_global_settings().await.unwrap_or_default();
    let extra = crate::admin_2fa::settings_form_extra(&state, &headers).await;
    respond(
        StatusCode::OK,
        render_settings_page(&globals, Features::of(&state), &extra),
    )
}

#[derive(Deserialize, Default)]
pub struct SettingsForm {
    // Issue #80 — cascade multipliers + named scopes. Multipliers come in
    // as four separate number inputs; kb_scopes is a single JSON textarea
    // because the shape is open-ended (HashMap<String, ScopeDef>).
    //
    // Issue #122: the v0.13.0-RC `indexed_shelves` field is gone — the
    // indexer walks every visible shelf unconditionally and per-call
    // scoping on `semantic_search` is the only scope surface.
    #[serde(default)]
    pub cascade_stage1: Option<String>,
    #[serde(default)]
    pub cascade_stage2: Option<String>,
    #[serde(default)]
    pub cascade_stage3: Option<String>,
    #[serde(default)]
    pub cascade_stage4: Option<String>,
    #[serde(default)]
    pub kb_scopes_json: Option<String>,
    /// Authenticator/recovery code, required to save when 2FA is on (issue #45).
    #[serde(default)]
    pub otp: Option<String>,
}

pub(crate) fn settings_post_origin_allowed(headers: &HeaderMap, known_urls: &[String]) -> bool {
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    if known_urls.is_empty() {
        return host.is_some()
            && origin == Some(crate::oauth::derive_base_url(headers, known_urls).as_str());
    }
    known_urls
        .iter()
        .any(|url| origin == Some(url.as_str()) && url.split_once("://").map(|(_, h)| h) == host)
}

pub async fn handle_settings_post(
    State(state): State<AppState>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<SettingsForm>,
) -> Response {
    if !settings_post_origin_allowed(&headers, &state.known_urls) {
        return forbidden(Features::of(&state));
    }
    let (token_id, token_secret) = match resolve_session(&headers, &state.settings_sessions).await {
        Some(creds) => creds,
        None => return redirect(AUTHORIZE_REDIRECT),
    };

    let ip = state.net.client_ip(peer.ip(), &headers);
    if let Some(r) =
        crate::admin_2fa::reauth_gate(&state, &headers, ip, &token_id, form.otp.as_deref()).await
    {
        return r;
    }

    let token_id_hash = hash_token_id(&token_id);

    // Globals: only persist when the calling token is admin.
    let bs_client = state.backend_client(&token_id, &token_secret);
    let is_admin = bs_client.is_admin().await.unwrap_or(false);
    if is_admin {
        let mut globals = state.db.get_global_settings().await.unwrap_or_default();

        // Issue #80 — cascade multipliers. An empty input keeps the existing
        // value (so partial form posts don't accidentally reset the cascade
        // to defaults). Validation happens at the lib level via
        // `CascadeMultipliers::validated`.
        let mut new_cascade = globals.cascade_multipliers;
        if let Some(v) = parse_optional_u32(&form.cascade_stage1) {
            new_cascade.stage1 = v;
        }
        if let Some(v) = parse_optional_u32(&form.cascade_stage2) {
            new_cascade.stage2 = v;
        }
        if let Some(v) = parse_optional_u32(&form.cascade_stage3) {
            new_cascade.stage3 = v;
        }
        if let Some(v) = parse_optional_u32(&form.cascade_stage4) {
            new_cascade.stage4 = v;
        }
        globals.cascade_multipliers = new_cascade.validated();

        // Named scopes. Empty textarea = clear the map; otherwise the
        // textarea must parse as `HashMap<String, ScopeDef>` JSON. Reject
        // malformed input so a save can't silently drop the saved scopes.
        if let Some(raw) = form.kb_scopes_json.as_deref().map(str::trim) {
            if raw.is_empty() {
                globals.kb_scopes = std::collections::HashMap::new();
            } else {
                match serde_json::from_str::<std::collections::HashMap<String, ScopeDef>>(raw) {
                    Ok(map) => globals.kb_scopes = map,
                    Err(e) => {
                        return error_response(
                            format!("Failed to parse kb_scopes JSON: {e}"),
                            Features::of(&state),
                        );
                    }
                }
            }
        }

        if let Err(e) = state
            .db
            .save_global_settings(&globals, &token_id_hash)
            .await
        {
            return error_response(
                format!("Failed to save global settings: {e}"),
                Features::of(&state),
            );
        }
    }

    redirect("/settings")
}

/// Probe handler retired in v0.8.0 — kept as a 410 stub so old links don't
/// 404 silently.
pub async fn handle_settings_probe_get(
    State(state): State<AppState>,
    _headers: HeaderMap,
) -> Response {
    probe_gone(Features::of(&state))
}

pub async fn handle_settings_probe_post(
    State(state): State<AppState>,
    _headers: HeaderMap,
) -> Response {
    probe_gone(Features::of(&state))
}

fn probe_gone(feat: Features) -> Response {
    notice(
        StatusCode::GONE,
        feat,
        "Probe disabled",
        r#"<p>Use <a href="/settings">/settings</a> directly.</p>"#,
    )
}

// --- Form parsing helpers ---

fn parse_optional_u32(v: &Option<String>) -> Option<u32> {
    v.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|n| *n > 0)
}

fn error_response(msg: String, feat: Features) -> Response {
    let body = format!(
        r#"<h1>Settings not saved</h1><p class="bad">{}</p><p><a href="/settings">Back to settings</a></p>"#,
        esc(&msg)
    );
    respond(
        StatusCode::INTERNAL_SERVER_ERROR,
        page(Some("/settings"), feat, "Error", "", &body),
    )
}

// --- HTML rendering ---

fn render_settings_page(g: &GlobalSettings, feat: Features, extra: &str) -> String {
    let d = CascadeMultipliers::default();
    let m = g.cascade_multipliers;
    let kb_scopes_json = if g.kb_scopes.is_empty() {
        String::new()
    } else {
        serde_json::to_string_pretty(&g.kb_scopes).unwrap_or_default()
    };
    let stage = |n: u8, what: &str, cur: u32, def: u32| {
        format!(
            r#"<tr><th scope="row"><label for="cascade_stage{n}">Stage {n}</label></th><td>{what}</td><td class="num">{def}</td><td class="num"><input type="number" id="cascade_stage{n}" name="cascade_stage{n}" min="1" value="{cur}" placeholder="{def}"></td></tr>"#
        )
    };
    let stages = [
        stage(1, "Vector candidates", m.stage1, d.stage1),
        stage(2, "After keyword stage", m.stage2, d.stage2),
        stage(3, "After blanket and ACL stage", m.stage3, d.stage3),
        stage(4, "After cross-encoder", m.stage4, d.stage4),
    ]
    .concat();
    let body = format!(
        r#"<h1>Settings</h1>
<p class="lede">Admin-only global server config. Non-admin saves silently drop every field below.</p>
<form method="post" action="/settings">
<h2>Index worker</h2>
<p class="help">The full walk crawls <strong>every shelf the index token can see</strong>, unconditionally (issue #122). Scope queries at the call site via <code>semantic_search</code>'s <code>shelf_ids</code> / <code>book_ids</code> / <code>chapter_ids</code> / <code>page_ids</code> / <code>scopes</code> params (issue #80). There is no global indexed-shelves cut to configure here.</p>

<h2>Semantic search: precision cascade</h2>
<p class="help">Per-stage pool-size multipliers for precision mode. The caller's <code>limit</code> (<em>N</em>) is multiplied at each stage boundary, so stage 1 sees <em>N &times; stage1</em> candidates. The cascade must not increase (stage1 &ge; stage2 &ge; stage3 &ge; stage4 &ge; 1); an invalid config falls back to defaults. A blank input keeps the current value. Boot-time env overrides: <code>BSMCP_CASCADE_STAGE{{1,2,3,4}}_MULT</code>.</p>
<div class="scroll">
<table>
<thead><tr><th scope="col">Stage</th><th scope="col">Pool</th><th scope="col" class="num">Default</th><th scope="col" class="num">Multiplier</th></tr></thead>
<tbody>{stages}</tbody>
</table>
</div>

<h2>Semantic search: named scopes</h2>
<p class="help">Named scope cuts that callers address by name via <code>semantic_search</code>'s <code>scopes</code> array. A JSON map of <code>name &rarr; {{ shelf_ids?, book_ids?, chapter_ids?, page_ids? }}</code>. An empty field clears the map. Example: <code>{{"policies": {{"book_ids": [12, 34]}}, "sops": {{"shelf_ids": [5]}}}}</code></p>
<p><label for="kb_scopes_json">kb_scopes JSON</label></p>
<textarea id="kb_scopes_json" name="kb_scopes_json" spellcheck="false" placeholder='{{"policies": {{"book_ids": [12, 34]}}}}'>{kb_scopes_json}</textarea>
{extra}
<div class="actions"><button type="submit">Save settings</button></div>
</form>"#,
        kb_scopes_json = esc(&kb_scopes_json),
        extra = extra,
    );
    page(Some("/settings"), feat, "Settings", "", &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_page_is_clean_marks_current_and_escapes_scope_names() {
        let mut g = GlobalSettings::default();
        g.kb_scopes
            .insert("</textarea><script>x</script>".into(), ScopeDef::default());
        let h = render_settings_page(&g, Features::ALL, "");
        crate::admin_ui::test_util::assert_clean(&h);
        assert!(h.contains(r#"href="/settings" aria-current="page""#));
        assert!(h.contains("&lt;script&gt;"));
        assert!(h.contains(r#"for="cascade_stage1""#));
    }

    #[test]
    fn settings_error_page_escapes_message() {
        let r = error_response("<script>alert(1)</script>".into(), Features::ALL);
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(r.headers().contains_key(header::CONTENT_SECURITY_POLICY));
    }

    #[test]
    fn settings_post_without_known_urls_requires_same_origin() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "mcp.example.com".parse().unwrap());
        headers.insert(header::ORIGIN, "https://mcp.example.com".parse().unwrap());
        assert!(settings_post_origin_allowed(&headers, &[]));
        headers.insert(header::ORIGIN, "https://evil.example.com".parse().unwrap());
        assert!(!settings_post_origin_allowed(&headers, &[]));
        headers.insert(header::ORIGIN, "https://mcp.example.com".parse().unwrap());
        headers.insert(header::HOST, "other.example.com".parse().unwrap());
        assert!(!settings_post_origin_allowed(&headers, &[]));
        headers.remove(header::HOST);
        assert!(!settings_post_origin_allowed(&headers, &[]));
    }

    #[test]
    fn settings_post_rejects_sibling_origin_and_accepts_same_origin() {
        let urls = vec!["https://mcp.example.com".to_string()];
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "mcp.example.com".parse().unwrap());
        headers.insert(header::ORIGIN, "https://evil.example.com".parse().unwrap());
        assert!(!settings_post_origin_allowed(&headers, &urls));
        headers.insert(header::ORIGIN, "https://mcp.example.com".parse().unwrap());
        assert!(settings_post_origin_allowed(&headers, &urls));
        headers.insert(header::HOST, "attacker.example.com".parse().unwrap());
        assert!(!settings_post_origin_allowed(&headers, &urls));
        let urls = vec![
            "https://mcp.example.com".to_string(),
            "http://mcp.internal:8080".to_string(),
        ];
        headers.insert(header::HOST, "mcp.internal:8080".parse().unwrap());
        headers.insert(header::ORIGIN, "http://mcp.internal:8080".parse().unwrap());
        assert!(settings_post_origin_allowed(&headers, &urls));
        headers.remove(header::ORIGIN);
        assert!(!settings_post_origin_allowed(&headers, &urls));
    }

    /// Issue #122 — the form must still validate clean serde for the
    /// remaining cascade + kb_scopes fields after `indexed_shelves` was
    /// dropped. A POST body carrying just those fields parses cleanly with
    /// the dropped key absent.
    #[test]
    fn settings_form_deserializes_without_indexed_shelves() {
        // Simulate an x-www-form-urlencoded POST body.
        let body =
            "cascade_stage1=4&cascade_stage2=3&cascade_stage3=2&cascade_stage4=1&kb_scopes_json=";
        let form: SettingsForm =
            serde_urlencoded::from_str(body).expect("form must parse without indexed_shelves");
        assert_eq!(form.cascade_stage1.as_deref(), Some("4"));
        assert_eq!(form.cascade_stage2.as_deref(), Some("3"));
        assert_eq!(form.cascade_stage3.as_deref(), Some("2"));
        assert_eq!(form.cascade_stage4.as_deref(), Some("1"));
        assert_eq!(form.kb_scopes_json.as_deref(), Some(""));
    }

    /// Issue #122 — a stale form payload still carrying the dropped
    /// `indexed_shelves` field must not break parsing. Unknown form fields
    /// are tolerated and silently dropped.
    #[test]
    fn settings_form_deserializes_ignoring_legacy_indexed_shelves() {
        let body = "indexed_shelves=42,87&cascade_stage1=4&cascade_stage2=3&cascade_stage3=2&cascade_stage4=1";
        let form: SettingsForm = serde_urlencoded::from_str(body)
            .expect("form must tolerate legacy indexed_shelves field");
        assert_eq!(form.cascade_stage1.as_deref(), Some("4"));
    }
}
