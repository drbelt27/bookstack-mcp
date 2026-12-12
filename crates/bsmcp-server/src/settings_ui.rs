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

use bsmcp_common::settings::{
    hash_token_id, validate_embed_api_key, CascadeMultipliers, EmbedSettings, GlobalSettings,
    ScopeDef,
};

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
    let mut extra = String::new();
    // The embedder section is admin-only: shown only when BookStack says so.
    if let Some((id, secret)) = resolve_session(&headers, &state.settings_sessions).await {
        if state
            .backend_client(&id, &secret)
            .is_admin()
            .await
            .unwrap_or(false)
        {
            let key_set = state.db.get_embed_api_key().await.map(|k| k.is_some()).ok();
            extra.push_str(&render_embed_section(&globals.embed, key_set));
        }
    }
    extra.push_str(&crate::admin_2fa::settings_form_extra(&state, &headers).await);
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
    // Issue #48 — embedder overrides. Absent = keep, blank = clear (env default).
    #[serde(default)]
    pub embed_batch_size: Option<String>,
    #[serde(default)]
    pub embed_delay_ms: Option<String>,
    #[serde(default)]
    pub embed_api_url: Option<String>,
    /// Write-only provider key: blank keeps the stored one. Never echoed or logged.
    #[serde(default)]
    pub embed_api_key: Option<String>,
    #[serde(default)]
    pub embed_api_key_clear: Option<String>,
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
    if !is_admin {
        crate::login_guard::audit("settings-save", "denied", "not_admin", ip, Some(&token_id));
    }
    if is_admin {
        let mut globals = state.db.get_global_settings().await.unwrap_or_default();

        // Issue #48 — validate before anything is persisted so a bad value
        // rejects the whole save.
        let (new_embed, key_change) = match apply_embed_form(&globals.embed, &form) {
            Ok(v) => v,
            Err(e) => return error_with(StatusCode::BAD_REQUEST, e, Features::of(&state)),
        };
        let mut changed: Vec<&str> = Vec::new();
        if new_embed.batch_size != globals.embed.batch_size {
            changed.push("embed_batch_size");
        }
        if new_embed.delay_ms != globals.embed.delay_ms {
            changed.push("embed_delay_ms");
        }
        if new_embed.api_url != globals.embed.api_url {
            changed.push("embed_api_url");
        }
        globals.embed = new_embed;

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
        let key_value = match &key_change {
            KeyChange::Keep => None,
            KeyChange::Set(k) => Some(Some(k.as_str())),
            KeyChange::Clear => Some(None),
        };
        if let Some(v) = key_value {
            if let Err(e) = state.db.set_embed_api_key(v).await {
                // No shared transaction across the two writes: say so plainly.
                crate::login_guard::audit(
                    "settings-save",
                    "partial",
                    &format!("{},embed_api_key_not_saved", changed.join(",")),
                    ip,
                    Some(&token_id),
                );
                return error_response(
                    format!("Settings saved; the API key was NOT saved ({e}). Enter it again."),
                    Features::of(&state),
                );
            }
            changed.push("embed_api_key");
        }
        // Names only, never values (secrets included).
        crate::login_guard::audit(
            "settings-save",
            "success",
            &changed.join(","),
            ip,
            Some(&token_id),
        );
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

enum KeyChange {
    Keep,
    Set(String),
    Clear,
}

/// Fold the form into new embed settings + a key change; the first invalid
/// field aborts. Messages never contain the submitted key.
fn apply_embed_form(
    cur: &EmbedSettings,
    form: &SettingsForm,
) -> Result<(EmbedSettings, KeyChange), String> {
    fn field<T: std::str::FromStr>(
        raw: &Option<String>,
        cur: Option<T>,
        what: &str,
    ) -> Result<Option<T>, String> {
        match raw.as_deref().map(str::trim) {
            None => Ok(cur),
            Some("") => Ok(None),
            Some(v) => v
                .parse()
                .map(Some)
                .map_err(|_| format!("{what} must be a whole number.")),
        }
    }
    let mut e = EmbedSettings {
        batch_size: field(&form.embed_batch_size, cur.batch_size, "Batch size")?,
        delay_ms: field(&form.embed_delay_ms, cur.delay_ms, "Delay")?,
        api_url: cur.api_url.clone(),
    };
    if let Some(u) = form.embed_api_url.as_deref().map(str::trim) {
        e.api_url = (!u.is_empty()).then(|| u.to_string());
    }
    e.validate()?;
    let key = if form.embed_api_key_clear.is_some() {
        KeyChange::Clear
    } else if e.api_origin() != cur.api_origin()
        && form
            .embed_api_key
            .as_deref()
            .is_none_or(|k| k.trim().is_empty())
    {
        // The stored key must never be sent to a different host: drop it.
        KeyChange::Clear
    } else {
        match form.embed_api_key.as_deref().map(str::trim) {
            None | Some("") => KeyChange::Keep,
            Some(k) => {
                validate_embed_api_key(k)?;
                KeyChange::Set(k.to_string())
            }
        }
    };
    Ok((e, key))
}

fn error_response(msg: String, feat: Features) -> Response {
    error_with(StatusCode::INTERNAL_SERVER_ERROR, msg, feat)
}

fn error_with(status: StatusCode, msg: String, feat: Features) -> Response {
    let body = format!(
        r#"<h1>Settings not saved</h1><p class="bad">{}</p><p><a href="/settings">Back to settings</a></p>"#,
        esc(&msg)
    );
    respond(status, page(Some("/settings"), feat, "Error", "", &body))
}

/// Admin-only embedder section. `key_set` None = stored key unreadable.
fn render_embed_section(e: &EmbedSettings, key_set: Option<bool>) -> String {
    let num = |v: Option<u64>| v.map(|n| n.to_string()).unwrap_or_default();
    let key_state = match key_set {
        Some(true) => "set",
        Some(false) => "not set (environment value, if any, applies)",
        None => "unreadable: enter it again",
    };
    format!(
        r#"<h2>Embedder</h2>
<p class="help">Overrides for the environment defaults; a blank field reverts to the default. Batch size and delay apply from the next embed job, no restart. API URL and key are read when the embedder starts, so they need an embedder restart. Changing the API URL to a different host removes the stored key unless you enter a new one in the same save. The provider, model and <code>BSMCP_ENCRYPTION_KEY</code> stay environment-only.</p>
<p><label for="embed_batch_size">Batch size (1-{bmax})</label></p>
<p><input type="number" id="embed_batch_size" name="embed_batch_size" min="1" max="{bmax}" value="{b}" placeholder="BSMCP_EMBED_BATCH_SIZE"></p>
<p><label for="embed_delay_ms">Delay between batches, ms (0-{dmax})</label></p>
<p><input type="number" id="embed_delay_ms" name="embed_delay_ms" min="0" max="{dmax}" value="{d}" placeholder="BSMCP_EMBED_DELAY_MS"></p>
<p><label for="embed_api_url">Provider API URL (http or https)</label></p>
<p><input type="text" id="embed_api_url" name="embed_api_url" spellcheck="false" value="{u}" placeholder="BSMCP_EMBED_API_URL"></p>
<p><label for="embed_api_key">Provider API key (write-only, currently {ks})</label></p>
<p><input type="password" id="embed_api_key" name="embed_api_key" autocomplete="new-password" spellcheck="false" placeholder="leave blank to keep"></p>
<p><label><input type="checkbox" name="embed_api_key_clear" value="1"> Remove the stored key</label></p>"#,
        bmax = bsmcp_common::settings::EMBED_BATCH_MAX,
        dmax = bsmcp_common::settings::EMBED_DELAY_MAX_MS,
        b = num(e.batch_size.map(u64::from)),
        d = num(e.delay_ms),
        u = esc(e.api_url.as_deref().unwrap_or("")),
        ks = key_state,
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

    // --- Issue #48: embedder settings, end to end through the handler ---

    use crate::admin_2fa::tests::{body, code_now, enrol, new_state, peer, post_headers, Buf};
    use crate::admin_2fa::Mode;

    const KEY: &str = "sk-SENTINEL-provider-key-123";

    async fn session(s: &AppState, id: &str, otp: bool) -> HeaderMap {
        let sid = issue_settings_session(&s.settings_sessions, id, "sec", otp).await;
        let mut h = post_headers();
        h.insert(
            header::COOKIE,
            format!("{SETTINGS_COOKIE_NAME}={sid}").parse().unwrap(),
        );
        h
    }

    async fn save(s: &AppState, h: HeaderMap, form: &str) -> Response {
        let f: SettingsForm = serde_urlencoded::from_str(form).unwrap();
        handle_settings_post(State(s.clone()), peer("203.0.113.9"), h, Form(f)).await
    }

    const GOOD: &str = "embed_batch_size=8&embed_delay_ms=5&embed_api_url=https%3A%2F%2Fapi.example.com&embed_api_key=sk-SENTINEL-provider-key-123";

    #[tokio::test]
    async fn admin_save_persists_and_applies_without_restart() {
        let s = new_state(Mode::Off);
        let r = save(&s, session(&s, "admin", false).await, GOOD).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let g = s.db.get_global_settings().await.unwrap();
        assert_eq!((g.embed.batch_size, g.embed.delay_ms), (Some(8), Some(5)));
        assert_eq!(g.embed.api_url.as_deref(), Some("https://api.example.com"));
        assert_eq!(
            s.db.get_embed_api_key().await.unwrap().as_deref(),
            Some(KEY)
        );
        // A second save without the key field keeps the key; a blank batch reverts to env.
        let r = save(&s, session(&s, "admin", false).await, "embed_batch_size=").await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let g = s.db.get_global_settings().await.unwrap();
        assert_eq!((g.embed.batch_size, g.embed.delay_ms), (None, Some(5)));
        assert_eq!(
            s.db.get_embed_api_key().await.unwrap().as_deref(),
            Some(KEY)
        );
        // Explicit removal.
        save(
            &s,
            session(&s, "admin", false).await,
            "embed_api_key_clear=1",
        )
        .await;
        assert!(s.db.get_embed_api_key().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn invalid_values_are_rejected_clearly_and_nothing_is_saved() {
        let s = new_state(Mode::Off);
        for (bad, msg) in [
            ("embed_batch_size=0", "Batch size"),
            ("embed_batch_size=abc", "whole number"),
            ("embed_delay_ms=-1", "whole number"),
            ("embed_delay_ms=999999", "Delay"),
            ("embed_api_url=ftp%3A%2F%2Fx.example", "http(s)"),
            ("embed_api_key=has%20space", "API key"),
            // One bad field voids the whole save, including the good ones.
            ("embed_batch_size=3&embed_delay_ms=999999", "Delay"),
        ] {
            let r = save(&s, session(&s, "admin", false).await, bad).await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{bad}");
            let b = body(r).await;
            assert!(b.contains(msg), "{bad}: {b}");
            assert!(!b.contains("has space"));
        }
        let g = s.db.get_global_settings().await.unwrap();
        assert_eq!(g.embed, EmbedSettings::default());
        assert!(s.db.get_embed_api_key().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn non_admin_and_cross_origin_cannot_change_embed_settings() {
        let s = new_state(Mode::Off);
        let r = save(&s, session(&s, "user-1", false).await, GOOD).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER); // silently dropped, like every field
        assert_eq!(
            s.db.get_global_settings().await.unwrap().embed,
            EmbedSettings::default()
        );
        assert!(s.db.get_embed_api_key().await.unwrap().is_none());
        // Wrong Origin: refused before the session is even consulted.
        let mut h = session(&s, "admin", false).await;
        h.insert(header::ORIGIN, "https://evil.example.com".parse().unwrap());
        assert_eq!(save(&s, h, GOOD).await.status(), StatusCode::FORBIDDEN);
        // No session: bounced to login.
        let r = save(&s, post_headers(), GOOD).await;
        assert_eq!(r.headers()[header::LOCATION], AUTHORIZE_REDIRECT);
        assert_eq!(
            s.db.get_global_settings().await.unwrap().embed,
            EmbedSettings::default()
        );
    }

    #[tokio::test]
    async fn embed_save_requires_fresh_otp_when_2fa_enrolled() {
        let s = new_state(Mode::Required);
        let (secret, _) = enrol(&s, "admin").await;
        // Session without a recent second factor: refused, nothing stored.
        let r = save(&s, session(&s, "admin", false).await, GOOD).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            s.db.get_global_settings().await.unwrap().embed,
            EmbedSettings::default()
        );
        assert!(s.db.get_embed_api_key().await.unwrap().is_none());
        // A valid code in the form is accepted once...
        let with_otp = format!("{GOOD}&otp={}", code_now(&secret, 1));
        let r = save(&s, session(&s, "admin", false).await, &with_otp).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert!(s.db.get_embed_api_key().await.unwrap().is_some());
    }

    #[tokio::test]
    async fn secret_is_never_rendered_or_logged() {
        let buf = Buf::default();
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .finish(),
        );
        let _g = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(buf.clone())
                .with_ansi(false)
                .finish(),
        );
        tracing::callsite::rebuild_interest_cache();
        let s = new_state(Mode::Off);
        let r = save(&s, session(&s, "admin-SENTINEL", false).await, GOOD).await;
        assert!(!body(r).await.contains(KEY));
        // Rejected save echoing a bad key must not reflect it either.
        let r = save(
            &s,
            session(&s, "admin-SENTINEL", false).await,
            "embed_api_key=bad%20KEY-SENTINEL",
        )
        .await;
        assert!(!body(r).await.contains("KEY-SENTINEL"));
        // The page shows set/unset only.
        let g = s.db.get_global_settings().await.unwrap();
        let section = render_embed_section(&g.embed, Some(true));
        crate::admin_ui::test_util::assert_clean(&section);
        assert!(section.contains("currently set") && !section.contains(KEY));
        assert!(section.contains(r#"type="password""#) && !section.contains("value=\"sk-"));
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(
            out.contains("settings-save") && out.contains("embed_api_key"),
            "{out}"
        );
        for needle in [KEY, "KEY-SENTINEL", "admin-SENTINEL"] {
            assert!(!out.contains(needle), "log leaked {needle}: {out}");
        }
        // Serialising the settings never carries the key (it is not a field).
        assert!(!serde_json::to_string(&g).unwrap().contains("sk-"));
    }

    fn test_state_with_path() -> (AppState, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("bsmcp-s48-{}.db", uuid::Uuid::new_v4()));
        let db = Arc::new(bsmcp_db_sqlite::SqliteDb::open(
            &path,
            "test-encryption-key-thirty-two-chars-long",
        ));
        let mut s = new_state(Mode::Off);
        s.db = db;
        (s, path)
    }

    #[tokio::test]
    async fn key_write_failure_reports_partial_save() {
        let (s, path) = test_state_with_path();
        s.db.get_global_settings().await.unwrap();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(
                "ALTER TABLE global_settings DROP COLUMN embed_api_key_enc",
                [],
            )
            .unwrap();
        let r = save(&s, session(&s, "admin", false).await, GOOD).await;
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let b = body(r).await;
        assert!(
            b.contains("Settings saved") && b.contains("NOT saved"),
            "{b}"
        );
        assert!(!b.contains(KEY));
        assert_eq!(
            s.db.get_global_settings().await.unwrap().embed.batch_size,
            Some(8)
        );
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn changing_api_host_drops_stored_key_unless_replaced() {
        let s = new_state(Mode::Off);
        save(&s, session(&s, "admin", false).await, GOOD).await;
        // Same host (path/case differ): key kept.
        save(
            &s,
            session(&s, "admin", false).await,
            "embed_api_url=https%3A%2F%2FAPI.example.com%2Fv2",
        )
        .await;
        assert!(s.db.get_embed_api_key().await.unwrap().is_some());
        // New host, no new key: key removed.
        save(
            &s,
            session(&s, "admin", false).await,
            "embed_api_url=https%3A%2F%2Fother.example.com",
        )
        .await;
        assert!(s.db.get_embed_api_key().await.unwrap().is_none());
        // New host with a new key in the same save: key stored.
        save(&s, session(&s, "admin", false).await, GOOD).await;
        let f = "embed_api_url=https%3A%2F%2Fthird.example.com&embed_api_key=sk-new-key";
        save(&s, session(&s, "admin", false).await, f).await;
        assert_eq!(
            s.db.get_embed_api_key().await.unwrap().as_deref(),
            Some("sk-new-key")
        );
        // Clearing the URL (provider default host) also drops the key.
        save(&s, session(&s, "admin", false).await, "embed_api_url=").await;
        assert!(s.db.get_embed_api_key().await.unwrap().is_none());
    }

    #[test]
    fn apply_embed_form_semantics() {
        let cur = EmbedSettings {
            batch_size: Some(4),
            delay_ms: Some(9),
            api_url: Some("https://a.example".into()),
        };
        let f = |b: &str| serde_urlencoded::from_str::<SettingsForm>(b).unwrap();
        // Absent keeps, blank clears.
        let (e, _) = apply_embed_form(&cur, &f("")).unwrap();
        assert_eq!(e, cur);
        let (e, _) = apply_embed_form(&cur, &f("embed_delay_ms=&embed_api_url=")).unwrap();
        assert_eq!((e.batch_size, e.delay_ms, e.api_url), (Some(4), None, None));
    }
}
