//! Browser-based admin settings UI.
//!
//! v0.10.0: collapsed to admin-only global server config. Per-user
//! settings + briefing-only fields were stripped in #78.
//!
//! Auth flow: local admin account only (`local_admin.rs`). GET /settings without
//! a valid admin cookie redirects to `/admin/login`; POST /settings needs the
//! cookie, a same-origin request and a recent OTP. BookStack tokens play no part.

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use serde::Deserialize;

use bsmcp_common::settings::{
    validate_embed_api_key, CascadeMultipliers, EmbedSettings, GlobalSettings, RerankConfig,
    ScopeDef,
};

use crate::admin_ui::{esc, notice, page, redirect, respond, Features};
use crate::local_admin::{
    admin_gate, admin_mutation_gate, reauth_form_extra, require_recent_factor,
};
use crate::sse::AppState;

// --- Handlers ---

pub(crate) const LOGIN_PATH: &str = "/admin/login";

pub async fn handle_settings_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let session = match admin_gate(&state, &headers).await {
        Ok(s) => s,
        Err(r) if r.status() == StatusCode::UNAUTHORIZED => return redirect(LOGIN_PATH),
        Err(r) => return r,
    };
    let globals = state.db.get_global_settings().await.unwrap_or_default();
    let key_set = state.db.get_embed_api_key().await.map(|k| k.is_some()).ok();
    let index_set = state
        .db
        .get_index_credentials()
        .await
        .map(|c| c.is_some())
        .ok();
    let mut extra = render_embed_section(&globals.embed, key_set);
    extra.push_str(&render_index_token_section(index_set));
    extra.push_str(&render_rerank_section(&state.db.get_rerank_config().await));
    extra.push_str(&reauth_form_extra(&session));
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
    /// Write-only BookStack indexing token pair (embedder + worker). Both or neither.
    #[serde(default)]
    pub index_token_id: Option<String>,
    #[serde(default)]
    pub index_token_secret: Option<String>,
    #[serde(default)]
    pub index_token_clear: Option<String>,
    /// Reranker provider config. Blank/absent provider = no change. Key is write-only.
    #[serde(default)]
    pub rerank_provider: Option<String>,
    #[serde(default)]
    pub rerank_model: Option<String>,
    #[serde(default)]
    pub rerank_api_url: Option<String>,
    #[serde(default)]
    pub rerank_api_key: Option<String>,
    #[serde(default)]
    pub rerank_api_key_clear: Option<String>,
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
    let session = match admin_mutation_gate(&state, &headers).await {
        Ok(s) => s,
        Err(r) if r.status() == StatusCode::UNAUTHORIZED => return redirect(LOGIN_PATH),
        Err(r) => return r,
    };
    let ip = state.net.client_ip(peer.ip(), &headers);
    if let Some(r) = require_recent_factor(&state, &session, ip, form.otp.as_deref()).await {
        return r;
    }

    let mut globals = state.db.get_global_settings().await.unwrap_or_default();

    // Issue #48 — validate before anything is persisted so a bad value
    // rejects the whole save.
    let (new_embed, key_change) = match apply_embed_form(&globals.embed, &form) {
        Ok(v) => v,
        Err(e) => return error_with(StatusCode::BAD_REQUEST, e, Features::of(&state)),
    };
    let index_change = match index_change(&form) {
        Ok(c) => c,
        Err(e) => return error_with(StatusCode::BAD_REQUEST, e, Features::of(&state)),
    };
    // Unreadable stored config counts as "none stored": the admin re-enters the key.
    let cur_rerank = state.db.get_rerank_config().await.ok().flatten();
    let new_rerank = match rerank_change(cur_rerank.as_ref(), &form) {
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

    let key_value = match &key_change {
        KeyChange::Keep => None,
        KeyChange::Set(k) => Some(Some(k.as_str())),
        KeyChange::Clear => Some(None),
    };
    let pair = match &index_change {
        IndexChange::Keep => None,
        IndexChange::Set(i, sec) => Some(Some((i.as_str(), sec.as_str()))),
        IndexChange::Clear => Some(None),
    };
    if let Err(e) = state
        .db
        .save_admin_settings(
            session.epoch,
            &globals,
            key_value,
            pair,
            new_rerank.as_ref(),
        )
        .await
    {
        return error_response(
            format!("Settings were not saved: {e}"),
            Features::of(&state),
        );
    }
    if key_value.is_some() {
        changed.push("embed_api_key");
    }
    if pair.is_some() {
        changed.push("index_token");
    }
    if new_rerank.is_some() {
        changed.push("rerank");
    }
    // Names only, never values (secrets included).
    crate::login_guard::audit("settings-save", "success", &changed.join(","), ip, None);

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

enum IndexChange {
    Keep,
    Set(String, String),
    Clear,
}

/// Token ID and secret are replaced together or not at all. Messages never
/// contain the submitted values.
fn index_change(form: &SettingsForm) -> Result<IndexChange, String> {
    if form.index_token_clear.is_some() {
        return Ok(IndexChange::Clear);
    }
    let get = |v: &Option<String>| v.as_deref().map(str::trim).unwrap_or("").to_string();
    let (id, secret) = (get(&form.index_token_id), get(&form.index_token_secret));
    match (id.is_empty(), secret.is_empty()) {
        (true, true) => Ok(IndexChange::Keep),
        (false, false) => {
            for v in [&id, &secret] {
                validate_embed_api_key(v).map_err(|_| {
                    "BookStack token ID and secret must be 1-1024 characters with no whitespace."
                        .to_string()
                })?;
            }
            Ok(IndexChange::Set(id, secret))
        }
        _ => Err("Enter both the BookStack token ID and the secret, or neither.".to_string()),
    }
}

/// New reranker config, or None when the form leaves it alone. The stored key
/// is kept only for the same provider and API origin; otherwise it is dropped
/// unless a new one is supplied. Messages never contain the submitted key.
fn rerank_change(
    cur: Option<&RerankConfig>,
    form: &SettingsForm,
) -> Result<Option<RerankConfig>, String> {
    let trim = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let Some(provider) = trim(&form.rerank_provider) else {
        return Ok(None);
    };
    let provider = provider.to_lowercase();
    let local = matches!(provider.as_str(), "none" | "local");
    let mut c = RerankConfig {
        model: trim(&form.rerank_model),
        api_url: if local {
            None
        } else {
            trim(&form.rerank_api_url)
        },
        provider,
        api_key: None,
    };
    if !local && form.rerank_api_key_clear.is_none() {
        c.api_key = match trim(&form.rerank_api_key) {
            Some(k) => Some(k),
            None => cur
                .filter(|o| o.provider == c.provider && o.api_origin() == c.api_origin())
                .and_then(|o| o.api_key.clone()),
        };
    }
    c.validate()?;
    Ok(Some(c))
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

/// Admin-only BookStack indexing token. `set` None = stored pair unreadable.
fn render_index_token_section(set: Option<bool>) -> String {
    let st = match set {
        Some(true) => "set (dashboard)",
        Some(false) => "not set (environment value, if any, applies)",
        None => "unreadable: indexing is paused, enter it again",
    };
    format!(
        r#"<h2>BookStack indexing token</h2>
<p class="help">API token used by the embedder and the index worker. Write-only: a stored value is never shown. The dashboard value wins over the environment; without either, indexing waits (the server stays up). A change applies from the next job; a running job keeps its old token. Set both fields or neither.</p>
<p><label for="index_token_id">Token ID (currently {st})</label></p>
<p><input type="password" id="index_token_id" name="index_token_id" autocomplete="off" spellcheck="false" placeholder="leave blank to keep"></p>
<p><label for="index_token_secret">Token secret</label></p>
<p><input type="password" id="index_token_secret" name="index_token_secret" autocomplete="new-password" spellcheck="false" placeholder="leave blank to keep"></p>
<p><label><input type="checkbox" name="index_token_clear" value="1"> Remove the stored token</label></p>"#
    )
}

/// Admin-only reranker section. `Err` = stored config unreadable.
fn render_rerank_section(cur: &Result<Option<RerankConfig>, String>) -> String {
    let (c, state) = match cur {
        Ok(Some(c)) => (
            c.clone(),
            if c.api_key.is_some() {
                "key set"
            } else {
                "no key"
            },
        ),
        Ok(None) => (
            RerankConfig::default(),
            "not configured (environment value, if any, applies)",
        ),
        Err(_) => (
            RerankConfig::default(),
            "unreadable: reranking is OFF until you save it again",
        ),
    };
    let opt = |v: &str| {
        let sel = if c.provider == v { " selected" } else { "" };
        format!(r#"<option value="{v}"{sel}>{v}</option>"#)
    };
    format!(
        r#"<h2>Reranker</h2>
<p class="help">Provider objects are built when the embedder starts: a saved change applies only after an embedder restart (no hot swap) and may differ from the provider currently running until then. The dashboard value wins over <code>BSMCP_RERANK_*</code>. Local needs no key. Changing the provider or the API host removes the stored key unless you enter a new one in the same save. Status: {st}.</p>
<p><label for="rerank_provider">Provider</label></p>
<p><select id="rerank_provider" name="rerank_provider"><option value="">(no change)</option>{o}</select></p>
<p><label for="rerank_model">Model</label></p>
<p><input type="text" id="rerank_model" name="rerank_model" spellcheck="false" value="{m}"></p>
<p><label for="rerank_api_url">API URL (http or https)</label></p>
<p><input type="text" id="rerank_api_url" name="rerank_api_url" spellcheck="false" value="{u}"></p>
<p><label for="rerank_api_key">API key (write-only)</label></p>
<p><input type="password" id="rerank_api_key" name="rerank_api_key" autocomplete="new-password" spellcheck="false" placeholder="leave blank to keep"></p>
<p><label><input type="checkbox" name="rerank_api_key_clear" value="1"> Remove the stored key</label></p>"#,
        st = state,
        o = ["none", "local", "voyage", "openai"].map(opt).concat(),
        m = esc(c.model.as_deref().unwrap_or("")),
        u = esc(c.api_url.as_deref().unwrap_or("")),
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

    use crate::local_admin::testkit::{
        body, code, login, make_stale, peer, post_headers, state_with, Buf,
    };
    const KEY: &str = "sk-SENTINEL-provider-key-123";

    fn new_state() -> AppState {
        state_with(vec!["https://mcp.example.com".into()], false).0
    }

    /// Same-origin headers carrying a fresh local-admin session.
    async fn session(s: &AppState) -> HeaderMap {
        let (cookie, _) = login(s).await;
        post_headers(Some(&cookie))
    }

    async fn save(s: &AppState, h: HeaderMap, form: &str) -> Response {
        let f: SettingsForm = serde_urlencoded::from_str(form).unwrap();
        handle_settings_post(State(s.clone()), peer("203.0.113.9"), h, Form(f)).await
    }

    const GOOD: &str = "embed_batch_size=8&embed_delay_ms=5&embed_api_url=https%3A%2F%2Fapi.example.com&embed_api_key=sk-SENTINEL-provider-key-123";

    #[tokio::test]
    async fn admin_save_persists_and_applies_without_restart() {
        let s = new_state();
        let r = save(&s, session(&s).await, GOOD).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let g = s.db.get_global_settings().await.unwrap();
        assert_eq!((g.embed.batch_size, g.embed.delay_ms), (Some(8), Some(5)));
        assert_eq!(g.embed.api_url.as_deref(), Some("https://api.example.com"));
        assert_eq!(
            s.db.get_embed_api_key().await.unwrap().as_deref(),
            Some(KEY)
        );
        // A second save without the key field keeps the key; a blank batch reverts to env.
        let r = save(&s, session(&s).await, "embed_batch_size=").await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let g = s.db.get_global_settings().await.unwrap();
        assert_eq!((g.embed.batch_size, g.embed.delay_ms), (None, Some(5)));
        assert_eq!(
            s.db.get_embed_api_key().await.unwrap().as_deref(),
            Some(KEY)
        );
        // Explicit removal.
        save(&s, session(&s).await, "embed_api_key_clear=1").await;
        assert!(s.db.get_embed_api_key().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn invalid_values_are_rejected_clearly_and_nothing_is_saved() {
        let s = new_state();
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
            let r = save(&s, session(&s).await, bad).await;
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
    async fn only_a_local_admin_cookie_and_same_origin_can_change_settings() {
        let s = new_state();
        login(&s).await; // the account exists; the callers below are not it
        let unchanged = |s: AppState| async move {
            assert_eq!(
                s.db.get_global_settings().await.unwrap().embed,
                EmbedSettings::default()
            );
            assert!(s.db.get_embed_api_key().await.unwrap().is_none());
        };
        // BookStack Bearer, legacy cookie, no credentials: bounced to the admin login.
        let mut bearer = post_headers(None);
        bearer.insert(header::AUTHORIZATION, "Bearer id:secret".parse().unwrap());
        let legacy = post_headers(Some("bsmcp_settings_session=abc"));
        for h in [bearer, legacy, post_headers(None)] {
            let r = save(&s, h, GOOD).await;
            assert_eq!(r.headers()[header::LOCATION], LOGIN_PATH);
        }
        unchanged(s.clone()).await;
        // Wrong Origin with a valid session: refused.
        let mut h = session(&s).await;
        h.insert(header::ORIGIN, "https://evil.example.com".parse().unwrap());
        assert_eq!(save(&s, h, GOOD).await.status(), StatusCode::FORBIDDEN);
        unchanged(s.clone()).await;
    }

    #[tokio::test]
    async fn embed_save_requires_a_recent_otp() {
        let s = new_state();
        let (cookie, secret) = login(&s).await;
        make_stale(&s, &cookie).await;
        let h = || post_headers(Some(&cookie));
        // Stale session without a code: refused, nothing stored.
        let r = save(&s, h(), GOOD).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(s.db.get_embed_api_key().await.unwrap().is_none());
        // A wrong code: refused.
        let r = save(&s, h(), &format!("{GOOD}&otp=000000")).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        // A valid code in the form is accepted once and refreshes the session.
        let with_otp = format!("{GOOD}&otp={}", code(&secret, 1));
        let r = save(&s, h(), &with_otp).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert!(s.db.get_embed_api_key().await.unwrap().is_some());
        let r = save(&s, h(), "embed_batch_size=2").await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        // The same code cannot be replayed after the session goes stale again.
        make_stale(&s, &cookie).await;
        let r = save(&s, h(), &with_otp).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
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
        let s = new_state();
        let r = save(&s, session(&s).await, GOOD).await;
        assert!(!body(r).await.contains(KEY));
        // Rejected save echoing a bad key must not reflect it either.
        let r = save(&s, session(&s).await, "embed_api_key=bad%20KEY-SENTINEL").await;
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
        for needle in [KEY, "KEY-SENTINEL"] {
            assert!(!out.contains(needle), "log leaked {needle}: {out}");
        }
        // Serialising the settings never carries the key (it is not a field).
        assert!(!serde_json::to_string(&g).unwrap().contains("sk-"));
    }

    #[tokio::test]
    async fn key_write_failure_rolls_back_all_settings() {
        let (s, path) = state_with(vec!["https://mcp.example.com".into()], false);
        s.db.get_global_settings().await.unwrap();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(
                "ALTER TABLE global_settings DROP COLUMN embed_api_key_enc",
                [],
            )
            .unwrap();
        let r = save(&s, session(&s).await, GOOD).await;
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let b = body(r).await;
        assert!(b.contains("Settings not saved"), "{b}");
        assert!(!b.contains(KEY));
        assert_eq!(
            s.db.get_global_settings().await.unwrap().embed.batch_size,
            None,
            "the transaction must roll back the other fields too"
        );
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn changing_api_host_drops_stored_key_unless_replaced() {
        let s = new_state();
        save(&s, session(&s).await, GOOD).await;
        // Same host (path/case differ): key kept.
        save(
            &s,
            session(&s).await,
            "embed_api_url=https%3A%2F%2FAPI.example.com%2Fv2",
        )
        .await;
        assert!(s.db.get_embed_api_key().await.unwrap().is_some());
        // New host, no new key: key removed.
        save(
            &s,
            session(&s).await,
            "embed_api_url=https%3A%2F%2Fother.example.com",
        )
        .await;
        assert!(s.db.get_embed_api_key().await.unwrap().is_none());
        // New host with a new key in the same save: key stored.
        save(&s, session(&s).await, GOOD).await;
        let f = "embed_api_url=https%3A%2F%2Fthird.example.com&embed_api_key=sk-new-key";
        save(&s, session(&s).await, f).await;
        assert_eq!(
            s.db.get_embed_api_key().await.unwrap().as_deref(),
            Some("sk-new-key")
        );
        // Clearing the URL (provider default host) also drops the key.
        save(&s, session(&s).await, "embed_api_url=").await;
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

    // --- BookStack indexing token (write-only pair) ---

    fn tok(id: &str, secret: &str) -> String {
        format!("index_token_id={id}&index_token_secret={secret}")
    }

    #[tokio::test]
    async fn index_token_round_trip_rotate_and_remove() {
        let s = new_state();
        let r = save(&s, session(&s).await, &tok("tid-1", "tsecret-1")).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let got = s.db.get_index_credentials().await.unwrap();
        assert_eq!(got, Some(("tid-1".into(), "tsecret-1".into())));
        // Absent fields keep the pair; a new pair rotates it; clear removes it.
        save(&s, session(&s).await, "embed_batch_size=3").await;
        assert!(s.db.get_index_credentials().await.unwrap().is_some());
        save(&s, session(&s).await, &tok("tid-2", "tsecret-2")).await;
        assert_eq!(
            s.db.get_index_credentials().await.unwrap(),
            Some(("tid-2".into(), "tsecret-2".into()))
        );
        save(&s, session(&s).await, "index_token_clear=1").await;
        assert!(s.db.get_index_credentials().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn index_token_pair_must_be_complete_and_valid() {
        let s = new_state();
        for bad in [
            "index_token_id=only-id",
            "index_token_secret=only-secret",
            "index_token_id=a%20b&index_token_secret=c",
        ] {
            let r = save(&s, session(&s).await, bad).await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{bad}");
            let b = body(r).await;
            assert!(!b.contains("only-secret") && !b.contains("only-id"), "{b}");
        }
        assert!(s.db.get_index_credentials().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn index_token_needs_admin_origin_and_recent_otp() {
        let s = new_state();
        let f = tok("tid-1", "tsecret-1");
        let r = save(&s, post_headers(None), &f).await;
        assert_eq!(r.headers()[header::LOCATION], LOGIN_PATH);
        let mut h = session(&s).await;
        h.insert(header::ORIGIN, "https://evil.example.com".parse().unwrap());
        assert_eq!(save(&s, h, &f).await.status(), StatusCode::FORBIDDEN);
        let (cookie, secret) = login(&s).await;
        make_stale(&s, &cookie).await;
        let r = save(&s, post_headers(Some(&cookie)), &f).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(s.db.get_index_credentials().await.unwrap().is_none());
        let with_otp = format!("{f}&otp={}", code(&secret, 1));
        let r = save(&s, post_headers(Some(&cookie)), &with_otp).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert!(s.db.get_index_credentials().await.unwrap().is_some());
    }

    #[tokio::test]
    async fn rerank_form_local_external_validation_and_key_semantics() {
        let s = new_state();
        // Absent provider: nothing stored.
        save(&s, session(&s).await, "embed_batch_size=3").await;
        assert!(s.db.get_rerank_config().await.unwrap().is_none());
        // Local needs no key.
        let r = save(&s, session(&s).await, "rerank_provider=local").await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let c = s.db.get_rerank_config().await.unwrap().unwrap();
        assert_eq!((c.provider.as_str(), c.api_key.is_some()), ("local", false));
        // External validation: bad provider, missing key, openai needs model+url, bad URL.
        for bad in [
            "rerank_provider=bogus",
            "rerank_provider=voyage",
            "rerank_provider=openai&rerank_api_key=k",
            "rerank_provider=voyage&rerank_api_key=k&rerank_api_url=ftp%3A%2F%2Fx.example",
        ] {
            let r = save(&s, session(&s).await, bad).await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{bad}");
        }
        assert_eq!(
            s.db.get_rerank_config().await.unwrap().unwrap().provider,
            "local"
        );
        // Voyage with key; a save without key keeps it; a different origin drops it.
        let v = "rerank_provider=voyage&rerank_api_url=https%3A%2F%2Fa.example.com";
        let r = save(&s, session(&s).await, &format!("{v}&rerank_api_key=sk-RK")).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let r = save(&s, session(&s).await, &format!("{v}&rerank_model=m2")).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let c = s.db.get_rerank_config().await.unwrap().unwrap();
        assert_eq!(
            (c.api_key.as_deref(), c.model.as_deref()),
            (Some("sk-RK"), Some("m2"))
        );
        let other = "rerank_provider=voyage&rerank_api_url=https%3A%2F%2Fb.example.com";
        let r = save(&s, session(&s).await, other).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST); // key dropped -> incomplete, nothing saved
        assert_eq!(
            s.db.get_rerank_config()
                .await
                .unwrap()
                .unwrap()
                .api_key
                .as_deref(),
            Some("sk-RK")
        );
        let r = save(
            &s,
            session(&s).await,
            &format!("{other}&rerank_api_key=sk-NEW"),
        )
        .await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let c = s.db.get_rerank_config().await.unwrap().unwrap();
        assert_eq!(c.api_key.as_deref(), Some("sk-NEW"));
        // Switching to local drops the key.
        save(&s, session(&s).await, "rerank_provider=local").await;
        assert!(s
            .db
            .get_rerank_config()
            .await
            .unwrap()
            .unwrap()
            .api_key
            .is_none());
    }

    #[test]
    fn rerank_local_model_and_removed_key_messages() {
        let f = |p: &str, m: &str, clear: bool| SettingsForm {
            rerank_provider: Some(p.into()),
            rerank_model: Some(m.into()),
            rerank_api_key: Some("SENTINEL-k".into()),
            rerank_api_key_clear: clear.then(|| "1".into()),
            ..Default::default()
        };
        assert!(rerank_change(None, &f("local", "BAAI/bge-reranker-base", false)).is_ok());
        let e = rerank_change(None, &f("local", "typo/model", false)).unwrap_err();
        assert!(e.contains("Unknown local reranker model") && !e.contains("SENTINEL"));
        let e = rerank_change(None, &f("voyage", "", true)).unwrap_err();
        assert!(e.contains("replacement key") && e.contains("switch the provider"));
        assert!(!e.contains("SENTINEL"));
    }

    #[test]
    fn rerank_origin_change_clears_key_in_rerank_change() {
        let cur = RerankConfig {
            provider: "voyage".into(),
            api_url: Some("https://a.example.com/x".into()),
            api_key: Some("old".into()),
            ..Default::default()
        };
        let f = |url: &str| SettingsForm {
            rerank_provider: Some("voyage".into()),
            rerank_api_url: Some(url.into()),
            ..Default::default()
        };
        // Same origin (path differs): key kept.
        let c = rerank_change(Some(&cur), &f("https://A.example.com/y"))
            .unwrap()
            .unwrap();
        assert_eq!(c.api_key.as_deref(), Some("old"));
        // Different origin: key dropped, so an external provider is rejected.
        assert!(rerank_change(Some(&cur), &f("https://evil.example.com")).is_err());
        let mut g = f("https://evil.example.com");
        g.rerank_api_key = Some("new".into());
        let c = rerank_change(Some(&cur), &g).unwrap().unwrap();
        assert_eq!(c.api_key.as_deref(), Some("new"));
    }

    #[tokio::test]
    async fn rerank_save_needs_admin_origin_recent_otp_and_never_leaks_key() {
        let s = new_state();
        let f = "rerank_provider=voyage&rerank_api_key=SENTINEL-rk";
        let r = save(&s, post_headers(None), f).await;
        assert_eq!(r.headers()[header::LOCATION], LOGIN_PATH);
        let mut h = session(&s).await;
        h.insert(header::ORIGIN, "https://evil.example.com".parse().unwrap());
        assert_eq!(save(&s, h, f).await.status(), StatusCode::FORBIDDEN);
        let (cookie, secret) = login(&s).await;
        make_stale(&s, &cookie).await;
        let r = save(&s, post_headers(Some(&cookie)), f).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(s.db.get_rerank_config().await.unwrap().is_none());
        let with_otp = format!("{f}&otp={}", code(&secret, 1));
        let r = save(&s, post_headers(Some(&cookie)), &with_otp).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let c = s.db.get_rerank_config().await.unwrap().unwrap();
        assert!(!format!("{c:?}").contains("SENTINEL"));
        let section = render_rerank_section(&Ok(Some(c)));
        crate::admin_ui::test_util::assert_clean(&section);
        assert!(section.contains("key set") && section.contains("restart"));
        assert!(!section.contains("SENTINEL"));
        // Undecryptable stored config renders as unreadable, never as a value.
        assert!(render_rerank_section(&Err("x".into())).contains("unreadable"));
    }

    #[tokio::test]
    async fn index_token_is_never_rendered_or_logged() {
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
        let s = new_state();
        let r = save(&s, session(&s).await, &tok("SENTINEL-tid", "SENTINEL-tsec")).await;
        assert!(!body(r).await.contains("SENTINEL"));
        let section = render_index_token_section(Some(true));
        crate::admin_ui::test_util::assert_clean(&section);
        assert!(section.contains("currently set") && !section.contains("SENTINEL"));
        assert_eq!(section.matches("value=\"").count(), 1); // only the checkbox
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("index_token"), "{out}");
        assert!(!out.contains("SENTINEL"), "log leaked: {out}");
    }
}
