//! TOTP second factor for the admin UI (issue #45).
//!
//! The first factor stays the BookStack API token checked at `/authorize`
//! (`return_to=/settings`). With `BSMCP_ADMIN_2FA=optional|required` the
//! settings session is issued only after a second step here:
//!
//! - enrolled admin: a pending login (token held server-side, 5 min) is shown
//!   an OTP / recovery-code form; success issues the session;
//! - `required` and not enrolled: forced enrolment (QR + key, confirm with one
//!   valid code, then recovery codes shown once); `optional`: plain login, and
//!   enrolment is opt-in from `/settings/2fa`.
//!
//! Brute-force limits: the per-IP guard (`authorize_guard`, shared with token
//! attempts) AND a per-admin guard keyed by the token-id hash. The OTP step is
//! reachable only with a valid first factor, so only a token holder can burn an
//! admin's budget; backoff is capped (15 min) and decays, so a legitimate admin
//! is delayed, never locked out for good. A pending login also dies after
//! `PENDING_MAX_FAILS` wrong codes. Nothing here may log a code or secret.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Form;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use bsmcp_common::settings::hash_token_id;

use crate::admin_ui::{esc, notice, page, redirect, respond, respond_img, Features};
use crate::login_guard::{audit, retry_after_secs};
use crate::sse::AppState;

pub const STEP_SECS: u64 = 30;
const DIGITS: u32 = 6;
const PENDING_TTL: Duration = Duration::from_secs(5 * 60);
const PENDING_MAX: usize = 1000;
const PENDING_MAX_FAILS: u32 = 5;
const RECOVERY_CODES: usize = 10;
/// A settings session verified by OTP this recently may save without a new code.
pub const REAUTH_WINDOW: Duration = Duration::from_secs(5 * 60);
const ISSUER: &str = "BookStack MCP";

// --- config ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Default: behaviour unchanged, enrolled secrets are ignored.
    #[default]
    Off,
    Optional,
    Required,
}

impl Mode {
    /// Malformed input is an error that never echoes the value.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("off") => Ok(Mode::Off),
            Some("optional") => Ok(Mode::Optional),
            Some("required") => Ok(Mode::Required),
            Some(_) => Err("BSMCP_ADMIN_2FA: expected required, optional or off".to_string()),
        }
    }

    pub fn from_env() -> Result<Self, String> {
        match std::env::var("BSMCP_ADMIN_2FA") {
            Ok(v) => Self::parse(Some(&v)),
            Err(std::env::VarError::NotPresent) => Ok(Mode::Off),
            Err(_) => Err("BSMCP_ADMIN_2FA: not valid UTF-8".to_string()),
        }
    }
}

// --- RFC 6238 / 4226 primitives ---

/// HOTP (RFC 4226) with HMAC-SHA1.
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    bin % 10u32.pow(digits)
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let (mut out, mut buf, mut bits) = (String::new(), 0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut buf, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in s.bytes().filter(|c| !matches!(c, b'=' | b' ' | b'-')) {
        let v = B32.iter().position(|&x| x == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// Strip spaces/dashes and fold case so `123 456` and `abcd-efgh-...` match.
fn normalize_code(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase()
}

fn is_totp_shape(norm: &str) -> bool {
    norm.len() == DIGITS as usize && norm.bytes().all(|b| b.is_ascii_digit())
}

/// The 30 s step whose code equals `code` within +-1 step of `now_unix`.
/// Every candidate is compared in constant time and none short-circuits.
pub fn match_step(secret_b32: &str, now_unix: u64, code: &str) -> Option<u64> {
    let key = base32_decode(secret_b32)?;
    let code = normalize_code(code);
    if !is_totp_shape(&code) {
        return None;
    }
    let cur = now_unix / STEP_SECS;
    let mut hit = None;
    for step in [cur.saturating_sub(1), cur, cur + 1] {
        let expected = format!(
            "{:0width$}",
            hotp(&key, step, DIGITS),
            width = DIGITS as usize
        );
        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
            hit = Some(step);
        }
    }
    hit
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    // Fail closed: no OS entropy, no secret.
    getrandom::getrandom(&mut b).expect("OS random source unavailable");
    b
}

pub fn new_secret_b32() -> String {
    base32_encode(&random::<20>())
}

/// 80-bit codes (16 base32 chars) shown as `XXXX-XXXX-XXXX-XXXX`.
fn new_recovery_codes() -> Vec<String> {
    (0..RECOVERY_CODES)
        .map(|_| {
            let c = base32_encode(&random::<10>());
            format!("{}-{}-{}-{}", &c[0..4], &c[4..8], &c[8..12], &c[12..16])
        })
        .collect()
}

/// Salted SHA-256. The salt is per admin per enrolment (stored beside the
/// hashes) so the lookup stays a plain atomic DELETE; the codes carry 80 bits,
/// which makes a slow KDF unnecessary against offline guessing.
fn recovery_hash(salt: &str, code: &str) -> String {
    let d = Sha256::digest(format!("{salt}:{}", normalize_code(code)).as_bytes());
    format!("{d:x}")
}

/// The account label carries only a short hash prefix, never the token id.
pub fn otpauth_uri(secret_b32: &str, token_hash: &str) -> String {
    let issuer = urlencoding::encode(ISSUER);
    format!(
        "otpauth://totp/{issuer}:admin-{}?secret={secret_b32}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        &token_hash[..8.min(token_hash.len())]
    )
}

fn qr_svg(data: &str) -> Option<String> {
    let code = qrcode::QrCode::new(data.as_bytes()).ok()?;
    Some(
        code.render::<qrcode::render::svg::Color>()
            .min_dimensions(200, 200)
            .quiet_zone(true)
            .build(),
    )
}

// --- pending logins ---

/// A validated first factor waiting for its second. Holds the BookStack
/// credentials only until the session is issued; zeroized on drop.
struct Pending {
    token_id: String,
    token_secret: String,
    ip: IpAddr,
    /// true: enrolment in progress; false: waiting for an OTP.
    enrol: bool,
    created: Instant,
    fails: u32,
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.token_id.zeroize();
        self.token_secret.zeroize();
    }
}

#[derive(Clone, Default)]
pub struct PendingStore(Arc<Mutex<HashMap<String, Pending>>>);

impl PendingStore {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Pending>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn insert(&self, token_id: &str, token_secret: &str, ip: IpAddr, enrol: bool) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let mut m = self.lock();
        m.retain(|_, p| p.created.elapsed() < PENDING_TTL);
        if m.len() >= PENDING_MAX {
            if let Some(k) = m
                .iter()
                .min_by_key(|(_, p)| p.created)
                .map(|(k, _)| k.clone())
            {
                m.remove(&k);
            }
        }
        m.insert(
            id.clone(),
            Pending {
                token_id: token_id.to_string(),
                token_secret: token_secret.to_string(),
                ip,
                enrol,
                created: Instant::now(),
                fails: 0,
            },
        );
        id
    }

    /// `(token_id, enrol)` for a live pending login from the same client IP.
    fn peek(&self, id: &str, ip: IpAddr) -> Option<(String, bool)> {
        let m = self.lock();
        let p = m.get(id)?;
        (p.ip == ip && p.created.elapsed() < PENDING_TTL).then(|| (p.token_id.clone(), p.enrol))
    }

    /// Count a wrong code; false once the pending login is used up (removed).
    fn record_fail(&self, id: &str) -> bool {
        let mut m = self.lock();
        let Some(p) = m.get_mut(id) else { return false };
        p.fails += 1;
        if p.fails >= PENDING_MAX_FAILS {
            m.remove(id);
            return false;
        }
        true
    }

    fn take(&self, id: &str) -> Option<Pending> {
        self.lock().remove(id)
    }
}

// --- rate limiting (per IP and per admin) ---

/// Per-admin bucket key: the token-id hash folded into an IPv6 /64 so the
/// existing `LoginGuard` can be reused unchanged (it masks IPv6 to /64).
fn admin_key(token_hash: &str) -> IpAddr {
    let n = u64::from_str_radix(&token_hash[..16.min(token_hash.len())], 16).unwrap_or(0);
    IpAddr::V6(Ipv6Addr::from(u128::from(n) << 64))
}

fn guards_check(state: &AppState, ip: IpAddr, hash: &str) -> Result<(), Duration> {
    let now = Instant::now();
    state.authorize_guard.check(ip, now)?;
    state.admin_otp_guard.check(admin_key(hash), now)
}

fn guards_fail(state: &AppState, ip: IpAddr, hash: &str, flow: &str, token_id: &str, reason: &str) {
    audit(flow, "failure", reason, ip, Some(token_id));
    let now = Instant::now();
    let a = state.authorize_guard.record_failure(ip, now);
    let b = state.admin_otp_guard.record_failure(admin_key(hash), now);
    if a.or(b).is_some() {
        audit(flow, "blocked", "too_many_failures", ip, None);
    }
}

fn guards_ok(state: &AppState, ip: IpAddr, hash: &str) {
    state.authorize_guard.record_success(ip);
    state.admin_otp_guard.record_success(admin_key(hash));
}

// --- second-factor verification ---

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Invalid,
    Blocked(Duration),
    Unavailable,
}

/// Verify a TOTP code or a recovery code for an enrolled admin: guards, replay
/// protection, single-use recovery. Used by the login step and by POST /settings.
pub(crate) async fn verify_second_factor(
    state: &AppState,
    ip: IpAddr,
    token_id: &str,
    code: &str,
    flow: &str,
) -> Outcome {
    let hash = hash_token_id(token_id);
    if let Err(d) = guards_check(state, ip, &hash) {
        audit(
            flow,
            "blocked",
            "rate_limited_or_backoff",
            ip,
            Some(token_id),
        );
        return Outcome::Blocked(d);
    }
    let rec = match state.db.get_admin_totp(&hash).await {
        Ok(Some(r)) if r.confirmed => r,
        Ok(_) => {
            guards_fail(state, ip, &hash, flow, token_id, "not_enrolled");
            return Outcome::Invalid;
        }
        Err(e) => {
            tracing::error!(error = %e, "admin_2fa_lookup_failed");
            return Outcome::Unavailable;
        }
    };
    let norm = normalize_code(code);
    let (accepted, kind, reason) = if is_totp_shape(&norm) {
        match match_step(&rec.secret_b32, now_unix(), &norm) {
            None => (Ok(false), "otp", "invalid_otp"),
            Some(step) => (
                state.db.advance_admin_totp_step(&hash, step as i64).await,
                "otp",
                "otp_replayed",
            ),
        }
    } else if norm.is_empty() {
        (Ok(false), "recovery_code", "invalid_otp")
    } else {
        (
            state
                .db
                .consume_admin_recovery_code(&hash, &recovery_hash(&rec.recovery_salt, &norm))
                .await,
            "recovery_code",
            "invalid_recovery_code",
        )
    };
    match accepted {
        Ok(true) => {
            guards_ok(state, ip, &hash);
            audit(flow, "success", kind, ip, Some(token_id));
            Outcome::Ok
        }
        Ok(false) => {
            guards_fail(state, ip, &hash, flow, token_id, reason);
            Outcome::Invalid
        }
        Err(e) => {
            tracing::error!(error = %e, "admin_2fa_verify_failed");
            Outcome::Unavailable
        }
    }
}

// --- pages ---

fn unavailable(feat: Features) -> Response {
    notice(
        StatusCode::SERVICE_UNAVAILABLE,
        feat,
        "Two-factor unavailable",
        "<p>The second factor could not be checked. Sign-in is refused; try again later.</p>",
    )
}

fn expired(feat: Features) -> Response {
    notice(
        StatusCode::UNAUTHORIZED,
        feat,
        "Sign-in expired",
        r#"<p>This sign-in step expired or was used up. <a href="/settings">Start again</a>.</p>"#,
    )
}

fn blocked(feat: Features, d: Duration) -> Response {
    let mut r = notice(
        StatusCode::TOO_MANY_REQUESTS,
        feat,
        "Too many attempts",
        "<p>Too many attempts. Try again later.</p>",
    );
    if let Ok(v) = HeaderValue::from_str(&retry_after_secs(d)) {
        r.headers_mut().insert(header::RETRY_AFTER, v);
    }
    r
}

fn err_p(err: Option<&str>) -> String {
    err.map(|e| format!(r#"<p class="bad" role="alert">{}</p>"#, esc(e)))
        .unwrap_or_default()
}

fn otp_page(feat: Features, pid: &str, err: Option<&str>) -> Response {
    let body = format!(
        r#"<h1>Two-factor authentication</h1>
<p class="lede">Enter the 6-digit code from your authenticator app, or one of your recovery codes.</p>
{err}<form method="post" action="/2fa/verify">
<input type="hidden" name="pending" value="{pid}">
<p><label for="code">Code</label></p>
<p><input type="text" id="code" name="code" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" required autofocus maxlength="32"></p>
<div class="actions"><button type="submit">Verify</button></div>
</form>"#,
        err = err_p(err),
        pid = esc(pid),
    );
    let status = if err.is_some() {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::OK
    };
    respond(
        status,
        page(None, feat, "Two-factor authentication", "", &body),
    )
}

/// Enrolment page: the only page that relaxes the CSP (`img-src 'self'`, for
/// the QR route). The key is also shown as text for users who cannot scan.
fn enrol_page(feat: Features, pid: &str, secret_b32: &str, err: Option<&str>) -> Response {
    let body = format!(
        r#"<h1>Set up two-factor authentication</h1>
<p class="lede">Scan the QR code with an authenticator app, or type the key in by hand. Then enter the 6-digit code the app shows to confirm.</p>
{err}<img class="qr" src="/2fa/qr?p={pid}" width="200" height="200" alt="QR code for your authenticator app">
<p>Key: <code>{key}</code></p>
<p class="help">Time-based, SHA-1, 6 digits, 30 seconds. Shown only during setup.</p>
<form method="post" action="/2fa/enrol">
<input type="hidden" name="pending" value="{pid}">
<p><label for="code">Code from the app</label></p>
<p><input type="text" id="code" name="code" autocomplete="one-time-code" inputmode="numeric" spellcheck="false" required autofocus maxlength="12"></p>
<div class="actions"><button type="submit">Confirm and enable</button></div>
</form>"#,
        err = err_p(err),
        pid = esc(pid),
        key = esc(secret_b32),
    );
    respond_img(
        if err.is_some() {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::OK
        },
        page(None, feat, "Set up two-factor authentication", "", &body),
    )
}

fn recovery_page(feat: Features, codes: &[String]) -> String {
    let items: String = codes
        .iter()
        .map(|c| format!("<li><code>{}</code></li>", esc(c)))
        .collect();
    let body = format!(
        r#"<h1>Two-factor enabled</h1>
<p class="lede">Save these recovery codes now. Each works once, in place of an app code. They are not shown again.</p>
<ol class="codes">{items}</ol>
<p><a href="/settings">Continue to settings</a></p>"#
    );
    page(None, feat, "Recovery codes", "", &body)
}

fn with_cookie(mut r: Response, cookie: &str) -> Response {
    if let Ok(v) = HeaderValue::from_str(cookie) {
        r.headers_mut().append(header::SET_COOKIE, v);
    }
    r
}

// --- login integration ---

/// With 2FA on the dashboard is admin-only: a valid but non-admin token gets no
/// pending login, no enrolment row and no settings session. Unknown (backend
/// unreachable) fails closed. `None` = admin, carry on.
async fn require_admin(
    state: &AppState,
    ip: IpAddr,
    token_id: &str,
    token_secret: &str,
) -> Option<Response> {
    let feat = Features::of(state);
    match state
        .backend_client(token_id, token_secret)
        .is_admin()
        .await
    {
        Ok(true) => None,
        Ok(false) => {
            audit("settings-2fa", "denied", "not_admin", ip, Some(token_id));
            Some(notice(
                StatusCode::FORBIDDEN,
                feat,
                "Admin only",
                "<p>This dashboard is for BookStack administrators.</p>",
            ))
        }
        Err(_) => {
            // The error text can carry backend URLs/bodies; log only the fact.
            tracing::warn!("admin_2fa_admin_check_failed");
            Some(unavailable(feat))
        }
    }
}

/// Called by `/authorize` once the first factor is valid. `None` = issue the
/// session as before; `Some(r)` = respond with the second-factor step instead.
pub(crate) async fn login_gate(
    state: &AppState,
    ip: IpAddr,
    token_id: &str,
    token_secret: &str,
) -> Option<Response> {
    let feat = Features::of(state);
    if state.admin_2fa == Mode::Off {
        return None;
    }
    if let Some(deny) = require_admin(state, ip, token_id, token_secret).await {
        return Some(deny);
    }
    let hash = hash_token_id(token_id);
    match state.db.get_admin_totp(&hash).await {
        Ok(Some(r)) if r.confirmed => {
            let pid = state.pending_2fa.insert(token_id, token_secret, ip, false);
            Some(otp_page(feat, &pid, None))
        }
        Ok(_) if state.admin_2fa == Mode::Optional => None,
        Ok(_) => Some(start_enrolment(state, ip, token_id, token_secret).await),
        Err(e) => {
            tracing::error!(error = %e, "admin_2fa_lookup_failed");
            Some(unavailable(feat))
        }
    }
}

async fn start_enrolment(
    state: &AppState,
    ip: IpAddr,
    token_id: &str,
    token_secret: &str,
) -> Response {
    let feat = Features::of(state);
    let secret = new_secret_b32();
    match state
        .db
        .begin_admin_totp(&hash_token_id(token_id), &secret)
        .await
    {
        Ok(true) => {
            let pid = state.pending_2fa.insert(token_id, token_secret, ip, true);
            enrol_page(feat, &pid, &secret, None)
        }
        Ok(false) => notice(
            StatusCode::CONFLICT,
            feat,
            "Already enrolled",
            "<p>Two-factor is already enabled for this admin.</p>",
        ),
        Err(e) => {
            tracing::error!(error = %e, "admin_2fa_begin_failed");
            unavailable(feat)
        }
    }
}

// The Err is a ready-to-send response, consumed immediately by each handler.
#[allow(clippy::result_large_err)]
fn gate_request(
    state: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
    post: bool,
) -> Result<IpAddr, Response> {
    let ip = state.net.client_ip(peer.ip(), headers);
    if let Some(r) = crate::oauth::settings_gate(state, ip) {
        return Err(r);
    }
    if post && !crate::settings_ui::settings_post_origin_allowed(headers, &state.known_urls) {
        return Err(crate::admin_ui::forbidden(Features::of(state)));
    }
    Ok(ip)
}

#[derive(Deserialize)]
pub struct CodeForm {
    pending: String,
    code: String,
}

/// `POST /2fa/verify`: OTP or recovery code for a pending login.
pub async fn handle_verify(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<CodeForm>,
) -> Response {
    let ip = match gate_request(&state, peer, &headers, true) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let feat = Features::of(&state);
    let Some((token_id, false)) = state.pending_2fa.peek(&form.pending, ip) else {
        return expired(feat);
    };
    match verify_second_factor(&state, ip, &token_id, &form.code, "settings-2fa").await {
        Outcome::Ok => match state.pending_2fa.take(&form.pending) {
            Some(p) => session_redirect(&state, &p).await,
            None => expired(feat),
        },
        Outcome::Invalid => {
            if state.pending_2fa.record_fail(&form.pending) {
                otp_page(feat, &form.pending, Some("That code was not accepted."))
            } else {
                expired(feat)
            }
        }
        Outcome::Blocked(d) => blocked(feat, d),
        Outcome::Unavailable => unavailable(feat),
    }
}

async fn session_redirect(state: &AppState, p: &Pending) -> Response {
    crate::stats::record_admin_login(state.index_db.as_ref()).await;
    let sid = crate::settings_ui::issue_settings_session(
        &state.settings_sessions,
        &p.token_id,
        &p.token_secret,
        true,
    )
    .await;
    tracing::info!("oauth_settings_session_issued");
    with_cookie(
        redirect("/settings"),
        &crate::settings_ui::build_session_cookie(&sid),
    )
}

/// `POST /2fa/enrol`: confirm enrolment with one valid code, then show the
/// recovery codes once and issue the session.
pub async fn handle_enrol_confirm(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<CodeForm>,
) -> Response {
    let ip = match gate_request(&state, peer, &headers, true) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let feat = Features::of(&state);
    let Some((token_id, true)) = state.pending_2fa.peek(&form.pending, ip) else {
        return expired(feat);
    };
    let hash = hash_token_id(&token_id);
    if let Err(d) = guards_check(&state, ip, &hash) {
        audit(
            "settings-2fa",
            "blocked",
            "rate_limited_or_backoff",
            ip,
            Some(&token_id),
        );
        return blocked(feat, d);
    }
    let rec = match state.db.get_admin_totp(&hash).await {
        Ok(Some(r)) if !r.confirmed => r,
        Ok(_) => return expired(feat),
        Err(e) => {
            tracing::error!(error = %e, "admin_2fa_lookup_failed");
            return unavailable(feat);
        }
    };
    let Some(step) = match_step(&rec.secret_b32, now_unix(), &form.code) else {
        guards_fail(
            &state,
            ip,
            &hash,
            "settings-2fa",
            &token_id,
            "enrol_invalid_otp",
        );
        return if state.pending_2fa.record_fail(&form.pending) {
            enrol_page(
                feat,
                &form.pending,
                &rec.secret_b32,
                Some("That code was not accepted."),
            )
        } else {
            expired(feat)
        };
    };
    let codes = new_recovery_codes();
    let salt = base32_encode(&random::<16>());
    let hashes: Vec<String> = codes.iter().map(|c| recovery_hash(&salt, c)).collect();
    match state
        .db
        .confirm_admin_totp(&hash, step as i64, &salt, &hashes)
        .await
    {
        Ok(true) => {}
        Ok(false) => return expired(feat),
        Err(e) => {
            tracing::error!(error = %e, "admin_2fa_confirm_failed");
            return unavailable(feat);
        }
    }
    guards_ok(&state, ip, &hash);
    audit("settings-2fa", "success", "enrolled", ip, Some(&token_id));
    let Some(p) = state.pending_2fa.take(&form.pending) else {
        return expired(feat);
    };
    crate::stats::record_admin_login(state.index_db.as_ref()).await;
    let sid = crate::settings_ui::issue_settings_session(
        &state.settings_sessions,
        &p.token_id,
        &p.token_secret,
        true,
    )
    .await;
    with_cookie(
        respond(StatusCode::OK, recovery_page(feat, &codes)),
        &crate::settings_ui::build_session_cookie(&sid),
    )
}

#[derive(Deserialize)]
pub struct QrParams {
    p: String,
}

/// `GET /2fa/qr?p=<pending>`: the enrolment QR as SVG. Needs a live enrolment
/// pending login from the same client IP; 404 otherwise (so never after confirm).
pub async fn handle_qr(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<QrParams>,
) -> Response {
    let ip = match gate_request(&state, peer, &headers, false) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let Some((token_id, true)) = state.pending_2fa.peek(&q.p, ip) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let hash = hash_token_id(&token_id);
    let svg = match state.db.get_admin_totp(&hash).await {
        Ok(Some(r)) if !r.confirmed => qr_svg(&otpauth_uri(&r.secret_b32, &hash)),
        _ => None,
    };
    match svg {
        Some(svg) => (
            [
                (header::CONTENT_TYPE, "image/svg+xml"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                (header::CACHE_CONTROL, "no-store"),
                (header::REFERRER_POLICY, "no-referrer"),
                (header::CONTENT_SECURITY_POLICY, "default-src 'none'"),
            ],
            svg,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

// --- /settings/2fa (opt-in enrolment, status) ---

async fn session_creds(state: &AppState, headers: &HeaderMap) -> Option<(String, String)> {
    crate::settings_ui::resolve_session(headers, &state.settings_sessions).await
}

/// `GET /settings/2fa`
pub async fn handle_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let feat = Features::of(&state);
    let Some((token_id, _)) = session_creds(&state, &headers).await else {
        return redirect(crate::settings_ui::AUTHORIZE_REDIRECT);
    };
    let enrolled = match state.db.get_admin_totp(&hash_token_id(&token_id)).await {
        Ok(r) => r.is_some_and(|r| r.confirmed),
        Err(_) => return unavailable(feat),
    };
    let action = match (state.admin_2fa, enrolled) {
        (Mode::Off, _) => {
            "<p>Two-factor is switched off on this server (<code>BSMCP_ADMIN_2FA</code>).</p>".into()
        }
        (_, true) => "<p>Two-factor is <strong>enabled</strong> for this admin. If you lose the authenticator, the server operator can reset it on the host (see the runbook).</p>".to_string(),
        (_, false) => r#"<p>Two-factor is <strong>not enabled</strong> for this admin.</p>
<form method="post" action="/settings/2fa/start"><div class="actions"><button type="submit">Set up two-factor</button></div></form>"#.to_string(),
    };
    let body = format!("<h1>Two-factor authentication</h1>{action}");
    respond(
        StatusCode::OK,
        page(
            Some("/settings"),
            feat,
            "Two-factor authentication",
            "",
            &body,
        ),
    )
}

/// `POST /settings/2fa/start`
pub async fn handle_start(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let ip = match gate_request(&state, peer, &headers, true) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let Some((token_id, token_secret)) = session_creds(&state, &headers).await else {
        return redirect(crate::settings_ui::AUTHORIZE_REDIRECT);
    };
    if state.admin_2fa == Mode::Off {
        return crate::admin_ui::forbidden(Features::of(&state));
    }
    if let Some(deny) = require_admin(&state, ip, &token_id, &token_secret).await {
        return deny;
    }
    start_enrolment(&state, ip, &token_id, &token_secret).await
}

// --- sensitive-save re-authentication ---

/// Extra markup inside the settings form: a link to `/settings/2fa` and, for an
/// enrolled admin whose last OTP is stale, the code field POST /settings checks.
pub(crate) async fn settings_form_extra(state: &AppState, headers: &HeaderMap) -> String {
    if state.admin_2fa == Mode::Off {
        return String::new();
    }
    let mut out = String::from(
        r#"<h2>Two-factor</h2><p class="help"><a href="/settings/2fa">Two-factor status and setup</a></p>"#,
    );
    if let Some((token_id, _)) = session_creds(state, headers).await {
        let enrolled = matches!(
            state.db.get_admin_totp(&hash_token_id(&token_id)).await,
            Ok(Some(r)) if r.confirmed
        );
        if enrolled && !crate::settings_ui::otp_is_fresh(headers, &state.settings_sessions).await {
            out.push_str(
                r#"<p><label for="otp">Authenticator code</label></p>
<p class="help">Required to save: your last code check is more than 5 minutes old. A recovery code also works.</p>
<p><input type="text" id="otp" name="otp" autocomplete="one-time-code" spellcheck="false" maxlength="32"></p>"#,
            );
        }
    }
    out
}

/// Gate for `POST /settings`. `None` = proceed. When 2FA is on and the admin is
/// enrolled, the session must have passed an OTP in the last `REAUTH_WINDOW`,
/// or the form must carry a fresh valid code. `required` + not enrolled = refuse.
pub(crate) async fn reauth_gate(
    state: &AppState,
    headers: &HeaderMap,
    ip: IpAddr,
    token_id: &str,
    otp: Option<&str>,
) -> Option<Response> {
    if state.admin_2fa == Mode::Off {
        return None;
    }
    let feat = Features::of(state);
    let enrolled = match state.db.get_admin_totp(&hash_token_id(token_id)).await {
        Ok(r) => r.is_some_and(|r| r.confirmed),
        Err(e) => {
            tracing::error!(error = %e, "admin_2fa_lookup_failed");
            return Some(unavailable(feat));
        }
    };
    if !enrolled {
        return (state.admin_2fa == Mode::Required).then(|| {
            notice(
                StatusCode::FORBIDDEN,
                feat,
                "Two-factor required",
                r#"<p>Set up two-factor first: <a href="/settings/2fa">/settings/2fa</a>.</p>"#,
            )
        });
    }
    if crate::settings_ui::otp_is_fresh(headers, &state.settings_sessions).await {
        return None;
    }
    let code = otp.map(str::trim).filter(|c| !c.is_empty());
    let Some(code) = code else {
        return Some(notice(
            StatusCode::FORBIDDEN,
            feat,
            "Authenticator code required",
            r#"<p>Enter a current authenticator code to save. <a href="/settings">Back to settings</a>.</p>"#,
        ));
    };
    match verify_second_factor(state, ip, token_id, code, "settings-2fa-save").await {
        Outcome::Ok => {
            crate::settings_ui::mark_otp(headers, &state.settings_sessions).await;
            None
        }
        Outcome::Invalid => Some(notice(
            StatusCode::FORBIDDEN,
            feat,
            "Code not accepted",
            r#"<p>That code was not accepted. <a href="/settings">Back to settings</a>.</p>"#,
        )),
        Outcome::Blocked(d) => Some(blocked(feat, d)),
        Outcome::Unavailable => Some(unavailable(feat)),
    }
}

// --- offline reset CLI ---

/// `bsmcp-server admin-2fa reset <token-id-hash-prefix>`: clears 2FA state
/// directly in the database. Never reachable over HTTP. Returns the exit code.
pub async fn run_cli(args: &[String], db: Arc<dyn bsmcp_common::db::DbBackend>) -> i32 {
    let (Some("reset"), Some(prefix)) = (args.first().map(String::as_str), args.get(1)) else {
        eprintln!("usage: bsmcp-server admin-2fa reset <token-id-hash-prefix (8+ hex chars)>");
        return 2;
    };
    match db.reset_admin_totp(prefix).await {
        Ok(n) => {
            tracing::warn!(target: "bsmcp_audit", flow = "admin-2fa", outcome = "reset", reason = "cli", removed = n, "login_audit");
            eprintln!("2FA state removed for {n} admin(s).");
            0
        }
        Err(e) => {
            eprintln!("reset failed: {e}");
            1
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::admin_ui::test_util::assert_clean;
    use bsmcp_common::backend::{BackendConfig, BackendKind};
    use bsmcp_common::db::DbBackend;
    use bsmcp_common::time::TimezoneConfig;
    use std::path::PathBuf;

    // RFC 4226 / 6238 test secret, ASCII "12345678901234567890".
    const RFC_KEY: &[u8] = b"12345678901234567890";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn rfc6238_sha1_vectors() {
        for (t, want) in [
            (59u64, 94287082u32),
            (1111111109, 7081804),
            (1111111111, 14050471),
            (1234567890, 89005924),
            (2000000000, 69279037),
            (20000000000, 65353130),
        ] {
            assert_eq!(hotp(RFC_KEY, t / 30, 8), want, "T={t}");
        }
    }

    #[test]
    fn base32_roundtrip_and_known_value() {
        assert_eq!(base32_encode(RFC_KEY), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(
            base32_decode("gezd gnbv-GY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(),
            RFC_KEY
        );
        assert!(base32_decode("not*base32").is_none());
        let s = new_secret_b32();
        assert_eq!(s.len(), 32);
        assert_eq!(base32_decode(&s).unwrap().len(), 20);
    }

    #[test]
    fn skew_window_edges() {
        let secret = base32_encode(RFC_KEY);
        let now = 1_000_000_020u64; // inside step 33333334
        let step = now / 30;
        let code = |s: u64| format!("{:06}", hotp(RFC_KEY, s, 6));
        assert_eq!(match_step(&secret, now, &code(step)), Some(step));
        assert_eq!(match_step(&secret, now, &code(step - 1)), Some(step - 1));
        assert_eq!(match_step(&secret, now, &code(step + 1)), Some(step + 1));
        assert_eq!(match_step(&secret, now, &code(step - 2)), None);
        assert_eq!(match_step(&secret, now, &code(step + 2)), None);
        // Formatting noise is tolerated, wrong shape is not.
        let c = code(step);
        assert_eq!(
            match_step(&secret, now, &format!("{} {}", &c[..3], &c[3..])),
            Some(step)
        );
        assert_eq!(match_step(&secret, now, "12345"), None);
        assert_eq!(match_step(&secret, now, "abcdef"), None);
    }

    #[test]
    fn mode_parses_and_errors_never_echo_the_value() {
        assert_eq!(Mode::parse(None).unwrap(), Mode::Off);
        assert_eq!(Mode::parse(Some(" ")).unwrap(), Mode::Off);
        assert_eq!(Mode::parse(Some("Optional")).unwrap(), Mode::Optional);
        assert_eq!(Mode::parse(Some("REQUIRED")).unwrap(), Mode::Required);
        let e = Mode::parse(Some("sup3r-s3cret-value")).unwrap_err();
        assert!(!e.contains("sup3r") && e.contains("BSMCP_ADMIN_2FA"), "{e}");
    }

    #[test]
    fn recovery_codes_are_distinct_salted_and_normalised() {
        let codes = new_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODES);
        let set: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!(set.len(), RECOVERY_CODES);
        let c = &codes[0];
        assert_eq!(c.len(), 19);
        let (s1, s2) = (base32_encode(&random::<8>()), base32_encode(&random::<8>()));
        assert_eq!(
            recovery_hash(&s1, c),
            recovery_hash(&s1, &c.to_lowercase().replace('-', " "))
        );
        assert_ne!(recovery_hash(&s1, c), recovery_hash(&s2, c));
    }

    #[test]
    fn otpauth_uri_has_no_token_id_and_qr_renders() {
        let u = otpauth_uri("ABCDEF", "0123456789abcdef");
        assert!(u.starts_with("otpauth://totp/BookStack%20MCP:admin-01234567?secret=ABCDEF"));
        assert!(qr_svg(&u).unwrap().starts_with("<?xml"));
    }

    #[test]
    fn admin_guard_keys_are_distinct_per_admin() {
        let a = admin_key(&hash_token_id("admin-a"));
        let b = admin_key(&hash_token_id("admin-b"));
        assert_ne!(a, b);
        let g = crate::login_guard::LoginGuard::new(100);
        let now = Instant::now();
        g.check(a, now).unwrap(); // an attempt precedes each failure, as in production
        for _ in 0..(crate::login_guard::FAIL_THRESHOLD + 2) {
            g.record_failure(a, now);
        }
        assert!(g.check(a, now).is_err());
        assert!(g.check(b, now).is_ok(), "another admin must not be locked");
    }

    // --- stateful flow ---

    /// Fake BookStack: `/api/users` is 200 for admins, 403 for tokens whose id
    /// starts with `user-`. Must run inside a tokio runtime.
    fn fake_bookstack() -> String {
        let app = axum::Router::new().route(
            "/api/users",
            axum::routing::get(|h: HeaderMap| async move {
                let auth = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
                if auth.is_some_and(|a| a.starts_with("Token user-")) {
                    (StatusCode::FORBIDDEN, "{}")
                } else {
                    (StatusCode::OK, "{\"data\":[]}")
                }
            }),
        );
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let l = tokio::net::TcpListener::from_std(l).unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        url
    }

    pub(crate) fn new_state(mode: Mode) -> AppState {
        new_state_at(mode, &fake_bookstack())
    }

    fn new_state_at(mode: Mode, bookstack_url: &str) -> AppState {
        let db = Arc::new(bsmcp_db_sqlite::SqliteDb::open(
            &std::env::temp_dir().join(format!("bsmcp-2fa-{}.db", uuid::Uuid::new_v4())),
            "test-encryption-key-thirty-two-chars-long",
        ));
        let mut s = AppState::new(
            BackendConfig::new(BackendKind::BookStack, bookstack_url, None),
            db.clone(),
            db,
            vec!["https://mcp.example.com".into()],
            None,
            PathBuf::new(),
            None,
            Arc::new(TimezoneConfig::from_env()),
            5,
        );
        s.admin_2fa = mode;
        s
    }

    pub(crate) fn post_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "mcp.example.com".parse().unwrap());
        h.insert(header::ORIGIN, "https://mcp.example.com".parse().unwrap());
        h
    }

    pub(crate) fn peer(s: &str) -> ConnectInfo<SocketAddr> {
        ConnectInfo(format!("{s}:4000").parse().unwrap())
    }

    pub(crate) async fn body(r: Response) -> String {
        String::from_utf8_lossy(&axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap())
            .into_owned()
    }

    pub(crate) fn code_now(secret_b32: &str, offset: i64) -> String {
        let key = base32_decode(secret_b32).unwrap();
        let step = (now_unix() / 30) as i64 + offset;
        format!("{:06}", hotp(&key, step as u64, 6))
    }

    /// Run the login gate for `id` and return (pending id, body).
    async fn login(s: &AppState, id: &str) -> (String, String) {
        let r = login_gate(s, ip("203.0.113.5"), id, "sec")
            .await
            .expect("gated");
        assert!(
            !r.headers().contains_key(header::SET_COOKIE),
            "no cookie before OTP"
        );
        let b = body(r).await;
        let pid = b
            .split(r#"name="pending" value=""#)
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        (pid, b)
    }

    async fn submit(s: &AppState, path_enrol: bool, from: &str, pid: &str, code: &str) -> Response {
        let f = Form(CodeForm {
            pending: pid.into(),
            code: code.into(),
        });
        if path_enrol {
            handle_enrol_confirm(State(s.clone()), peer(from), post_headers(), f).await
        } else {
            handle_verify(State(s.clone()), peer(from), post_headers(), f).await
        }
    }

    /// Enrol `id`: returns (secret, recovery codes).
    pub(crate) async fn enrol(s: &AppState, id: &str) -> (String, Vec<String>) {
        let (pid, page) = login(s, id).await;
        assert!(page.contains("/2fa/qr?p="), "enrolment page");
        let secret =
            s.db.get_admin_totp(&hash_token_id(id))
                .await
                .unwrap()
                .unwrap()
                .secret_b32;
        assert!(page.contains(&secret));
        let r = submit(s, true, "203.0.113.5", &pid, &code_now(&secret, 0)).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert!(r.headers().contains_key(header::SET_COOKIE));
        let b = body(r).await;
        assert_clean(&b);
        let codes: Vec<String> = b
            .split("<li><code>")
            .skip(1)
            .map(|x| x.split("</code>").next().unwrap().to_string())
            .collect();
        assert_eq!(codes.len(), RECOVERY_CODES);
        (secret, codes)
    }

    #[tokio::test]
    async fn off_mode_and_optional_unenrolled_do_not_gate_login() {
        for mode in [Mode::Off, Mode::Optional] {
            let s = new_state(mode);
            assert!(login_gate(&s, ip("203.0.113.5"), "admin", "sec")
                .await
                .is_none());
        }
    }

    #[tokio::test]
    async fn required_unenrolled_forces_enrolment_and_unconfirmed_does_not_enforce() {
        let s = new_state(Mode::Required);
        let (pid, page) = login(&s, "admin").await;
        assert!(page.contains("Set up two-factor") && page.contains("/2fa/qr?p="));
        assert_clean(&page);
        // Abandoned enrolment: row exists but is unconfirmed, so optional mode ignores it.
        let rec =
            s.db.get_admin_totp(&hash_token_id("admin"))
                .await
                .unwrap()
                .unwrap();
        assert!(!rec.confirmed);
        let mut opt = s.clone();
        opt.admin_2fa = Mode::Optional;
        assert!(login_gate(&opt, ip("203.0.113.5"), "admin", "sec")
            .await
            .is_none());
        // Wrong code does not confirm and no session cookie is issued.
        let r = submit(&s, true, "203.0.113.5", &pid, "000000").await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert!(!r.headers().contains_key(header::SET_COOKIE));
        assert!(
            !s.db
                .get_admin_totp(&hash_token_id("admin"))
                .await
                .unwrap()
                .unwrap()
                .confirmed
        );
    }

    #[tokio::test]
    async fn enrolment_page_csp_allows_only_self_images_and_qr_route_is_authenticated() {
        let s = new_state(Mode::Required);
        let r = login_gate(&s, ip("203.0.113.5"), "admin", "sec")
            .await
            .unwrap();
        let csp = r.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            csp.contains("img-src 'self'")
                && !csp.contains("unsafe-inline")
                && !csp.contains("data:")
        );
        let b = body(r).await;
        let pid = b
            .split("/2fa/qr?p=")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        let q = |p: &str, from: &str| {
            handle_qr(
                State(s.clone()),
                peer(from),
                HeaderMap::new(),
                Query(QrParams { p: p.into() }),
            )
        };
        let ok = q(&pid, "203.0.113.5").await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.headers()[header::CONTENT_TYPE], "image/svg+xml");
        assert_eq!(ok.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(ok.headers()[header::CACHE_CONTROL], "no-store");
        assert!(body(ok).await.contains("<svg"));
        assert_eq!(
            q("nope", "203.0.113.5").await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            q(&pid, "198.51.100.7").await.status(),
            StatusCode::NOT_FOUND,
            "other IP"
        );
    }

    #[tokio::test]
    async fn secret_is_encrypted_at_rest() {
        let path = std::env::temp_dir().join(format!("bsmcp-2fa-raw-{}.db", uuid::Uuid::new_v4()));
        let db =
            bsmcp_db_sqlite::SqliteDb::open(&path, "test-encryption-key-thirty-two-chars-long");
        let secret = new_secret_b32();
        assert!(db.begin_admin_totp("aa11bb22cc33", &secret).await.unwrap());
        let raw: String = rusqlite::Connection::open(&path)
            .unwrap()
            .query_row("SELECT secret_enc FROM admin_totp", [], |r| r.get(0))
            .unwrap();
        assert_ne!(raw, secret);
        assert!(!raw.contains(&secret));
        assert_eq!(
            db.get_admin_totp("aa11bb22cc33")
                .await
                .unwrap()
                .unwrap()
                .secret_b32,
            secret
        );
        // Wrong key cannot read it: fails closed with an error, not a bogus secret.
        let other =
            bsmcp_db_sqlite::SqliteDb::open(&path, "another-encryption-key-thirty-two-chars!!");
        assert!(other.get_admin_totp("aa11bb22cc33").await.is_err());
    }

    #[tokio::test]
    async fn login_with_otp_issues_cookie_and_replay_is_rejected() {
        let s = new_state(Mode::Required);
        let (secret, _) = enrol(&s, "admin").await;
        // A step at or before the one spent at enrolment cannot log in.
        let (pid, page) = login(&s, "admin").await;
        assert!(page.contains("Two-factor authentication") && !page.contains("/2fa/qr"));
        let r = submit(&s, false, "203.0.113.5", &pid, &code_now(&secret, -1)).await;
        assert_eq!(
            r.status(),
            StatusCode::UNAUTHORIZED,
            "step not newer than enrolment's"
        );
        assert!(!r.headers().contains_key(header::SET_COOKIE));
        // The next step (inside the +-1 window) is accepted exactly once.
        let next = code_now(&secret, 1);
        let r = submit(&s, false, "203.0.113.5", &pid, &next).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert!(r.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("bsmcp_settings_session="));
        let (pid2, _) = login(&s, "admin").await;
        let r = submit(&s, false, "203.0.113.5", &pid2, &next).await;
        assert_eq!(
            r.status(),
            StatusCode::UNAUTHORIZED,
            "accepted code replayed"
        );
        // An older step than the last accepted one is also refused.
        let r = submit(&s, false, "203.0.113.5", &pid2, &code_now(&secret, -1)).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn recovery_code_works_once_then_fails() {
        let s = new_state(Mode::Required);
        let (_, codes) = enrol(&s, "admin").await;
        let (pid, _) = login(&s, "admin").await;
        let r = submit(&s, false, "203.0.113.5", &pid, &codes[0].to_lowercase()).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let (pid2, _) = login(&s, "admin").await;
        let r = submit(&s, false, "203.0.113.5", &pid2, &codes[0]).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "single use");
        let r = submit(&s, false, "203.0.113.5", &pid2, &codes[1]).await;
        assert_eq!(
            r.status(),
            StatusCode::SEE_OTHER,
            "another code still works"
        );
    }

    #[tokio::test]
    async fn wrong_codes_are_counted_pending_dies_and_lockout_is_scoped() {
        let s = new_state(Mode::Required);
        let (secret, _) = enrol(&s, "admin-a").await;
        enrol(&s, "admin-b").await;
        let (pid, _) = login(&s, "admin-a").await;
        let mut last = StatusCode::OK;
        for _ in 0..PENDING_MAX_FAILS {
            last = submit(&s, false, "203.0.113.5", &pid, "000000")
                .await
                .status();
        }
        // The pending login is used up: even the right code no longer works on it.
        assert_eq!(last, StatusCode::UNAUTHORIZED);
        let r = submit(&s, false, "203.0.113.5", &pid, &code_now(&secret, 1)).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        // admin-a is now in backoff for its own bucket...
        let (pid_a, _) = login(&s, "admin-a").await;
        let r = submit(&s, false, "203.0.113.5", &pid_a, &code_now(&secret, 1)).await;
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(r.headers().contains_key(header::RETRY_AFTER));
        // ...and so is that IP, but another IP and another admin are untouched.
        let (pid_b, _) = {
            let r = login_gate(&s, ip("198.51.100.9"), "admin-b", "sec")
                .await
                .unwrap();
            let b = body(r).await;
            let p = b
                .split(r#"name="pending" value=""#)
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap()
                .to_string();
            (p, b)
        };
        let sec_b =
            s.db.get_admin_totp(&hash_token_id("admin-b"))
                .await
                .unwrap()
                .unwrap()
                .secret_b32;
        let r = handle_verify(
            State(s.clone()),
            peer("198.51.100.9"),
            post_headers(),
            Form(CodeForm {
                pending: pid_b,
                code: code_now(&sec_b, 1),
            }),
        )
        .await;
        assert_eq!(
            r.status(),
            StatusCode::SEE_OTHER,
            "other admin from other IP unaffected"
        );
    }

    #[tokio::test]
    async fn pending_is_bound_to_client_ip_and_cross_origin_is_refused() {
        let s = new_state(Mode::Required);
        let (secret, _) = enrol(&s, "admin").await;
        let (pid, _) = login(&s, "admin").await;
        let r = submit(&s, false, "198.51.100.7", &pid, &code_now(&secret, 1)).await;
        assert_eq!(
            r.status(),
            StatusCode::UNAUTHORIZED,
            "other IP cannot use the pending login"
        );
        let mut h = post_headers();
        h.insert(header::ORIGIN, "https://evil.example.com".parse().unwrap());
        let r = handle_verify(
            State(s.clone()),
            peer("203.0.113.5"),
            h,
            Form(CodeForm {
                pending: pid,
                code: code_now(&secret, 1),
            }),
        )
        .await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn non_admin_token_cannot_enrol_log_in_or_get_a_session() {
        for mode in [Mode::Optional, Mode::Required] {
            let s = new_state(mode);
            let r = login_gate(&s, ip("203.0.113.5"), "user-1", "sec")
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "{mode:?}");
            assert!(!r.headers().contains_key(header::SET_COOKIE));
            assert!(
                s.pending_2fa.0.lock().unwrap().is_empty(),
                "no pending login"
            );
            assert!(s.settings_sessions.read().await.is_empty(), "no session");
            let h = hash_token_id("user-1");
            assert!(
                s.db.get_admin_totp(&h).await.unwrap().is_none(),
                "no 2FA row"
            );
            // Opt-in enrolment from an older (pre-2FA) session is refused too.
            let sid = crate::settings_ui::issue_settings_session(
                &s.settings_sessions,
                "user-1",
                "sec",
                false,
            )
            .await;
            let mut hd = post_headers();
            hd.insert(
                header::COOKIE,
                format!("{}={sid}", crate::settings_ui::SETTINGS_COOKIE_NAME)
                    .parse()
                    .unwrap(),
            );
            let r = handle_start(State(s.clone()), peer("203.0.113.5"), hd).await;
            assert_eq!(r.status(), StatusCode::FORBIDDEN);
            assert!(
                s.db.get_admin_totp(&h).await.unwrap().is_none(),
                "still no 2FA row"
            );
            // An admin is unaffected: enrolment page when required, plain login when optional.
            let admin = login_gate(&s, ip("203.0.113.5"), "admin", "sec").await;
            assert_eq!(admin.is_some(), mode == Mode::Required);
        }
        // With 2FA off, behaviour is unchanged (no gate at all).
        let off = new_state(Mode::Off);
        assert!(login_gate(&off, ip("203.0.113.5"), "user-1", "sec")
            .await
            .is_none());
    }

    #[tokio::test]
    async fn unreachable_backend_fails_closed_without_creating_state() {
        let s = new_state_at(Mode::Required, "http://127.0.0.1:1");
        let r = login_gate(&s, ip("203.0.113.5"), "admin", "sec")
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(s
            .db
            .get_admin_totp(&hash_token_id("admin"))
            .await
            .unwrap()
            .is_none());
        assert!(s.pending_2fa.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn concurrent_double_submit_of_one_code_is_accepted_once() {
        let s = new_state(Mode::Required);
        let (secret, _) = enrol(&s, "admin").await;
        let code = code_now(&secret, 1);
        let (a, b) = tokio::join!(
            verify_second_factor(&s, ip("203.0.113.5"), "admin", &code, "t"),
            verify_second_factor(&s, ip("203.0.113.6"), "admin", &code, "t"),
        );
        let ok = [&a, &b].iter().filter(|o| ***o == Outcome::Ok).count();
        assert_eq!(ok, 1, "exactly one submission wins: {a:?} / {b:?}");
    }

    /// Documented limit: 2FA covers cookie sessions; a valid Bearer token alone
    /// still passes the /status + job-cancel gate, a bare cookie does not skip Origin.
    #[test]
    fn bearer_still_passes_the_job_gate_with_2fa_on_documented_limit() {
        let urls = vec!["https://mcp.example.com".to_string()];
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "mcp.example.com".parse().unwrap());
        let feat = Features::ALL;
        assert!(crate::admin_ui::mutation_gate(true, false, &h, &urls, feat).is_none());
        assert!(crate::admin_ui::mutation_gate(false, false, &h, &urls, feat).is_some());
        assert!(crate::admin_ui::mutation_gate(false, true, &h, &urls, feat).is_some());
    }

    #[tokio::test]
    async fn save_needs_fresh_otp_when_enrolled_and_required_forces_enrolment() {
        let s = new_state(Mode::Required);
        let (secret, _) = enrol(&s, "admin").await;
        let headers_for = |sid: &str| {
            let mut h = HeaderMap::new();
            h.insert(
                header::COOKIE,
                format!("{}={sid}", crate::settings_ui::SETTINGS_COOKIE_NAME)
                    .parse()
                    .unwrap(),
            );
            h
        };
        // A session that never passed an OTP (e.g. issued before 2FA was switched on).
        let stale =
            crate::settings_ui::issue_settings_session(&s.settings_sessions, "admin", "sec", false)
                .await;
        let h = headers_for(&stale);
        let denied = reauth_gate(&s, &h, ip("203.0.113.5"), "admin", None)
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        let bad = reauth_gate(&s, &h, ip("203.0.113.5"), "admin", Some("000000"))
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::FORBIDDEN);
        assert!(reauth_gate(
            &s,
            &h,
            ip("203.0.113.5"),
            "admin",
            Some(&code_now(&secret, 1))
        )
        .await
        .is_none());
        // Now fresh: no code needed.
        assert!(reauth_gate(&s, &h, ip("203.0.113.5"), "admin", None)
            .await
            .is_none());
        // An OTP-verified session is fresh straight away.
        let fresh =
            crate::settings_ui::issue_settings_session(&s.settings_sessions, "admin", "sec", true)
                .await;
        assert!(
            reauth_gate(&s, &headers_for(&fresh), ip("203.0.113.5"), "admin", None)
                .await
                .is_none()
        );
        // Required + never enrolled: refused until enrolled.
        let r = reauth_gate(&s, &h, ip("203.0.113.5"), "someone-else", None)
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        // Off: never asks.
        let mut off = s.clone();
        off.admin_2fa = Mode::Off;
        assert!(reauth_gate(&off, &h, ip("203.0.113.5"), "admin", None)
            .await
            .is_none());
    }

    #[tokio::test]
    async fn reset_cli_clears_state_and_validates_prefix() {
        let s = new_state(Mode::Required);
        enrol(&s, "admin").await;
        let hash = hash_token_id("admin");
        assert_eq!(
            run_cli(&["reset".into(), "zz".into()], s.db.clone()).await,
            1
        );
        assert_eq!(run_cli(&["reset".into()], s.db.clone()).await, 2);
        assert!(s.db.get_admin_totp(&hash).await.unwrap().is_some());
        assert_eq!(
            run_cli(&["reset".into(), hash[..10].to_uppercase()], s.db.clone()).await,
            0
        );
        assert!(s.db.get_admin_totp(&hash).await.unwrap().is_none());
        // Recovery codes are gone too.
        assert!(!s.db.consume_admin_recovery_code(&hash, "x").await.unwrap());
        // The admin can enrol again.
        assert!(login_gate(&s, ip("203.0.113.5"), "admin", "sec")
            .await
            .is_some());
    }

    #[derive(Clone, Default)]
    pub(crate) struct Buf(pub(crate) Arc<Mutex<Vec<u8>>>);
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

    #[tokio::test]
    async fn logs_contain_no_secret_code_or_token_id() {
        let buf = Buf::default();
        // No timestamps: a 6-digit code must not false-match clock digits.
        let sub = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .without_time()
            .finish();
        // A global (sink) subscriber keeps every callsite "sometimes enabled"; without it,
        // a parallel test that hits a callsite first caches it as disabled and the
        // thread-local capture below silently misses events.
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .finish(),
        );
        let _g = tracing::subscriber::set_default(sub);
        tracing::callsite::rebuild_interest_cache();
        let s = new_state(Mode::Required);
        let (secret, codes) = enrol(&s, "TOKEN-ID-SENTINEL").await;
        let good = code_now(&secret, 1);
        let (pid, _) = login(&s, "TOKEN-ID-SENTINEL").await;
        submit(&s, false, "203.0.113.5", &pid, "999999").await;
        submit(&s, false, "203.0.113.5", &pid, &good).await;
        let (pid, _) = login(&s, "TOKEN-ID-SENTINEL").await;
        submit(&s, false, "203.0.113.5", &pid, &codes[0]).await;
        let (pid, _) = login(&s, "TOKEN-ID-SENTINEL").await;
        submit(&s, false, "203.0.113.5", &pid, &good).await; // replay
        run_cli(
            &[
                "reset".into(),
                hash_token_id("TOKEN-ID-SENTINEL")[..8].into(),
            ],
            s.db.clone(),
        )
        .await;
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(
            out.contains("bsmcp_audit") || out.contains("login_audit"),
            "audit events expected: {out}"
        );
        for needle in [
            secret.as_str(),
            good.as_str(),
            "999999",
            codes[0].as_str(),
            codes[1].as_str(),
            "TOKEN-ID-SENTINEL",
        ] {
            assert!(!out.contains(needle), "log leaked {needle}");
        }
        for ev in ["enrolled", "otp_replayed", "recovery_code"] {
            assert!(out.contains(ev), "missing audit event {ev}: {out}");
        }
    }
}
