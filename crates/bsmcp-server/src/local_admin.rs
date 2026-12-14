//! Local admin bootstrap primitives: setup-code parsing + constant-time
//! compare, a shared setup-attempt budget, and Argon2id password hashing.
//! State lives in `DbBackend::{admin_account, begin_admin_setup, ...}`; routes
//! and OTP login, the cookie session and the shared `admin_gate` live here too.
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Form;
use bsmcp_common::settings::{hash_token_id, AdminAccount};
use serde::Deserialize;
use tokio::sync::{RwLock, Semaphore};

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::admin_ui::{
    esc, forbidden, notice, page, redirect, respond, respond_img, unauthorized, Features,
};
use crate::login_guard::{audit, retry_after_secs, LoginGuard};
use crate::sse::AppState;

/// Canonical form: 32 CSPRNG bytes as lowercase hex (`openssl rand -hex 32`).
pub const SETUP_CODE_LEN: usize = 64;
pub const PASSWORD_MIN_LEN: usize = 12;
/// Bounds Argon2 work per request.
pub const PASSWORD_MAX_LEN: usize = 256;
/// Setup-code attempts per window across ALL source IPs.
const GLOBAL_SETUP_ATTEMPTS: u32 = 20;
const PER_IP_SETUP_ATTEMPTS: u32 = 5;

/// `BSMCP_ADMIN_SETUP_CODE`, validated. Only a digest is kept; Debug is opaque.
pub struct SetupCode([u8; 32]);

impl std::fmt::Debug for SetupCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SetupCode(..)")
    }
}

impl SetupCode {
    /// `Ok(None)` when unset/empty (setup disabled). Errors never echo the value.
    pub fn parse(raw: Option<&str>) -> Result<Option<Self>, String> {
        let Some(raw) = raw.filter(|r| !r.is_empty()) else {
            return Ok(None);
        };
        // Entropy cannot be proven from syntax: this only rejects what a human
        // would type or paste (short, non-hex, uppercase, repeated patterns).
        // Randomness is the generator's job (installer / `openssl rand -hex 32`).
        let b = raw.as_bytes();
        let periodic = (1..=b.len() / 2).any(|p| (p..b.len()).all(|i| b[i] == b[i - p]));
        let distinct = b.iter().collect::<std::collections::HashSet<_>>().len();
        if b.len() != SETUP_CODE_LEN
            || !b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
            || periodic
            || distinct < 10
        {
            return Err(format!(
                "BSMCP_ADMIN_SETUP_CODE is malformed or weak: need exactly {SETUP_CODE_LEN} lowercase hex characters from a CSPRNG (`openssl rand -hex 32`), not a repeated pattern"
            ));
        }
        Ok(Some(Self(Sha256::digest(raw.as_bytes()).into())))
    }

    pub fn from_env() -> Result<Option<Self>, String> {
        Self::parse(std::env::var("BSMCP_ADMIN_SETUP_CODE").ok().as_deref())
    }

    /// Constant time (compares fixed-length digests, so length does not leak).
    pub fn matches(&self, candidate: &str) -> bool {
        let d: [u8; 32] = Sha256::digest(candidate.as_bytes()).into();
        self.0.ct_eq(&d).into()
    }
}

/// Setup-code attempt limiter. The shared budget deliberately lets an attacker
/// lock the legitimate operator out for a window: availability loses to guessing.
/// per source IP plus one budget shared by every
/// IP, so spreading guesses over many addresses does not multiply attempts.
pub struct SetupGuard {
    per_ip: LoginGuard,
    global: LoginGuard,
}

const GLOBAL_KEY: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0));

impl SetupGuard {
    pub fn new() -> Self {
        Self {
            per_ip: LoginGuard::new(PER_IP_SETUP_ATTEMPTS),
            global: LoginGuard::new(GLOBAL_SETUP_ATTEMPTS),
        }
    }

    /// Count an attempt; `Err(retry_after)` when either budget is spent.
    pub fn check(&self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        self.per_ip.check(ip, now)?;
        self.global.check(GLOBAL_KEY, now)
    }

    pub fn record_failure(&self, ip: IpAddr, now: Instant) {
        self.per_ip.record_failure(ip, now);
        self.global.record_failure(GLOBAL_KEY, now);
    }
}

/// Argon2id, OWASP minimum profile (19 MiB, t=2, p=1), random per-hash salt.
/// The PHC string carries the parameters, so they can be raised later and old
/// hashes still verify (rehash-on-login is a later concern).
fn argon2() -> Argon2<'static> {
    let params = Params::new(19 * 1024, 2, 1, None).expect("static argon2 params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash_password(plain: &str) -> Result<String, String> {
    if !(PASSWORD_MIN_LEN..=PASSWORD_MAX_LEN).contains(&plain.chars().count()) {
        return Err(format!(
            "password must be {PASSWORD_MIN_LEN}-{PASSWORD_MAX_LEN} characters"
        ));
    }
    argon2()
        .hash_password(plain.as_bytes(), &SaltString::generate(&mut OsRng))
        .map(|h| h.to_string())
        .map_err(|_| "password hashing failed".to_string())
}

/// `Err` when the stored hash is malformed (fail closed, distinct from a wrong password).
pub fn verify_password(phc: &str, candidate: &str) -> Result<bool, String> {
    if candidate.len() > PASSWORD_MAX_LEN * 4 {
        return Ok(false);
    }
    let parsed =
        PasswordHash::new(phc).map_err(|_| "stored password hash is malformed".to_string())?;
    Ok(argon2()
        .verify_password(candidate.as_bytes(), &parsed)
        .is_ok())
}

// --- sessions ---------------------------------------------------------------

/// New cookie name (never the legacy `bsmcp_settings_session`); `__Host-` makes
/// browsers insist on Secure + Path=/ + no Domain.
pub const COOKIE_NAME: &str = "__Host-bsmcp_admin";
pub const SESSION_TTL: Duration = Duration::from_secs(8 * 60 * 60);
/// A session that passed an OTP this recently may save without a new code.
pub const REAUTH_WINDOW: Duration = Duration::from_secs(5 * 60);
const SETUP_TTL: Duration = Duration::from_secs(15 * 60);
/// Life of a host-issued reset code.
const RESET_TTL: Duration = Duration::from_secs(15 * 60);
const RESET_DOMAIN: &str = "bsmcp-local-admin-reset";
const LOGIN_TTL: Duration = Duration::from_secs(5 * 60);
const PENDING_MAX: usize = 1000;
const PENDING_MAX_FAILS: u32 = 5;
/// Concurrent Argon2 jobs (19 MiB each) and how long a request waits for a slot.
const ARGON_SLOTS: usize = 2;
const ARGON_WAIT: Duration = Duration::from_secs(10);
/// Recovery hashes: fixed domain-separation tag, codes carry 80 bits. Task 3 consumes them.
pub const RECOVERY_DOMAIN: &str = "bsmcp-local-admin";

/// Server-side session: opaque id in the cookie, no BookStack identity.
#[derive(Clone)]
pub struct LocalAdminSession {
    pub id: String,
    pub epoch: i64,
    pub created_at: Instant,
    pub otp_at: Option<Instant>,
}

impl LocalAdminSession {
    pub fn otp_is_fresh(&self) -> bool {
        self.otp_at.is_some_and(|t| t.elapsed() < REAUTH_WINDOW)
    }
}

pub type SessionStore = Arc<RwLock<HashMap<String, LocalAdminSession>>>;

/// A half-finished setup or login, bound to the client IP and an auth epoch.
struct Pend {
    ip: IpAddr,
    epoch: i64,
    created: Instant,
    fails: u32,
}

struct Pendings {
    ttl: Duration,
    map: Mutex<HashMap<String, Pend>>,
}

impl Pendings {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            map: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Pend>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn insert(&self, ip: IpAddr, epoch: i64) -> String {
        let id = uuid::Uuid::new_v4().simple().to_string();
        let mut m = self.lock();
        m.retain(|_, p| p.created.elapsed() < self.ttl);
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
            Pend {
                ip,
                epoch,
                created: Instant::now(),
                fails: 0,
            },
        );
        id
    }

    /// Epoch of a live pending entry from the same client IP.
    fn peek(&self, id: &str, ip: IpAddr) -> Option<i64> {
        let m = self.lock();
        let p = m.get(id)?;
        (p.ip == ip && p.created.elapsed() < self.ttl).then_some(p.epoch)
    }

    /// Count a wrong code; false once the entry is used up (removed).
    fn record_fail(&self, id: &str) -> bool {
        let mut m = self.lock();
        let Some(p) = m.get_mut(id) else {
            return false;
        };
        p.fails += 1;
        if p.fails >= PENDING_MAX_FAILS {
            m.remove(id);
            return false;
        }
        true
    }

    fn take(&self, id: &str) -> bool {
        self.lock().remove(id).is_some()
    }
}

/// Everything the local-admin flow keeps in memory (single-process deployment).
pub struct LocalAdminState {
    pub sessions: SessionStore,
    setup_code: Option<SetupCode>,
    setup_guard: SetupGuard,
    /// Per-account backoff for password and OTP guesses (the account is unique).
    account_guard: LoginGuard,
    /// Per-IP limiter for admin flows only; independent of the OAuth `authorize_guard`.
    ip_guard: LoginGuard,
    setup_pending: Pendings,
    login_pending: Pendings,
}

impl LocalAdminState {
    pub fn new(setup_code: Option<SetupCode>) -> Self {
        dummy_phc(); // pay the one-off hashing cost now, not on the first unknown-user login
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            setup_code,
            setup_guard: SetupGuard::new(),
            account_guard: LoginGuard::new(30),
            ip_guard: LoginGuard::new(20),
            setup_pending: Pendings::new(SETUP_TTL),
            login_pending: Pendings::new(LOGIN_TTL),
        }
    }

    pub fn setup_enabled(&self) -> bool {
        self.setup_code.is_some()
    }
}

pub fn spawn_cleanup(st: Arc<LocalAdminState>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            st.sessions
                .write()
                .await
                .retain(|_, s| s.created_at.elapsed() < SESSION_TTL);
            st.account_guard.cleanup(Instant::now());
            st.ip_guard.cleanup(Instant::now());
        }
    });
}

fn session_cookie(id: &str) -> String {
    format!(
        "{COOKIE_NAME}={id}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={}",
        SESSION_TTL.as_secs()
    )
}

fn cookie_session_id(headers: &HeaderMap) -> Option<&str> {
    let prefix = format!("{COOKIE_NAME}=");
    headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())?
        .split(';')
        .map(str::trim)
        .find_map(|kv| kv.strip_prefix(prefix.as_str()))
}

async fn issue_session(state: &AppState, epoch: i64) -> String {
    let id = uuid::Uuid::new_v4().simple().to_string();
    let mut s = state.local_admin.sessions.write().await;
    if s.len() >= 1000 {
        s.retain(|_, v| v.created_at.elapsed() < SESSION_TTL);
    }
    s.insert(
        id.clone(),
        LocalAdminSession {
            id: id.clone(),
            epoch,
            created_at: Instant::now(),
            otp_at: Some(Instant::now()),
        },
    );
    id
}

/// The only admin authorisation: a valid local-admin cookie whose epoch equals
/// the DB's current `auth_epoch`. Bearer tokens and legacy cookies never count.
/// A DB error fails closed (503).
#[allow(clippy::result_large_err)]
pub async fn admin_gate(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<LocalAdminSession, Response> {
    let feat = Features::of(state);
    if !state.net.settings_enabled() {
        return Err(unauthorized(feat));
    }
    let Some(id) = cookie_session_id(headers) else {
        return Err(unauthorized(feat));
    };
    let sess = {
        let s = state.local_admin.sessions.read().await;
        s.get(id)
            .filter(|s| s.created_at.elapsed() < SESSION_TTL)
            .cloned()
    };
    let Some(sess) = sess else {
        return Err(unauthorized(feat));
    };
    match state.db.admin_auth_epoch().await {
        Ok(e) if e == sess.epoch => Ok(sess),
        Ok(_) => {
            state.local_admin.sessions.write().await.remove(id);
            Err(unauthorized(feat))
        }
        Err(e) => {
            tracing::error!(error = %e, "admin_epoch_lookup_failed");
            Err(unavailable(feat))
        }
    }
}

/// `admin_gate` plus the Origin (CSRF) check, for every state-changing admin route.
#[allow(clippy::result_large_err)]
pub async fn admin_mutation_gate(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<LocalAdminSession, Response> {
    let sess = admin_gate(state, headers).await?;
    if !crate::settings_ui::settings_post_origin_allowed(headers, &state.known_urls) {
        return Err(forbidden(Features::of(state)));
    }
    Ok(sess)
}

// --- Argon2 off the async threads, bounded -----------------------------------

static ARGON: Semaphore = Semaphore::const_new(ARGON_SLOTS);

async fn argon<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let _slot = tokio::time::timeout(ARGON_WAIT, ARGON.acquire())
        .await
        .ok()?
        .ok()?;
    tokio::task::spawn_blocking(f).await.ok()
}

/// Valid PHC of a throwaway password: verified for unknown users so their
/// requests cost the same as a wrong password.
fn dummy_phc() -> &'static str {
    static D: OnceLock<String> = OnceLock::new();
    D.get_or_init(|| {
        // Random per process: nobody can ever match it.
        hash_password(&SaltString::generate(&mut OsRng).to_string()).expect("dummy hash")
    })
}

// --- guards, small responses -------------------------------------------------

const ACCOUNT_KEY: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 0));

fn guards_check(state: &AppState, ip: IpAddr) -> Result<(), Duration> {
    let now = Instant::now();
    state.local_admin.ip_guard.check(ip, now)?;
    state.local_admin.account_guard.check(ACCOUNT_KEY, now)
}

fn guards_fail(state: &AppState, ip: IpAddr, flow: &str, reason: &str) {
    audit(flow, "failure", reason, ip, None);
    let now = Instant::now();
    let a = state.local_admin.ip_guard.record_failure(ip, now);
    let b = state
        .local_admin
        .account_guard
        .record_failure(ACCOUNT_KEY, now);
    if a.or(b).is_some() {
        audit(flow, "blocked", "too_many_failures", ip, None);
    }
}

fn guards_ok(state: &AppState, ip: IpAddr) {
    state.local_admin.ip_guard.record_success(ip);
    state.local_admin.account_guard.record_success(ACCOUNT_KEY);
}

fn unavailable(feat: Features) -> Response {
    notice(
        StatusCode::SERVICE_UNAVAILABLE,
        feat,
        "Unavailable",
        "<p>The admin account could not be checked. Access is refused; try again later.</p>",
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

fn expired(feat: Features, again: &str) -> Response {
    notice(
        StatusCode::UNAUTHORIZED,
        feat,
        "Expired",
        &format!(r#"<p>This step expired or was used up. <a href="{again}">Start again</a>.</p>"#),
    )
}

/// Confirm step gone: normal setup restarts at /admin/setup; a recovery whose
/// code was already used needs a new one from the host.
fn expired_enrolment(feat: Features) -> Response {
    notice(
        StatusCode::UNAUTHORIZED,
        feat,
        "Expired",
        r#"<p>This step expired or was used up. Setting up for the first time: <a href="/admin/setup">start again</a>. Recovering the account: the reset code is already used, so run <code>bsmcp-server admin reset</code> on the server and open <a href="/admin/recover">/admin/recover</a> with the new code.</p>"#,
    )
}

fn with_cookie(mut r: Response, cookie: &str) -> Response {
    if let Ok(v) = HeaderValue::from_str(cookie) {
        r.headers_mut().append(header::SET_COOKIE, v);
    }
    r
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Client IP for the request, plus the Origin check for POSTs. The `/settings`
/// IP gate already ran as a layer; this keeps the handlers safe if mounted bare.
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
        return Err(forbidden(Features::of(state)));
    }
    Ok(ip)
}

fn err_p(err: Option<&str>) -> String {
    err.map(|e| format!(r#"<p class="bad" role="alert">{}</p>"#, esc(e)))
        .unwrap_or_default()
}

fn status_of(err: Option<&str>, bad: StatusCode) -> StatusCode {
    if err.is_some() {
        bad
    } else {
        StatusCode::OK
    }
}

// --- pages -------------------------------------------------------------------

fn setup_page(feat: Features, err: Option<&str>, status: StatusCode) -> Response {
    let body = format!(
        r#"<h1>Set up the admin account</h1>
<p class="lede">Enter the one-time setup code from <code>BSMCP_ADMIN_SETUP_CODE</code>, choose a username and a password ({PASSWORD_MIN_LEN} characters or more). You confirm an authenticator app on the next step; nothing is active until then.</p>
{err}<form method="post" action="/admin/setup">
<p><label for="code">Setup code</label></p>
<p><input type="password" id="code" name="code" autocomplete="off" spellcheck="false" required maxlength="128"></p>
<p><label for="username">Username</label></p>
<p><input type="text" id="username" name="username" autocomplete="username" spellcheck="false" required minlength="3" maxlength="64"></p>
<p><label for="password">Password</label></p>
<p><input type="password" id="password" name="password" autocomplete="new-password" required minlength="{PASSWORD_MIN_LEN}" maxlength="{PASSWORD_MAX_LEN}"></p>
<p><label for="confirm">Repeat password</label></p>
<p><input type="password" id="confirm" name="confirm" autocomplete="new-password" required minlength="{PASSWORD_MIN_LEN}" maxlength="{PASSWORD_MAX_LEN}"></p>
<div class="actions"><button type="submit">Continue</button></div>
</form>"#,
        err = err_p(err)
    );
    respond(status, page(None, feat, "Admin setup", "", &body))
}

fn enrol_page(feat: Features, pid: &str, secret_b32: &str, err: Option<&str>) -> Response {
    let body = format!(
        r#"<h1>Confirm two-factor authentication</h1>
<p class="lede">Scan the QR code with an authenticator app, or type the key in by hand. Then enter the 6-digit code the app shows. The account becomes active only after this step.</p>
{err}<img class="qr" src="/admin/setup/qr?p={pid}" width="200" height="200" alt="QR code for your authenticator app">
<p>Key: <code>{key}</code></p>
<p class="help">Time-based, SHA-1, 6 digits, 30 seconds. Shown only during setup.</p>
<form method="post" action="/admin/setup/confirm">
<input type="hidden" name="pending" value="{pid}">
<p><label for="code">Code from the app</label></p>
<p><input type="text" id="code" name="code" autocomplete="one-time-code" inputmode="numeric" spellcheck="false" required autofocus maxlength="12"></p>
<div class="actions"><button type="submit">Confirm and activate</button></div>
</form>"#,
        err = err_p(err),
        pid = esc(pid),
        key = esc(secret_b32),
    );
    respond_img(
        status_of(err, StatusCode::UNAUTHORIZED),
        page(None, feat, "Confirm two-factor", "", &body),
    )
}

fn recovery_page(feat: Features, codes: &[String]) -> Response {
    let items: String = codes
        .iter()
        .map(|c| format!("<li><code>{}</code></li>", esc(c)))
        .collect();
    let body = format!(
        r#"<h1>Admin account active</h1>
<p class="lede">Save these recovery codes now. Each works once. They are not shown again. Then remove <code>BSMCP_ADMIN_SETUP_CODE</code> from the server environment.</p>
<ol class="codes">{items}</ol>
<p><a href="/settings">Continue to settings</a></p>"#
    );
    respond(
        StatusCode::OK,
        page(None, feat, "Recovery codes", "", &body),
    )
}

fn login_page(feat: Features, err: Option<&str>) -> Response {
    let body = format!(
        r#"<h1>Admin sign-in</h1>
{err}<form method="post" action="/admin/login">
<p><label for="username">Username</label></p>
<p><input type="text" id="username" name="username" autocomplete="username" spellcheck="false" required maxlength="64"></p>
<p><label for="password">Password</label></p>
<p><input type="password" id="password" name="password" autocomplete="current-password" required maxlength="{max}"></p>
<div class="actions"><button type="submit">Continue</button></div>
</form>
<p class="help">Lost your password or authenticator? The server operator runs <code>bsmcp-server admin reset</code> on the host, then <a href="/admin/recover">use the reset code here</a>.</p>"#,
        err = err_p(err),
        max = PASSWORD_MAX_LEN * 4,
    );
    respond(
        status_of(err, StatusCode::UNAUTHORIZED),
        page(None, feat, "Admin sign-in", "", &body),
    )
}

fn otp_page(feat: Features, pid: &str, err: Option<&str>) -> Response {
    let body = format!(
        r#"<h1>Two-factor authentication</h1>
<p class="lede">Enter the 6-digit code from your authenticator app, or one of your unused recovery codes (it works once).</p>
{err}<form method="post" action="/admin/login/otp">
<input type="hidden" name="pending" value="{pid}">
<p><label for="code">Code</label></p>
<p><input type="text" id="code" name="code" autocomplete="one-time-code" spellcheck="false" required autofocus maxlength="40"></p>
<div class="actions"><button type="submit">Sign in</button></div>
</form>"#,
        err = err_p(err),
        pid = esc(pid),
    );
    respond(
        status_of(err, StatusCode::UNAUTHORIZED),
        page(None, feat, "Two-factor authentication", "", &body),
    )
}

// --- setup -------------------------------------------------------------------

/// `GET /admin/setup`
pub async fn handle_setup_get(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = gate_request(&state, peer, &headers, false) {
        return r;
    }
    let feat = Features::of(&state);
    match state.db.admin_account().await {
        Err(e) => {
            tracing::error!(error = %e, "admin_account_lookup_failed");
            unavailable(feat)
        }
        Ok(Some(a)) if a.active => notice(
            StatusCode::CONFLICT,
            feat,
            "Already set up",
            r#"<p>The admin account already exists. <a href="/admin/login">Sign in</a>.</p>"#,
        ),
        Ok(_) if !state.local_admin.setup_enabled() => notice(
            StatusCode::SERVICE_UNAVAILABLE,
            feat,
            "Setup not enabled",
            "<p>No admin account exists yet. The operator must set <code>BSMCP_ADMIN_SETUP_CODE</code> (64 lowercase hex characters, <code>openssl rand -hex 32</code>) on the server and restart it. Until then the admin pages stay closed; MCP and search are unaffected.</p>",
        ),
        Ok(_) => setup_page(feat, None, StatusCode::OK),
    }
}

#[derive(Deserialize)]
pub struct SetupForm {
    code: String,
    username: String,
    password: String,
    confirm: String,
}

fn valid_username(u: &str) -> bool {
    (3..=64).contains(&u.len())
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

/// `POST /admin/setup`: env code + username + password -> pending account.
pub async fn handle_setup_post(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<SetupForm>,
) -> Response {
    let ip = match gate_request(&state, peer, &headers, true) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let feat = Features::of(&state);
    let Some(code) = state.local_admin.setup_code.as_ref() else {
        return setup_page(
            feat,
            Some("Setup is not enabled."),
            StatusCode::SERVICE_UNAVAILABLE,
        );
    };
    if let Err(d) = state.local_admin.setup_guard.check(ip, Instant::now()) {
        audit("admin-setup", "blocked", "rate_limited", ip, None);
        return blocked(feat, d);
    }
    if !code.matches(&form.code) {
        state
            .local_admin
            .setup_guard
            .record_failure(ip, Instant::now());
        audit("admin-setup", "failure", "bad_setup_code", ip, None);
        return setup_page(
            feat,
            Some("Setup code not accepted."),
            StatusCode::FORBIDDEN,
        );
    }
    let username = form.username.trim().to_string();
    let problem = if !valid_username(&username) {
        Some("Username: 3-64 characters, letters, digits and . _ - @ only.")
    } else if form.password != form.confirm {
        Some("The passwords do not match.")
    } else if !(PASSWORD_MIN_LEN..=PASSWORD_MAX_LEN).contains(&form.password.chars().count()) {
        Some("Password length is not acceptable.")
    } else {
        None
    };
    if let Some(p) = problem {
        return setup_page(feat, Some(p), StatusCode::BAD_REQUEST);
    }
    let password = form.password;
    let phc = match argon(move || hash_password(&password)).await {
        Some(Ok(h)) => h,
        Some(Err(_)) | None => return unavailable(feat),
    };
    let secret = crate::admin_2fa::new_secret_b32();
    let expires = now_secs() + SETUP_TTL.as_secs() as i64;
    match state
        .db
        .begin_admin_setup(&username, &phc, &secret, expires)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return notice(
                StatusCode::CONFLICT,
                feat,
                "Setup unavailable",
                "<p>The admin account already exists, or another setup is in progress (it expires after 15 minutes).</p>",
            )
        }
        Err(e) => {
            tracing::error!(error = %e, "admin_setup_begin_failed");
            return unavailable(feat);
        }
    }
    let Ok(epoch) = state.db.admin_auth_epoch().await else {
        return unavailable(feat);
    };
    audit("admin-setup", "success", "pending_created", ip, None);
    let pid = state.local_admin.setup_pending.insert(ip, epoch);
    enrol_page(feat, &pid, &secret, None)
}

#[derive(Deserialize)]
pub struct QrParams {
    p: String,
}

/// `GET /admin/setup/qr?p=<pending>`: SVG QR of the pending secret; 404 once the
/// setup is confirmed, expired, or for another client IP.
pub async fn handle_setup_qr(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<QrParams>,
) -> Response {
    let ip = match gate_request(&state, peer, &headers, false) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let Some(epoch) = state.local_admin.setup_pending.peek(&q.p, ip) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let svg = match state.db.admin_account().await {
        Ok(Some(a)) if !a.active && a.auth_epoch == epoch => crate::admin_2fa::qr_svg(
            &crate::admin_2fa::otpauth_uri(&a.secret_b32, &hash_token_id(&a.name)),
        ),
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

#[derive(Deserialize)]
pub struct CodeForm {
    pending: String,
    code: String,
}

/// `POST /admin/setup/confirm`: one valid TOTP activates the account, shows the
/// recovery codes once and signs the admin in.
pub async fn handle_setup_confirm(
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
    let Some(epoch) = state.local_admin.setup_pending.peek(&form.pending, ip) else {
        return expired_enrolment(feat);
    };
    if let Err(d) = guards_check(&state, ip) {
        audit(
            "admin-setup",
            "blocked",
            "rate_limited_or_backoff",
            ip,
            None,
        );
        return blocked(feat, d);
    }
    let acc = match state.db.admin_account().await {
        Ok(Some(a)) if !a.active && a.auth_epoch == epoch => a,
        Ok(_) => return expired_enrolment(feat),
        Err(e) => {
            tracing::error!(error = %e, "admin_account_lookup_failed");
            return unavailable(feat);
        }
    };
    let Some(step) =
        crate::admin_2fa::match_step(&acc.secret_b32, crate::admin_2fa::now_unix(), &form.code)
    else {
        guards_fail(&state, ip, "admin-setup", "confirm_invalid_otp");
        return if state.local_admin.setup_pending.record_fail(&form.pending) {
            enrol_page(
                feat,
                &form.pending,
                &acc.secret_b32,
                Some("That code was not accepted."),
            )
        } else {
            expired_enrolment(feat)
        };
    };
    let codes = crate::admin_2fa::new_recovery_codes();
    let hashes: Vec<String> = codes
        .iter()
        .map(|c| crate::admin_2fa::recovery_hash(RECOVERY_DOMAIN, c))
        .collect();
    match state
        .db
        .complete_admin_setup(epoch, step as i64, &hashes)
        .await
    {
        Ok(true) => {}
        Ok(false) => return expired_enrolment(feat),
        Err(e) => {
            tracing::error!(error = %e, "admin_setup_complete_failed");
            return unavailable(feat);
        }
    }
    state.local_admin.setup_pending.take(&form.pending);
    guards_ok(&state, ip);
    audit("admin-setup", "success", "activated", ip, None);
    crate::stats::record_admin_login(state.index_db.as_ref()).await;
    // The account is active and the codes are shown once: if the epoch read fails,
    // still show them (no session; the admin signs in normally).
    match state.db.admin_auth_epoch().await {
        Ok(epoch) => {
            let sid = issue_session(&state, epoch).await;
            with_cookie(recovery_page(feat, &codes), &session_cookie(&sid))
        }
        Err(_) => recovery_page(feat, &codes),
    }
}

// --- login -------------------------------------------------------------------

/// `GET /admin/login`: no active account sends the visitor to the setup page.
pub async fn handle_login_get(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = gate_request(&state, peer, &headers, false) {
        return r;
    }
    match state.db.admin_account().await {
        Ok(Some(a)) if a.active => login_page(Features::of(&state), None),
        Ok(_) => redirect("/admin/setup"),
        Err(e) => {
            tracing::error!(error = %e, "admin_account_lookup_failed");
            unavailable(Features::of(&state))
        }
    }
}

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: String,
}

/// `POST /admin/login`: first factor. Same work and same answer for an unknown
/// name, a wrong password and a not-yet-active account.
pub async fn handle_login_post(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let ip = match gate_request(&state, peer, &headers, true) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let feat = Features::of(&state);
    if let Err(d) = guards_check(&state, ip) {
        audit(
            "admin-login",
            "blocked",
            "rate_limited_or_backoff",
            ip,
            None,
        );
        return blocked(feat, d);
    }
    let acc = match state.db.admin_account().await {
        Ok(a) => a.filter(|a| a.active && !a.password_phc.is_empty()),
        Err(e) => {
            tracing::error!(error = %e, "admin_account_lookup_failed");
            return unavailable(feat);
        }
    };
    let name_ok = acc
        .as_ref()
        .is_some_and(|a| bool::from(a.name.as_bytes().ct_eq(form.username.trim().as_bytes())));
    let phc = match (&acc, name_ok) {
        (Some(a), true) => a.password_phc.clone(),
        _ => dummy_phc().to_string(),
    };
    let password = form.password;
    let verdict = match argon(move || verify_password(&phc, &password)).await {
        Some(Ok(v)) => v,
        // Malformed stored hash or no Argon2 slot: refuse, never guess.
        Some(Err(e)) => {
            tracing::error!(error = %e, "admin_password_hash_unusable");
            return unavailable(feat);
        }
        None => return unavailable(feat),
    };
    let Some(acc) = acc.filter(|_| name_ok && verdict) else {
        guards_fail(&state, ip, "admin-login", "bad_credentials");
        return login_page(feat, Some("Sign-in failed."));
    };
    let pid = state.local_admin.login_pending.insert(ip, acc.auth_epoch);
    otp_page(feat, &pid, None)
}

/// `POST /admin/login/otp`: second factor, then the session.
pub async fn handle_otp_post(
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
    let again = "/admin/login";
    let Some(epoch) = state.local_admin.login_pending.peek(&form.pending, ip) else {
        return expired(feat, again);
    };
    let acc = match state.db.admin_account().await {
        Ok(Some(a)) if a.active && !a.password_phc.is_empty() && a.auth_epoch == epoch => a,
        Ok(_) => return expired(feat, again),
        Err(e) => {
            tracing::error!(error = %e, "admin_account_lookup_failed");
            return unavailable(feat);
        }
    };
    match verify_otp(&state, ip, &acc, &form.code, "admin-login").await {
        Outcome::Ok => {
            if !state.local_admin.login_pending.take(&form.pending) {
                return expired(feat, again);
            }
            crate::stats::record_admin_login(state.index_db.as_ref()).await;
            let sid = issue_session(&state, acc.auth_epoch).await;
            with_cookie(redirect("/settings"), &session_cookie(&sid))
        }
        Outcome::Invalid => {
            if state.local_admin.login_pending.record_fail(&form.pending) {
                otp_page(feat, &form.pending, Some("That code was not accepted."))
            } else {
                expired(feat, again)
            }
        }
        Outcome::Blocked(d) => blocked(feat, d),
        Outcome::Unavailable => unavailable(feat),
    }
}

// --- host-only reset ---------------------------------------------------------

/// One-time reset code: 128 bits, `XXXX-XXXX-...`, shown once on the host console.
fn new_reset_code() -> String {
    let c = crate::admin_2fa::base32_encode(&crate::admin_2fa::random::<16>());
    c.as_bytes()
        .chunks(4)
        .map(|p| std::str::from_utf8(p).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("-")
}

fn reset_hash(code: &str) -> String {
    crate::admin_2fa::recovery_hash(RESET_DOMAIN, code)
}

/// `bsmcp-server admin reset` (args after `admin`). Console only, no HTTP route
/// creates the code and there is no bypass flag: any extra argument is refused.
pub async fn run_cli(
    args: &[String],
    db: Arc<dyn bsmcp_common::db::DbBackend>,
    mut input: impl std::io::BufRead,
    mut out: impl std::io::Write,
) -> i32 {
    if args != ["reset"] {
        let _ = writeln!(out, "usage: bsmcp-server admin reset");
        return 2;
    }
    let _ = writeln!(
        out,
        "This signs the admin out everywhere, removes the password, authenticator and recovery codes, and prints a one-time reset code valid {} minutes.\nType RESET to continue:",
        RESET_TTL.as_secs() / 60
    );
    let mut line = String::new();
    if input.read_line(&mut line).is_err() || line.trim() != "RESET" {
        let _ = writeln!(out, "Aborted, nothing changed.");
        return 1;
    }
    let code = new_reset_code();
    let expires = now_secs() + RESET_TTL.as_secs() as i64;
    match db
        .reset_local_admin_with_code(&reset_hash(&code), expires)
        .await
    {
        Ok(_) => {
            tracing::warn!(target: "bsmcp_audit", flow = "admin-reset", outcome = "issued", reason = "cli", "login_audit");
            let _ = writeln!(
                out,
                "Reset code (shown once, never stored in clear):\n\n  {code}\n\nOpen /admin/recover on this server within {} minutes.",
                RESET_TTL.as_secs() / 60
            );
            0
        }
        Err(e) => {
            let _ = writeln!(out, "Reset failed: {e}");
            1
        }
    }
}

fn recover_page(feat: Features, err: Option<&str>, status: StatusCode) -> Response {
    let body = format!(
        r#"<h1>Recover the admin account</h1>
<p class="lede">Enter the reset code printed by <code>bsmcp-server admin reset</code> on the server, then choose a new password ({PASSWORD_MIN_LEN} characters or more). You enrol a new authenticator on the next step; the old password, authenticator and recovery codes no longer work.</p>
{err}<form method="post" action="/admin/recover">
<p><label for="code">Reset code</label></p>
<p><input type="password" id="code" name="code" autocomplete="off" spellcheck="false" required maxlength="64"></p>
<p><label for="password">New password</label></p>
<p><input type="password" id="password" name="password" autocomplete="new-password" required minlength="{PASSWORD_MIN_LEN}" maxlength="{PASSWORD_MAX_LEN}"></p>
<p><label for="confirm">Repeat new password</label></p>
<p><input type="password" id="confirm" name="confirm" autocomplete="new-password" required minlength="{PASSWORD_MIN_LEN}" maxlength="{PASSWORD_MAX_LEN}"></p>
<div class="actions"><button type="submit">Continue</button></div>
</form>"#,
        err = err_p(err)
    );
    respond(status, page(None, feat, "Admin recovery", "", &body))
}

/// `GET /admin/recover`
pub async fn handle_recover_get(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = gate_request(&state, peer, &headers, false) {
        return r;
    }
    recover_page(Features::of(&state), None, StatusCode::OK)
}

#[derive(Deserialize)]
pub struct RecoverForm {
    code: String,
    password: String,
    confirm: String,
}

/// `POST /admin/recover`: redeems the reset code (once) and starts a new enrolment.
pub async fn handle_recover_post(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<RecoverForm>,
) -> Response {
    let ip = match gate_request(&state, peer, &headers, true) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let feat = Features::of(&state);
    if let Err(d) = guards_check(&state, ip) {
        audit(
            "admin-recover",
            "blocked",
            "rate_limited_or_backoff",
            ip,
            None,
        );
        return blocked(feat, d);
    }
    if form.password != form.confirm {
        return recover_page(
            feat,
            Some("The passwords do not match."),
            StatusCode::BAD_REQUEST,
        );
    }
    if !(PASSWORD_MIN_LEN..=PASSWORD_MAX_LEN).contains(&form.password.chars().count()) {
        return recover_page(
            feat,
            Some("Password length is not acceptable."),
            StatusCode::BAD_REQUEST,
        );
    }
    let password = form.password;
    let phc = match argon(move || hash_password(&password)).await {
        Some(Ok(h)) => h,
        Some(Err(_)) | None => return unavailable(feat),
    };
    let secret = crate::admin_2fa::new_secret_b32();
    let pending_exp = now_secs() + SETUP_TTL.as_secs() as i64;
    match state
        .db
        .redeem_local_admin_reset(&reset_hash(&form.code), &phc, &secret, pending_exp)
        .await
    {
        Ok(Some(epoch)) => {
            guards_ok(&state, ip);
            audit("admin-recover", "success", "reset_code_redeemed", ip, None);
            let pid = state.local_admin.setup_pending.insert(ip, epoch);
            enrol_page(feat, &pid, &secret, None)
        }
        Ok(None) => {
            guards_fail(&state, ip, "admin-recover", "bad_or_expired_reset_code");
            recover_page(
                feat,
                Some("Reset code not accepted or expired."),
                StatusCode::FORBIDDEN,
            )
        }
        Err(e) => {
            tracing::error!(error = %e, "admin_reset_redeem_failed");
            unavailable(feat)
        }
    }
}

// --- second factor -----------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Ok,
    Invalid,
    Blocked(Duration),
    Unavailable,
}

/// TOTP check for the active admin: guards, +-1 step window, replay protection
/// (a step is accepted once); recovery codes only at sign-in.
async fn verify_otp(
    state: &AppState,
    ip: IpAddr,
    acc: &AdminAccount,
    code: &str,
    flow: &str,
) -> Outcome {
    if let Err(d) = guards_check(state, ip) {
        audit(flow, "blocked", "rate_limited_or_backoff", ip, None);
        return Outcome::Blocked(d);
    }
    if acc.password_phc.is_empty() {
        return Outcome::Invalid; // awaiting a host reset: no secret to check against
    }
    // Sign-in only: a non-TOTP-shaped code is a recovery code, spent atomically.
    if flow == "admin-login"
        && !crate::admin_2fa::is_totp_shape(&crate::admin_2fa::normalize_code(code))
    {
        let h = crate::admin_2fa::recovery_hash(RECOVERY_DOMAIN, code);
        return match state.db.consume_local_admin_recovery_code(&h).await {
            Ok(true) => {
                guards_ok(state, ip);
                audit(flow, "success", "recovery_code", ip, None);
                Outcome::Ok
            }
            Ok(false) => {
                guards_fail(state, ip, flow, "invalid_recovery_code");
                Outcome::Invalid
            }
            Err(e) => {
                tracing::error!(error = %e, "admin_recovery_consume_failed");
                Outcome::Unavailable
            }
        };
    }
    let Some(step) =
        crate::admin_2fa::match_step(&acc.secret_b32, crate::admin_2fa::now_unix(), code)
    else {
        guards_fail(state, ip, flow, "invalid_otp");
        return Outcome::Invalid;
    };
    match state.db.advance_admin_step(step as i64).await {
        Ok(true) => {
            guards_ok(state, ip);
            audit(flow, "success", "otp", ip, None);
            Outcome::Ok
        }
        Ok(false) => {
            guards_fail(state, ip, flow, "otp_replayed");
            Outcome::Invalid
        }
        Err(e) => {
            tracing::error!(error = %e, "admin_otp_advance_failed");
            Outcome::Unavailable
        }
    }
}

/// Gate for sensitive saves: the session must have passed an OTP in the last
/// `REAUTH_WINDOW`, or the form carries a fresh valid code. `None` = proceed.
pub async fn require_recent_factor(
    state: &AppState,
    session: &LocalAdminSession,
    ip: IpAddr,
    otp: Option<&str>,
) -> Option<Response> {
    if session.otp_is_fresh() {
        return None;
    }
    let feat = Features::of(state);
    let Some(code) = otp.map(str::trim).filter(|c| !c.is_empty()) else {
        return Some(notice(
            StatusCode::FORBIDDEN,
            feat,
            "Authenticator code required",
            r#"<p>Enter a current authenticator code to save. <a href="/settings">Back to settings</a>.</p>"#,
        ));
    };
    let acc = match state.db.admin_account().await {
        Ok(Some(a)) if a.active && a.auth_epoch == session.epoch => a,
        Ok(_) => return Some(unauthorized(feat)),
        Err(_) => return Some(unavailable(feat)),
    };
    match verify_otp(state, ip, &acc, code, "admin-reauth").await {
        Outcome::Ok => {
            if let Some(s) = state
                .local_admin
                .sessions
                .write()
                .await
                .get_mut(&session.id)
            {
                s.otp_at = Some(Instant::now());
            }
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

/// Settings-form markup: the code field only when the last OTP check is stale.
pub fn reauth_form_extra(session: &LocalAdminSession) -> String {
    if session.otp_is_fresh() {
        return String::new();
    }
    r#"<h2>Authenticator code</h2>
<p class="help">Required to save: your last code check is more than 5 minutes old.</p>
<p><label for="otp">Authenticator code</label></p>
<p><input type="text" id="otp" name="otp" autocomplete="one-time-code" inputmode="numeric" spellcheck="false" maxlength="12"></p>"#
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "9f3a7c1e5b2d48a0c6e19d7f3b5a2c84e0d1f6a9b7c3e5d2a8f4b0c1e6d79a35";

    #[test]
    fn setup_code_parse_rules_and_no_echo() {
        assert!(SetupCode::parse(None).unwrap().is_none());
        assert!(SetupCode::parse(Some("")).unwrap().is_none());
        for bad in [
            "short",
            &"a".repeat(64),
            &"abcdefgh".repeat(8),
            &"0123456789abcdef".repeat(4),
            &GOOD.to_uppercase(),
            &GOOD[..63],
            &format!("{GOOD}0"),
            &format!("{}g", &GOOD[..63]),
        ] {
            let e = SetupCode::parse(Some(bad)).unwrap_err();
            assert!(!e.contains(bad), "error must not echo the value");
        }
        assert!(SetupCode::parse(Some(GOOD)).unwrap().is_some());
        assert_eq!(
            format!("{:?}", SetupCode::parse(Some(GOOD)).unwrap().unwrap()),
            "SetupCode(..)"
        );
    }

    #[test]
    fn setup_code_matches_only_exact() {
        let c = SetupCode::parse(Some(GOOD)).unwrap().unwrap();
        assert!(c.matches(GOOD));
        assert!(!c.matches(&GOOD[..63]));
        assert!(!c.matches(&format!("{GOOD}0")));
        assert!(!c.matches(""));
    }

    #[test]
    fn setup_guard_budget_is_shared_across_ips() {
        let g = SetupGuard::new();
        let now = Instant::now();
        let mut allowed = 0;
        for i in 0..100u8 {
            // 100 distinct IPv4 addresses, one attempt each.
            if g.check(IpAddr::from([10, 0, 0, i]), now).is_ok() {
                allowed += 1;
            }
        }
        assert_eq!(allowed, GLOBAL_SETUP_ATTEMPTS);
        let g = SetupGuard::new();
        let ip = IpAddr::from([10, 0, 0, 1]);
        let ok = (0..10).filter(|_| g.check(ip, now).is_ok()).count();
        assert_eq!(ok as u32, PER_IP_SETUP_ATTEMPTS);
    }

    #[test]
    fn password_hash_roundtrip_argon2id_random_salt() {
        let a = hash_password("correct horse battery").unwrap();
        let b = hash_password("correct horse battery").unwrap();
        assert!(a.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert_ne!(a, b);
        assert!(verify_password(&a, "correct horse battery").unwrap());
        assert!(!verify_password(&a, "correct horse batterY").unwrap());
        assert!(verify_password("not-a-phc", "x").is_err());
    }

    #[test]
    fn password_length_bounds() {
        assert!(hash_password("short").is_err());
        assert!(hash_password(&"x".repeat(PASSWORD_MAX_LEN + 1)).is_err());
        assert!(hash_password(&"x".repeat(PASSWORD_MAX_LEN)).is_ok());
    }
}

/// Shared fixtures: a real server (settings + status routes) over a temp SQLite
/// db, an activated admin, and OTP codes computed from the stored secret.
#[cfg(test)]
pub(crate) mod testkit {
    use super::*;
    use bsmcp_common::backend::{BackendConfig, BackendKind};
    use bsmcp_common::time::TimezoneConfig;
    use std::path::PathBuf;

    pub const NAME: &str = "root";
    pub const PASSWORD: &str = "correct horse battery staple";
    pub const SETUP_CODE: &str = "9f3a7c1e5b2d48a0c6e19d7f3b5a2c84e0d1f6a9b7c3e5d2a8f4b0c1e6d79a35";

    /// Bare state (no server) over a fresh db; `known_urls` is what the Origin check allows.
    pub fn state_with(known: Vec<String>, setup: bool) -> (AppState, PathBuf) {
        let path = std::env::temp_dir().join(format!("bsmcp-la-{}.db", uuid::Uuid::new_v4()));
        let db = Arc::new(bsmcp_db_sqlite::SqliteDb::open(
            &path,
            "test-encryption-key-thirty-two-chars-long",
        ));
        let mut s = AppState::new(
            BackendConfig::new(BackendKind::BookStack, "http://127.0.0.1:1", None),
            db.clone(),
            db,
            known,
            None,
            PathBuf::new(),
            None,
            Arc::new(TimezoneConfig::from_env()),
            5,
        );
        let code = setup.then(|| SetupCode::parse(Some(SETUP_CODE)).unwrap().unwrap());
        s.local_admin = Arc::new(LocalAdminState::new(code));
        (s, path)
    }

    /// Serve the real `/settings`, `/admin/*`, `/status*`, `/webhooks*` and job
    /// routes. `edit` can adjust the state (net config, semantic) before serving.
    pub async fn serve(
        setup: bool,
        edit: impl FnOnce(&mut AppState),
    ) -> (String, AppState, PathBuf) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (mut state, path) = state_with(vec![base.clone()], setup);
        edit(&mut state);
        let app = crate::settings_routes(&state)
            .merge(crate::status_routes(&state))
            .with_state(state.clone());
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap()
        });
        (base, state, path)
    }

    /// Activate the admin straight in the db (once) and return a session cookie
    /// header value plus the TOTP secret.
    pub async fn login(state: &AppState) -> (String, String) {
        let acc = match state.db.admin_account().await.unwrap() {
            Some(a) if a.active => a,
            _ => {
                let phc = hash_password(PASSWORD).unwrap();
                let secret = crate::admin_2fa::new_secret_b32();
                assert!(state
                    .db
                    .begin_admin_setup(NAME, &phc, &secret, now_secs() + 900)
                    .await
                    .unwrap());
                let e = state.db.admin_auth_epoch().await.unwrap();
                assert!(state.db.complete_admin_setup(e, 0, &[]).await.unwrap());
                state.db.admin_account().await.unwrap().unwrap()
            }
        };
        let sid = issue_session(state, acc.auth_epoch).await;
        (format!("{COOKIE_NAME}={sid}"), acc.secret_b32)
    }

    /// The TOTP code for `now + offset` steps.
    pub fn code(secret: &str, offset: i64) -> String {
        let key = crate::admin_2fa::base32_decode(secret).unwrap();
        let step = (crate::admin_2fa::now_unix() / crate::admin_2fa::STEP_SECS) as i64 + offset;
        format!("{:06}", crate::admin_2fa::hotp(&key, step as u64, 6))
    }

    pub struct Reply {
        pub status: u16,
        pub headers: reqwest::header::HeaderMap,
        pub body: String,
    }

    pub async fn send(
        method: reqwest::Method,
        base: &str,
        path: &str,
        extra: &[(&str, &str)],
        form: Option<&[(&str, &str)]>,
    ) -> Reply {
        let c = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let mut r = c.request(method.clone(), format!("{base}{path}"));
        for (k, v) in extra {
            r = r.header(*k, *v);
        }
        if let Some(f) = form {
            r = r.header("content-type", "application/x-www-form-urlencoded");
            r = r.body(serde_urlencoded::to_string(f).unwrap());
        }
        let r = r.send().await.unwrap();
        Reply {
            status: r.status().as_u16(),
            headers: r.headers().clone(),
            body: r.text().await.unwrap(),
        }
    }

    pub async fn get(base: &str, path: &str, cookie: Option<&str>) -> Reply {
        let h: Vec<(&str, &str)> = cookie.map(|c| ("cookie", c)).into_iter().collect();
        send(reqwest::Method::GET, base, path, &h, None).await
    }

    /// Same-origin form POST.
    pub async fn post(
        base: &str,
        path: &str,
        cookie: Option<&str>,
        form: &[(&str, &str)],
    ) -> Reply {
        let mut h = vec![("origin", base)];
        if let Some(c) = cookie {
            h.push(("cookie", c));
        }
        send(reqwest::Method::POST, base, path, &h, Some(form)).await
    }

    pub fn peer(ip: &str) -> ConnectInfo<SocketAddr> {
        ConnectInfo(format!("{ip}:4000").parse().unwrap())
    }

    pub async fn body(r: Response) -> String {
        String::from_utf8_lossy(&axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap())
            .into_owned()
    }

    /// Same-origin headers for `state_with(["https://mcp.example.com"], ..)`, optionally with a cookie.
    pub fn post_headers(cookie: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "mcp.example.com".parse().unwrap());
        h.insert(header::ORIGIN, "https://mcp.example.com".parse().unwrap());
        if let Some(c) = cookie {
            h.insert(header::COOKIE, c.parse().unwrap());
        }
        h
    }

    /// Forget the last OTP check of the session behind `cookie`.
    pub async fn make_stale(state: &AppState, cookie: &str) {
        let id = cookie.split_once('=').unwrap().1;
        state
            .local_admin
            .sessions
            .write()
            .await
            .get_mut(id)
            .unwrap()
            .otp_at = None;
    }

    #[derive(Clone, Default)]
    pub struct Buf(pub Arc<Mutex<Vec<u8>>>);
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

    pub fn pending_of(body: &str) -> String {
        let i = body
            .find(r#"name="pending" value=""#)
            .expect("pending field")
            + r#"name="pending" value=""#.len();
        body[i..i + body[i..].find('"').unwrap()].to_string()
    }

    pub fn set_cookie(r: &Reply) -> Option<String> {
        r.headers
            .get("set-cookie")
            .map(|v| v.to_str().unwrap().to_string())
    }
}

#[cfg(test)]
mod route_tests {
    use super::testkit::*;
    use super::*;

    const ADMIN_PAGES: [(&str, &str); 8] = [
        ("GET", "/status"),
        ("GET", "/stats"),
        ("GET", "/webhooks"),
        ("POST", "/status/checks"),
        ("POST", "/webhooks/test"),
        ("POST", "/jobs/index/1/cancel"),
        ("POST", "/jobs/embed/1/cancel"),
        ("POST", "/settings"),
    ];

    #[tokio::test]
    async fn bearer_and_legacy_cookie_never_open_an_admin_route() {
        let (base, state, _) = serve(false, |_| {}).await;
        let (cookie, _) = login(&state).await;
        // Sanity: the real admin cookie does open /settings.
        assert_eq!(get(&base, "/settings", Some(&cookie)).await.status, 200);
        let legacy = "bsmcp_settings_session=00000000-0000-4000-8000-000000000000";
        for creds in [
            vec![("authorization", "Bearer id:secret")],
            vec![("cookie", legacy)],
            vec![("authorization", "Bearer id:secret"), ("cookie", legacy)],
            // Right shape, wrong value, and the right value under the legacy name.
            vec![("cookie", "__Host-bsmcp_admin=nope")],
        ] {
            let mut h = creds.clone();
            h.push(("origin", &base));
            for (m, p) in ADMIN_PAGES.into_iter().chain([("GET", "/settings")]) {
                let method = reqwest::Method::from_bytes(m.as_bytes()).unwrap();
                let r = send(method, &base, p, &h, (m == "POST").then_some(&[][..])).await;
                let want = if p == "/settings" { 303 } else { 401 };
                assert_eq!(r.status, want, "{m} {p} with {creds:?}");
                if want == 303 {
                    assert_eq!(r.headers["location"], "/admin/login");
                }
                assert!(!r.body.contains("Search (last 24 h)"));
            }
        }
        // The session id under the legacy cookie name is not accepted either.
        let sid = cookie.split_once('=').unwrap().1;
        let r = get(
            &base,
            "/status",
            Some(&format!("bsmcp_settings_session={sid}")),
        )
        .await;
        assert_eq!(r.status, 401);
    }

    #[tokio::test]
    async fn admin_cookie_reaches_status_and_cancel_with_origin_only() {
        let (base, state, _) = serve(false, |_| {}).await;
        let (cookie, _) = login(&state).await;
        assert_eq!(get(&base, "/status", Some(&cookie)).await.status, 200);
        let r = post(&base, "/jobs/index/1/cancel", Some(&cookie), &[]).await;
        assert_eq!(r.status, 303);
        assert_eq!(r.headers["location"], "/status");
        // Cross-origin / missing Origin: refused even with a valid cookie.
        for origin in [Some("https://evil.example.com"), None] {
            let mut h = vec![("cookie", cookie.as_str())];
            if let Some(o) = origin {
                h.push(("origin", o));
            }
            let r = send(
                reqwest::Method::POST,
                &base,
                "/jobs/index/1/cancel",
                &h,
                Some(&[]),
            )
            .await;
            assert_eq!(r.status, 403, "{origin:?}");
        }
    }

    #[tokio::test]
    async fn disabled_settings_closes_every_admin_route() {
        let (base, state, _) = serve(true, |s| {
            s.net = Arc::new(
                crate::login_guard::NetConfig::from_vars(None, Some("false"), None).unwrap(),
            );
        })
        .await;
        let (cookie, _) = login(&state).await;
        for p in ["/settings", "/admin/setup", "/admin/login"] {
            assert_eq!(get(&base, p, Some(&cookie)).await.status, 404, "{p}");
        }
        for (m, p) in ADMIN_PAGES {
            if p == "/settings" {
                continue;
            }
            let method = reqwest::Method::from_bytes(m.as_bytes()).unwrap();
            let h = [("cookie", cookie.as_str()), ("origin", base.as_str())];
            let r = send(method, &base, p, &h, (m == "POST").then_some(&[][..])).await;
            assert_eq!(r.status, 401, "{m} {p}");
        }
    }

    #[tokio::test]
    async fn changing_the_epoch_revokes_live_sessions() {
        let (base, state, path) = serve(false, |_| {}).await;
        let (cookie, _) = login(&state).await;
        assert_eq!(get(&base, "/status", Some(&cookie)).await.status, 200);
        // What the reset CLI / a password change does: bump the epoch in the DB.
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute("UPDATE local_admin SET auth_epoch = auth_epoch + 1", [])
            .unwrap();
        assert_eq!(get(&base, "/status", Some(&cookie)).await.status, 401);
        assert_eq!(get(&base, "/settings", Some(&cookie)).await.status, 303);
    }

    #[tokio::test]
    async fn missing_admin_account_denies_even_a_forged_session() {
        let (base, state, _) = serve(false, |_| {}).await;
        let sid = issue_session(&state, 2).await; // no account: epoch is 0
        let c = format!("{COOKIE_NAME}={sid}");
        assert_eq!(get(&base, "/status", Some(&c)).await.status, 401);
    }

    #[tokio::test]
    async fn setup_needs_the_env_code_and_is_closed_without_one() {
        // No code configured: the page explains, the POST cannot create anything.
        let (base, state, _) = serve(false, |_| {}).await;
        assert_eq!(get(&base, "/admin/setup", None).await.status, 503);
        let form = [
            ("code", SETUP_CODE),
            ("username", NAME),
            ("password", PASSWORD),
            ("confirm", PASSWORD),
        ];
        assert_eq!(post(&base, "/admin/setup", None, &form).await.status, 503);
        assert!(state.db.admin_account().await.unwrap().is_none());
        // Code configured: wrong code, bad username, mismatch, short password all refused.
        let (base, state, _) = serve(true, |_| {}).await;
        let bad = [
            [
                ("code", "0".repeat(64)),
                ("username", NAME.into()),
                ("password", PASSWORD.into()),
                ("confirm", PASSWORD.into()),
            ],
            [
                ("code", SETUP_CODE.into()),
                ("username", "a b".into()),
                ("password", PASSWORD.into()),
                ("confirm", PASSWORD.into()),
            ],
            [
                ("code", SETUP_CODE.into()),
                ("username", NAME.into()),
                ("password", PASSWORD.into()),
                ("confirm", "other-password-123".into()),
            ],
            [
                ("code", SETUP_CODE.into()),
                ("username", NAME.into()),
                ("password", "short".into()),
                ("confirm", "short".into()),
            ],
        ];
        for (i, f) in bad.iter().enumerate() {
            let f: Vec<(&str, &str)> = f.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let r = post(&base, "/admin/setup", None, &f).await;
            assert!(matches!(r.status, 400 | 403), "case {i}: {}", r.status);
            assert!(!r.body.contains(SETUP_CODE));
        }
        assert!(state.db.admin_account().await.unwrap().is_none());
        // Cross-origin POST is refused before the code is even looked at.
        let r = send(
            reqwest::Method::POST,
            &base,
            "/admin/setup",
            &[("origin", "https://evil.example.com")],
            Some(&form),
        )
        .await;
        assert_eq!(r.status, 403);
    }

    #[tokio::test]
    async fn setup_budget_blocks_code_guessing() {
        let (base, _, _) = serve(true, |_| {}).await;
        let wrong = [
            ("code", "1".repeat(64)),
            ("username", NAME.into()),
            ("password", PASSWORD.into()),
            ("confirm", PASSWORD.into()),
        ];
        let f: Vec<(&str, &str)> = wrong.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let mut last = 0;
        for _ in 0..8 {
            last = post(&base, "/admin/setup", None, &f).await.status;
        }
        assert_eq!(last, 429);
        // Even the right code is refused while the budget is spent.
        let good = [
            ("code", SETUP_CODE),
            ("username", NAME),
            ("password", PASSWORD),
            ("confirm", PASSWORD),
        ];
        assert_eq!(post(&base, "/admin/setup", None, &good).await.status, 429);
    }

    #[tokio::test]
    async fn full_setup_then_password_and_otp_login() {
        let (base, state, _) = serve(true, |_| {}).await;
        assert_eq!(get(&base, "/admin/setup", None).await.status, 200);
        // Nothing opens before activation, including with a Bearer token.
        assert_eq!(get(&base, "/status", None).await.status, 401);
        let form = [
            ("code", SETUP_CODE),
            ("username", NAME),
            ("password", PASSWORD),
            ("confirm", PASSWORD),
        ];
        let r = post(&base, "/admin/setup", None, &form).await;
        assert_eq!(r.status, 200, "{}", r.body);
        assert!(r.headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("img-src 'self'"));
        crate::admin_ui::test_util::assert_clean(&r.body);
        let pid = pending_of(&r.body);
        let acc = state.db.admin_account().await.unwrap().unwrap();
        assert!(!acc.active, "pending until the OTP is confirmed");
        assert!(acc.password_phc.starts_with("$argon2id$"));
        assert!(!acc.password_phc.contains(PASSWORD));
        // A pending account cannot sign in, and a second setup is refused.
        let r = post(
            &base,
            "/admin/login",
            None,
            &[("username", NAME), ("password", PASSWORD)],
        )
        .await;
        assert_eq!(r.status, 401);
        assert_eq!(post(&base, "/admin/setup", None, &form).await.status, 409);
        // QR needs the pending id.
        assert_eq!(
            get(&base, "/admin/setup/qr?p=bogus", None).await.status,
            404
        );
        let q = get(&base, &format!("/admin/setup/qr?p={pid}"), None).await;
        assert_eq!(q.status, 200);
        assert!(q.body.starts_with("<?xml"));
        // Wrong OTP: still pending.
        let r = post(
            &base,
            "/admin/setup/confirm",
            None,
            &[("pending", &pid), ("code", "000000")],
        )
        .await;
        assert_eq!(r.status, 401);
        assert!(!state.db.admin_account().await.unwrap().unwrap().active);
        // Right OTP: active, session cookie, recovery codes shown once.
        let good = code(&acc.secret_b32, 0);
        let r = post(
            &base,
            "/admin/setup/confirm",
            None,
            &[("pending", &pid), ("code", &good)],
        )
        .await;
        assert_eq!(r.status, 200, "{}", r.body);
        assert_eq!(r.body.matches("<li><code>").count(), 10);
        let sc = set_cookie(&r).expect("session cookie");
        assert!(sc.starts_with("__Host-bsmcp_admin="));
        for attr in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
            assert!(sc.contains(attr), "{sc}");
        }
        assert!(!sc.contains("Domain"));
        let cookie = sc.split(';').next().unwrap().to_string();
        assert_eq!(get(&base, "/settings", Some(&cookie)).await.status, 200);
        assert_eq!(get(&base, "/status", Some(&cookie)).await.status, 200);
        // Setup is closed for good, even with the env code still set; the QR is gone.
        assert_eq!(post(&base, "/admin/setup", None, &form).await.status, 409);
        assert_eq!(
            get(&base, &format!("/admin/setup/qr?p={pid}"), None)
                .await
                .status,
            404
        );
        let r = post(
            &base,
            "/admin/setup/confirm",
            None,
            &[("pending", &pid), ("code", &good)],
        )
        .await;
        assert_eq!(r.status, 401);

        // Later sign-in: password, then OTP; no BookStack token anywhere.
        let wrong_pw = post(
            &base,
            "/admin/login",
            None,
            &[("username", NAME), ("password", "wrong password 123")],
        )
        .await;
        let unknown = post(
            &base,
            "/admin/login",
            None,
            &[("username", "nobody"), ("password", PASSWORD)],
        )
        .await;
        assert_eq!(wrong_pw.status, 401);
        assert_eq!(
            (wrong_pw.status, &wrong_pw.body),
            (unknown.status, &unknown.body)
        );
        let r = post(
            &base,
            "/admin/login",
            None,
            &[("username", NAME), ("password", PASSWORD)],
        )
        .await;
        assert_eq!(r.status, 200, "{}", r.body);
        assert!(set_cookie(&r).is_none(), "no session before the OTP");
        let lp = pending_of(&r.body);
        // The step used at setup is replay-protected; the next one is valid.
        let r = post(
            &base,
            "/admin/login/otp",
            None,
            &[("pending", &lp), ("code", &good)],
        )
        .await;
        assert_eq!(r.status, 401);
        let next = code(&acc.secret_b32, 1);
        let r = post(
            &base,
            "/admin/login/otp",
            None,
            &[("pending", &lp), ("code", &next)],
        )
        .await;
        assert_eq!(r.status, 303);
        assert_eq!(r.headers["location"], "/settings");
        let c2 = set_cookie(&r).unwrap();
        let c2 = c2.split(';').next().unwrap();
        assert_eq!(get(&base, "/settings", Some(c2)).await.status, 200);
        // The same OTP cannot start another session.
        let r = post(
            &base,
            "/admin/login",
            None,
            &[("username", NAME), ("password", PASSWORD)],
        )
        .await;
        let lp = pending_of(&r.body);
        let r = post(
            &base,
            "/admin/login/otp",
            None,
            &[("pending", &lp), ("code", &next)],
        )
        .await;
        assert_eq!(r.status, 401);
    }

    #[tokio::test]
    async fn wrong_passwords_are_throttled_and_block_the_right_one() {
        let (base, state, _) = serve(false, |_| {}).await;
        login(&state).await;
        let bad = [("username", NAME), ("password", "wrong password 123")];
        let mut last = 0;
        for _ in 0..8 {
            last = post(&base, "/admin/login", None, &bad).await.status;
        }
        assert_eq!(last, 429);
        let r = post(
            &base,
            "/admin/login",
            None,
            &[("username", NAME), ("password", PASSWORD)],
        )
        .await;
        assert_eq!(r.status, 429);
        assert!(r.headers.contains_key("retry-after"));
    }

    #[tokio::test]
    async fn logs_never_carry_secrets_codes_or_passwords() {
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
                .without_time()
                .finish(),
        );
        tracing::callsite::rebuild_interest_cache();
        let (base, state, _) = serve(true, |_| {}).await;
        let wrong = [
            ("code", "1".repeat(64)),
            ("username", "sentinel-user".into()),
            ("password", PASSWORD.into()),
            ("confirm", PASSWORD.into()),
        ];
        let f: Vec<(&str, &str)> = wrong.iter().map(|(k, v)| (*k, v.as_str())).collect();
        post(&base, "/admin/setup", None, &f).await;
        let ok = [
            ("code", SETUP_CODE),
            ("username", "sentinel-user"),
            ("password", PASSWORD),
            ("confirm", PASSWORD),
        ];
        let pid = pending_of(&post(&base, "/admin/setup", None, &ok).await.body);
        let acc = state.db.admin_account().await.unwrap().unwrap();
        let good = code(&acc.secret_b32, 0);
        post(
            &base,
            "/admin/setup/confirm",
            None,
            &[("pending", &pid), ("code", "000000")],
        )
        .await;
        let r = post(
            &base,
            "/admin/setup/confirm",
            None,
            &[("pending", &pid), ("code", &good)],
        )
        .await;
        let recovery = r
            .body
            .split("<li><code>")
            .nth(1)
            .unwrap()
            .split('<')
            .next()
            .unwrap()
            .to_string();
        post(
            &base,
            "/admin/login",
            None,
            &[
                ("username", "sentinel-user"),
                ("password", "bad password 12345"),
            ],
        )
        .await;
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(
            out.contains("admin-setup") && out.contains("bad_setup_code"),
            "{out}"
        );
        for needle in [
            SETUP_CODE,
            PASSWORD,
            "bad password 12345",
            "sentinel-user",
            &acc.secret_b32,
            &good,
            &recovery,
            &acc.password_phc,
        ] {
            assert!(!out.contains(needle), "log leaked a secret");
        }
    }

    async fn cli(state: &AppState, args: &[&str], input: &str) -> (i32, String) {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let mut out = Vec::new();
        let rc = run_cli(&args, state.db.clone(), input.as_bytes(), &mut out).await;
        (rc, String::from_utf8(out).unwrap())
    }

    fn code_of(out: &str) -> String {
        out.lines()
            .map(str::trim)
            .find(|l| l.len() == 32 && l.matches('-').count() == 6)
            .expect("reset code line")
            .to_string()
    }

    #[tokio::test]
    async fn recovery_code_replaces_the_otp_once_and_the_password_stays_required() {
        let (base, state, _) = serve(false, |_| {}).await;
        let rc = "ABCD-EFGH-JKLM-NPQR";
        assert!(state
            .db
            .begin_admin_setup(
                NAME,
                &hash_password(PASSWORD).unwrap(),
                "JBSWY3DPEHPK3PXP",
                now_secs() + 900
            )
            .await
            .unwrap());
        let e = state.db.admin_auth_epoch().await.unwrap();
        let h = crate::admin_2fa::recovery_hash(RECOVERY_DOMAIN, rc);
        assert!(state.db.complete_admin_setup(e, 0, &[h]).await.unwrap());
        // No password, no pending id: a recovery code alone does nothing.
        let r = post(
            &base,
            "/admin/login/otp",
            None,
            &[("pending", "x"), ("code", rc)],
        )
        .await;
        assert_eq!(r.status, 401);
        let creds = [("username", NAME), ("password", PASSWORD)];
        let pid = pending_of(&post(&base, "/admin/login", None, &creds).await.body);
        let r = post(
            &base,
            "/admin/login/otp",
            None,
            &[("pending", &pid), ("code", rc)],
        )
        .await;
        assert_eq!(r.status, 303, "{}", r.body);
        assert!(set_cookie(&r).unwrap().starts_with("__Host-bsmcp_admin="));
        // Spent: same code, fresh password step -> refused.
        let pid = pending_of(&post(&base, "/admin/login", None, &creds).await.body);
        let r = post(
            &base,
            "/admin/login/otp",
            None,
            &[("pending", &pid), ("code", rc)],
        )
        .await;
        assert_eq!(r.status, 401);
    }

    #[tokio::test]
    async fn cli_reset_revokes_live_cookie_and_recovery_is_one_use_and_leak_free() {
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
                .without_time()
                .finish(),
        );
        tracing::callsite::rebuild_interest_cache();
        let (base, state, _) = serve(true, |_| {}).await;
        let (cookie, _) = login(&state).await;
        assert_eq!(get(&base, "/status", Some(&cookie)).await.status, 200);
        // No HTTP route can mint a code.
        for p in ["/admin/reset", "/admin/recover/code"] {
            assert_eq!(get(&base, p, None).await.status, 404);
            assert_eq!(post(&base, p, None, &[]).await.status, 404);
        }
        // CLI: no bypass flag, explicit confirmation, unchanged DB otherwise.
        let e0 = state.db.admin_auth_epoch().await.unwrap();
        assert_eq!(cli(&state, &["reset", "--force"], "RESET\n").await.0, 2);
        assert_eq!(cli(&state, &[], "RESET\n").await.0, 2);
        assert_eq!(cli(&state, &["reset"], "no\n").await.0, 1);
        assert_eq!(state.db.admin_auth_epoch().await.unwrap(), e0);
        assert_eq!(get(&base, "/status", Some(&cookie)).await.status, 200);

        let (rc, out) = cli(&state, &["reset"], "RESET\n").await;
        assert_eq!(rc, 0, "{out}");
        let code = code_of(&out);
        // The running server denies the old cookie at once; old password is dead.
        assert_ne!(get(&base, "/status", Some(&cookie)).await.status, 200);
        let r = post(
            &base,
            "/admin/login",
            None,
            &[("username", NAME), ("password", PASSWORD)],
        )
        .await;
        assert_eq!(r.status, 401);
        assert_eq!(get(&base, "/admin/setup", None).await.status, 409);

        let new_pw = "a brand new passphrase 42";
        let bad = post(
            &base,
            "/admin/recover",
            None,
            &[
                ("code", "AAAA-AAAA"),
                ("password", new_pw),
                ("confirm", new_pw),
            ],
        )
        .await;
        assert_eq!(bad.status, 403);
        assert_eq!(
            post(
                &base,
                "/admin/recover",
                None,
                &[
                    ("code", &code),
                    ("password", new_pw),
                    ("confirm", "different one 99")
                ]
            )
            .await
            .status,
            400
        );
        // Race: only one of several concurrent redemptions wins.
        let tasks: Vec<_> = (0..4)
            .map(|_| {
                let (b, c) = (base.clone(), code.clone());
                tokio::spawn(async move {
                    post(
                        &b,
                        "/admin/recover",
                        None,
                        &[("code", &c), ("password", new_pw), ("confirm", new_pw)],
                    )
                    .await
                })
            })
            .collect();
        let mut ok = Vec::new();
        for t in tasks {
            let r = t.await.unwrap();
            if r.status == 200 {
                ok.push(r);
            } else {
                assert_eq!(r.status, 403);
            }
        }
        assert_eq!(ok.len(), 1, "one use");
        let pid = pending_of(&ok[0].body);
        // Replay of the used code is refused.
        let r = post(
            &base,
            "/admin/recover",
            None,
            &[("code", &code), ("password", new_pw), ("confirm", new_pw)],
        )
        .await;
        assert_eq!(r.status, 403);
        // Still pending: cannot sign in until the new OTP is confirmed.
        let pending = state.db.admin_account().await.unwrap().unwrap();
        assert!(!pending.active && pending.name == NAME);
        let r = post(
            &base,
            "/admin/setup/confirm",
            None,
            &[
                ("pending", &pid),
                ("code", &code_of_totp(&pending.secret_b32, 0)),
            ],
        )
        .await;
        assert_eq!(r.status, 200, "{}", r.body);
        assert_eq!(r.body.matches("<li><code>").count(), 10);
        let new_cookie = set_cookie(&r)
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        assert_eq!(get(&base, "/status", Some(&new_cookie)).await.status, 200);
        assert_ne!(
            get(&base, "/status", Some(&cookie)).await.status,
            200,
            "old cookie stays dead"
        );
        let r = post(
            &base,
            "/admin/login",
            None,
            &[("username", NAME), ("password", PASSWORD)],
        )
        .await;
        assert_eq!(r.status, 401, "old password");
        let r = post(
            &base,
            "/admin/login",
            None,
            &[("username", NAME), ("password", new_pw)],
        )
        .await;
        assert_eq!(r.status, 200);

        let logs = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("admin-reset"), "{logs}");
        for needle in [code.as_str(), new_pw, PASSWORD, pending.secret_b32.as_str()] {
            assert!(!logs.contains(needle), "log leaked a secret");
        }
    }

    fn code_of_totp(secret: &str, offset: i64) -> String {
        code(secret, offset)
    }

    #[tokio::test]
    async fn reset_code_expires_and_reset_needs_an_activated_account() {
        let (base, state, _) = serve(true, |_| {}).await;
        // No account: reset is not a first-setup shortcut.
        assert_eq!(cli(&state, &["reset"], "RESET\n").await.0, 1);
        login(&state).await;
        let code = new_reset_code();
        state
            .db
            .reset_local_admin_with_code(&reset_hash(&code), now_secs() + 1)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(2100)).await;
        let pw = "another long passphrase 1";
        let r = post(
            &base,
            "/admin/recover",
            None,
            &[("code", &code), ("password", pw), ("confirm", pw)],
        )
        .await;
        assert_eq!(r.status, 403);
        assert!(!state
            .db
            .admin_account()
            .await
            .unwrap()
            .unwrap()
            .password_phc
            .contains("argon"));
    }

    #[tokio::test]
    async fn admin_and_oauth_guards_are_independent() {
        let (_, state, _) = serve(false, |_| {}).await;
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let now = Instant::now();
        // Exhaust the admin per-IP budget: admin blocked, OAuth /authorize guard untouched.
        for _ in 0..30 {
            if guards_check(&state, ip).is_ok() {
                guards_fail(&state, ip, "admin-login", "t");
            }
        }
        assert!(guards_check(&state, ip).is_err());
        assert!(state.authorize_guard.check(ip, now).is_ok());
        // OAuth failures do not block admin login from another fresh IP.
        let ip2: IpAddr = "203.0.113.8".parse().unwrap();
        for _ in 0..30 {
            if state.authorize_guard.check(ip2, now).is_ok() {
                state.authorize_guard.record_failure(ip2, now);
            }
        }
        assert!(state.authorize_guard.check(ip2, now).is_err());
        state.local_admin.account_guard.record_success(ACCOUNT_KEY);
        assert!(state.local_admin.ip_guard.check(ip2, now).is_ok());
        // Admin success does not reset OAuth backoff; OAuth success does not reset admin's.
        state.authorize_guard.record_failure(ip2, now);
        guards_ok(&state, ip2);
        assert!(state.authorize_guard.check(ip2, now).is_err());
        state.authorize_guard.record_success(ip);
        assert!(guards_check(&state, ip).is_err());
    }
}
