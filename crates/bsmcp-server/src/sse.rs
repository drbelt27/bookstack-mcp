use std::collections::HashMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use reqwest::Client;
use serde_json::Value;
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio_stream::wrappers::ReceiverStream;
use zeroize::Zeroize;

use bsmcp_common::backend::{Backend, BackendConfig, BackendKind};
use bsmcp_common::bookstack::CredentialCheck;
use bsmcp_common::db::DbBackend;
use bsmcp_common::time::TimezoneConfig;

use crate::auth_guard::{credential_key, AuthGuard, Gate};
use crate::mcp;
use crate::oauth::{AuthCode, AUTH_CODE_TTL};
use crate::semantic::SemanticState;

/// Default per-token cap on concurrent legacy SSE sessions. Overridable at
/// startup via `BSMCP_MAX_SESSIONS_PER_TOKEN` (issue #138) — a workstation
/// running two MCP clients against one BookStack API token outgrows 5.
const DEFAULT_MAX_SESSIONS_PER_TOKEN: usize = 5;
const MAX_TOTAL_SESSIONS: usize = 1000;
const SESSION_TTL: Duration = Duration::from_secs(24 * 60 * 60); // 24 hours
const MAX_REQUESTS_PER_MINUTE: u32 = 100;
/// Upper bound on per-token request counters kept for unauthenticated ids.
const MAX_TRACKED_TOKENS: usize = 2_000;
/// `Retry-After` on a 503 when an upstream is unreachable. Long enough to
/// cover a container restart, short enough that clients don't stall.
pub(crate) const RETRY_AFTER_SECS: &str = "5";

/// Resolve the per-token legacy-SSE session cap from
/// `BSMCP_MAX_SESSIONS_PER_TOKEN`, falling back to
/// [`DEFAULT_MAX_SESSIONS_PER_TOKEN`] when the value is absent, unparseable,
/// or zero. A typo in the env should not lock every client out of the server.
pub fn max_sessions_per_token_from_env() -> usize {
    parse_max_sessions_per_token(
        std::env::var("BSMCP_MAX_SESSIONS_PER_TOKEN")
            .ok()
            .as_deref(),
    )
}

/// Split out from the env read so the fallback rules stay unit-testable
/// without mutating process-global state mid-test-run.
fn parse_max_sessions_per_token(raw: Option<&str>) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_SESSIONS_PER_TOKEN)
}

/// Streamable HTTP (MCP 2025-03-26) clients open the server→client
/// notification stream with a GET on the *same* endpoint they POST to,
/// carrying the `Mcp-Session-Id` they were issued on `initialize`. A legacy
/// SSE client (MCP 2024-11-05) never sends that header — it learns its
/// session id from the `endpoint` event the handshake pushes back. The
/// header is therefore a reliable discriminator between the two transports
/// sharing the `/mcp/sse` route.
fn is_streamable_notification_stream(headers: &HeaderMap) -> bool {
    headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| !s.trim().is_empty())
}

#[derive(Clone)]
pub struct AppState {
    /// Which content system this server fronts (`BSMCP_BACKEND`), where its
    /// API is dialed, and the browser-reachable URL for human-facing links
    /// (issue #151). Per-session clients come from `backend_client`.
    pub backend: BackendConfig,
    pub http_client: Client,
    sessions: Arc<RwLock<HashMap<String, Session>>>,
    pub auth_codes: Arc<RwLock<HashMap<String, AuthCode>>>,
    pub db: Arc<dyn DbBackend>,
    pub known_urls: Vec<String>,
    pub authorize_guard: Arc<crate::login_guard::LoginGuard>,
    pub register_guard: Arc<crate::login_guard::LoginGuard>,
    /// Admin TOTP (issue #45): mode, per-admin attempt limiter, pending logins.
    pub admin_2fa: crate::admin_2fa::Mode,
    pub admin_otp_guard: Arc<crate::login_guard::LoginGuard>,
    pub pending_2fa: crate::admin_2fa::PendingStore,
    /// Trusted proxies + /settings gating; `main` overrides the default.
    pub net: Arc<crate::login_guard::NetConfig>,
    streamable_rate_limits: Arc<RwLock<HashMap<String, Arc<Mutex<RateLimit>>>>>,
    streamable_sessions: Arc<RwLock<HashMap<String, Instant>>>,
    /// Verdict memory + cap on distinct bad credentials, see `auth_guard`.
    auth_guard: Arc<AuthGuard>,
    /// Per-token cap on concurrent *legacy* SSE sessions, resolved once at
    /// startup from `BSMCP_MAX_SESSIONS_PER_TOKEN` (issue #138). Streamable
    /// notification streams are deliberately not counted against it.
    max_sessions_per_token: usize,
    backup_interval_hours: Option<u64>,
    backup_path: PathBuf,
    pub semantic: Option<Arc<SemanticState>>,
    pub staging: crate::staging::StagingStore,
    pub settings_sessions: crate::settings_ui::SettingsSessionStore,
    /// Index db is always present (sqlite has full impl, postgres returns
    /// stub errors per #36). Webhook handler enqueues page:{id} index jobs
    /// here when BookStack page events arrive.
    pub index_db: Arc<dyn bsmcp_common::db::IndexDb>,
    /// Resolved at startup (`BSMCP_DEFAULT_TIMEZONE` → `TZ` → UTC). Used
    /// to build `_meta.time` on every tools/call response (issue #67).
    pub timezone: Arc<TimezoneConfig>,
}

pub(crate) struct RateLimit {
    count: u32,
    max: u32,
    window_start: Instant,
}

impl RateLimit {
    pub(crate) fn new(max: u32) -> Self {
        Self {
            count: 0,
            max,
            window_start: Instant::now(),
        }
    }

    pub(crate) fn check(&mut self) -> Result<(), ()> {
        if self.window_start.elapsed() > Duration::from_secs(60) {
            self.count = 0;
            self.window_start = Instant::now();
        }
        if self.count >= self.max {
            return Err(());
        }
        self.count += 1;
        Ok(())
    }
}

struct Session {
    tx: mpsc::Sender<Result<Event, Infallible>>,
    client: Arc<dyn Backend>,
    token_id: String,
    token_secret: String,
    created_at: Instant,
    rate_limit: Arc<Mutex<RateLimit>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.token_id.zeroize();
        self.token_secret.zeroize();
    }
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        backend: BackendConfig,
        db: Arc<dyn DbBackend>,
        index_db: Arc<dyn bsmcp_common::db::IndexDb>,
        known_urls: Vec<String>,
        backup_interval_hours: Option<u64>,
        backup_path: PathBuf,
        semantic: Option<Arc<SemanticState>>,
        timezone: Arc<TimezoneConfig>,
        max_sessions_per_token: usize,
    ) -> Self {
        let http_client = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()
            .expect("Failed to build HTTP client");
        Self {
            backend,
            http_client,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            auth_codes: Arc::new(RwLock::new(HashMap::new())),
            db,
            known_urls,
            authorize_guard: Arc::new(crate::login_guard::LoginGuard::new(20)),
            register_guard: Arc::new(crate::login_guard::LoginGuard::new(10)),
            admin_2fa: crate::admin_2fa::Mode::Off,
            admin_otp_guard: Arc::new(crate::login_guard::LoginGuard::new(10)),
            pending_2fa: crate::admin_2fa::PendingStore::default(),
            net: Arc::new(crate::login_guard::NetConfig::default()),
            streamable_rate_limits: Arc::new(RwLock::new(HashMap::new())),
            streamable_sessions: Arc::new(RwLock::new(HashMap::new())),
            auth_guard: Arc::new(AuthGuard::new()),
            max_sessions_per_token,
            backup_interval_hours,
            backup_path,
            semantic,
            staging: crate::staging::new_staging_store(),
            settings_sessions: crate::settings_ui::new_settings_store(),
            index_db,
            timezone,
        }
    }

    /// A per-session client for the configured backend, carrying this
    /// session's credentials.
    pub fn backend_client(&self, token_id: &str, token_secret: &str) -> Arc<dyn Backend> {
        self.backend
            .client(token_id, token_secret, self.http_client.clone())
    }

    pub fn spawn_cleanup(&self) {
        let sessions = self.sessions.clone();
        let auth_codes = self.auth_codes.clone();
        let db = self.db.clone();
        let streamable_rate_limits = self.streamable_rate_limits.clone();
        let (authorize_guard, register_guard) =
            (self.authorize_guard.clone(), self.register_guard.clone());
        let streamable_sessions = self.streamable_sessions.clone();
        let staging_clone = self.staging.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                {
                    let mut sessions = sessions.write().await;
                    sessions.retain(|sid, s| {
                        let expired = s.tx.is_closed() || s.created_at.elapsed() > SESSION_TTL;
                        if expired {
                            tracing::debug!(session_id = %sid, "session_cleaned_up");
                        }
                        !expired
                    });
                }
                {
                    let mut codes = auth_codes.write().await;
                    codes.retain(|_, c| c.created_at.elapsed() < AUTH_CODE_TTL);
                }
                {
                    let mut srl = streamable_rate_limits.write().await;
                    srl.retain(|_, rl| {
                        let rl = rl.try_lock();
                        match rl {
                            Ok(rl) => rl.window_start.elapsed() < Duration::from_secs(120),
                            Err(_) => true,
                        }
                    });
                }
                authorize_guard.cleanup(Instant::now());
                register_guard.cleanup(Instant::now());
                {
                    let mut ss = streamable_sessions.write().await;
                    ss.retain(|_, created| created.elapsed() < SESSION_TTL);
                }
                {
                    crate::staging::cleanup_expired_sync(&staging_clone);
                }
                if let Err(e) = db.cleanup_expired_tokens().await {
                    tracing::error!(error = %e, "token_cleanup_error");
                }
            }
        });
    }

    /// `(interval in hours, backup directory)`; interval `None` = disabled.
    pub fn backup_info(&self) -> (Option<u64>, PathBuf) {
        (self.backup_interval_hours, self.backup_path.clone())
    }

    pub fn spawn_backup(&self) {
        let Some(interval_hours) = self.backup_interval_hours else {
            return;
        };
        let db = self.db.clone();
        let backup_path = self.backup_path.clone();
        let interval = Duration::from_secs(interval_hours * 3600);
        tracing::info!(
            interval_hours,
            path = %backup_path.display(),
            "backup_enabled"
        );
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                match db.backup(&backup_path).await {
                    Ok(()) => tracing::info!("backup_completed"),
                    Err(e) => tracing::error!(error = %e, "backup_failed"),
                }
            }
        });
    }
}

/// Constant-time string comparison to prevent timing side-channel attacks.
pub(crate) fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let len = a.len().max(b.len());
    let mut a_padded = vec![0xAAu8; len];
    let mut b_padded = vec![0xBBu8; len];
    a_padded[..a.len()].copy_from_slice(a);
    b_padded[..b.len()].copy_from_slice(b);
    let result: bool = a_padded.ct_eq(&b_padded).into();
    result && a.len() == b.len()
}

fn unauthorized(hint: &str, headers: &HeaderMap, known_urls: &[String]) -> Response {
    let base = crate::oauth::derive_base_url(headers, known_urls);
    let body = serde_json::json!({"error": "unauthorized", "hint": hint});
    let mut resp = (StatusCode::UNAUTHORIZED, Json(body)).into_response();
    let www_auth =
        format!("Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource\"");
    resp.headers_mut()
        .insert("WWW-Authenticate", www_auth.parse().unwrap());
    resp
}

/// BookStack couldn't answer. Deliberately *not* a 401: no
/// `WWW-Authenticate`, so clients hold onto their token and retry instead of
/// tearing down and re-running OAuth (#139).
fn upstream_unavailable(hint: &str) -> Response {
    let body = serde_json::json!({"error": "upstream_unavailable", "hint": hint});
    let mut resp = (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::RETRY_AFTER, RETRY_AFTER_SECS.parse().unwrap());
    resp
}

/// Validate credentials against the backend through the pre-auth guard.
/// `Ok(())` means the backend accepted them; `Err` is a ready response.
#[allow(clippy::result_large_err)]
async fn verify_credentials(
    state: &AppState,
    client: &Arc<dyn Backend>,
    token_id: &str,
    token_secret: &str,
    headers: &HeaderMap,
) -> Result<(), Response> {
    let key = credential_key(&state.backend.api_url, token_id, token_secret);
    match state.auth_guard.admit(&key) {
        Gate::KnownBad => {
            return Err(unauthorized(
                "BookStack credentials are invalid or expired — please re-authenticate",
                headers,
                &state.known_urls,
            ));
        }
        Gate::Throttled => {
            tracing::warn!("auth_guard_throttled_unknown_credential");
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({
                    "error": "too_many_failed_authentications",
                    "hint": "Too many invalid credentials were presented recently; retry shortly"
                })),
            )
                .into_response();
            resp.headers_mut()
                .insert(header::RETRY_AFTER, RETRY_AFTER_SECS.parse().unwrap());
            return Err(resp);
        }
        Gate::Allow => {}
    }
    match client.validate().await {
        CredentialCheck::Valid => {
            state.auth_guard.record(&key, true);
            Ok(())
        }
        CredentialCheck::Rejected(e) => {
            tracing::warn!(error = %e, "credential_validation_rejected");
            state.auth_guard.record(&key, false);
            Err(unauthorized(
                "BookStack credentials are invalid or expired — please re-authenticate",
                headers,
                &state.known_urls,
            ))
        }
        CredentialCheck::Unavailable(e) => {
            tracing::warn!(error = %e, "credential_validation_unavailable");
            Err(upstream_unavailable(
                "BookStack is unreachable — retry shortly",
            ))
        }
    }
}

// The Err variant is a ready-to-send HTTP response for the `?` early-return
// pattern in the handlers; boxing it would push the cost onto every caller.
#[allow(clippy::result_large_err)]
pub async fn resolve_credentials(
    headers: &HeaderMap,
    db: &dyn DbBackend,
    known_urls: &[String],
    backend: BackendKind,
) -> Result<(String, String), Response> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if !auth.starts_with("Bearer ") {
        tracing::debug!("auth_no_bearer");
        return Err(unauthorized("Bearer token required", headers, known_urls));
    }

    let token = auth.trim_start_matches("Bearer ").trim();

    // Legacy format: token_id:token_secret
    if let Some((id, secret)) = token.split_once(':') {
        tracing::debug!(scheme = "legacy", "auth_token_resolved");
        return Ok((id.to_string(), secret.to_string()));
    }

    // OAuth access token (from database)
    match db.get_access_token(token).await {
        Ok(Some((token_id, token_secret))) => {
            tracing::debug!(scheme = "oauth", "auth_token_resolved");
            return Ok((token_id, token_secret));
        }
        Ok(None) => {
            // A LibStack token is one string with no `:` — it looks like an
            // unknown OAuth token here. Hand it to LibStack as the id half
            // (`LibStackClient::bearer_from_pair` sends it bare); LibStack
            // itself accepts or rejects it, exactly as BookStack does for
            // the legacy `id:secret` form above.
            if backend == BackendKind::LibStack {
                tracing::debug!(scheme = "libstack-bearer", "auth_token_resolved");
                return Ok((token.to_string(), String::new()));
            }
        }
        Err(e) => {
            // Same trap as #139, one layer down: a DB blip says nothing
            // about the token. Falling through to the 401 below would tell
            // every connected client at once that its token is invalid and
            // stampede them all into re-auth.
            tracing::error!(error = %e, "auth_token_lookup_error");
            return Err(upstream_unavailable(
                "Token store is unavailable — retry shortly",
            ));
        }
    }

    tracing::debug!("auth_token_not_recognized");
    Err(unauthorized(
        "Invalid or expired token",
        headers,
        known_urls,
    ))
}

pub async fn handle_sse(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(resp) = transport_checks(&headers, &state.known_urls) {
        return resp;
    }
    tracing::debug!(method = "GET", route = "/mcp/sse", "sse_connect_attempt");
    let (mut token_id, mut token_secret) = match resolve_credentials(
        &headers,
        state.db.as_ref(),
        &state.known_urls,
        state.backend.kind,
    )
    .await
    {
        Ok(creds) => creds,
        Err(resp) => return resp,
    };

    // Issue #138: a streamable-HTTP client's notification GET is not a legacy
    // handshake. Allocating a `Session` for it burned a slot in the per-token
    // cap, so two MCP clients sharing one BookStack token exhausted all five
    // and every later GET got a 429 — cosmetic in the client log, but it also
    // meant a wasted `validate()` round-trip against BookStack per reconnect.
    //
    // Serve an inert stream instead. The spec allows answering this GET with
    // 405 too, and current rmcp maps that onto `ServerDoesNotSupportSse` and
    // carries on, so 405 is a legitimate — arguably tidier — answer that would
    // also avoid holding a connection per client. The inert stream is chosen
    // defensively: `text/event-stream` is the branch every client handles,
    // whereas correct 405 handling varies by client and version, and this
    // server has nothing to push either way. See the follow-up issue on
    // revisiting 405 and capping these streams.
    //
    // The incoming id is deliberately not checked against `streamable_sessions`:
    // that map is empty after a restart while clients still hold ids, and
    // rejecting them would trade the 429 for a 404. `resolve_credentials` above
    // is the real gate; the header is only a transport discriminator.
    if is_streamable_notification_stream(&headers) {
        tracing::debug!("streamable_notification_stream_opened");
        // No `Session` is constructed on this path, so its `Drop` never runs.
        token_id.zeroize();
        token_secret.zeroize();
        return notification_stream_response();
    }

    let client = state.backend_client(&token_id, &token_secret);

    if let Err(resp) = verify_credentials(&state, &client, &token_id, &token_secret, &headers).await
    {
        return resp;
    }

    let session_id = uuid::Uuid::new_v4().to_string();
    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(32);

    {
        let mut sessions = state.sessions.write().await;

        if sessions.len() >= MAX_TOTAL_SESSIONS {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error": "Server at session capacity"})),
            )
                .into_response();
        }

        let count = sessions.values().filter(|s| s.token_id == token_id).count();
        if count >= state.max_sessions_per_token {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({"error": "Too many sessions for this token"})),
            )
                .into_response();
        }
        sessions.insert(
            session_id.clone(),
            Session {
                tx: tx.clone(),
                client,
                token_id: token_id.clone(),
                token_secret: token_secret.clone(),
                created_at: Instant::now(),
                rate_limit: Arc::new(Mutex::new(RateLimit::new(MAX_REQUESTS_PER_MINUTE))),
            },
        );
    }

    tracing::info!(session_id = %session_id, "sse_session_created");

    let endpoint_url = format!("/mcp/messages/?sessionId={session_id}");
    let _ = tx
        .send(Ok(Event::default().event("endpoint").data(endpoint_url)))
        .await;

    let stream = ReceiverStream::new(rx);
    let mut resp = Sse::new(stream)
        .keep_alive(KeepAlive::default().interval(Duration::from_secs(15)))
        .into_response();

    let hdrs = resp.headers_mut();
    hdrs.insert(header::CACHE_CONTROL, "no-cache, no-store".parse().unwrap());
    hdrs.insert("X-Accel-Buffering", "no".parse().unwrap());

    resp
}

/// Inert `text/event-stream` for a streamable-HTTP client's notification
/// channel. Allocates no [`Session`] and counts against no cap: the server has
/// no server→client messages to push, so the stream carries only the keepalive
/// comments `KeepAlive` injects. `futures::stream::pending()` never yields; the
/// response body is dropped when hyper sees the peer close the connection
/// (measured at ~60ms, on both graceful FIN and RST), so teardown does not wait
/// on a keepalive write failing. The keepalive is the backstop for half-open
/// peers behind a proxy, not the primary disconnect detector.
fn notification_stream_response() -> Response {
    let stream = futures::stream::pending::<Result<Event, Infallible>>();
    let mut resp = Sse::new(stream)
        .keep_alive(KeepAlive::default().interval(Duration::from_secs(15)))
        .into_response();

    let hdrs = resp.headers_mut();
    hdrs.insert(header::CACHE_CONTROL, "no-cache, no-store".parse().unwrap());
    hdrs.insert("X-Accel-Buffering", "no".parse().unwrap());

    resp
}

pub async fn handle_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    body: String,
) -> Response {
    tracing::debug!(
        method = "POST",
        route = "/mcp/messages/",
        "sse_message_request"
    );
    let (token_id, token_secret) = match resolve_credentials(
        &headers,
        state.db.as_ref(),
        &state.known_urls,
        state.backend.kind,
    )
    .await
    {
        Ok(creds) => creds,
        Err(resp) => return resp,
    };

    let session_id = match params.get("sessionId") {
        Some(id) => id,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "missing sessionId"})),
            )
                .into_response()
        }
    };

    let (tx, client, rate_limit) = {
        let sessions = state.sessions.read().await;
        let session = match sessions.get(session_id) {
            Some(s) => s,
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"error": "unknown session"})),
                )
                    .into_response()
            }
        };

        if !constant_time_eq(&session.token_id, &token_id)
            || !constant_time_eq(&session.token_secret, &token_secret)
        {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"error": "token does not match session"})),
            )
                .into_response();
        }

        if session.created_at.elapsed() > SESSION_TTL {
            return (
                StatusCode::GONE,
                Json(serde_json::json!({"error": "session expired"})),
            )
                .into_response();
        }

        (
            session.tx.clone(),
            session.client.clone(),
            session.rate_limit.clone(),
        )
    };

    {
        let mut rl = rate_limit.lock().await;
        if rl.check().is_err() {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({"error": "Rate limit exceeded"})),
            )
                .into_response();
        }
    }

    let request: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid JSON"})),
            )
                .into_response()
        }
    };

    let semantic = state.semantic.as_ref();
    let response = mcp::handle_request(
        &request,
        &client,
        semantic,
        Some(state.index_db.as_ref()),
        &state.staging,
        &state.timezone,
    )
    .await;

    if let Some(response) = response {
        let data = serde_json::to_string(&response).unwrap_or_default();
        if let Err(e) = tx.try_send(Ok(Event::default().event("message").data(data))) {
            tracing::warn!(session_id = %session_id, error = %e, "sse_send_failed");
        }
    }

    StatusCode::ACCEPTED.into_response()
}

/// Streamable HTTP transport checks (MCP spec): reject a browser `Origin` we
/// don't recognise (DNS-rebinding guard) and an unsupported
/// `MCP-Protocol-Version`. Requests without `Origin` (every non-browser
/// client) pass. The origin check is skipped when no public domain is
/// configured, so existing installs keep working; extra origins can be added
/// with `BSMCP_ALLOWED_ORIGINS` (comma-separated). Loopback origins are always
/// allowed for local tooling.
fn transport_checks(headers: &HeaderMap, known_urls: &[String]) -> Option<Response> {
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let origin = origin.trim_end_matches('/');
        let extra = std::env::var("BSMCP_ALLOWED_ORIGINS").unwrap_or_default();
        let allowed = known_urls.is_empty()
            || known_urls.iter().any(|u| u == origin)
            || extra
                .split(',')
                .any(|o| o.trim().trim_end_matches('/') == origin)
            || ["http://localhost", "http://127.0.0.1", "http://[::1]"]
                .iter()
                .any(|l| origin == *l || origin.starts_with(&format!("{l}:")));
        if !allowed {
            tracing::warn!(origin, "origin_rejected");
            return Some(
                (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({"error": "Origin not allowed"})),
                )
                    .into_response(),
            );
        }
    }
    let version = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())?;
    if mcp::SUPPORTED_VERSIONS.contains(&version) {
        return None;
    }
    Some(
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "Unsupported MCP-Protocol-Version"})),
        )
            .into_response(),
    )
}

pub async fn handle_streamable(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    tracing::debug!(method = "POST", route = "/mcp", "streamable_request");
    if let Some(resp) = transport_checks(&headers, &state.known_urls) {
        return resp;
    }
    let (token_id, token_secret) = match resolve_credentials(
        &headers,
        state.db.as_ref(),
        &state.known_urls,
        state.backend.kind,
    )
    .await
    {
        Ok(creds) => creds,
        Err(resp) => return resp,
    };

    let client = state.backend_client(&token_id, &token_secret);

    let request: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid JSON"})),
            )
                .into_response()
        }
    };

    let method = request["method"].as_str().unwrap_or("");

    // Streamable HTTP has no connection-time handshake to pin credentials.
    // Validate every request before allocating a counter or handling JSON-RPC.
    if let Err(resp) = verify_credentials(&state, &client, &token_id, &token_secret, &headers).await
    {
        return resp;
    }

    {
        let rate_limits = state.streamable_rate_limits.read().await;
        if let Some(rl) = rate_limits.get(&token_id) {
            let mut rl = rl.lock().await;
            if rl.check().is_err() {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({"error": "Rate limit exceeded"})),
                )
                    .into_response();
            }
        } else {
            drop(rate_limits);
            let mut rate_limits = state.streamable_rate_limits.write().await;
            if rate_limits.len() >= MAX_TRACKED_TOKENS && !rate_limits.contains_key(&token_id) {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({"error": "Rate limit exceeded"})),
                )
                    .into_response();
            }
            let rl = rate_limits
                .entry(token_id.clone())
                .or_insert_with(|| Arc::new(Mutex::new(RateLimit::new(MAX_REQUESTS_PER_MINUTE))));
            let mut rl = rl.lock().await;
            let _ = rl.check();
        }
    }

    if request.get("id").is_none() {
        return StatusCode::ACCEPTED.into_response();
    }

    let semantic = state.semantic.as_ref();

    // Streamable HTTP 2025-03-26: the `Mcp-Session-Id` header is minted on
    // initialize (below) and echoed by the client on every subsequent
    // request. We surface the incoming id back on the response so clients
    // that resume across requests stay associated with their session row.
    let incoming_session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());

    let response = mcp::handle_request(
        &request,
        &client,
        semantic,
        Some(state.index_db.as_ref()),
        &state.staging,
        &state.timezone,
    )
    .await;

    match response {
        Some(resp) => {
            let mut http_resp = Json(resp).into_response();

            if method == "initialize" {
                let new_session_id = uuid::Uuid::new_v4().to_string();
                tracing::info!(session_id = %new_session_id, "streamable_session_created");
                {
                    let mut ss = state.streamable_sessions.write().await;
                    ss.insert(new_session_id.clone(), Instant::now());
                }
                http_resp
                    .headers_mut()
                    .insert("Mcp-Session-Id", new_session_id.parse().unwrap());
            } else if let Some(ref sid) = incoming_session_id {
                let ss = state.streamable_sessions.read().await;
                if ss.contains_key(sid) {
                    http_resp
                        .headers_mut()
                        .insert("Mcp-Session-Id", sid.parse().unwrap());
                }
            }

            http_resp
        }
        None => StatusCode::ACCEPTED.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers_with_session(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("mcp-session-id", value.parse().unwrap());
        h
    }

    // Issue #138: this predicate is what keeps a streamable client's
    // notification GET from consuming a legacy per-token session slot.
    #[test]
    fn streamable_get_is_detected_by_session_header() {
        let h = headers_with_session("8acb2c83-0d1e-4f4a-9d21-1b2c3d4e5f60");
        assert!(is_streamable_notification_stream(&h));
    }

    async fn streamable_tools_call(secret: &str) -> StatusCode {
        use axum::routing::get;

        let app = axum::Router::new().route(
            "/api/books",
            get(|headers: HeaderMap| async move {
                if headers.get("authorization").and_then(|v| v.to_str().ok())
                    == Some("Token tid:good")
                {
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({"data": [], "total": 0})),
                    )
                } else {
                    (StatusCode::UNAUTHORIZED, Json(serde_json::json!({})))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let db = Arc::new(bsmcp_db_sqlite::SqliteDb::open(
            &std::env::temp_dir().join(format!("bsmcp-sse-{}.db", uuid::Uuid::new_v4())),
            "test-encryption-key-thirty-two-chars-long",
        ));
        let state = AppState::new(
            BackendConfig::new(BackendKind::BookStack, &base, None),
            db.clone(),
            db,
            Vec::new(),
            None,
            PathBuf::new(),
            None,
            Arc::new(TimezoneConfig::from_env()),
            DEFAULT_MAX_SESSIONS_PER_TOKEN,
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            format!("Bearer tid:{secret}").parse().unwrap(),
        );
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}"#;
        handle_streamable(State(state), headers, body.to_string())
            .await
            .status()
    }

    /// BookStack stand-in that accepts only `tid:good` and counts every
    /// request it receives, so tests can prove how much traffic invented
    /// credentials generate upstream.
    async fn counting_state() -> (AppState, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use axum::routing::get;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let seen = hits.clone();
        let app = axum::Router::new().route(
            "/api/books",
            get(move |headers: HeaderMap| {
                let seen = seen.clone();
                async move {
                    seen.fetch_add(1, Ordering::SeqCst);
                    if headers.get("authorization").and_then(|v| v.to_str().ok())
                        == Some("Token tid:good")
                    {
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({"data": [], "total": 0})),
                        )
                    } else {
                        (StatusCode::UNAUTHORIZED, Json(serde_json::json!({})))
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let db = Arc::new(bsmcp_db_sqlite::SqliteDb::open(
            &std::env::temp_dir().join(format!("bsmcp-sse-{}.db", uuid::Uuid::new_v4())),
            "test-encryption-key-thirty-two-chars-long",
        ));
        let state = AppState::new(
            BackendConfig::new(BackendKind::BookStack, &base, None),
            db.clone(),
            db,
            Vec::new(),
            None,
            PathBuf::new(),
            None,
            Arc::new(TimezoneConfig::from_env()),
            DEFAULT_MAX_SESSIONS_PER_TOKEN,
        );
        (state, hits)
    }

    async fn call_with(state: &AppState, credential: &str) -> StatusCode {
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            format!("Bearer {credential}").parse().unwrap(),
        );
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}"#;
        handle_streamable(State(state.clone()), headers, body.to_string())
            .await
            .status()
    }

    async fn login(
        state: &AppState,
        peer: &str,
        cred: (&str, &str),
        settings: bool,
    ) -> axum::response::Response {
        let ret = if settings { "&return_to=/settings" } else { "" };
        let body = format!(
            "token_id={}&token_secret={}&response_type=code&client_id=c&redirect_uri=http://x/cb{ret}",
            cred.0, cred.1
        );
        let form = serde_urlencoded::from_str(&body).unwrap();
        let peer = std::net::SocketAddr::new(peer.parse().unwrap(), 4000);
        crate::oauth::handle_authorize_submit(
            State(state.clone()),
            axum::extract::ConnectInfo(peer),
            HeaderMap::new(),
            axum::Form(form),
        )
        .await
    }

    #[tokio::test]
    async fn failed_logins_block_only_that_ip_and_success_still_works_elsewhere() {
        let (state, _) = counting_state().await;
        for _ in 0..5 {
            let r = login(&state, "203.0.113.1", ("tid", "bad"), true).await;
            assert_ne!(r.status(), StatusCode::FOUND);
        }
        let blocked = login(&state, "203.0.113.1", ("tid", "good"), true).await;
        assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(blocked.headers().contains_key("retry-after"));
        let other = login(&state, "203.0.113.2", ("tid", "good"), true).await;
        assert_eq!(other.status(), StatusCode::FOUND);
    }

    #[tokio::test]
    async fn register_is_limited_per_ip() {
        let (state, _) = counting_state().await;
        let call = |ip: &'static str| {
            let state = state.clone();
            async move {
                crate::oauth::handle_register(
                    State(state),
                    axum::extract::ConnectInfo(std::net::SocketAddr::new(ip.parse().unwrap(), 1)),
                    HeaderMap::new(),
                    "{}".to_string(),
                )
                .await
                .status()
            }
        };
        for _ in 0..10 {
            assert_eq!(call("203.0.113.1").await, StatusCode::CREATED);
        }
        assert_eq!(call("203.0.113.1").await, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(call("203.0.113.2").await, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn backend_unavailable_does_not_count_as_a_failed_login() {
        let app = axum::Router::new().route(
            "/api/books",
            axum::routing::get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let (mut state, _) = counting_state().await;
        state.backend = BackendConfig::new(BackendKind::BookStack, &base, None);
        for _ in 0..(crate::login_guard::FAIL_THRESHOLD + 3) {
            let r = login(&state, "203.0.113.1", ("tid", "good"), true).await;
            assert_ne!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        }
    }

    #[tokio::test]
    async fn disabled_or_restricted_settings_flow_is_refused() {
        let (mut state, _) = counting_state().await;
        state.net =
            Arc::new(crate::login_guard::NetConfig::from_vars(None, Some("false"), None).unwrap());
        let r = login(&state, "203.0.113.1", ("tid", "good"), true).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        state.net = Arc::new(
            crate::login_guard::NetConfig::from_vars(None, None, Some("10.0.0.0/8")).unwrap(),
        );
        let r = login(&state, "203.0.113.1", ("tid", "good"), true).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        // OAuth (non-settings) login is unaffected by the settings allowlist.
        let r = login(&state, "203.0.113.1", ("tid", "good"), false).await;
        assert_eq!(r.status(), StatusCode::FOUND);
    }

    #[tokio::test]
    async fn flood_of_invented_credentials_cannot_drain_the_bookstack_budget() {
        use std::sync::atomic::Ordering;
        let (state, hits) = counting_state().await;
        let mut statuses = Vec::new();
        for i in 0..80 {
            statuses.push(call_with(&state, &format!("invented-{i}:nope")).await);
        }
        assert!(
            hits.load(Ordering::SeqCst) <= 30,
            "invented credentials reached BookStack {} times",
            hits.load(Ordering::SeqCst)
        );
        assert!(statuses.iter().all(|s| !s.is_success()));
        assert_eq!(statuses.last(), Some(&StatusCode::TOO_MANY_REQUESTS));
        // Known limit: a customer never seen before is indistinguishable from
        // an attacker until its credential is checked, so during a flood it
        // is told to retry. Customers already validated are covered by
        // `legitimate_customer_still_works_during_a_flood`.
        assert_eq!(
            call_with(&state, "tid:good").await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn legitimate_customer_still_works_during_a_flood() {
        let (state, _hits) = counting_state().await;
        assert_eq!(call_with(&state, "tid:good").await, StatusCode::OK);
        for i in 0..80 {
            call_with(&state, &format!("invented-{i}:nope")).await;
        }
        assert_eq!(call_with(&state, "tid:good").await, StatusCode::OK);
    }

    #[tokio::test]
    async fn invented_ids_cannot_fill_counters_before_authentication() {
        let (state, _hits) = counting_state().await;
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        for i in 0..(MAX_TRACKED_TOKENS + 200) {
            let mut headers = HeaderMap::new();
            headers.insert("authorization", format!("Bearer id-{i}:x").parse().unwrap());
            handle_streamable(State(state.clone()), headers, body.to_string()).await;
        }
        assert!(state.streamable_rate_limits.read().await.is_empty());
        // An unseen valid customer still gets a temporary 429 from the
        // unknown-credential guard until its 60-second window expires.
        assert_eq!(
            call_with(&state, "tid:good").await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn per_request_limiter_map_stays_bounded_under_invented_ids() {
        // Invalid tools/list credentials must not allocate token counters.
        let (state, _hits) = counting_state().await;
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let mut throttled = 0;
        for i in 0..(MAX_TRACKED_TOKENS + 200) {
            let mut headers = HeaderMap::new();
            headers.insert("authorization", format!("Bearer id-{i}:x").parse().unwrap());
            let status = handle_streamable(State(state.clone()), headers, body.to_string())
                .await
                .status();
            if status == StatusCode::TOO_MANY_REQUESTS {
                throttled += 1;
            }
        }
        assert!(
            state.streamable_rate_limits.read().await.is_empty(),
            "invalid IDs must not allocate counters"
        );
        assert!(
            throttled >= 200,
            "overflow requests must be refused, got {throttled}"
        );
    }

    #[tokio::test]
    async fn the_same_wrong_credential_is_not_forwarded_twice() {
        use std::sync::atomic::Ordering;
        let (state, hits) = counting_state().await;
        for _ in 0..10 {
            assert_eq!(
                call_with(&state, "tid:wrong").await,
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn tools_call_with_wrong_secret_is_rejected() {
        assert_eq!(
            streamable_tools_call("wrong").await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn tools_call_with_valid_secret_is_served() {
        assert_eq!(streamable_tools_call("good").await, StatusCode::OK);
    }

    #[test]
    fn legacy_sse_handshake_sends_no_session_header() {
        assert!(!is_streamable_notification_stream(&HeaderMap::new()));
    }

    #[test]
    fn blank_session_header_falls_through_to_legacy() {
        // An empty or whitespace-only header is not a resumable streamable
        // session, so it must take the legacy path rather than silently
        // opening an inert stream a legacy client would wait on forever.
        assert!(!is_streamable_notification_stream(&headers_with_session(
            ""
        )));
        assert!(!is_streamable_notification_stream(&headers_with_session(
            "   "
        )));
    }

    #[test]
    fn session_cap_defaults_when_unset() {
        assert_eq!(
            parse_max_sessions_per_token(None),
            DEFAULT_MAX_SESSIONS_PER_TOKEN
        );
    }

    #[test]
    fn session_cap_reads_a_valid_override() {
        assert_eq!(parse_max_sessions_per_token(Some("25")), 25);
        assert_eq!(parse_max_sessions_per_token(Some("  12  ")), 12);
    }

    #[test]
    fn session_cap_rejects_zero_and_garbage() {
        // A bad value must not lock every client out of the server.
        for raw in ["0", "-1", "many", ""] {
            assert_eq!(
                parse_max_sessions_per_token(Some(raw)),
                DEFAULT_MAX_SESSIONS_PER_TOKEN,
                "raw = {raw:?}"
            );
        }
    }
}
