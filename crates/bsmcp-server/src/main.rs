mod admin_ui;
mod auth_guard;
mod doctor;
mod mcp;
mod migrate;
mod oauth;
mod semantic;
mod settings_ui;
mod sse;
mod staging;
mod status_system;
mod status_ui;
mod stdio;

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, Method, StatusCode};
use axum::response::{IntoResponse, Json, Redirect};
use axum::{routing::get, Router};
use serde_json::json;
use tower_http::cors::{AllowOrigin, CorsLayer};

use bsmcp_common::backend::BackendConfig;
use bsmcp_common::config::DbBackendType;
use bsmcp_common::db::{DbBackend, IndexDb, SemanticDb};
use bsmcp_common::time::TimezoneConfig;

#[tokio::main]
async fn main() {
    // Check for migration subcommand
    let args: Vec<String> = env::args().collect();
    if args.len() >= 2 && args[1] == "doctor" {
        std::process::exit(doctor::run(&args[2..]).await);
    }
    // `bsmcp-server healthcheck`: container liveness probe against /health (no curl in image).
    if args.len() >= 2 && args[1] == "healthcheck" {
        let port = env::var("BSMCP_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(8080);
        std::process::exit(if bsmcp_common::health::probe_ok(port, "/health") {
            0
        } else {
            1
        });
    }
    if args.len() >= 2 && args[1] == "migrate" {
        // Migrate CLI is interactive: it writes user-facing progress on stderr
        // and exits. Tracing subscriber is intentionally not initialized for
        // this path so the migration output stays human-readable instead of
        // becoming log records.
        run_migration(&args[2..]).await;
        return;
    }

    // `--stdio`: local MCP over stdin/stdout. Must run before anything that
    // demands server-only config (encryption key, DB, port); logs go to stderr.
    if args.iter().skip(1).any(|a| a == "--stdio") {
        bsmcp_common::logging::init_stderr("bsmcp-server");
        std::process::exit(stdio::run().await);
    }

    bsmcp_common::logging::init("bsmcp-server");
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "server_starting");

    // Content backend (issue #156): `BSMCP_BACKEND=bookstack|libstack`, the
    // API URL for that backend, and the browser-reachable URL for human-facing
    // links (issue #151). Deployments that dial the API over an internal
    // hostname (Docker service name, private IP) must set the public URL to
    // the host a browser can actually open, or every link the server emits
    // is dead.
    let backend = BackendConfig::from_env().unwrap_or_else(|e| panic!("{e}"));
    tracing::info!(
        backend = backend.kind.as_str(),
        api_url = %backend.api_url,
        public_url = %backend.public_url,
        "backend_resolved"
    );

    let host = env::var("BSMCP_HOST").unwrap_or_else(|_| "0.0.0.0".into());
    let port: u16 = env::var("BSMCP_PORT")
        .unwrap_or_else(|_| "8080".into())
        .parse()
        .expect("BSMCP_PORT must be a valid port number");

    let encryption_key = env::var("BSMCP_ENCRYPTION_KEY").expect(
        "BSMCP_ENCRYPTION_KEY is required (32+ character key for AES-256-GCM token encryption)",
    );
    if encryption_key.len() < 32 {
        panic!("BSMCP_ENCRYPTION_KEY must be at least 32 characters");
    }
    tracing::info!(cipher = "AES-256-GCM", "encryption_enabled");

    // Select database backend
    let backend_type = DbBackendType::from_env();
    type DbHandles = (
        Arc<dyn DbBackend>,
        Option<Arc<dyn SemanticDb>>,
        Arc<dyn IndexDb>,
    );
    let (db, semantic_db, index_db): DbHandles = match backend_type {
        DbBackendType::Sqlite => {
            let db_path = env::var("BSMCP_DB_PATH")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("/data/bookstack-mcp.db"));
            if let Some(parent) = db_path.parent() {
                std::fs::create_dir_all(parent).ok();
            }
            tracing::info!(backend = "sqlite", path = %db_path.display(), "database_selected");
            let db = Arc::new(bsmcp_db_sqlite::SqliteDb::open(&db_path, &encryption_key));
            (
                db.clone() as Arc<dyn DbBackend>,
                Some(db.clone() as Arc<dyn SemanticDb>),
                db as Arc<dyn IndexDb>,
            )
        }
        DbBackendType::Postgres => {
            let database_url = env::var("BSMCP_DATABASE_URL")
                .expect("BSMCP_DATABASE_URL is required when BSMCP_DB_BACKEND=postgres");
            tracing::info!(backend = "postgres", "database_selected");

            // Auto-migrate from SQLite if a database file exists
            let sqlite_path = env::var("BSMCP_DB_PATH")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("/data/bookstack-mcp.db"));
            if sqlite_path.exists() {
                tracing::info!(
                    sqlite_path = %sqlite_path.display(),
                    "auto_migration_found_sqlite"
                );
                match migrate::run(&sqlite_path, &database_url).await {
                    Ok(()) => {
                        // Rename to prevent re-migration on next startup
                        let migrated_path = sqlite_path.with_extension("db.migrated");
                        if let Err(e) = std::fs::rename(&sqlite_path, &migrated_path) {
                            tracing::warn!(
                                error = %e,
                                sqlite_path = %sqlite_path.display(),
                                "auto_migration_rename_failed"
                            );
                        } else {
                            tracing::info!(
                                from = %sqlite_path.display(),
                                to = %migrated_path.display(),
                                "auto_migration_renamed"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "auto_migration_failed");
                        tracing::warn!("auto_migration_continuing_empty");
                    }
                }
            }

            let db = Arc::new(
                bsmcp_db_postgres::PostgresDb::new(&database_url, &encryption_key)
                    .await
                    .expect("Failed to connect to PostgreSQL"),
            );
            (
                db.clone() as Arc<dyn DbBackend>,
                Some(db.clone() as Arc<dyn SemanticDb>),
                db as Arc<dyn IndexDb>,
            )
        }
    };

    // Build known_urls from BSMCP_PUBLIC_DOMAIN and BSMCP_INTERNAL_DOMAIN
    let known_urls = {
        let mut urls: Vec<String> = Vec::new();
        let public_domain = env::var("BSMCP_PUBLIC_DOMAIN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().trim_end_matches('/').to_string());
        if let Some(domain) = &public_domain {
            urls.push(format!("https://{domain}"));
        } else {
            tracing::warn!("public_domain_unset — AI assistants won't be able to present clickable BookStack links to users");
        }
        if let Ok(domain) = env::var("BSMCP_INTERNAL_DOMAIN") {
            let domain = domain.trim().trim_end_matches('/');
            if !domain.is_empty() {
                urls.push(format!("http://{domain}"));
            }
        }
        if !urls.is_empty() {
            tracing::info!(urls = %urls.join(", "), "known_urls_configured");
        }
        urls
    };

    // Backup configuration
    let backup_interval_hours: Option<u64> = env::var("BSMCP_BACKUP_INTERVAL")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&h| h > 0);

    let backup_path = env::var("BSMCP_BACKUP_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/data/backups"));

    // Semantic search (optional)
    let semantic_enabled = env::var("BSMCP_SEMANTIC_SEARCH")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false);

    let semantic = if semantic_enabled {
        let webhook_secret = env::var("BSMCP_WEBHOOK_SECRET")
            .expect("BSMCP_WEBHOOK_SECRET is required when semantic search is enabled");
        if webhook_secret.len() < 16 {
            panic!("BSMCP_WEBHOOK_SECRET must be at least 16 characters");
        }
        let embedder_url =
            env::var("BSMCP_EMBEDDER_URL").unwrap_or_else(|_| "http://bsmcp-embedder:8081".into());

        match &semantic_db {
            Some(sdb) => {
                if let Err(e) = sdb.init_semantic_tables().await {
                    tracing::error!(error = %e, "semantic_init_failed");
                    tracing::warn!("semantic_disabled_due_to_init_failure");
                    None
                } else {
                    tracing::info!(embedder_url = %embedder_url, "semantic_enabled");
                    let state = Arc::new(semantic::SemanticState::new(
                        sdb.clone(),
                        db.clone(),
                        index_db.clone(),
                        embedder_url,
                        webhook_secret,
                    ));
                    state.clone().spawn_acl_reconcile();
                    state.clone().spawn_permission_cache_evictor();
                    Some(state)
                }
            }
            None => {
                tracing::warn!("semantic_no_db_available");
                None
            }
        }
    } else {
        tracing::info!("semantic_disabled");
        None
    };

    // v1.1.0+: reconciliation worker runs out-of-process. v0.13.0+: the
    // worker lives inside the bsmcp-embedder binary, selected via
    // --role=worker (or --role=both). The server's webhook handler
    // still enqueues into `index_jobs`; the worker role polls +
    // executes those jobs against the same DB. See
    // crates/bsmcp-embedder/src/worker.rs.

    // Resolve the default timezone once at startup (issue #67):
    // `BSMCP_DEFAULT_TIMEZONE` → `TZ` → UTC. Surfaced via `_meta.time` on
    // every tools/call response so an AI session knows the local clock
    // without re-deriving the conversion on every turn.
    let timezone = Arc::new(TimezoneConfig::from_env());
    tracing::info!(
        timezone = %timezone.name,
        source = %timezone.source.as_str(),
        "timezone_resolved"
    );

    // Per-token cap on concurrent legacy SSE sessions (issue #138). Streamable
    // notification GETs no longer consume a slot, but a host running several
    // MCP clients on one BookStack token can still want more headroom than the
    // default 5.
    let max_sessions_per_token = sse::max_sessions_per_token_from_env();
    tracing::info!(max_sessions_per_token, "session_cap_resolved");

    let state = sse::AppState::new(
        backend,
        db,
        index_db.clone(),
        known_urls,
        backup_interval_hours,
        backup_path,
        semantic,
        timezone,
        max_sessions_per_token,
    );
    state.spawn_cleanup();
    state.spawn_backup();
    settings_ui::spawn_settings_cleanup(state.settings_sessions.clone());

    let mut app = Router::new()
        // Streamable HTTP endpoint per the MCP spec; `/mcp/sse` stays for existing clients.
        .route("/mcp", get(sse::handle_sse).post(sse::handle_streamable))
        .route(
            "/mcp/sse",
            get(sse::handle_sse).post(sse::handle_streamable),
        )
        .route("/mcp/messages/", axum::routing::post(sse::handle_message))
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::handle_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth::handle_resource_metadata),
        )
        .route(
            "/authorize",
            get(oauth::handle_authorize).post(oauth::handle_authorize_submit),
        )
        .route("/token", axum::routing::post(oauth::handle_token))
        .route("/register", axum::routing::post(oauth::handle_register))
        .route(
            "/settings",
            get(settings_ui::handle_settings_get).post(settings_ui::handle_settings_post),
        )
        .route(
            "/settings/probe",
            get(settings_ui::handle_settings_probe_get)
                .post(settings_ui::handle_settings_probe_post),
        )
        .route("/assets/admin.css", get(admin_ui::handle_css))
        .route("/health", get(|| async { Json(json!({"status": "ok"})) }));
    tracing::info!(route = "/settings", "settings_ui_active");

    // Staging upload endpoint for file uploads (50MB limit)
    app = app.route(
        "/stage/upload/{staging_id}",
        axum::routing::post(staging::handle_stage_upload)
            .layer(DefaultBodyLimit::max(50 * 1024 * 1024)),
    );
    tracing::info!(route = "/stage/upload/:id", "staging_upload_active");

    // Conditional webhook + status routes for semantic search
    if state.semantic.is_some() {
        app = app
            .route("/webhooks/bookstack", axum::routing::post(handle_webhook))
            .route("/status", get(handle_status))
            .route(
                "/status/checks",
                axum::routing::post(status_system::handle_checks),
            )
            .route(
                "/jobs/embed/{id}/cancel",
                axum::routing::post(handle_cancel_embed_job),
            )
            .route(
                "/jobs/index/{id}/cancel",
                axum::routing::post(handle_cancel_index_job),
            );
        tracing::info!(route = "/webhooks/bookstack", "semantic_webhook_active");
        tracing::info!(
            route = "/status",
            "semantic_status_active (auth-gated — Bearer token or settings cookie)"
        );
        tracing::info!(
            routes = "/jobs/{embed,index}/:id/cancel",
            "semantic_cancel_active"
        );
    }

    let app = app
        .layer(DefaultBodyLimit::max(1024 * 1024)) // 1MB
        .layer(
            CorsLayer::new()
                .allow_origin(AllowOrigin::any())
                .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
                .allow_headers([
                    HeaderName::from_static("authorization"),
                    HeaderName::from_static("content-type"),
                    HeaderName::from_static("accept"),
                    HeaderName::from_static("mcp-session-id"),
                    HeaderName::from_static("mcp-protocol-version"),
                    HeaderName::from_static("last-event-id"),
                ])
                .expose_headers([HeaderName::from_static("mcp-session-id")]),
        )
        .with_state(state);

    let addr: SocketAddr = format!("{host}:{port}").parse().unwrap();
    tracing::info!(addr = %addr, "server_listening");

    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

/// Webhook handler for BookStack page change events.
async fn handle_webhook(
    State(state): State<sse::AppState>,
    headers: axum::http::HeaderMap,
    Query(params): Query<std::collections::HashMap<String, String>>,
    body: String,
) -> impl IntoResponse {
    let semantic = match &state.semantic {
        Some(s) => s,
        None => return StatusCode::NOT_FOUND.into_response(),
    };

    // Prefer X-Webhook-Secret header; fall back to ?secret= query param (deprecated)
    let provided_secret = headers
        .get("x-webhook-secret")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or_else(|| {
            let qs = params.get("secret").cloned();
            if qs.is_some() {
                tracing::warn!(
                    "webhook_query_secret_deprecated — use X-Webhook-Secret header instead"
                );
            }
            qs
        });
    let provided_secret = provided_secret.as_deref().unwrap_or("");
    let expected_secret = semantic.webhook_secret();
    if !sse::constant_time_eq(provided_secret, expected_secret) {
        status_system::record_webhook_rejected(state.index_db.as_ref()).await;
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let payload: serde_json::Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };

    status_system::record_webhook_accepted(state.index_db.as_ref(), &payload).await;

    if let Err(e) = semantic.handle_webhook(&payload).await {
        tracing::error!(error = %e, "webhook_handler_error");
    }

    // Index reconciliation: enqueue page-scope jobs alongside the existing
    // embed-job enqueue. Distinct queue (`index_jobs` vs `embed_jobs`) so
    // worker policies tune independently. Best-effort — failures here
    // never block the webhook from returning ACCEPTED.
    if let Err(e) = enqueue_index_jobs_for_webhook(&payload, &state).await {
        tracing::error!(error = %e, "indexworker_webhook_enqueue_failed");
    }

    StatusCode::ACCEPTED.into_response()
}

/// Mirror the event-dispatch logic in semantic::handle_webhook for the
/// index_jobs queue. Page events get a per-page reconcile; chapter/book
/// events get a per-chapter or per-book walk so descendant pages pick up
/// reclassification triggered by a parent rename. Shelf events trigger a
/// full walk because the shelf-kind classification feeds every descendant.
async fn enqueue_index_jobs_for_webhook(
    payload: &serde_json::Value,
    state: &sse::AppState,
) -> Result<(), String> {
    let event = payload.get("event").and_then(|v| v.as_str()).unwrap_or("");
    let related = payload.get("related_item").cloned().unwrap_or(json!(null));
    let item_id = related.get("id").and_then(|v| v.as_i64());

    match event {
        "page_create" | "page_update" | "page_restore" | "page_move" => {
            if let Some(pid) = item_id {
                let scope = format!("page:{pid}");
                let (job_id, is_new) = state
                    .index_db
                    .create_index_job(&scope, "both", "webhook")
                    .await?;
                tracing::info!(event = %event, scope = %scope, job_id, is_new, "indexworker_job_queued");
            }
        }
        "page_delete" => {
            if let Some(pid) = item_id {
                state.index_db.soft_delete_indexed_page(pid).await?;
                tracing::info!(page_id = pid, "indexworker_page_soft_deleted");
            }
        }
        "chapter_create" | "chapter_update" | "chapter_delete" | "chapter_move" => {
            // For now, full walk to pick up chapter-kind reclassification of
            // descendants. A `chapter:{id}` scope can replace this in a
            // follow-up.
            if event == "chapter_delete" {
                if let Some(cid) = item_id {
                    state.index_db.soft_delete_indexed_chapter(cid).await?;
                }
            }
            let (job_id, is_new) = state
                .index_db
                .create_index_job("all", "both", "webhook")
                .await?;
            tracing::info!(event = %event, scope = "all", job_id, is_new, "indexworker_full_walk_queued");
        }
        "book_create"
        | "book_update"
        | "book_sort"
        | "book_create_from_chapter"
        | "book_delete" => {
            if event == "book_delete" {
                if let Some(bid) = item_id {
                    state.index_db.soft_delete_indexed_book(bid).await?;
                }
            }
            let (job_id, is_new) = state
                .index_db
                .create_index_job("all", "both", "webhook")
                .await?;
            tracing::info!(event = %event, scope = "all", job_id, is_new, "indexworker_full_walk_queued");
        }
        // bookshelf_create / book_create were missing until issue #152 — a
        // newly created shelf or book produced no index job at all.
        "bookshelf_create"
        | "bookshelf_create_from_book"
        | "bookshelf_update"
        | "bookshelf_delete" => {
            if event == "bookshelf_delete" {
                if let Some(sid) = item_id {
                    state.index_db.soft_delete_indexed_shelf(sid).await?;
                }
            }
            let (job_id, is_new) = state
                .index_db
                .create_index_job("all", "both", "webhook")
                .await?;
            tracing::info!(event = %event, scope = "all", job_id, is_new, "indexworker_full_walk_queued");
        }
        _ => {
            // Unknown event — log and ignore, matching semantic.rs's behavior.
        }
    }
    Ok(())
}

async fn handle_cancel_embed_job(
    State(state): State<sse::AppState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let bearer_ok = sse::resolve_credentials(
        &headers,
        state.db.as_ref(),
        &state.known_urls,
        state.backend.kind,
    )
    .await
    .is_ok();
    let cookie_ok = settings_ui::has_valid_session(&headers, &state.settings_sessions).await;
    if !bearer_ok && !cookie_ok {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let semantic = match &state.semantic {
        Some(s) => s,
        None => return StatusCode::NOT_FOUND.into_response(),
    };
    if let Err(e) = semantic.cancel_embed_job(id).await {
        tracing::error!(job_id = id, error = %e, "cancel_embed_job_failed");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("cancel failed: {e}"),
        )
            .into_response();
    }
    Redirect::to("/status").into_response()
}

async fn handle_cancel_index_job(
    State(state): State<sse::AppState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let bearer_ok = sse::resolve_credentials(
        &headers,
        state.db.as_ref(),
        &state.known_urls,
        state.backend.kind,
    )
    .await
    .is_ok();
    let cookie_ok = settings_ui::has_valid_session(&headers, &state.settings_sessions).await;
    if !bearer_ok && !cookie_ok {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    if let Err(e) = state.index_db.cancel_index_job(id).await {
        tracing::error!(job_id = id, error = %e, "cancel_index_job_failed");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("cancel failed: {e}"),
        )
            .into_response();
    }
    let _ = header::CONTENT_TYPE;
    Redirect::to("/status").into_response()
}

async fn handle_status(
    State(state): State<sse::AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    // Auth-gate: accept either a Bearer token (programmatic) or a valid
    // settings session cookie (browser). Reject otherwise so the embedding
    // status page isn't world-readable.
    let bearer_ok = sse::resolve_credentials(
        &headers,
        state.db.as_ref(),
        &state.known_urls,
        state.backend.kind,
    )
    .await
    .is_ok();
    let cookie_ok = settings_ui::has_valid_session(&headers, &state.settings_sessions).await;
    let notice = |status: StatusCode, title: &str, body: &str| {
        let html = admin_ui::page(Some("/status"), true, title, "", body);
        admin_ui::respond(status, html)
    };
    if !bearer_ok && !cookie_ok {
        return notice(
            StatusCode::UNAUTHORIZED,
            "Unauthorized",
            r#"<h1>Unauthorized</h1><p>The status page requires authentication. Send a Bearer token or sign in via <a href="/settings">/settings</a> first.</p>"#,
        );
    }

    let semantic = match &state.semantic {
        Some(s) => s,
        None => {
            return notice(
                StatusCode::OK,
                "Status",
                "<h1>Status</h1><p>Semantic search is not enabled.</p>",
            )
        }
    };

    let stats = match semantic.embedding_status().await {
        Ok(s) => s,
        Err(e) => {
            return notice(
                StatusCode::OK,
                "Status",
                &format!(
                    r#"<h1>Status</h1><p class="bad">Error: {}</p>"#,
                    admin_ui::esc(&e.to_string())
                ),
            )
        }
    };

    let jobs = semantic.list_jobs(10).await.unwrap_or_default();
    let index_jobs = state.index_db.list_index_jobs(10).await.unwrap_or_default();

    let total_pages = stats["total_indexed_pages"].as_i64().unwrap_or(0);
    let total_chunks = stats["total_chunks"].as_i64().unwrap_or(0);

    let has_active = jobs
        .iter()
        .any(|j| j.status == "running" || j.status == "pending")
        || index_jobs
            .iter()
            .any(|j| j.status == "running" || j.status == "pending");
    let auto_refresh = if has_active {
        r#"<meta http-equiv="refresh" content="5">"#
    } else {
        ""
    };

    let pending_count = jobs.iter().filter(|j| j.status == "pending").count()
        + index_jobs.iter().filter(|j| j.status == "pending").count();
    let running_count = jobs.iter().filter(|j| j.status == "running").count()
        + index_jobs.iter().filter(|j| j.status == "running").count();
    let queue_summary = if pending_count > 0 || running_count > 0 {
        format!("{running_count} running, {pending_count} pending")
    } else {
        "idle".to_string()
    };

    let system_section = status_system::render(&state, &headers).await;
    let body = status_ui::render_body(
        total_pages,
        total_chunks,
        &queue_summary,
        &system_section,
        &jobs,
        &index_jobs,
    );
    let html = admin_ui::page(Some("/status"), true, "Status", auto_refresh, &body);
    admin_ui::respond(StatusCode::OK, html)
}

async fn run_migration(args: &[String]) {
    let usage = "Usage: bsmcp-server migrate --from-sqlite <PATH> --to-postgres <URL>";

    let mut sqlite_path: Option<String> = None;
    let mut postgres_url: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from-sqlite" => {
                i += 1;
                sqlite_path = args.get(i).cloned();
            }
            "--to-postgres" => {
                i += 1;
                postgres_url = args.get(i).cloned();
            }
            "--help" | "-h" => {
                eprintln!("{usage}");
                eprintln!("\nMigrates all data from a SQLite database to PostgreSQL.");
                eprintln!(
                    "Encrypted access tokens are copied as-is (same encryption key required)."
                );
                eprintln!("Chunk embeddings are converted from BLOB to pgvector format.");
                return;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                eprintln!("{usage}");
                std::process::exit(1);
            }
        }
        i += 1;
    }

    let sqlite_path = match sqlite_path {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("Error: --from-sqlite is required");
            eprintln!("{usage}");
            std::process::exit(1);
        }
    };

    let postgres_url = match postgres_url {
        Some(u) => u,
        None => {
            eprintln!("Error: --to-postgres is required");
            eprintln!("{usage}");
            std::process::exit(1);
        }
    };

    if !sqlite_path.exists() {
        eprintln!(
            "Error: SQLite database not found: {}",
            sqlite_path.display()
        );
        std::process::exit(1);
    }

    match migrate::run(&sqlite_path, &postgres_url).await {
        Ok(()) => {
            eprintln!("\nMigration completed successfully.");
            eprintln!("You can now switch to PostgreSQL by setting:");
            eprintln!("  BSMCP_DB_BACKEND=postgres");
            eprintln!(
                "  BSMCP_DATABASE_URL={}",
                migrate::redact_url(&postgres_url)
            );
        }
        Err(e) => {
            eprintln!("\nMigration failed: {e}");
            std::process::exit(1);
        }
    }
}
