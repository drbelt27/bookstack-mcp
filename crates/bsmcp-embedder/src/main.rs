mod creds;
mod embed;
mod pipeline;
mod ready;
mod rerank;
mod worker;

use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json};
use axum::{routing::get, Router};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use bsmcp_common::backend::BackendConfig;
use bsmcp_common::config::DbBackendType;
use bsmcp_common::db::{DbBackend, IndexDb, SemanticDb};
use bsmcp_common::settings::RerankConfig;

use embed::Embedder;
use rerank::Reranker;

const DEFAULT_LOCAL_MODEL: &str = "BAAI/bge-base-en-v1.5";
const DEFAULT_OLLAMA_MODEL: &str = "nomic-embed-text";
const DEFAULT_OPENAI_MODEL: &str = "text-embedding-3-small";
const DEFAULT_VOYAGE_MODEL: &str = "voyage-3-lite";

const DEFAULT_LOCAL_RERANK_MODEL: &str = "BAAI/bge-reranker-v2-m3";
const DEFAULT_VOYAGE_RERANK_MODEL: &str = "rerank-2";

/// What slice of the job pipeline this process owns.
///
/// `Embedder` (default) — runs the embed job queue, the `/embed` +
///   `/rerank` HTTP endpoints, and (when enabled) the cross-encoder.
///   Does NOT spawn `IndexWorker`; operators running embedder-only get
///   no automatic index retry-chain reconciliation.
///
/// `Worker` — runs `IndexWorker`: owns the `index_jobs` queue, the
///   initial full walk, the periodic delta walk, the lifecycle
///   housekeeper (timeout watcher + archiver + retry-chain reconciler)
///   across BOTH `index_jobs` and `embed_jobs`. No HTTP listener, no
///   embed model loaded.
///
/// `Both` — runs everything in one process. Useful for single-host
///   deployments (the SQLite path is the canonical case). Worker
///   housekeeper and embedder's job_queue_worker run side-by-side; the
///   per-worker UUID claim on each queue keeps them from stepping on
///   each other.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Role {
    Embedder,
    Worker,
    Both,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Self::Embedder => "embedder",
            Self::Worker => "worker",
            Self::Both => "both",
        }
    }
}

/// Everything that exists only once the model has loaded.
struct Loaded {
    embedder: Arc<dyn Embedder>,
    model_name: String,
    dims: usize,
    /// Reranker is optional — `BSMCP_RERANK_PROVIDER=none` (the default) leaves
    /// it unconfigured and `/rerank` returns 503.
    reranker: Option<Arc<dyn Reranker>>,
}

/// Batch size the job worker runs with (0 until it starts); shown on `/health`.
static BATCH_SIZE_IN_EFFECT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

struct AppState {
    /// Load progress, surfaced on `/health` and `/ready`.
    status: ready::LoadStatus,
    /// Set once by the background loader; `None` = not ready.
    loaded: OnceLock<Loaded>,
    provider_name: String,
    db: Arc<dyn SemanticDb>,
    /// The role this process is running as. Surfaced on `/health` so
    /// operators can curl two compose services and verify the role flag
    /// actually took effect.
    role: Role,
}

/// 503 for `/embed` + `/rerank` while the model is not loaded.
fn not_ready(state: &AppState) -> axum::response::Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"error": "embedder_not_ready", "status": state.status.to_json()})),
    )
        .into_response()
}

/// `/ready`: 200 only when loaded, else 503 with the state JSON.
fn ready_response(
    ready: bool,
    status: &ready::LoadStatus,
) -> (StatusCode, Json<serde_json::Value>) {
    let code = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(status.to_json()))
}

async fn handle_ready(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    ready_response(state.loaded.get().is_some(), &state.status)
}

/// Load or generate a persistent worker UUID from a file in the data directory.
fn load_or_create_worker_id(data_dir: &Path) -> String {
    let id_file = data_dir.join("worker_id");
    if let Ok(id) = fs::read_to_string(&id_file) {
        let id = id.trim().to_string();
        if !id.is_empty() {
            return id;
        }
    }
    let id = Uuid::new_v4().to_string();
    fs::create_dir_all(data_dir).ok();
    fs::write(&id_file, &id).ok();
    id
}

#[derive(Deserialize)]
struct EmbedRequest {
    texts: Vec<String>,
}

#[derive(Deserialize)]
struct RerankRequest {
    query: String,
    documents: Vec<String>,
    /// Optional cap; server returns at most this many sorted-by-score hits.
    /// Omit to receive all hits in input order (caller does its own cut).
    #[serde(default)]
    top_k: Option<usize>,
}

/// Resolve the runtime role for this process.
///
/// Precedence:
///   1. `--role=<value>` or `--role <value>` CLI flag (primary).
///   2. `BSMCP_ROLE` env var (fallback for orchestrators that only set env).
///   3. Default `Role::Embedder` (matches v0.12.x behavior — the embedder
///      image without a flag keeps working).
///
/// Unparseable values panic at startup rather than silently degrading to
/// the default, so a typo in compose doesn't quietly send the worker
/// container into embedder mode and contend with the real embedder for jobs.
fn resolve_role() -> Role {
    fn parse(s: &str) -> Option<Role> {
        match s.trim().to_lowercase().as_str() {
            "embedder" => Some(Role::Embedder),
            "worker" => Some(Role::Worker),
            "both" => Some(Role::Both),
            _ => None,
        }
    }

    // CLI flag: --role=<value> or --role <value>. Skip argv[0] (binary name).
    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if let Some(value) = arg.strip_prefix("--role=") {
            match parse(value) {
                Some(r) => return r,
                None => panic!("invalid --role value: {value:?} (expected: embedder|worker|both)"),
            }
        }
        if arg == "--role" {
            let value = args.get(i + 1).expect("--role requires a value");
            match parse(value) {
                Some(r) => return r,
                None => panic!("invalid --role value: {value:?} (expected: embedder|worker|both)"),
            }
        }
        i += 1;
    }

    if let Ok(raw) = env::var("BSMCP_ROLE") {
        if !raw.trim().is_empty() {
            return parse(&raw).unwrap_or_else(|| {
                panic!("invalid BSMCP_ROLE: {raw:?} (expected: embedder|worker|both)")
            });
        }
    }

    Role::Embedder
}

#[tokio::main]
async fn main() {
    // `bsmcp-embedder healthcheck`: container probe against /ready (no curl in image).
    if env::args().nth(1).as_deref() == Some("healthcheck") {
        let port = env::var("BSMCP_EMBED_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(8081);
        std::process::exit(if bsmcp_common::health::probe_ok(port, "/ready") {
            0
        } else {
            1
        });
    }
    bsmcp_common::logging::init("bsmcp-embedder");
    let role = resolve_role();
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        role = role.as_str(),
        "embedder_starting"
    );

    let encryption_key =
        env::var("BSMCP_ENCRYPTION_KEY").expect("BSMCP_ENCRYPTION_KEY is required");
    if encryption_key.len() < 32 {
        panic!("BSMCP_ENCRYPTION_KEY must be at least 32 characters");
    }

    // Select database backend — all three roles need this.
    let backend_type = DbBackendType::from_env();
    let (db, index_db, semantic_db): (Arc<dyn DbBackend>, Arc<dyn IndexDb>, Arc<dyn SemanticDb>) =
        match backend_type {
            DbBackendType::Sqlite => {
                let db_path = env::var("BSMCP_DB_PATH")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("/data/bookstack-mcp.db"));
                if let Some(parent) = db_path.parent() {
                    std::fs::create_dir_all(parent).ok();
                }
                tracing::info!(
                    backend = "sqlite",
                    path = %db_path.display(),
                    "database_selected"
                );
                let raw = Arc::new(bsmcp_db_sqlite::SqliteDb::open(&db_path, &encryption_key));
                (
                    raw.clone() as Arc<dyn DbBackend>,
                    raw.clone() as Arc<dyn IndexDb>,
                    raw as Arc<dyn SemanticDb>,
                )
            }
            DbBackendType::Postgres => {
                let database_url = env::var("BSMCP_DATABASE_URL")
                    .expect("BSMCP_DATABASE_URL is required when BSMCP_DB_BACKEND=postgres");
                tracing::info!(backend = "postgres", "database_selected");
                let raw = Arc::new(
                    bsmcp_db_postgres::PostgresDb::new(&database_url, &encryption_key)
                        .await
                        .expect("Failed to connect to PostgreSQL"),
                );
                (
                    raw.clone() as Arc<dyn DbBackend>,
                    raw.clone() as Arc<dyn IndexDb>,
                    raw as Arc<dyn SemanticDb>,
                )
            }
        };

    // Strict env hygiene for worker role — warn (don't fail) when the
    // operator forgot to scrub embedder envs from the worker service
    // block. These vars are silently ignored under role=worker, so
    // surfacing it as a startup warning is the only way an operator
    // notices the misconfig before it becomes a confusing support thread.
    if role == Role::Worker {
        for var in [
            "BSMCP_EMBED_PROVIDER",
            "BSMCP_RERANK_PROVIDER",
            "BSMCP_EMBED_API_KEY",
            "BSMCP_EMBED_API_URL",
            "BSMCP_EMBED_MODEL",
            "BSMCP_EMBED_DIMS",
        ] {
            if env::var(var).is_ok_and(|v| !v.trim().is_empty()) {
                tracing::warn!(
                    env = var,
                    role = "worker",
                    "worker_role_ignoring_embedder_env"
                );
            }
        }
    }

    match role {
        Role::Embedder => run_embedder(db, index_db, semantic_db, role).await,
        Role::Worker => run_worker(db, index_db, semantic_db).await,
        Role::Both => {
            // Spawn the worker side as a tokio task and run the embedder
            // inline. The embedder owns the main task because it blocks
            // on axum::serve(); we surface a worker crash by aborting the
            // process.
            let worker_db = db.clone();
            let worker_index_db = index_db.clone();
            let worker_semantic_db = semantic_db.clone();
            let worker_handle = tokio::spawn(async move {
                run_worker(worker_db, worker_index_db, worker_semantic_db).await;
            });
            run_embedder(db, index_db, semantic_db, role).await;
            if let Err(e) = worker_handle.await {
                tracing::error!(error = %e, "worker_task_exited_unexpectedly");
                std::process::exit(1);
            }
        }
    }
}

/// Periodically hand failed-open embed jobs to the retry chain.
///
/// Mirrors the cadence and env knobs of the worker's lifecycle loop
/// (`BSMCP_JOB_RECONCILE_SECS`, `BSMCP_JOB_MAX_RETRY_CHAIN`) so the two
/// roles behave identically — only one of them runs it at a time.
fn spawn_embed_job_reconciler(db: Arc<dyn SemanticDb>) {
    let reconcile_secs: u64 = env::var("BSMCP_JOB_RECONCILE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    let max_chain: usize = env::var("BSMCP_JOB_MAX_RETRY_CHAIN")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5);
    tracing::info!(
        reconcile_secs,
        max_chain,
        "embedder_embed_job_reconciler_active"
    );
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(reconcile_secs)).await;
            worker::reconcile_failed_embed_jobs(&db, max_chain).await;
        }
    });
}

/// Worker role body — lifts `bsmcp-worker/src/main.rs` lines 41-119
/// minus the duplicated DB/encryption_key bootstrap (the role dispatcher
/// in `main` already opened the DB).
///
/// Token precedence preserved from the standalone binary:
///   1. `BSMCP_INDEX_TOKEN_ID` / `BSMCP_INDEX_TOKEN_SECRET` (primary)
///   2. `BSMCP_EMBED_TOKEN_ID` / `BSMCP_EMBED_TOKEN_SECRET` (fallback)
///
/// Single-token deployments don't have to duplicate credentials.
async fn run_worker(
    // Read before every job for the dashboard-stored BookStack token.
    settings_db: Arc<dyn DbBackend>,
    index_db: Arc<dyn IndexDb>,
    semantic_db: Arc<dyn SemanticDb>,
) {
    // Content backend (issue #156): BookStack by default, LibStack with
    // `BSMCP_BACKEND=libstack` + `BSMCP_LIBSTACK_URL`.
    let backend = BackendConfig::from_env().unwrap_or_else(|e| panic!("{e}"));

    // BookStack admin token: dashboard-stored pair first, then
    // BSMCP_INDEX_TOKEN_* / BSMCP_EMBED_TOKEN_* (the standalone bsmcp-worker
    // naming). Absent => the worker waits; it never panics on missing creds.
    let source = worker::CredSource {
        settings_db,
        backend,
        env: creds::env_pair(
            &["BSMCP_INDEX_TOKEN_ID", "BSMCP_EMBED_TOKEN_ID"],
            &["BSMCP_INDEX_TOKEN_SECRET", "BSMCP_EMBED_TOKEN_SECRET"],
        ),
        http: reqwest::Client::new(),
    };

    let delta_interval: u64 = env::var("BSMCP_INDEX_DELTA_INTERVAL_SECONDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    tracing::info!(delta_interval_s = delta_interval, "worker_delta_interval");

    let worker = worker::IndexWorker::new(index_db, source).with_semantic(semantic_db.clone());
    let handle = worker.spawn(delta_interval, Some(semantic_db));

    // Block on the worker indefinitely. Crashes inside the spawned task
    // surface as a JoinError here so the container exits and the
    // orchestrator can restart us.
    if let Err(e) = handle.await {
        tracing::error!(error = %e, "worker_task_exited_unexpectedly");
        std::process::exit(1);
    }
}

/// Embedder role body — provider selection, optional reranker, HTTP
/// listener on `/embed` + `/rerank` + `/health`, plus the embed job
/// queue worker. This is the v0.12.x main-body, refactored only to
/// accept the pre-opened `db` and the `role` so `/health` can surface it.
async fn run_embedder(
    settings_db: Arc<dyn DbBackend>,
    index_db: Arc<dyn IndexDb>,
    db: Arc<dyn SemanticDb>,
    role: Role,
) {
    // Initialize semantic tables
    db.init_semantic_tables()
        .await
        .expect("Failed to initialize semantic tables");

    // The embed queue's retry chain. This used to run only from the worker
    // role's lifecycle loop, so on a split deployment (embedder container +
    // worker container) nothing ever retried a failed embed job unless the
    // worker also had a semantic DB. A single failed-open `acl_reconcile`
    // then blocked every subsequent cron enqueue via create_embed_job's
    // dedup — observed stuck for 9 days (issue #148).
    //
    // Skipped under Role::Both: the worker side spawned alongside us
    // already reconciles the same queue, and two reconcilers racing the
    // same failed-open job would double-enqueue retries.
    if role == Role::Embedder {
        spawn_embed_job_reconciler(db.clone());
    }

    // Select embedding provider. Config errors fail fast here; only the
    // network-dependent load further down is retried.
    let provider = env::var("BSMCP_EMBED_PROVIDER")
        .unwrap_or_else(|_| "local".into())
        .to_lowercase();
    // DB-stored values win over env; a stored value that fails validation or
    // decryption is ignored (env stays in force) rather than trusted.
    let stored_url = settings_db.get_global_settings().await.ok().and_then(|g| {
        g.embed
            .validate()
            .is_ok()
            .then_some(g.embed.api_url)
            .flatten()
    });
    let stored_key = settings_db.get_embed_api_key().await.unwrap_or_else(|e| {
        tracing::error!(error = %e, "embed_api_key_unreadable_using_env");
        None
    });
    let _ = PROVIDER_OVERRIDES.set((stored_key, stored_url));
    validate_embedder_env(&provider);

    // Start HTTP server for /embed endpoint
    let host = env::var("BSMCP_EMBED_HOST").unwrap_or_else(|_| "0.0.0.0".into());
    let port: u16 = env::var("BSMCP_EMBED_PORT")
        .unwrap_or_else(|_| "8081".into())
        .parse()
        .expect("BSMCP_EMBED_PORT must be a valid port number");

    let state = Arc::new(AppState {
        status: ready::LoadStatus::new(),
        loaded: OnceLock::new(),
        provider_name: provider.clone(),
        db: db.clone(),
        role,
    });

    let app = Router::new()
        .route("/embed", axum::routing::post(handle_embed))
        .route("/rerank", axum::routing::post(handle_rerank))
        .route("/health", get(handle_health))
        .route("/ready", get(handle_ready))
        .with_state(state.clone());

    let addr: SocketAddr = format!("{host}:{port}").parse().unwrap();

    // Worker identity — persistent UUID for job ownership
    let model_path = env::var("BSMCP_MODEL_PATH").unwrap_or_else(|_| "/data/models".into());
    let worker_data_dir = PathBuf::from(env::var("BSMCP_EMBED_DATA_DIR").unwrap_or(model_path));
    let worker_id = load_or_create_worker_id(&worker_data_dir);
    tracing::info!(worker_id = %worker_id, "embedder_worker_id");

    // Recover any jobs from a previous crash of this worker
    match db.recover_worker_jobs(&worker_id).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(count = n, "embedder_recovered_jobs"),
        Err(e) => tracing::error!(error = %e, "embedder_recover_jobs_failed"),
    }

    // Bind first so the container is reachable (and /health, /ready answer)
    // while the model downloads; load + job worker run in the background.
    tracing::info!(addr = %addr, "embedder_http_listening");
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();

    let rerank_cfg = choose_rerank_config(settings_db.get_rerank_config().await, env_rerank_config);
    let load_state = state.clone();
    tokio::spawn(async move {
        let cfg = ready::RetryCfg::from_env();
        let loaded = ready::retry_load(&cfg, &load_state.status, || async {
            let (embedder, model_name, dims) = load_embedder(&provider).await?;
            tracing::info!(provider = %provider, model = %model_name, dims, "embedder_ready");
            // Optional reranker; None when BSMCP_RERANK_PROVIDER is unset, "none", or empty.
            let reranker = init_reranker(rerank_cfg.clone()).await;
            Ok(Loaded {
                embedder,
                model_name,
                dims,
                reranker,
            })
        })
        .await;
        let Some(loaded) = loaded else { return };
        let (embedder, model_name, dims) = (
            loaded.embedder.clone(),
            loaded.model_name.clone(),
            loaded.dims,
        );
        let _ = load_state.loaded.set(loaded);
        job_queue_worker(
            db,
            index_db,
            settings_db,
            embedder,
            worker_id,
            model_name,
            dims,
        )
        .await;
    });

    axum::serve(listener, app).await.unwrap();
}

/// Admin-set provider API key / URL (issue #48), loaded once at start-up.
/// Provider objects are built once, so these two need a restart to change.
static PROVIDER_OVERRIDES: OnceLock<(Option<String>, Option<String>)> = OnceLock::new();

fn embed_api_key() -> Option<String> {
    PROVIDER_OVERRIDES
        .get()
        .and_then(|o| o.0.clone())
        .or_else(|| env::var("BSMCP_EMBED_API_KEY").ok())
}

fn embed_api_url() -> Option<String> {
    PROVIDER_OVERRIDES
        .get()
        .and_then(|o| o.1.clone())
        .or_else(|| env::var("BSMCP_EMBED_API_URL").ok())
}

/// Fail-fast checks for config errors that retrying cannot fix.
fn validate_embedder_env(provider: &str) {
    if matches!(provider, "openai" | "voyage") {
        embed_api_key().unwrap_or_else(|| {
            panic!(
                "BSMCP_EMBED_API_KEY is required when BSMCP_EMBED_PROVIDER={provider} (role=embedder)"
            )
        });
    }
    if let Some(d) = env::var("BSMCP_EMBED_DIMS").ok().filter(|s| !s.is_empty()) {
        d.parse::<usize>()
            .expect("BSMCP_EMBED_DIMS must be a valid number");
    }
}

/// Build the embedder for `provider`. Everything fallible here is
/// network/IO-dependent, so callers retry on `Err`.
async fn load_embedder(provider: &str) -> Result<(Arc<dyn Embedder>, String, usize), String> {
    Ok(match provider {
        "openai" => {
            let api_key = embed_api_key().expect(
                "BSMCP_EMBED_API_KEY is required when BSMCP_EMBED_PROVIDER=openai (role=embedder)",
            );
            let model =
                env::var("BSMCP_EMBED_MODEL").unwrap_or_else(|_| DEFAULT_OPENAI_MODEL.into());
            let base_url = embed_api_url()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "https://api.openai.com".into());

            // Auto-detect dimensions unless explicitly set
            let dims: usize =
                if let Some(d) = env::var("BSMCP_EMBED_DIMS").ok().filter(|s| !s.is_empty()) {
                    d.parse().expect("BSMCP_EMBED_DIMS must be a valid number")
                } else {
                    tracing::info!(provider = "openai", model = %model, "embedder_detecting_dims");
                    match embed::OpenAIEmbedder::detect_dims(&api_key, &model, &base_url).await {
                        Ok(d) => {
                            tracing::info!(provider = "openai", dims = d, "embedder_detected_dims");
                            d
                        }
                        Err(e) => {
                            return Err(format!("OpenAI dimension detection failed: {e}"));
                        }
                    }
                };

            tracing::info!(
                provider = "openai",
                model = %model,
                dims,
                url = %base_url,
                "embedder_provider_configured"
            );
            let e = embed::OpenAIEmbedder::new(&api_key, &model, &base_url, dims);
            (Arc::new(e), model, dims)
        }
        "voyage" => {
            let api_key = embed_api_key().expect(
                "BSMCP_EMBED_API_KEY is required when BSMCP_EMBED_PROVIDER=voyage (role=embedder)",
            );
            let model =
                env::var("BSMCP_EMBED_MODEL").unwrap_or_else(|_| DEFAULT_VOYAGE_MODEL.into());
            let base_url = embed_api_url()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "https://api.voyageai.com".into());

            // Auto-detect dimensions unless explicitly set
            let dims: usize =
                if let Some(d) = env::var("BSMCP_EMBED_DIMS").ok().filter(|s| !s.is_empty()) {
                    d.parse().expect("BSMCP_EMBED_DIMS must be a valid number")
                } else {
                    tracing::info!(provider = "voyage", model = %model, "embedder_detecting_dims");
                    match embed::VoyageEmbedder::detect_dims(&api_key, &model, &base_url).await {
                        Ok(d) => {
                            tracing::info!(provider = "voyage", dims = d, "embedder_detected_dims");
                            d
                        }
                        Err(e) => {
                            return Err(format!("Voyage dimension detection failed: {e}"));
                        }
                    }
                };

            tracing::info!(
                provider = "voyage",
                model = %model,
                dims,
                url = %base_url,
                "embedder_provider_configured"
            );
            let e = embed::VoyageEmbedder::new(&api_key, &model, &base_url, dims);
            (Arc::new(e), model, dims)
        }
        "ollama" => {
            let model =
                env::var("BSMCP_EMBED_MODEL").unwrap_or_else(|_| DEFAULT_OLLAMA_MODEL.into());
            let base_url = embed_api_url().unwrap_or_else(|| "http://localhost:11434".into());

            // Auto-detect dimensions unless explicitly set
            let dims: usize =
                if let Some(d) = env::var("BSMCP_EMBED_DIMS").ok().filter(|s| !s.is_empty()) {
                    d.parse().expect("BSMCP_EMBED_DIMS must be a valid number")
                } else {
                    tracing::info!(provider = "ollama", model = %model, "embedder_detecting_dims");
                    match embed::OllamaEmbedder::detect_dims(&model, &base_url).await {
                        Ok(d) => {
                            tracing::info!(provider = "ollama", dims = d, "embedder_detected_dims");
                            d
                        }
                        Err(e) => {
                            return Err(format!("Ollama dimension detection failed: {e}"));
                        }
                    }
                };

            tracing::info!(
                provider = "ollama",
                model = %model,
                dims,
                url = %base_url,
                "embedder_provider_configured"
            );
            let e = embed::OllamaEmbedder::new(&model, &base_url, dims);
            (Arc::new(e), model, dims)
        }
        _ => {
            // Local fastembed/ONNX model
            let model_path = env::var("BSMCP_MODEL_PATH").unwrap_or_else(|_| "/data/models".into());
            let model_name =
                env::var("BSMCP_EMBED_MODEL").unwrap_or_else(|_| DEFAULT_LOCAL_MODEL.into());

            tracing::info!(
                provider = "local",
                model = %model_name,
                cache = %model_path,
                "embedder_loading_local_model"
            );
            // shortcut: no explicit cache cleanup on failed load; hf-hub downloads to a
            // part file and renames on completion (resumes next attempt), so a partial
            // download is never mistaken for a valid cache. A corrupt-but-complete file
            // would need manual deletion of the model dir; revisit if seen in the wild.
            let (mn, mp) = (model_name.clone(), model_path.clone());
            let local = tokio::task::spawn_blocking(move || pipeline::EmbedModel::new(&mn, &mp))
                .await
                .map_err(|e| format!("model load task failed: {e}"))??;
            let dims = local.dims();
            let local = Arc::new(local);
            tracing::info!(provider = "local", dims, "embedder_local_model_ready");
            let e = embed::LocalEmbedder::new(local);
            (Arc::new(e), model_name, dims)
        }
    })
}

async fn handle_embed(
    State(state): State<Arc<AppState>>,
    Json(req): Json<EmbedRequest>,
) -> impl IntoResponse {
    let Some(loaded) = state.loaded.get() else {
        return not_ready(&state);
    };
    if req.texts.is_empty() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(json!({"error": "texts array must not be empty"})),
        )
            .into_response();
    }

    if req.texts.len() > 100 {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(json!({"error": "maximum 100 texts per request"})),
        )
            .into_response();
    }

    match loaded.embedder.embed_queries(req.texts).await {
        Ok(embeddings) => Json(json!({
            "embeddings": embeddings,
            "default_threshold": loaded.embedder.default_threshold(),
        }))
        .into_response(),
        Err(e) => {
            bsmcp_common::embed_failures::recent()
                .push(bsmcp_common::embed_failures::now_secs(), &e.to_string());
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("Embedding failed: {e}")})),
            )
                .into_response()
        }
    }
}

/// Persist which pages failed to embed (ids + fixed-vocabulary reason only).
/// Best effort: a failed write must not fail the job.
async fn record_failed_pages(index_db: &Arc<dyn IndexDb>, pr: &pipeline::PipelineResult) {
    use bsmcp_common::embed_failures as ef;
    if pr.failed_pages.is_empty() && pr.succeeded_pages.is_empty() {
        return;
    }
    let prev = match index_db.get_index_meta(ef::META_KEY).await {
        Ok(v) => v.map(|s| ef::parse(&s)).unwrap_or_default(),
        Err(_) => return,
    };
    let next = ef::apply(prev, &pr.succeeded_pages, &pr.failed_pages, ef::now_secs());
    if let Ok(json) = serde_json::to_string(&next) {
        if let Err(e) = index_db.set_index_meta(ef::META_KEY, &json).await {
            tracing::warn!(error = %e, "embedder_failed_pages_record_failed");
        }
    }
}

async fn handle_health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let loaded = state.loaded.get();
    let stats = state.db.get_stats().await.ok();
    let reranker = loaded.and_then(|l| l.reranker.as_ref()).map(|r| {
        json!({
            "provider": r.provider_name(),
            "model": r.model_name(),
        })
    });
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "role": state.role.as_str(),
        "provider": state.provider_name,
        "model": loaded.map(|l| l.model_name.as_str()),
        "dimensions": loaded.map(|l| l.embedder.dims()),
        "batch_size": BATCH_SIZE_IN_EFFECT.load(std::sync::atomic::Ordering::Relaxed),
        "load": state.status.to_json(),
        "recent_errors": bsmcp_common::embed_failures::recent()
            .snapshot()
            .iter()
            .map(|(at, kind)| json!({"at": at, "kind": kind}))
            .collect::<Vec<_>>(),
        "reranker": reranker,
        "stats": stats.map(|s| json!({
            "total_pages": s.total_pages,
            "total_chunks": s.total_chunks,
            "latest_job": s.latest_job.map(|j| json!({
                "id": j.id,
                "scope": j.scope,
                "status": j.status,
                "done_pages": j.done_pages,
                "total_pages": j.total_pages,
            })),
        })),
    }))
}

async fn handle_rerank(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RerankRequest>,
) -> impl IntoResponse {
    let Some(loaded) = state.loaded.get() else {
        return not_ready(&state);
    };
    let Some(reranker) = loaded.reranker.as_ref() else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "Reranker disabled (BSMCP_RERANK_PROVIDER unset or 'none')"})),
        )
            .into_response();
    };

    if req.query.is_empty() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(json!({"error": "query must not be empty"})),
        )
            .into_response();
    }
    if req.documents.is_empty() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(json!({"error": "documents array must not be empty"})),
        )
            .into_response();
    }
    if req.documents.len() > 200 {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(json!({"error": "maximum 200 documents per rerank request"})),
        )
            .into_response();
    }

    match reranker.rerank(req.query, req.documents).await {
        Ok(mut hits) => {
            // Sort descending by score. Stable so ties keep input order.
            hits.sort_by(|a, b| {
                b.score
                    .partial_cmp(&a.score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            if let Some(k) = req.top_k {
                hits.truncate(k);
            }
            Json(json!({
                "results": hits,
                "provider": reranker.provider_name(),
                "model": reranker.model_name(),
            }))
            .into_response()
        }
        Err(e) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("Rerank failed: {e}")})),
        )
            .into_response(),
    }
}

/// Reranker config from `BSMCP_RERANK_*`; None when unset/empty (disabled).
fn env_rerank_config() -> Option<RerankConfig> {
    let get = |k: &str| env::var(k).ok().filter(|s| !s.is_empty());
    Some(RerankConfig {
        provider: get("BSMCP_RERANK_PROVIDER")?.to_lowercase(),
        model: get("BSMCP_RERANK_MODEL"),
        api_url: get("BSMCP_RERANK_API_URL"),
        api_key: get("BSMCP_RERANK_API_KEY"),
    })
}

/// Dashboard (DB) config wins over env. A DB read/decrypt error fails closed:
/// reranking is disabled, env is NOT consulted (it could pair a stale key with
/// a different provider). Read once at startup; no hot swap.
fn choose_rerank_config(
    db: Result<Option<RerankConfig>, String>,
    env_cfg: impl FnOnce() -> Option<RerankConfig>,
) -> Option<RerankConfig> {
    match db {
        Ok(Some(c)) => Some(c),
        Ok(None) => env_cfg(),
        Err(e) => {
            tracing::error!(error = %e, "rerank_config_unreadable_reranker_disabled");
            None
        }
    }
}

/// Build a `Reranker` from the chosen config. Returns `None` when the provider
/// is unset, "none", or incomplete — `/rerank` then returns 503.
async fn init_reranker(cfg: Option<RerankConfig>) -> Option<Arc<dyn Reranker>> {
    let Some(cfg) = cfg.filter(|c| c.provider != "none") else {
        tracing::info!("reranker_disabled");
        return None;
    };
    let missing = |what: &str| {
        tracing::error!(provider = %cfg.provider, missing = what, "reranker_missing_required_config");
    };

    match cfg.provider.as_str() {
        "local" => {
            let model_path = env::var("BSMCP_MODEL_PATH").unwrap_or_else(|_| "/data/models".into());
            let model_name = cfg
                .model
                .clone()
                .unwrap_or_else(|| DEFAULT_LOCAL_RERANK_MODEL.into());
            tracing::info!(
                provider = "local",
                model = %model_name,
                cache = %model_path,
                "reranker_loading_local"
            );
            match pipeline::RerankModel::new(&model_name, &model_path) {
                Ok(m) => {
                    tracing::info!(provider = "local", "reranker_ready");
                    Some(Arc::new(rerank::LocalReranker::new(Arc::new(m))) as Arc<dyn Reranker>)
                }
                Err(e) => {
                    tracing::error!(
                        provider = "local",
                        error = %e,
                        "reranker_init_failed"
                    );
                    None
                }
            }
        }
        "voyage" => {
            let Some(api_key) = cfg.api_key.as_deref() else {
                missing("api_key");
                return None;
            };
            let model = cfg
                .model
                .clone()
                .unwrap_or_else(|| DEFAULT_VOYAGE_RERANK_MODEL.into());
            let base_url = cfg
                .api_url
                .clone()
                .unwrap_or_else(|| "https://api.voyageai.com".into());
            tracing::info!(
                provider = "voyage",
                model = %model,
                url = %base_url,
                "reranker_configured"
            );
            Some(
                Arc::new(rerank::VoyageReranker::new(api_key, &model, &base_url))
                    as Arc<dyn Reranker>,
            )
        }
        "openai" => {
            let (Some(api_key), Some(model), Some(base_url)) = (
                cfg.api_key.as_deref(),
                cfg.model.as_deref(),
                cfg.api_url.as_deref(),
            ) else {
                missing("api_key, model or api_url");
                return None;
            };
            tracing::info!(
                provider = "openai",
                model = %model,
                url = %base_url,
                "reranker_configured"
            );
            Some(
                Arc::new(rerank::OpenAIReranker::new(api_key, model, base_url))
                    as Arc<dyn Reranker>,
            )
        }
        other => {
            tracing::error!(
                provider = %other,
                "reranker_unknown_provider"
            );
            None
        }
    }
}

/// Admin overrides (issue #48) over the env defaults, re-read for every job so
/// a change applies to the next job without a restart. A failed or invalid
/// read falls back to the env defaults.
async fn effective_job_tuning(
    db: &dyn DbBackend,
    env_delay_ms: u64,
    env_batch_size: usize,
) -> (u64, usize) {
    match db.get_global_settings().await {
        Ok(g) if g.embed.validate().is_ok() => (
            g.embed.effective_delay_ms(env_delay_ms),
            g.embed.effective_batch_size(env_batch_size),
        ),
        Ok(_) => {
            tracing::error!("embed_settings_invalid_using_env_defaults");
            (env_delay_ms, env_batch_size)
        }
        Err(e) => {
            tracing::error!(error = %e, "embed_settings_read_failed_using_env_defaults");
            (env_delay_ms, env_batch_size)
        }
    }
}

/// Background job queue worker. Polls for pending embed jobs and processes them.
async fn job_queue_worker(
    db: Arc<dyn SemanticDb>,
    index_db: Arc<dyn IndexDb>,
    settings_db: Arc<dyn DbBackend>,
    embedder: Arc<dyn Embedder>,
    worker_id: String,
    model_name: String,
    dims: usize,
) {
    let poll_interval: u64 = env::var("BSMCP_EMBED_POLL_INTERVAL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5);
    let env_delay_ms: u64 = env::var("BSMCP_EMBED_DELAY_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(50);
    let env_batch_size: usize = env::var("BSMCP_EMBED_BATCH_SIZE")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(32);
    BATCH_SIZE_IN_EFFECT.store(env_batch_size, std::sync::atomic::Ordering::Relaxed);
    // BSMCP_JOB_TIMEOUT_SECS supersedes the legacy BSMCP_EMBED_JOB_TIMEOUT.
    // The new var matches the worker + reconciler naming so all three share
    // one knob; the legacy env stays as a fallback for existing deployments.
    let job_timeout: i64 = env::var("BSMCP_JOB_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .or_else(|| {
            env::var("BSMCP_EMBED_JOB_TIMEOUT")
                .ok()
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(3600);
    let failure_threshold: usize = env::var("BSMCP_EMBED_FAILURE_THRESHOLD")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(pipeline::DEFAULT_FAILURE_THRESHOLD);
    let consecutive_abort: usize = env::var("BSMCP_EMBED_CONSECUTIVE_ABORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(pipeline::DEFAULT_CONSECUTIVE_ABORT);

    let backend = BackendConfig::from_env().unwrap_or_else(|e| panic!("{e}"));
    let http_client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .build()
        .expect("Failed to build HTTP client");
    // Waiting/unreadable state is logged on change only, not every poll.
    let mut cred_state = 0u8;

    tracing::info!(
        poll_interval_s = poll_interval,
        delay_ms = env_delay_ms,
        batch_size = env_batch_size,
        job_timeout_s = job_timeout,
        failure_threshold,
        consecutive_abort,
        "embedder_job_queue_worker_started"
    );

    // Track whether we already triggered a reindex this startup (avoid double-triggers)
    let mut reindex_triggered = false;

    // Check chunk version — auto-reindex if chunking logic changed
    let current_chunk_version = bsmcp_common::chunking::CHUNK_VERSION.to_string();
    let stored_version = db.get_meta("chunk_version").await.unwrap_or(None);
    if stored_version.as_deref() != Some(&current_chunk_version) {
        tracing::info!(
            from = %stored_version.as_deref().unwrap_or("none"),
            to = %current_chunk_version,
            "embedder_chunk_version_changed"
        );
        trigger_clean_reindex(&db, dims).await;
        db.set_meta("chunk_version", &current_chunk_version)
            .await
            .ok();
        reindex_triggered = true;
    }

    // Check model or dimension change — auto-reindex if either changed
    let stored_model = db.get_meta("embed_model").await.unwrap_or(None);
    let stored_dims = db.get_meta("embed_dims").await.unwrap_or(None);
    let dims_str = dims.to_string();
    let model_changed = stored_model.as_deref() != Some(&model_name);
    let dims_changed = stored_dims.as_deref().is_some_and(|d| d != dims_str);
    if !reindex_triggered && (model_changed || dims_changed) {
        if model_changed {
            tracing::info!(
                from = %stored_model.as_deref().unwrap_or("none"),
                to = %model_name,
                "embedder_model_changed"
            );
        } else {
            tracing::info!(
                from = %stored_dims.as_deref().unwrap_or("?"),
                to = dims,
                "embedder_dims_changed"
            );
        }
        trigger_clean_reindex(&db, dims).await;
        reindex_triggered = true;
    }

    // Store current model metadata
    db.set_meta("embed_model", &model_name).await.ok();
    db.set_meta("embed_dims", &dims.to_string()).await.ok();

    // Auto-embed on startup if requested (and not already triggered above)
    if !reindex_triggered {
        let embed_on_startup = env::var("BSMCP_EMBED_ON_STARTUP").unwrap_or_default();
        if embed_on_startup == "true" || embed_on_startup == "clean" {
            if embed_on_startup == "clean" {
                match db.clear_all_embeddings().await {
                    Ok(()) => tracing::info!("embedder_cleared_all_embeddings"),
                    Err(e) => tracing::error!(error = %e, "embedder_clear_embeddings_failed"),
                }
            }
            match db.create_embed_job("all").await {
                Ok((job_id, true)) => tracing::info!(job_id, "embedder_auto_queued_full_job"),
                Ok((_, false)) => tracing::info!("embedder_auto_embed_skipped_active"),
                Err(e) => tracing::error!(error = %e, "embedder_auto_embed_queue_failed"),
            }
        }
    }

    loop {
        // Expire stale jobs before claiming
        if let Ok(expired) = db.expire_stale_jobs(job_timeout).await {
            if expired > 0 {
                tracing::warn!(
                    expired,
                    timeout_s = job_timeout,
                    "embedder_expired_stale_jobs"
                );
            }
        }

        // Credentials are resolved before claiming, so a job is never claimed
        // without them; an in-flight job keeps the client it started with.
        let step = creds::claim_with_creds(
            settings_db.as_ref(),
            creds::env_pair(&["BSMCP_EMBED_TOKEN_ID"], &["BSMCP_EMBED_TOKEN_SECRET"]),
            |id, secret| {
                let (backend, http, db, worker_id) = (&backend, &http_client, &db, &worker_id);
                async move {
                    (
                        backend.client(&id, &secret, http.clone()),
                        db.claim_next_job(worker_id).await,
                    )
                }
            },
        )
        .await;
        let (client, claimed) = match step {
            creds::Step::Claimed(x) => {
                cred_state = 0;
                x
            }
            creds::Step::Waiting => {
                if cred_state != 1 {
                    tracing::warn!("embedder_waiting_for_bookstack_credentials");
                    cred_state = 1;
                }
                tokio::time::sleep(Duration::from_secs(poll_interval)).await;
                continue;
            }
            creds::Step::Unreadable(e) => {
                if cred_state != 2 {
                    tracing::error!(error = %e, "embedder_bookstack_credentials_unreadable");
                    cred_state = 2;
                }
                tokio::time::sleep(Duration::from_secs(poll_interval)).await;
                continue;
            }
        };

        match claimed {
            Ok(Some(job)) => {
                tracing::info!(job_id = job.id, scope = %job.scope, "embedder_job_claimed");
                let (delay_ms, batch_size) =
                    effective_job_tuning(settings_db.as_ref(), env_delay_ms, env_batch_size).await;
                BATCH_SIZE_IN_EFFECT.store(batch_size, std::sync::atomic::Ordering::Relaxed);
                let result = pipeline::run_pipeline(
                    &db,
                    &embedder,
                    client.as_ref(),
                    job.id,
                    &job.scope,
                    delay_ms,
                    batch_size,
                    consecutive_abort,
                )
                .await;
                match result {
                    Ok(pr) => {
                        let failed_count = pr.failed_pages.len();
                        record_failed_pages(&index_db, &pr).await;

                        if failed_count >= failure_threshold || pr.aborted {
                            // Systemic failure — mark job as failed, don't auto-requeue
                            let sample_errors: Vec<String> = pr
                                .failed_pages
                                .iter()
                                .take(3)
                                .map(|(pid, e)| format!("page {pid}: {e}"))
                                .collect();
                            let err_msg = format!(
                                "{failed_count} pages failed (aborted={}). Sample errors: {}",
                                pr.aborted,
                                sample_errors.join("; ")
                            );
                            tracing::error!(job_id = job.id, error = %err_msg, "embedder_job_failed");
                            if let Err(e) = db.complete_job(job.id, Some(&err_msg)).await {
                                tracing::error!(
                                    job_id = job.id,
                                    error = %e,
                                    "embedder_complete_job_failed"
                                );
                            }
                        } else if failed_count > 0 {
                            // Partial failure — mark job complete, queue retries for failed pages
                            if let Err(e) = db.complete_job(job.id, None).await {
                                tracing::error!(
                                    job_id = job.id,
                                    error = %e,
                                    "embedder_complete_job_failed"
                                );
                            }
                            tracing::warn!(
                                job_id = job.id,
                                failed_count,
                                "embedder_job_partial_failure_retrying"
                            );
                            for (page_id, err) in &pr.failed_pages {
                                let scope = format!("page:{page_id}");
                                match db.create_embed_job(&scope).await {
                                    Ok((retry_id, true)) => {
                                        tracing::info!(
                                            retry_job_id = retry_id,
                                            page_id,
                                            error = %err,
                                            "embedder_retry_queued"
                                        );
                                    }
                                    Ok((_, false)) => {
                                        tracing::debug!(page_id, "embedder_retry_already_queued");
                                    }
                                    Err(e) => {
                                        tracing::error!(
                                            page_id,
                                            error = %e,
                                            "embedder_retry_queue_failed"
                                        );
                                    }
                                }
                            }

                            // Still recompute relationships for the pages that succeeded
                            if pr.succeeded > 0 {
                                tracing::info!("embedder_computing_similar_pages");
                                match db.compute_similar_pages(5, 0.65).await {
                                    Ok(n) => {
                                        tracing::info!(count = n, "embedder_similar_pages_stored")
                                    }
                                    Err(e) => tracing::error!(
                                        error = %e,
                                        "embedder_similar_pages_failed"
                                    ),
                                }
                            }
                        } else {
                            // Full success
                            if let Err(e) = db.complete_job(job.id, None).await {
                                tracing::error!(
                                    job_id = job.id,
                                    error = %e,
                                    "embedder_complete_job_failed"
                                );
                            }
                            tracing::info!(
                                job_id = job.id,
                                pages = pr.succeeded,
                                "embedder_job_completed"
                            );

                            // Recompute similar-page relationships after any embedding job
                            tracing::info!("embedder_computing_similar_pages");
                            match db.compute_similar_pages(5, 0.65).await {
                                Ok(n) => tracing::info!(count = n, "embedder_similar_pages_stored"),
                                Err(e) => tracing::error!(
                                    error = %e,
                                    "embedder_similar_pages_failed"
                                ),
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(job_id = job.id, error = %e, "embedder_job_failed");
                        if let Err(e2) = db.complete_job(job.id, Some(&e)).await {
                            tracing::error!(
                                job_id = job.id,
                                error = %e2,
                                "embedder_complete_job_failed"
                            );
                        }
                    }
                }
            }
            Ok(None) => {
                // No pending jobs, sleep
                tokio::time::sleep(Duration::from_secs(poll_interval)).await;
            }
            Err(e) => {
                tracing::error!(error = %e, "embedder_job_queue_poll_error");
                tokio::time::sleep(Duration::from_secs(poll_interval)).await;
            }
        }
    }
}

/// Clear all embeddings, adjust pgvector column dimension, and queue a full reindex.
async fn trigger_clean_reindex(db: &Arc<dyn SemanticDb>, dims: usize) {
    match db.clear_all_embeddings().await {
        Ok(()) => tracing::info!("embedder_cleared_all_embeddings"),
        Err(e) => tracing::error!(error = %e, "embedder_clear_embeddings_failed"),
    }
    match db.alter_embedding_dimension(dims).await {
        Ok(()) => tracing::info!(dims, "embedder_alter_dim_set"),
        Err(e) => tracing::error!(error = %e, "embedder_alter_dim_failed"),
    }
    match db.create_embed_job("all").await {
        Ok((job_id, true)) => tracing::info!(job_id, "embedder_auto_queued_full_job"),
        Ok((_, false)) => tracing::info!("embedder_reindex_job_already_active"),
        Err(e) => tracing::error!(error = %e, "embedder_reindex_queue_failed"),
    }
}

#[cfg(test)]
mod role_tests {
    use super::*;

    /// `Role::as_str` round-trips to the string an operator typed.
    /// Surfaced on `/health.role` so curl-based deploy verification can
    /// confirm the role flag actually took effect.
    #[test]
    fn role_as_str_round_trip() {
        assert_eq!(Role::Embedder.as_str(), "embedder");
        assert_eq!(Role::Worker.as_str(), "worker");
        assert_eq!(Role::Both.as_str(), "both");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_is_503_until_loaded_then_200() {
        let status = ready::LoadStatus::new();
        let (code, body) = ready_response(false, &status);
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body.0["state"], "loading");
        let (code, _) = ready_response(true, &status);
        assert_eq!(code, StatusCode::OK);
    }

    /// Issue #48 — overrides apply to the very next call (= next job) with no
    /// restart, an unset value falls back to env, an invalid stored value is
    /// ignored.
    #[tokio::test]
    async fn job_tuning_rereads_settings_each_call() {
        let path = std::env::temp_dir().join(format!("bsmcp-emb48-{}.db", uuid::Uuid::new_v4()));
        let db =
            bsmcp_db_sqlite::SqliteDb::open(&path, "test-encryption-key-thirty-two-chars-long");
        assert_eq!(effective_job_tuning(&db, 50, 32).await, (50, 32));
        let mut g = db.get_global_settings().await.unwrap();
        g.embed.batch_size = Some(4);
        g.embed.delay_ms = Some(0);
        db.save_global_settings(&g, "h").await.unwrap();
        assert_eq!(effective_job_tuning(&db, 50, 32).await, (0, 4));
        g.embed.batch_size = Some(9);
        db.save_global_settings(&g, "h").await.unwrap();
        assert_eq!(effective_job_tuning(&db, 50, 32).await, (0, 9));
        g.embed.batch_size = Some(0); // bypassed validation: must not be trusted
        db.save_global_settings(&g, "h").await.unwrap();
        assert_eq!(effective_job_tuning(&db, 50, 32).await, (50, 32));
        drop(db);
        std::fs::remove_file(&path).ok();
    }

    /// DB config > env; no DB config -> env; unreadable DB config fails closed
    /// (None, env never consulted); a saved change is picked up only by a fresh
    /// startup read, i.e. the running provider is not swapped.
    #[tokio::test]
    async fn rerank_config_selection_db_over_env_fail_closed_and_restart_only() {
        let path = std::env::temp_dir().join(format!("bsmcp-rerank-sel-{}.db", std::process::id()));
        let db = bsmcp_db_sqlite::SqliteDb::open(&path, "0123456789abcdef0123456789abcdef-one");
        let envc = || {
            Some(RerankConfig {
                provider: "local".into(),
                ..Default::default()
            })
        };
        // Nothing stored: env.
        let started = choose_rerank_config(db.get_rerank_config().await, envc);
        assert_eq!(started.as_ref().unwrap().provider, "local");
        // Dashboard save: the startup-time choice (provider object) is unchanged...
        let saved = RerankConfig {
            provider: "voyage".into(),
            api_key: Some("k".into()),
            ..Default::default()
        };
        db.save_rerank_config(&saved).await.unwrap();
        assert_eq!(started.unwrap().provider, "local");
        // ...and the next startup uses it, ignoring env.
        let next = choose_rerank_config(db.get_rerank_config().await, envc);
        assert_eq!(next, Some(saved));
        // Wrong encryption key: disabled, env not used.
        let wrong = bsmcp_db_sqlite::SqliteDb::open(&path, "0123456789abcdef0123456789abcdef-two");
        let r = choose_rerank_config(wrong.get_rerank_config().await, || {
            panic!("env must not be consulted")
        });
        assert!(r.is_none());
        // Missing provider key with an external provider builds no reranker.
        let r = init_reranker(Some(RerankConfig {
            provider: "voyage".into(),
            ..Default::default()
        }))
        .await;
        assert!(r.is_none());
        drop((db, wrong));
        std::fs::remove_file(&path).ok();
    }
}
