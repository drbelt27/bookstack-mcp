# BookStack MCP Server

Rust MCP server that bridges Claude to a BookStack instance via SSE and Streamable HTTP transports. Organized as a Cargo workspace with pluggable database backends and a separate embedder service.

> Build, branching, CI/CD, versioning, and contributor workflow live in [DEVELOPMENT.md](DEVELOPMENT.md). This file is the architectural map and project-shape context for AI agents working in the codebase.

## Architecture

```
crates/
  bsmcp-common/          Shared types, traits, config
    src/lib.rs           Re-exports
    src/config.rs        Env var parsing, DbBackendType
    src/db.rs            DbBackend + SemanticDb + IndexDb traits (async)
    src/types.rs         PageMeta, ChunkData, EmbedJob, MarkovBlanket, SearchHit, etc.
    src/settings.rs      GlobalSettings (server-wide config) + token-hash helper
    src/chunking.rs      Markdown chunking (heading-aware, ~500 token chunks)
    src/vector.rs        BLOB↔embedding conversion, cosine similarity
    src/acl.rs           Per-page ACL resolution against BookStack permissions
    src/backend.rs       Backend trait (the content API the dispatcher, ACL path,
                         embedder and worker call), BackendKind/BackendConfig
                         (BSMCP_BACKEND selection), impl for BookStackClient
    src/bookstack.rs     BookStackClient — the BookStack implementation
    src/libstack.rs      LibStackClient — LibStack implementation; nested
                         collections → shelf/book/chapter by depth, UUID → i64
                         id bridge, error-envelope translation
    src/rate_limit.rs    Token-bucket rate limiter

  bsmcp-db-sqlite/       SQLite backend
    src/lib.rs           impl DbBackend + SemanticDb + IndexDb for SqliteDb
                         rusqlite wrapped in spawn_blocking for async
                         Brute-force cosine scan for vector search

  bsmcp-db-postgres/     PostgreSQL + pgvector backend
    src/lib.rs           impl DbBackend + SemanticDb + IndexDb for PostgresDb
                         sqlx async driver
                         HNSW index for vector search (embedding <=> operator)
                         FOR UPDATE SKIP LOCKED for concurrent job queue

  bsmcp-server/          MCP server binary
    src/main.rs          Axum server, routes, env config, CORS, db backend selection, auto-migration
    src/sse.rs           SSE session management, Streamable HTTP, multi-user auth
    src/mcp.rs           MCP protocol handler, tool definitions, tool execution
    src/oauth.rs         OAuth 2.1 + refresh tokens, login form, token exchange
    src/semantic.rs      Semantic search (calls embedder /embed, queries db), webhook handler
    src/admin_ui.rs      Shared admin shell: page() layout + NAV list, respond()
                         (strict CSP + security headers), /assets/admin.css route.
                         New admin pages add a NAV row; see DESIGN.md (no inline
                         script/style, ever)
    src/admin.css        The one admin stylesheet (tokens on :root, light/dark)
    src/update_check.rs  Cached GitHub latest-release check (6 h, BSMCP_UPDATE_CHECK=false
                         disables) -> notice banner in the admin shell
    src/stats.rs         Admin /stats page + in-memory 24h hourly search counters
                         (numbers only, reset on restart)
    src/status_ui.rs     /status body (summary + job tables)
    src/settings_ui.rs   Browser-based /settings form (local-admin cookie)
    src/local_admin.rs   Local admin account: setup (BSMCP_ADMIN_SETUP_CODE), Argon2id
                         login, OTP/recovery, sessions + DB epoch, admin_gate,
                         `admin reset` host-only CLI
    src/admin_2fa.rs     TOTP/base32/recovery/QR primitives + legacy `admin-2fa reset` CLI
    src/login_guard.rs   Per-IP login rate limit + backoff, client-IP resolution
                         (BSMCP_TRUSTED_PROXIES), /settings kill switch + allowlist,
                         secret-free login audit events
    src/stdio.rs         `--stdio` mode: MCP over stdin/stdout, env-var creds
                         (BSMCP_BOOKSTACK_TOKEN_ID/SECRET), no DB/port/key;
                         hides `directory` + `prepare_upload` from tools/list
    src/webhook_health.rs Admin /webhooks page: health states, self-test, setup snippets
    src/staging.rs       File staging for upload_image / upload_attachment
    src/migrate.rs       SQLite → PostgreSQL migration tool

  bsmcp-embedder/        Embedder + reconciliation worker binary
                         (folded in v0.13.0; closes #56). Role-selected
                         at run-time via --role={embedder|worker|both}
                         (CLI flag, primary) or BSMCP_ROLE env (fallback).
                         Default: embedder.
    src/main.rs          Role dispatcher + embedder body (provider
                         selection, HTTP /embed + /rerank + /health,
                         job queue worker) + worker body (token + delta
                         interval wiring, IndexWorker spawn).
    src/embed.rs         Embedder trait + implementations (LocalEmbedder, OllamaEmbedder, OpenAIEmbedder)
    src/pipeline.rs      Embedding pipeline (fetch pages, chunk, embed, store)
    src/worker.rs        IndexWorker — owns the index_jobs queue. Initial
                         full walk on cold start, polls for webhook + cron
                         jobs, runs the periodic delta walk + lifecycle
                         housekeeper across index_jobs and embed_jobs.
                         Same database as the server (server's webhook
                         handler enqueues; worker role consumes).
```

**Two transports:**
1. **SSE (MCP 2024-11-05):** Client connects GET `/mcp/sse` with Bearer token -> validates -> creates session -> client sends JSON-RPC to `/mcp/messages/?sessionId=<id>` -> response via SSE event.
2. **Streamable HTTP (MCP 2025-03-26 → 2025-11-25):** Client POSTs JSON-RPC to `/mcp` (alias of `/mcp/sse`, both kept; Origin checked against the public domain + `BSMCP_ALLOWED_ORIGINS`, `MCP-Protocol-Version` validated, version negotiated on initialize) with Bearer token -> validates -> returns JSON response directly. Used by claude.ai.

**Key patterns:**
- Tool definitions use helper fns: `tool()`, `paginated_schema()`, `id_schema()`, `name_desc_schema()`, `update_schema()`
- `bookstack.rs` has 4 HTTP methods (`get`, `post`, `put`, `delete`) that all follow the same pattern
- Sessions stored in `Arc<RwLock<HashMap<String, Session>>>` with 30s cleanup loop
- Database operations go through `dyn DbBackend` / `dyn SemanticDb` / `dyn IndexDb` trait objects
- Server selects backend at startup via `BSMCP_DB_BACKEND` env var
- Content operations go through `Arc<dyn Backend>` (`bsmcp_common::backend`); `BSMCP_BACKEND=bookstack|libstack` picks `BookStackClient` or `LibStackClient` at startup (`BackendConfig::from_env`), and `AppState::backend_client` mints one per session

**Semantic search flow:**

`semantic_search` accepts `mode: "standard" | "rerank" | "precision"`. Schema default is `"standard"` for backward compat (instances without `BSMCP_RERANK_PROVIDER` configured fall through cleanly), but **the tool description and initialize-instructions blurb both push callers toward `mode: "precision"`** — it runs ~1s faster than standard on typical queries and the cross-encoder picks better hits than the heuristic blend. Standard is positioned as the "wider sweep" option (more results, blanket-adjacent pages). All three modes return the same JSON shape so a caller can A/B by swapping the mode value on the same query.

1. Server receives `semantic_search` tool call.
2. Server POSTs query text to embedder's `/embed` endpoint → query embedding.
3. Server calls `db.vector_search()` → SQLite does brute-force cosine, PostgreSQL uses pgvector HNSW. Candidate pool is `limit*2` for standard/rerank, `limit*5` for precision.
4. Server filters hits by per-page ACL via BookStack's API (`filter_by_permission`).
5. Mode-specific ranking step:
   - **Standard:** `db.get_markov_blanket()` for contextual relationships → vector + keyword + blanket-boost blend → top-N.
   - **Rerank:** standard pipeline produces the top-N, then a cross-encoder pass via `/rerank` re-orders just those N. Cheap refinement (~10-30ms for N≤50). The candidate selection is unchanged; only the final ordering changes.
   - **Precision:** wider pool, no blend. The cross-encoder is the ranker of record — picks the best chunk per page, POSTs `(query, [doc])` to `/rerank`, uses the score directly. `hybrid` is forced false in this mode.
6. Returns ranked results with content snippets, per-result `scoring` breakdown (`vector` / `keyword` / `blanket_boost` / `rerank` when applicable), and (in verbose mode) full Markov-blanket context.

Both `rerank` and `precision` modes require `BSMCP_RERANK_PROVIDER` configured on the embedder. Without it, `/rerank` returns 503 and the call surfaces a clear error so the caller can retry with `mode: "standard"`.

**Embedding flow:**
1. `reembed` tool or webhook inserts a job into `embed_jobs` table
2. Embedder polls `embed_jobs` for pending jobs
3. Embedder fetches pages from BookStack API, chunks content, generates embeddings
4. Embedder stores chunks + embeddings in database, updates job progress

## Environment Variables

All prefixed `BSMCP_`. See `.env.example` for full list. Key ones:

**Server:**
- `BSMCP_BACKEND` — `bookstack` (default) or `libstack`
- `BSMCP_BOOKSTACK_URL` (required on bookstack) — where the server dials the BookStack API; may be an internal host
- `BSMCP_LIBSTACK_URL` (required on libstack) / `BSMCP_LIBSTACK_PUBLIC_URL` — the same pair for LibStack
- `BSMCP_BOOKSTACK_PUBLIC_URL` — browser-reachable BookStack URL for all human-facing links (defaults to `BSMCP_BOOKSTACK_URL`; must be set when the API URL is internal-only, or emitted links are dead)
- `BSMCP_ENCRYPTION_KEY` (required, 32+ chars)
- `BSMCP_DB_BACKEND` — `sqlite` (default) or `postgres`
- `BSMCP_DATABASE_URL` — PostgreSQL connection string (required if postgres)
- `BSMCP_DB_PATH` — SQLite path (default: `/data/bookstack-mcp.db`)
- `BSMCP_PUBLIC_DOMAIN` (for OAuth redirect URLs)
- `BSMCP_SEMANTIC_SEARCH` — `true` to enable semantic tools
- `BSMCP_EMBEDDER_URL` — embedder HTTP endpoint (default: `http://bsmcp-embedder:8081`)
- `BSMCP_WEBHOOK_SECRET` — constant-time verified webhook secret
- `BSMCP_UPDATE_CHECK` — `false` disables the GitHub latest-release check behind the admin update notice (default on; air-gapped installs should set it)

**Embedder:**
- `BSMCP_EMBED_TOKEN_ID` / `BSMCP_EMBED_TOKEN_SECRET` — BookStack API token for crawling
- `BSMCP_EMBED_PROVIDER` — `local` (default ONNX), `ollama`, `openai`
- `BSMCP_EMBED_MODEL` — model name (default per provider)
- `BSMCP_EMBED_API_KEY` — API key (openai provider only)
- `BSMCP_EMBED_API_URL` — base URL for ollama/openai
- `BSMCP_EMBED_DIMS` — embedding dimensions (auto-detected for ollama)
- `BSMCP_EMBED_BATCH_SIZE`, `BSMCP_EMBED_DELAY_MS` — performance tuning

## Settings UI (`/settings`)

Browser-based admin config page. Gated by the local admin account (`/admin/setup` with `BSMCP_ADMIN_SETUP_CODE`, then `/admin/login`: password + OTP); cookie `__Host-bsmcp_admin`, 8h, in-memory with a DB epoch. A BookStack token never grants admin access; `/authorize` never issues a settings cookie. Upgrade steps: docs/MIGRATION.md.

The page is admin-only — non-admin saves silently drop every field. Surfaces only the precision-cascade pool multipliers + named-scopes (`kb_scopes_json`) map from issue #80. There is no global indexed-shelves cut: the worker walks every visible shelf on every full walk (issue #122), and per-call scoping via `semantic_search`'s `shelf_ids` / `book_ids` / `chapter_ids` / `page_ids` / `scopes` params (issue #80) is the only scope surface. The v0.12.x `hive_shelf_id` + `user_journals_shelf_id` config and the v0.13.0-RC `indexed_shelves` interim are both gone.

**Embedder section (issue #48, admin-only, also hidden from non-admin GETs).** Overrides for `BSMCP_EMBED_BATCH_SIZE` (1-512), `BSMCP_EMBED_DELAY_MS` (0-60000), `BSMCP_EMBED_API_URL` (http/https, no userinfo) and a write-only `BSMCP_EMBED_API_KEY`. Stored in `global_settings` (`embed_settings_json`; the key in `embed_api_key_enc`, AES-GCM under `BSMCP_ENCRYPTION_KEY`, never returned, UI shows set/unset). Env values stay the defaults; a blank field reverts to them. The embedder re-reads batch size + delay via `effective_job_tuning` before every job (no restart); API URL + key are applied only at embedder start (provider objects are built once, restart needed). Provider, model, dims, reranker and `BSMCP_ENCRYPTION_KEY` stay env-only. Saves go through the same Origin, session, admin and 2FA fresh-OTP gates as every other field; each save writes a `bsmcp_audit` event with field names only.

There is no MCP write path for global settings — they must be configured via `/settings` by an admin. Per-user settings have been removed; the server holds no per-caller state beyond OAuth tokens.

## Auth-gated `/status`

The status page (and `/stats`, `/webhooks`, job-cancel routes) requires the local admin session cookie; Bearer tokens are refused. Unauthenticated requests get a 401 with a link to `/admin/login`.

## Implemented Tools (59 BookStack + 3 semantic = 62; +3 collection tools on LibStack)

- **search_content** - Full-text search with BookStack query operators
- **semantic_search** - Natural language vector search (when semantic enabled)
- **reembed** - Trigger re-embedding of all pages (when semantic enabled)
- **embedding_status** - Check semantic index status (when semantic enabled)
- **Shelves** - list, get, create, update (assign books), delete (5)
- **Books** - list, get, create, update, delete (5)
- **Chapters** - list, get, create, update (move between books), delete (5)
- **Pages** - list, get, create, update (move between chapters/books), delete (5)
- **Page edits (partial)** - edit_page, append_to_page, replace_section, insert_after (4)
- **Move** - move_page, move_chapter, move_book_to_shelf (3) - dedicated move operations
- **Attachments** - list, get, create, upload, update, delete (6)
- **Staging** - prepare_upload (1) - create a staging slot for local-file uploads
- **Exports** - export_page, export_chapter, export_book (3) - markdown, plaintext, or html
- **Comments** - list, get, create, update, delete (5)
- **Recycle Bin** - list, restore, destroy (3)
- **Users** - list, get (2) - read-only
- **Audit Log** - list (1)
- **System** - get_system_info (1)
- **Image Gallery** - list, get, upload, update, delete (5)
- **Content Permissions** - get, update (2)
- **Roles** - list, get (2) - read-only

## Not Implemented

- **Imports** - ZIP file handling doesn't work well over MCP text protocol.
- **User/Role CRUD** - Creating/deleting users/roles is admin-level; read-only is sufficient.
- **PDF/ZIP export** - Binary formats can't be returned as MCP text content.

## Adding a New Tool

1. **backend.rs** - Add the method to the `Backend` trait; implement it on `BookStackClient` (bookstack.rs, delegating to an inherent method) and on `LibStackClient` (libstack.rs — or return `not_available` if LibStack has no counterpart)
2. **mcp.rs** - Add match arm in `execute_tool()`, add tool def in `tool_definitions()`, update the `tools_list_*` test set
3. Use existing helpers: `arg_str`, `arg_i64`, `arg_i64_required`, `arg_str_default`, `filter_update_fields`, `format_json`

For GET endpoints that need a raw text response (like export), add a `get_text()` method to `BookStackClient` that returns `String` instead of `Value`.

## OAuth / Claude Desktop Custom Connector

The server implements OAuth 2.1 (authorization code + PKCE) with a browser-based login form for BookStack API token authentication.

**MCP endpoint URL:** `https://your-host/mcp/sse` (must include the `/mcp/sse` path)

**OAuth endpoints:**
- `GET /.well-known/oauth-authorization-server` — RFC 8414 metadata (MCP 2025-03-26)
- `GET /.well-known/oauth-protected-resource` — RFC 9728 metadata (MCP 2025-06-18)
- `GET /authorize` — Serves login form for API token entry
- `POST /authorize` — Validates token against BookStack, issues auth code
- `POST /token` — Token exchange

**Two auth flows:**
1. **Form-based (primary):** Claude opens /authorize → user enters BookStack API token → server validates → stores credentials with auth code → redirects → code exchange issues access token.
2. **Legacy Bearer:** `Authorization: Bearer token_id:token_secret` on SSE/messages endpoints (Claude Code direct connection).

## Second Brain (Hindsight)

- Project memory lives in Hindsight bank `bookstack-mcp`; cross-project rules and the skill catalogue live in `claude-code-setup`. Always pass `bank_id` explicitly.
- On session start: recall `claude-code-setup` for shared rules, then recall `bookstack-mcp` for current state. Prefer the most recent verified entry; never reload an entry marked `deprecato` as active.
- After a significant change or test: record decisions, fixes and verified results (commit, version, date) in `bookstack-mcp`, then re-read to confirm. Mark replaced facts `deprecato` instead of deleting; delete or invalidate only on explicit user confirmation.
- Never store secrets, tokens or customer data in memory.
- Local verification on Windows: `powershell -File .claude\toolchain\run-gate.ps1` runs the same four checks as `verify-pr.yml` (toolchain is project-local, gitignored).
