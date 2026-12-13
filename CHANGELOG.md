# Changelog

Notable changes to this maintained continuation of BookStack MCP are recorded here. Workspace versions are not necessarily published GitHub Releases. See the [migration guide](docs/MIGRATION.md) before upgrading.

## Unreleased

## 0.17.0 — 2026-12-13

Admin hardening and dashboard. Existing installations need no configuration change; see [From v0.16.x to v0.17.0](docs/MIGRATION.md#from-v016x-to-v0170).

- Fix `BSMCP_EMBED_BATCH_SIZE` being ignored by the embedder (issue #41, PR [#42](https://github.com/drbelt27/bookstack-mcp/pull/42)) and split paragraphs longer than the chunk limit (issue #43, PR [#43](https://github.com/drbelt27/bookstack-mcp/pull/43)).
- Harden `/authorize` and `/settings`: per-IP login rate limit with backoff, `BSMCP_TRUSTED_PROXIES`, `BSMCP_SETTINGS_ENABLED`, `BSMCP_SETTINGS_ALLOWED_IPS` and secret-free login audit events (PR [#51](https://github.com/drbelt27/bookstack-mcp/pull/51)). Behind a reverse proxy set `BSMCP_TRUSTED_PROXIES`, otherwise all clients share the proxy address.
- Add optional TOTP two-factor for the `/settings` login (`BSMCP_ADMIN_2FA=off|optional|required`, default `off`), recovery codes and the offline `bsmcp-server admin-2fa reset` (PR [#54](https://github.com/drbelt27/bookstack-mcp/pull/54)).
- Add the admin dashboard shell with navigation, strict CSP and one stylesheet (PR [#52](https://github.com/drbelt27/bookstack-mcp/pull/52)), an admin Statistics page, `/stats` (PRs [#55](https://github.com/drbelt27/bookstack-mcp/pull/55), [#58](https://github.com/drbelt27/bookstack-mcp/pull/58)), and a webhook health page with self-test and proxy setup snippets, `/webhooks` (PR [#53](https://github.com/drbelt27/bookstack-mcp/pull/53)).
- Manage embedder batch size, delay, API URL and API key from `/settings` (PR [#57](https://github.com/drbelt27/bookstack-mcp/pull/57)).
- Show a notice in the admin pages when a newer GitHub release exists. This makes one anonymous `GET` to `api.github.com` every 6 hours; `BSMCP_UPDATE_CHECK=false` disables it (PR [#56](https://github.com/drbelt27/bookstack-mcp/pull/56)).
- Security: `/stats` and `/webhooks` require the settings-cookie session; a Bearer API token alone is refused. With `BSMCP_SETTINGS_ENABLED=false` no settings session can be issued, so these two pages become unavailable (they used to work with a Bearer token); this is intentional.
- The compose files now forward the new variables (`BSMCP_ADMIN_2FA`, `BSMCP_TRUSTED_PROXIES`, `BSMCP_SETTINGS_ENABLED`, `BSMCP_SETTINGS_ALLOWED_IPS`, `BSMCP_UPDATE_CHECK`, `BSMCP_ALLOWED_ORIGINS`, `BSMCP_MAX_SESSIONS_PER_TOKEN`, `BSMCP_STRUCTURE_CACHE_TTL_SECS`, `BSMCP_INDEX_DELETION_SWEEP_SECONDS`). Docs: proxy and allowlist guidance, access token default (30 days), backup and restore wording, what the SQLite to PostgreSQL migration does not copy.

Known limits:

- `/status` and the job-cancel routes still accept a Bearer API token alone, so a leaked token can read `/status` and cancel jobs even with 2FA on.
- In `optional` and `required` mode the first enrolment is protected only by the API token until an admin enrols; there is no offline provisioning command.
- Embedder API URL and key changed in the UI take effect only after an embedder restart.
- PostgreSQL support for the new tables is covered by compile checks and integration smoke only; SQLite carries the full test coverage.
- The SQLite to PostgreSQL migrator does not copy refresh tokens, global settings, 2FA state, index jobs or index metadata.

## 0.16.1 — 2026-12-01

- Clarify six MCP mutation tool descriptions: effects, return values, when to use related tools, permission-change risks, and LibStack limitations. Tool names, schemas, count and execution are unchanged (PR [#39](https://github.com/drbelt27/bookstack-mcp/pull/39)).
- Document the Glama 0.16.0 build configuration that successfully compiled the server and discovered its tools (PR [#38](https://github.com/drbelt27/bookstack-mcp/pull/38)).

## 0.16.0 — 2026-11-29

Multi-transport: native STDIO, Streamable HTTP, simpler distribution. Existing installations need no configuration change.

- Add `bsmcp-server --stdio`: MCP over stdin/stdout for a single local user, no Docker, database, HTTP port or encryption key. Credentials come from `BSMCP_BOOKSTACK_URL`, `BSMCP_BOOKSTACK_TOKEN_ID` and `BSMCP_BOOKSTACK_TOKEN_SECRET` (never argv; no fallback to the embedder token). Every call runs with the user's own BookStack permissions. `tools/list` works without credentials and hides `directory` and `prepare_upload`; `tools/call` is refused until configured; semantic search is off. stdout carries protocol messages only, logs go to stderr (PRs [#29](https://github.com/drbelt27/bookstack-mcp/pull/29), [#35](https://github.com/drbelt27/bookstack-mcp/pull/35)).
- Add the `/mcp` Streamable HTTP endpoint (`/mcp/sse` is unchanged). `initialize` now negotiates 2025-11-25, 2025-06-18, 2025-03-26 or 2024-11-05; an unsupported `MCP-Protocol-Version` header gets 400; a browser `Origin` that is not the public domain, loopback or listed in `BSMCP_ALLOWED_ORIGINS` gets 403 (check active once `BSMCP_PUBLIC_DOMAIN` or `BSMCP_INTERNAL_DOMAIN` is set). Add `ping` (PR [#30](https://github.com/drbelt27/bookstack-mcp/pull/30)).
- `docker run -i IMAGE --stdio` works on the existing server image. Release archives get a `.sha256` file and a build provenance attestation, native binaries are smoke-tested on their runners, and a path-filtered CI job smoke-tests the image (PR [#32](https://github.com/drbelt27/bookstack-mcp/pull/32)).
- Add the Glama badge, `server.json` for the MCP Registry, the registry image label and a catalog guide (PRs [#33](https://github.com/drbelt27/bookstack-mcp/pull/33), [#35](https://github.com/drbelt27/bookstack-mcp/pull/35)).
- Document three install paths (native, Docker STDIO, self-hosted) and client setup (PR [#34](https://github.com/drbelt27/bookstack-mcp/pull/34)).
- Fix the webhook proxy guide: the proxy must add `X-Webhook-Secret` only for requests from BookStack itself (loopback), otherwise the secret authenticates every caller on the Internet.

## 0.15.0 — 2026-11-28 (development)

Installation, diagnostics and resilience.

- Add `bsmcp-server doctor [--json]`: PASS/WARN/FAIL/SKIP checks for config, database, backend reachability (per IP family), internet egress, OAuth metadata, embedder and the technical token's permissions. Checked facts are separated from hypotheses; no secret is printed (PR [#19](https://github.com/drbelt27/bookstack-mcp/pull/19)).
- Add `scripts/install.sh` (interactive or `--yes`, idempotent, never regenerates existing secrets, quotes `.env` values safely, prints reverse-proxy snippets, touches no firewall or proxy) and `scripts/update.sh` (backup first, selective service update, rollback that prints restore commands and never `down -v`) (PR [#18](https://github.com/drbelt27/bookstack-mcp/pull/18)).
- The embedder no longer panics and crash-loops when the model download fails: it binds first, retries with backoff and jitter, and reports `loading`/`ready`/`degraded`. `/health` stays liveness, new `/ready` is readiness; `semantic_search` returns a clear temporary-unavailable error while other tools keep working (PR [#20](https://github.com/drbelt27/bookstack-mcp/pull/20)).
- Compose healthchecks for the server and the embedder, using a built-in `healthcheck` subcommand; the server does not wait for the embedder (PR [#21](https://github.com/drbelt27/bookstack-mcp/pull/21)).
- The delta walk now notices deleted pages: at most hourly it removes indexed pages the backend no longer lists, with safeguards against incomplete or implausibly large listings. `BSMCP_INDEX_DELETION_SWEEP_SECONDS=0` disables it (PR [#23](https://github.com/drbelt27/bookstack-mcp/pull/23)).
- `/status` gains an admin-only System card (versions, embedder state, last walks, last webhook received/rejected, backups) and a button that runs the doctor checks (PR [#24](https://github.com/drbelt27/bookstack-mcp/pull/24)).
- Document webhook authentication through the reverse proxy (BookStack cannot send custom headers), backup and restore, and add an optional `scripts/smoke-test.sh` that is read-only unless `--write` is given (PR [#26](https://github.com/drbelt27/bookstack-mcp/pull/26)).
- Update openssl, rustls, rustls-webpki and rand to clear open Dependabot alerts (PR [#27](https://github.com/drbelt27/bookstack-mcp/pull/27)).

## 0.14.3 — 2026-11-27 (development)

- Fix `get_content_permissions` / `update_content_permissions` for shelves, which returned HTTP 500: BookStack's content-permissions API expects `bookshelf`. The tool schema still uses `shelf` (PR [#17](https://github.com/drbelt27/bookstack-mcp/pull/17)).

## 0.14.2 — 2026-11-27 (development)

- Improve HTTP failure diagnostics by logging the underlying cause chain (PR [#9](https://github.com/drbelt27/bookstack-mcp/pull/9)).
- Add repository governance and security policy (PR [#10](https://github.com/drbelt27/bookstack-mcp/pull/10)).

## 0.14.1 — 2026-11-27 (development)

- Fix remote file downloads when a hostname resolves to multiple addresses. Preserve all validated DNS addresses for IPv4/IPv6 fallback without weakening SSRF protections (PR [#7](https://github.com/drbelt27/bookstack-mcp/pull/7)).
- Remote image upload and embedding verified on a real BookStack installation.

## 0.14.0 — maintained continuation

- Retain the upstream BookStack and LibStack integrations, OAuth and optional semantic search.
- Harden access checks and client abuse limits (PR [#4](https://github.com/drbelt27/bookstack-mcp/pull/4)).
- Publish development images under the maintained repository's GHCR namespace (PR [#3](https://github.com/drbelt27/bookstack-mcp/pull/3)).
- Align API request budgets with BookStack (PR [#5](https://github.com/drbelt27/bookstack-mcp/pull/5)).
- Clarify licensing and development guidance (PRs [#2](https://github.com/drbelt27/bookstack-mcp/pull/2), [#6](https://github.com/drbelt27/bookstack-mcp/pull/6)).

## Earlier upstream versions

The detailed historical upgrade instructions, including breaking changes from earlier upstream versions, are preserved in the [migration guide](docs/MIGRATION.md). See also the [archived upstream releases](https://github.com/bees-roadhouse/bookstack-mcp/releases).
