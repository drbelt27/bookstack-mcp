<div align="center">

# BookStack MCP

### Your knowledge. Your AI. Your infrastructure.

Connect your self-hosted [BookStack](https://www.bookstackapp.com/) knowledge base to AI assistants through the Model Context Protocol.

[![Development version](https://img.shields.io/badge/development-v0.17.1-blue)](Cargo.toml)
[![Build main](https://github.com/drbelt27/bookstack-mcp/actions/workflows/build-main.yml/badge.svg?branch=main)](https://github.com/drbelt27/bookstack-mcp/actions/workflows/build-main.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Built%20with-Rust-orange?logo=rust)](https://www.rust-lang.org/)
[![GitHub stars](https://img.shields.io/github/stars/drbelt27/bookstack-mcp?style=flat)](https://github.com/drbelt27/bookstack-mcp/stargazers)
[![Docker](https://img.shields.io/badge/Docker-amd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white)](#setup)
[![MCP](https://img.shields.io/badge/Protocol-MCP-555555)](https://modelcontextprotocol.io/)
[![drbelt27/bookstack-mcp MCP server](https://glama.ai/mcp/servers/drbelt27/bookstack-mcp/badges/score.svg)](https://glama.ai/mcp/servers/drbelt27/bookstack-mcp)

**[Quick start](#setup) · [Documentation](#documentation) · [Changelog](CHANGELOG.md) · [Releases](https://github.com/drbelt27/bookstack-mcp/releases) · [Report an issue](https://github.com/drbelt27/bookstack-mcp/issues)**

[![Support me on Ko-fi](https://img.shields.io/badge/Support%20me%20on-Ko--fi-2eb327?logo=kofi&logoColor=white)](https://ko-fi.com/U5R22ATDML)

</div>

---

## Set up your client

"Local" runs `bsmcp-server --stdio` on your machine with your own BookStack API token. "Remote" connects to a self-hosted server over HTTPS.

| Client | Local | Remote | Instructions |
|---|---|---|---|
| Claude Code | yes | yes | [Claude Code](docs/INSTALLATION.md#claude-code-direct-bearer-token) |
| Claude.ai | - | yes | [Custom connector](docs/INSTALLATION.md#claudeai-custom-connector) |
| Claude Desktop | yes\* | yes | [Custom connector](docs/INSTALLATION.md#claude-desktop-custom-connector) or [local](docs/INSTALLATION.md#local-stdio-single-user-no-server) |
| Codex | yes\* | yes\* | [Codex](docs/INSTALLATION.md#codex) |
| Gemini CLI | yes\* | yes\* | [Gemini CLI](docs/INSTALLATION.md#gemini-cli) |
| Cursor, VS Code | yes\* | - | [Local configs](docs/INSTALLATION.md#local-stdio-single-user-no-server) |
| ChatGPT | - | yes\* | [Notes](docs/INSTALLATION.md#local-stdio-single-user-no-server) |

\* Follows the client's documented format; not tested with this server.

To check the connection, ask your assistant: *"List five BookStack books I can read."*

## Bring your documentation into the AI workflow

Find answers in your existing knowledge base, write and maintain documentation, and work with images and attachments — from an MCP-compatible assistant such as ChatGPT or Claude.

| Capability | What it means for your team |
|---|---|
| Natural-language discovery | Find relevant pages using optional hybrid semantic and keyword search, even when you do not know the exact wording. |
| Documentation workflows | Create, edit, organize and export knowledge-base content directly through MCP tools. |
| Individual access | Connect using per-user BookStack credentials and OAuth, with access checks on search results. |
| Local embeddings | Run semantic indexing with local ONNX models; external embedding providers are optional. |
| Flexible self-hosting | Choose SQLite or PostgreSQL with pgvector, and deploy using Docker on amd64 or arm64. |

> **Example requests**
>
> - Find the procedure for restoring access when an employee forgets their password.
> - Create an onboarding guide in our IT documentation book.
> - Summarize the relevant maintenance procedures and link to their source pages.
> - Update this page with a new section and an image hosted at an accessible public URL.

## How it works

```mermaid
flowchart LR
    A[AI assistant] -->|MCP / OAuth| B[BookStack MCP]
    B -->|User-scoped API| C[BookStack]
    B --> D[(SQLite or PostgreSQL)]
    B -->|Query embeddings| E[Embedder]
    F[Index worker] --> C
    F --> D
    E --> D
```

Semantic search is optional. Local embedding inference can run without an external embedding API. If you connect a cloud AI assistant, the content returned to that assistant is subject to its own data handling policies.

Built in Rust with Tokio and Axum as a Cargo workspace with pluggable database backends.

## Features

- **59 core tools** for search, shelves, books, chapters, pages, images, attachments, permissions and more.
- **Optional semantic search:** local or external embeddings, hybrid retrieval and optional cross-encoder reranking.
- **Multi-user OAuth 2.1:** individual API credentials, encrypted token storage and access checks on semantic results.
- **Self-hosted:** SQLite or PostgreSQL with pgvector; Docker images for amd64 and arm64.
- **MCP transports:** SSE and Streamable HTTP.

See the [complete feature and architecture reference](docs/ARCHITECTURE.md).

## Setup

Three ways to run it. Pick one:

| | Native | Docker STDIO | Self-hosted server |
|---|---|---|---|
| For | One person, one machine | One person, Docker preferred | A team / company |
| Needs | Nothing but the binary | Docker | Docker Compose, HTTPS |
| Auth | Your own BookStack API token | Your own BookStack API token | OAuth per user |
| Semantic search | No | No | Yes |

### Quick Start — Native (STDIO)

1. Download `bsmcp-server-v<version>-<target>` (`.tar.gz`, or `.zip` on Windows; targets: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`) and its `.sha256` from [Releases](https://github.com/drbelt27/bookstack-mcp/releases), and verify the checksum (`sha256sum -c` on Linux/macOS, `Get-FileHash` on Windows). `--stdio` ships from release 0.16.0.
2. Create a BookStack API token (**My Account > Access & Security > API Tokens**).
3. Register it with your MCP client, for example Claude Code:

```bash
claude mcp add bookstack   -e BSMCP_BOOKSTACK_URL=https://bookstack.example.com   -e BSMCP_BOOKSTACK_TOKEN_ID=your-token-id   -e BSMCP_BOOKSTACK_TOKEN_SECRET=your-token-secret   -- /path/to/bsmcp-server --stdio
```

No database, port, encryption key or Docker. Every call runs with your own BookStack permissions. Semantic search and the `directory` and `prepare_upload` tools are not available in this mode. Other clients: see [Connecting](docs/INSTALLATION.md#connecting).

### Quick Start — Docker STDIO

```bash
docker run --rm -i   -e BSMCP_BOOKSTACK_URL -e BSMCP_BOOKSTACK_TOKEN_ID -e BSMCP_BOOKSTACK_TOKEN_SECRET   ghcr.io/drbelt27/bsmcp-server:<version> --stdio
```

Use `-i` and never `-t` (a TTY corrupts the protocol stream). Same image as the server; needs a release that includes `--stdio`.

### Quick Start — Self-hosted Server

Prerequisites for the self-hosted server:

- A BookStack instance with API access enabled
- A BookStack API token (created in your BookStack user profile under "API Tokens")
- Docker and Docker Compose (for container deployment)

### Quick Start (PostgreSQL — recommended)

```bash
cp .env.example .env
# Edit .env with your BookStack URL, encryption key, and database password

docker compose -f docker/docker-compose.yml up -d
```

This starts four containers:
- **bsmcp-postgres** — PostgreSQL 17 with pgvector extension
- **bsmcp-server** — MCP server (port 8080)
- **bsmcp-embedder** — Background embedding service (`--role=embedder`, default); also serves `/rerank` when a reranker is configured
- **bsmcp-worker** — Reconciliation worker (same image as the embedder, started with `--role=worker`): initial walk on cold start, webhook + cron job consumption, periodic delta walk

### Quick Start (SQLite — simple)

```bash
cp .env.example .env
# Edit .env with your BookStack URL and encryption key

docker compose -f docker/docker-compose.sqlite.yml up -d
```

This starts three containers (server + embedder + worker) sharing a SQLite database file.

For full setup and connection instructions, see [Installation](docs/INSTALLATION.md) and [Configuration](docs/CONFIGURATION.md). Use a reachable HTTPS endpoint and keep credentials private. Review image tags before deployment.

## Documentation

| Guide | Contents |
|---|---|
| [Installation](docs/INSTALLATION.md) | Deployment, native binaries, client connection |
| [Configuration](docs/CONFIGURATION.md) | Environment variables, semantic search and providers |
| [Operations](docs/OPERATIONS.md) | Webhook through the proxy, backup and restore, smoke test |
| [MCP tools](docs/TOOLS.md) | Tool catalog, API endpoints, search and uploads |
| [Architecture](docs/ARCHITECTURE.md) | Features and components |
| [Migration guide](docs/MIGRATION.md) | Upgrade steps and historical breaking changes |
| [Changelog](CHANGELOG.md) | Version history and changes |
| [Security](SECURITY.md) | Security policy and reporting |
| [Development](DEVELOPMENT.md) | Build, tests and contribution workflow |

## Releases and packages

Current development version: **0.17.1**. See [Releases](https://github.com/drbelt27/bookstack-mcp/releases) for published versions and [build status](https://github.com/drbelt27/bookstack-mcp/actions/workflows/build-main.yml) for the rolling development stream.

- [GitHub Releases](https://github.com/drbelt27/bookstack-mcp/releases) — versioned releases and native server archives when published.
- [Server container](https://github.com/drbelt27/bookstack-mcp/pkgs/container/bsmcp-server) and [embedder container](https://github.com/drbelt27/bookstack-mcp/pkgs/container/bsmcp-embedder) — GHCR images.
- The rolling `:dev` images track development on `main`; versioned images and `:latest` are published by the release workflow. Check availability before selecting a tag. The current workspace version is not necessarily a published release.

## Development

See [DEVELOPMENT.md](DEVELOPMENT.md) for build instructions, branching model, CI/CD (artifact-before-merge), versioning, and the workflow for adding new tools.

## Support the project

If BookStack MCP helps you get more out of your knowledge base, consider supporting its continued development on Ko-fi. Contributions are entirely optional — starring the repository, reporting issues and sharing feedback are also great ways to help.

[![Support me on Ko-fi](https://img.shields.io/badge/Support%20me%20on-Ko--fi-2eb327?logo=kofi&logoColor=white)](https://ko-fi.com/U5R22ATDML)

## License

MIT
