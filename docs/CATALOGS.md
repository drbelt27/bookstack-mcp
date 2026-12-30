# MCP catalogs

Prerequisites for listing the server. Nothing here is published automatically.

## Status

| Catalog | State |
|---|---|
| Glama | Release 0.16.0 published November 30, 2026; build and tool discovery passed. |
| Awesome MCP Servers | [PR #25649](https://github.com/punkpeye/awesome-mcp-servers/pull/25649) open; Glama badge is in the README. |
| Official MCP Registry | `io.github.drbelt27/bookstack-mcp` version 0.16.0 published; 0.17.1 (in `server.json`) not published yet. |
| Docker MCP Catalog | Not submitted; use the published GHCR image directly. |

`server.json` and the `io.modelcontextprotocol.server.name` image label point at
`ghcr.io/drbelt27/bsmcp-server:0.18.0`. This tag contains `--stdio` and is
already published; update `server.json` to match a future release before
publishing that version to the Registry.

## Glama — verified release configuration

Glama published release 0.16.0 after a successful build test (November 30,
2026; build ID `01a22b91-73c3-73d1-9f48-cc9e54f768e2`). The test compiled
`bsmcp-server` and discovered 58 tools without a reachable BookStack instance.
It did **not** test content operations with real credentials. Glama generates
the repository clone in `/app` and uses `mcp-proxy`; neither belongs in the
build steps below.

Values used on the [Glama Dockerfile page](https://glama.ai/mcp/servers/drbelt27/bookstack-mcp/admin/dockerfile):

- **Base image:** `debian:trixie-slim` (Node.js 26 and Python 3.15 left at Glama's defaults).
- **Build steps** (JSON array):

```json
[
  "apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config libssl-dev ca-certificates curl",
  "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.93.0",
  "cd /app && /root/.cargo/bin/cargo build --release --locked -p bsmcp-server"
]
```

- **CMD arguments** (JSON array; keep Glama's `mcp-proxy`):

```json
["mcp-proxy", "--", "/app/target/release/bsmcp-server", "--stdio"]
```

- **Environment variables JSON schema:**

```json
{
  "type": "object",
  "properties": {
    "BSMCP_BOOKSTACK_URL": { "type": "string", "description": "BookStack base URL" },
    "BSMCP_BOOKSTACK_TOKEN_ID": { "type": "string", "description": "BookStack API token ID" },
    "BSMCP_BOOKSTACK_TOKEN_SECRET": { "type": "string", "description": "BookStack API token secret" }
  },
  "required": ["BSMCP_BOOKSTACK_URL", "BSMCP_BOOKSTACK_TOKEN_ID", "BSMCP_BOOKSTACK_TOKEN_SECRET"]
}
```

- **Placeholder parameters** (JSON object matching the required schema keys):

```json
{
  "BSMCP_BOOKSTACK_URL": "http://127.0.0.1:9",
  "BSMCP_BOOKSTACK_TOKEN_ID": "glama-placeholder-id",
  "BSMCP_BOOKSTACK_TOKEN_SECRET": "glama-placeholder-secret"
}
```

- **Diagnostic files:** empty. **Pinned commit:** empty in the successful
  build (Glama cloned the current default branch).

These placeholders are fake; never submit production URLs or credentials for
the Glama build test. The successful Glama build and tool discovery do not
establish that authenticated operations work on Glama.

## Docker MCP Catalog

Submit a PR to `docker/mcp-registry` with `servers/bookstack-mcp/server.yaml`.
`tools.json` is not needed because `tools/list` works unconfigured.

```yaml
name: bookstack-mcp
image: ghcr.io/drbelt27/bsmcp-server:0.16.0   # set to the release that has --stdio
type: server
meta:
  category: productivity
  tags: [bookstack, knowledge-base, documentation]
about:
  title: BookStack MCP
  description: Search, read and edit your self-hosted BookStack with your own permissions.
source:
  project: https://github.com/drbelt27/bookstack-mcp
config:
  description: Connect to your BookStack instance.
  secrets:
    - name: bookstack-mcp.token_id
      env: BSMCP_BOOKSTACK_TOKEN_ID
      example: <token id>
    - name: bookstack-mcp.token_secret
      env: BSMCP_BOOKSTACK_TOKEN_SECRET
      example: <token secret>
  env:
    - name: BSMCP_BOOKSTACK_URL
      example: https://bookstack.example.com
      value: '{{bookstack-mcp.url}}'
  parameters:
    type: object
    properties:
      url: { type: string }
    required: [url]
```

Not verified: the Docker catalog's `task create` build and the exact `server.yaml`
field names (taken from its CONTRIBUTING guide, not run). The arguments
`--stdio` must be the image's start command in the catalog entry.

## Awesome MCP Servers

[PR #25649](https://github.com/punkpeye/awesome-mcp-servers/pull/25649) adds
BookStack MCP under Knowledge & Memory. The Glama backlink (badge) is already
in the README; the list's maintainers have not merged the PR yet.
