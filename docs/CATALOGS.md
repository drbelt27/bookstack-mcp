# MCP catalogs

Prerequisites for listing the server. Nothing here is published automatically.

## Status

| Catalog | State |
|---|---|
| Glama | Listed (`glama.json` claims the repo). Release config below is entered in the Glama admin UI. |
| Awesome MCP Servers | Glama badge is in the README. PR to `punkpeye/awesome-mcp-servers` not opened. |
| Official MCP Registry | `server.json` validates against the official schema. Not published. |
| Docker MCP Catalog | Template below. Not submitted. |

`server.json` and the `io.modelcontextprotocol.server.name` image label point at
`ghcr.io/drbelt27/bsmcp-server:0.16.0`. `--stdio` shipped after 0.15.0, so
**publish to the Registry only after the first release that contains it**, and
set `version` and `identifier` to that release (the tag must exist on GHCR).

## Glama (validation by starting the server)

Glama builds a container and starts it to check it initializes and lists tools.
`--stdio` needs no database, port or BookStack, and `tools/list` works without
credentials, so no mock backend is needed. The same flow is exercised in CI by
`scripts/smoke-stdio.sh` against `docker/Dockerfile.server`.

Values for `https://glama.ai/mcp/servers/drbelt27/bookstack-mcp/admin/dockerfile`
(entered by the maintainer; build steps follow the builder stage of the repo
Dockerfile, and the CMD runs the binary directly instead of through `entrypoint.sh`;
not run through the Glama UI):

- **Base image:** `ubuntu:24.04`
- **Build steps:**
  1. `apt-get update && apt-get install -y --no-install-recommends curl build-essential pkg-config libssl-dev ca-certificates`
  2. `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.93.0`
  3. `/root/.cargo/bin/cargo build --release -p bsmcp-server`
- **CMD arguments:** `["target/release/bsmcp-server", "--stdio"]`
- **Environment variables JSON schema:**

```json
{
  "type": "object",
  "required": ["BSMCP_BOOKSTACK_URL", "BSMCP_BOOKSTACK_TOKEN_ID", "BSMCP_BOOKSTACK_TOKEN_SECRET"],
  "properties": {
    "BSMCP_BOOKSTACK_URL": { "type": "string", "description": "BookStack base URL" },
    "BSMCP_BOOKSTACK_TOKEN_ID": { "type": "string", "description": "BookStack API token ID" },
    "BSMCP_BOOKSTACK_TOKEN_SECRET": { "type": "string", "description": "BookStack API token secret" }
  }
}
```

- **Placeholder parameters:** `BSMCP_BOOKSTACK_URL=http://localhost:6875`,
  `BSMCP_BOOKSTACK_TOKEN_ID=placeholder`, `BSMCP_BOOKSTACK_TOKEN_SECRET=placeholder`
  (fake values; nothing contacts a real instance during listing).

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

Open a PR to `punkpeye/awesome-mcp-servers` adding one alphabetical line in the
right category and mention the Glama listing. The backlink (badge) is already in
the README.
