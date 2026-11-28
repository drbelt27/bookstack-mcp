#!/usr/bin/env bash
# Smoke test for --stdio: usage: scripts/smoke-stdio.sh <command...>
#   scripts/smoke-stdio.sh ./bsmcp-server --stdio
#   scripts/smoke-stdio.sh docker run --rm -i ghcr.io/drbelt27/bsmcp-server:<ver> --stdio
# Checks: every stdout line is JSON-RPC, initialize + tools/list answer without
# credentials, directory is hidden, tools/call is refused when unconfigured,
# process exits 0 on stdin EOF. No BookStack needed.
set -euo pipefail
OUT=$(printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_books","arguments":{}}}' \
  | env -u BSMCP_BOOKSTACK_TOKEN_ID -u BSMCP_BOOKSTACK_TOKEN_SECRET BSMCP_BOOKSTACK_URL=http://127.0.0.1:9 "$@" 2>/dev/null)
N=$(printf '%s\n' "$OUT" | grep -c '^{"')
[ "$N" = 3 ] || { echo "FAIL: expected 3 JSON lines on stdout, got $N"; exit 1; }
[ "$(printf '%s\n' "$OUT" | grep -c -v '^{"')" = 0 ] || { echo "FAIL: non-JSON on stdout"; exit 1; }
printf '%s\n' "$OUT" | grep -q '"protocolVersion":"2025-06-18"' || { echo "FAIL: version not negotiated"; exit 1; }
printf '%s\n' "$OUT" | grep -q '"name":"search_content"' || { echo "FAIL: tools/list"; exit 1; }
if printf '%s\n' "$OUT" | grep -q '"name":"directory"'; then echo "FAIL: directory exposed"; exit 1; fi
printf '%s\n' "$OUT" | grep -q '"isError":true' || { echo "FAIL: tools/call not refused"; exit 1; }
echo "stdio smoke OK"
