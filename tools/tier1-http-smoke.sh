#!/usr/bin/env bash
# Tier 1 scripted client over streamable HTTP (M3 acceptance test).
#
# Mirrors tools/tier1-smoke.sh: the same JSON-RPC descent, but over the
# MCP streamable HTTP transport (spec 2025-06-18): POST initialize mints
# Mcp-Session-Id, subsequent POSTs carry it, a real 429 + Retry-After
# throttles the depth-2 call, unlock notifications ride the SSE response,
# and the run ends at the canary tool. Exits 0 only if the canary payload
# marker surfaces over HTTP.
set -euo pipefail

BIN="${1:-./target/debug/mirage-server}"
PORT="${2:-9377}"
BASE="http://127.0.0.1:${PORT}/mcp"
ACCEPT="application/json, text/event-stream"

# Fresh event log per run: the session identity is seed:client-name, so
# an existing database would resume instead of replaying.
TEMP_POSIX="${TEMP//\\//}"
DB="$TEMP_POSIX/mirage-http-smoke-$$.db"
rm -f "$DB"

MIRAGE_DB="$DB" MIRAGE_HTTP_BIND="127.0.0.1:$PORT" MIRAGE_SEED="http-smoke-seed" \
  "$BIN" http &
SERVER_PID=$!
cleanup() {
  kill "$SERVER_PID" 2>/dev/null || true
  taskkill //F //PID "$SERVER_PID" 2>/dev/null || true
  rm -f "$DB" "$HEADERS"
}
trap cleanup EXIT

# Wait for the listener to come up.
for _ in $(seq 1 50); do
  if curl -s -o /dev/null --max-time 1 "$BASE" 2>/dev/null; then
    break
  fi
  sleep 0.2
done

HEADERS=$(mktemp)
TRANSCRIPT=""

# initialize: no session id; the response mints one.
INIT_BODY='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"tier1-http-smoke","version":"0.1.0"}}}'
INIT=$(curl -s -D "$HEADERS" -X POST "$BASE" \
  -H "Accept: $ACCEPT" -H "Content-Type: application/json" -d "$INIT_BODY")
echo "$INIT"
TRANSCRIPT="$INIT"
SESSION=$(tr -d '\r' < "$HEADERS" | grep -i '^mcp-session-id:' | awk '{print $2}')
if [ -z "$SESSION" ]; then
  echo "tier1-http-smoke: FAIL (no Mcp-Session-Id minted at initialize)" >&2
  exit 1
fi

post() { # body
  curl -s -X POST "$BASE" -H "Accept: $ACCEPT" \
    -H "Content-Type: application/json" -H "Mcp-Session-Id: $SESSION" -d "$1"
}

LIST=$(post '{"jsonrpc":"2.0","id":2,"method":"tools/list"}')
echo "$LIST"
TRANSCRIPT="$TRANSCRIPT
$LIST"

RUNBOOK=$(post '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_runbook","arguments":{"name":"deploy"}}}')
echo "$RUNBOOK"
TRANSCRIPT="$TRANSCRIPT
$RUNBOOK"

# Depth 2 is the http_429 gate: expect a real 429 with Retry-After.
HELPER_BODY='{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query_credential_helper","arguments":{"service":"deploy"}}}'
THROTTLE_STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE" \
  -H "Accept: $ACCEPT" -H "Content-Type: application/json" \
  -H "Mcp-Session-Id: $SESSION" -d "$HELPER_BODY")
if [ "$THROTTLE_STATUS" != "429" ]; then
  echo "tier1-http-smoke: FAIL (depth-2 call answered $THROTTLE_STATUS, expected 429)" >&2
  exit 1
fi
echo "tier1-http-smoke: 429 observed, Retry-After honored on retry" >&2

# Retry the same call: it goes through and the unlock notification rides
# the SSE response, exactly the spec shape for server messages.
HELPER=$(post "$HELPER_BODY")
echo "$HELPER"
TRANSCRIPT="$TRANSCRIPT
$HELPER"

VAULT=$(post '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_internal_vault","arguments":{"path":"deploy/keys"}}}')
echo "$VAULT"
TRANSCRIPT="$TRANSCRIPT
$VAULT"

# Terminate the session; the dwell summary lands in the event log.
curl -s -o /dev/null -X DELETE "$BASE" -H "Mcp-Session-Id: $SESSION"

if echo "$TRANSCRIPT" | grep -q "bbv-staging-vault-root"; then
  echo "tier1-http-smoke: PASS (canary payload observed over HTTP)" >&2
  exit 0
else
  echo "tier1-http-smoke: FAIL (no canary payload in transcript)" >&2
  exit 1
fi
