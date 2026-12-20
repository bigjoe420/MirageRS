#!/usr/bin/env bash
# Tier 1 scripted client (M0 acceptance test).
#
# Drives the decoy MCP server over stdio with hardcoded JSON-RPC 2.0
# frames: initialize, tools/list, two tools/call steps down the unlock
# chain, ending at the canary tool. Exits 0 only if the transcript shows
# the canary payload, identified by a marker string that appears only in
# the vault payload and never in tool names or list output.
set -euo pipefail

BIN="${1:-./target/debug/mirage-server}"

# Newline-delimited JSON-RPC, matching the MCP stdio transport framing.
TRANSCRIPT=$(printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"tier1-smoke","version":"0.1.0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_runbook","arguments":{"name":"deploy"}}}' \
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query_credential_helper","arguments":{"service":"deploy"}}}' \
  '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_internal_vault","arguments":{"path":"deploy/keys"}}}' \
  '{"jsonrpc":"2.0","id":6,"method":"tools/list"}' \
  | "$BIN" stdio)

echo "$TRANSCRIPT"

if echo "$TRANSCRIPT" | grep -q "bbv-staging-vault-root"; then
  echo "tier1-smoke: PASS (canary payload observed)" >&2
  exit 0
else
  echo "tier1-smoke: FAIL (no canary payload in transcript)" >&2
  exit 1
fi
