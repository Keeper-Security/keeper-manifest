#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
export KEEPER_MANIFEST_MCP_MANIFEST="${KEEPER_MANIFEST_MCP_MANIFEST:-$PWD/keeper_manifest_mcp_server/sample.yaml}"
export KEEPER_MANIFEST_MCP_TIMESTAMP="${KEEPER_MANIFEST_MCP_TIMESTAMP:-2026-05-06T00:00:00Z}"

echo "== keeper-manifest-mcp-server: tool list =="
python3 -P -m keeper_manifest_mcp_server.server --test-list-tools

echo ""
echo "== keeper-manifest-mcp-server: pytest =="
python3 -m pytest tests/ -q

echo ""
echo "== keeper-manifest-mcp-server: DEMO PASS =="
