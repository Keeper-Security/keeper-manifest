#!/usr/bin/env bash
# with-mcp-view.sh - start the MCP server pointed at a specific MC's view manifest
#
# Usage: ./with-mcp-view.sh <mc-slug>
#   e.g.: ./with-mcp-view.sh acme-corp
#
# Closes AA gap M-7 (per-MC MCP view manifest).
# Authored: DD dispatch, 2026-05-14

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
MC_SLUG="${1:-}"

if [[ -z "$MC_SLUG" ]]; then
    echo "Usage: $0 <mc-slug>" >&2
    echo "Available: acme-corp acme-pam acme-policy acme-msp-child acme-agents" >&2
    exit 1
fi
shift

VIEW_MANIFEST="$REPO_ROOT/examples/demo/msp-lab/manifests/07-mc-mcp-views/${MC_SLUG}.mcp-view.yaml"

if [[ ! -f "$VIEW_MANIFEST" ]]; then
    echo "Error: MCP view manifest not found: $VIEW_MANIFEST" >&2
    echo "Available slugs: acme-corp acme-pam acme-policy acme-msp-child acme-agents" >&2
    exit 1
fi

export KEEPER_MANIFEST_MCP_MANIFEST="$VIEW_MANIFEST"
echo "Starting MCP server with view: $VIEW_MANIFEST"
exec keeper-manifest mcp serve "$@"
