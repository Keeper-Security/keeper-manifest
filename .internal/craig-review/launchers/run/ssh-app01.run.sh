#!/usr/bin/env bash
# =============================================================
# Same SSH target as ../bash/ssh-app01.sh via keeper-manifest run + ai-token.
# Identity resolves scoped read for vault mirror rows if acquisition wiring is
# available; child SSH uses local forwarded port 2223 (match LOCAL_PORT in bash launcher).
# =============================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

exec keeper-manifest run \
    --identity craig-review-ssh-app01 \
    --manifest "${ROOT}/manifests/06-ai-token-broker.yaml" \
    --audit-sink /var/log/keeper-manifest-craig-review-audit.jsonl \
    -- ssh -p 2223 -o StrictHostKeyChecking=no ubuntu@127.0.0.1
