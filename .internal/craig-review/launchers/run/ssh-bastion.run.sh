#!/usr/bin/env bash
# =============================================================
# Same SSH target as ../bash/ssh-bastion.sh, but wrapped in the Keeper Manifest
# agent broker. The broker resolves the ai-token.v1 identity declared in
# ../manifests/06-ai-token-broker.yaml, scopes credentials to
# rec.craig.demo-bastion-creds, writes a pre-exec audit record to the sink path,
# and replaces itself with the SSH command.
#
# NOTE: ai-token.v1 validate/plan fail in this checkout (missing packaged JSON
# Schema); run --dry-run exercises Pydantic loading only.
# =============================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

exec keeper-manifest run \
    --identity craig-review-ssh-bastion \
    --manifest "${ROOT}/manifests/06-ai-token-broker.yaml" \
    --audit-sink /var/log/keeper-manifest-craig-review-audit.jsonl \
    -- ssh -p 2222 -o StrictHostKeyChecking=no root@127.0.0.1
