#!/usr/bin/env bash
# =============================================================
# Demo RDP launcher: craig-demo-windows-rdp
#
# Two ways to operate this target through Keeper Manifest:
#
# 1. Direct CLI against the MSP scope (no --target-mc):
#    keeper-manifest validate ../manifests/02-pam-environment.yaml
#    keeper-manifest plan     ../manifests/02-pam-environment.yaml --provider commander
#
# 2. Direct CLI against the MC scope (Craig's MC only):
#    KEEPER_MANIFEST_TARGET_MC=craig-review \
#      keeper-manifest plan ../manifests/02-pam-environment.yaml --provider commander
#
# Exposes local port 3389 → tunnel (adjust if occupied).
# =============================================================
set -euo pipefail

KEEPER_CONFIG="${KEEPER_CONFIG:-$HOME/.keeper/msplab-msp-admin.json}"
TARGET_RECORD_UID="<populated-after-apply>"
LOCAL_PORT="${LOCAL_PORT:-3389}"

exec keeper --config "$KEEPER_CONFIG" pam tunnel start \
    "$TARGET_RECORD_UID" \
    --port "$LOCAL_PORT" \
    --foreground \
    --timeout 0
