#!/usr/bin/env bash
# ============================================================
# with-msp-auth.sh — wrap any command with MSP-admin auth env vars
#
# Resolves MSP admin credentials from KSM record gu9SvWBHRlPsmRhtjvRX9A
# (title: "Lab Master ADMIN msplab-admin@acme.com") via the in-tree
# keeper_manifest.auth.KsmLoginHelper. No local profile mutation.
#
# Usage:
#   demo/msp-lab/scripts/with-msp-auth.sh keeper-manifest <command...>
#
# Example:
#   demo/msp-lab/scripts/with-msp-auth.sh \
#     keeper-manifest --provider commander plan \
#       demo/msp-lab/manifests/00-msp-environment.yaml --json
#
# Prerequisites:
#   - ~/.keeper/ksm-config.json bound to the lab KSM app (wxNn0UfiavpSDehFzg8Mig)
#   - keeper-manifest installed (pip install -e . from repo root, or PATH'd)
#
# First-run note: Commander may prompt for device approval — operator approves
# on phone/email, after which device-token persists in ~/.keeper/.
# ============================================================

set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <command...>" >&2
  echo "example: $0 keeper-manifest --provider commander plan demo/msp-lab/manifests/00-msp-environment.yaml --json" >&2
  exit 64
fi

# KSM record holding the MSP admin credentials.
# Title verified 2026-05-14: "Lab Master ADMIN msplab-admin@acme.com"
export KEEPER_MANIFEST_LOGIN_HELPER="ksm"
export KEEPER_MANIFEST_KSM_CREDS_RECORD_UID="gu9SvWBHRlPsmRhtjvRX9A"
export KEEPER_MANIFEST_KSM_CONFIG="${KEEPER_MANIFEST_KSM_CONFIG:-$HOME/.keeper/ksm-config.json}"
export KEEPER_SERVER="${KEEPER_SERVER:-keepersecurity.com}"

# Sanity: never leak credentials to logs even on -x trace
set +x

if [[ ! -r "$KEEPER_MANIFEST_KSM_CONFIG" ]]; then
  echo "with-msp-auth: KSM config not readable at $KEEPER_MANIFEST_KSM_CONFIG" >&2
  exit 65
fi

exec "$@"
