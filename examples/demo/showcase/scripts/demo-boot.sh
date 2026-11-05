#!/usr/bin/env bash
# Showcase demo boot sequence - lab session, validation, optional folder apply.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
cd "$ROOT"

echo "=== keeper-manifest showcase boot ==="

# 1) Daybook / lab context (compact)
if [[ "${KM_DEMO_PERSONAL_TOOLING:-0}" == "1" ]]; then
if [ -x "$HOME/.cursor-daybook-sync/scripts/agent_session_boot.sh" ]; then
  bash "$HOME/.cursor-daybook-sync/scripts/agent_session_boot.sh" compact
elif command -v lab >/dev/null 2>&1; then
  lab probe 2>/dev/null | head -25 || true
fi
fi

# 2) Lab credentials
if command -v lab >/dev/null 2>&1; then
  # shellcheck disable=SC1090
  eval "$(lab login --shell lab)"
  export KEEPER_CONFIG="${KEEPER_CONFIG:-$HOME/.config/dsk/profiles/lab/commander-config.json}"
fi

if [[ "${KM_DEMO_PERSONAL_TOOLING:-0}" == "1" ]]; then
if [ -x "$HOME/.cursor-daybook-sync/scripts/ksm_login_preflight.sh" ]; then
  bash "$HOME/.cursor-daybook-sync/scripts/ksm_login_preflight.sh" || true
fi
fi

# 3) Offline validate all showcase manifests
echo ""
echo "=== validate (offline) ==="
for f in examples/demo/showcase/0[0-9]-*.yaml examples/demo/showcase/1[0-9]-*.yaml; do
  [[ -f "$f" ]] || continue
  printf "  %-40s " "$(basename "$f")"
  python3 -m keeper_manifest validate "$f"
done

# 4) Sharing API pacing (see keeper_manifest/providers/_commander_pace.py)
export KEEPER_MANIFEST_SPECS_FOLDER_NAME="${KEEPER_MANIFEST_SPECS_FOLDER_NAME:-/2026 Keeper Manifest Demo/Engineering Secrets}"
export KEEPER_MANIFEST_SHARING_PACE_SEC="${KEEPER_MANIFEST_SHARING_PACE_SEC:-4}"
export KEEPER_MANIFEST_SHARING_SYNC_COALESCE_SEC="${KEEPER_MANIFEST_SHARING_SYNC_COALESCE_SEC:-20}"
# Legacy alias still honored by the provider:
export KEEPER_MANIFEST_SHARING_APPLY_PACE_SEC="${KEEPER_MANIFEST_SHARING_APPLY_PACE_SEC:-$KEEPER_MANIFEST_SHARING_PACE_SEC}"

_apply_sharing() {
  local extra_args=()
  if [[ "${1:-}" == "--allow-delete" ]]; then
    extra_args+=(--allow-delete)
    shift
  fi
  echo ""
  echo "=== apply 03-vault-sharing (pace=${KEEPER_MANIFEST_SHARING_PACE_SEC}s sync_coalesce=${KEEPER_MANIFEST_SHARING_SYNC_COALESCE_SEC}s) ==="
  python3 -m keeper_manifest apply --yes --provider commander \
    "${extra_args[@]}" examples/demo/showcase/03-vault-sharing.yaml
}

if [[ "${1:-}" == "--apply-folders" ]]; then
  _apply_sharing
  echo "done."
elif [[ "${1:-}" == "--apply-folders-cleanup" ]]; then
  echo "=== plan (expect deletes if extra folders exist from a prior run) ==="
  python3 -m keeper_manifest plan --provider commander --allow-delete \
    --explain examples/demo/showcase/03-vault-sharing.yaml || true
  _apply_sharing --allow-delete
  echo "done."
elif [[ "${1:-}" == "--plan-folders" ]]; then
  echo ""
  echo "=== plan 03-vault-sharing ==="
  python3 -m keeper_manifest plan --provider commander examples/demo/showcase/03-vault-sharing.yaml
else
  echo ""
  echo "Next:"
  echo "  bash examples/demo/showcase/scripts/demo-boot.sh --plan-folders"
  echo "  bash examples/demo/showcase/scripts/demo-boot.sh --apply-folders"
  echo "  bash examples/demo/showcase/scripts/demo-boot.sh --apply-folders-cleanup   # drop orphan folders from partial apply"
  echo "  KEEPER_MANIFEST_SHARING_PACE_SEC=5 KEEPER_MANIFEST_SHARING_SYNC_COALESCE_SEC=30 bash examples/demo/showcase/scripts/demo-boot.sh --apply-folders"
fi
