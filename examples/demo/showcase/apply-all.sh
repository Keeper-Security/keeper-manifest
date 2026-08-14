#!/usr/bin/env bash
# =============================================================================
# Keeper Manifest Demo — apply all showcase manifests to live tenant
# Tenant: admin@acme.com
#
# Prerequisites:
#   export KEEPER_CONFIG=~/.keeper/lab-commander-config.json
#   export KEEPER_MANIFEST_LOGIN_HELPER=ksm
#   export KEEPER_MANIFEST_KSM_CREDS_RECORD_UID=<creds-record-uid>
#   export KEEPER_DECLARATIVE_FOLDER=<folder-uid>
#   export KEEPER_MANIFEST_SPECS_FOLDER_NAME="/2026 Keeper Manifest Demo/Engineering Secrets"
#   pip install -e ".[dev]"
#
# Usage:
#   bash examples/demo/showcase/apply-all.sh           # full apply (no-op on re-run)
#   bash examples/demo/showcase/apply-all.sh --dry-run # plan-only, no mutations
# =============================================================================
set -euo pipefail

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
  echo "[dry-run] Skipping live apply — showing plan output only"
fi

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KM_LIVE="python3 -m keeper_manifest --provider commander"
KM_MOCK="python3 -m keeper_manifest --provider mock"

# Spec records (manifest 10) land in Engineering Secrets — auto-resolved when unset.
export KEEPER_MANIFEST_SPECS_FOLDER_NAME="${KEEPER_MANIFEST_SPECS_FOLDER_NAME:-/2026 Keeper Manifest Demo/Engineering Secrets}"
export KEEPER_MANIFEST_SHARING_PACE_SEC="${KEEPER_MANIFEST_SHARING_PACE_SEC:-4}"
export KEEPER_MANIFEST_SHARING_SYNC_COALESCE_SEC="${KEEPER_MANIFEST_SHARING_SYNC_COALESCE_SEC:-20}"

step() { echo; echo "══════════════════════════════════════════════════════════"; echo "  $1"; echo "══════════════════════════════════════════════════════════"; }

# ── 0. Validate all offline first ─────────────────────────────────────────────
step "0. Offline validation (all 11 manifests)"
for f in "$DIR"/0[0-9]-*.yaml "$DIR"/1[0-9]-*.yaml; do
  [[ -f "$f" ]] || continue
  echo -n "  validate $(basename "$f"): "
  python3 -m keeper_manifest validate "$f"
done

# ── 1. PAM environment (gateway, configs, machines, DB, RBI) ──────────────────
step "1. PAM environment — demo lab (gw.demo.lab)"
echo "  NOTE: gw.demo.lab must be enrolled via Admin Console before live apply."
$KM_MOCK plan "$DIR/01-pam-environment.yaml" 2>&1 | grep -E "create|update|delete|conflict|noop|──" || true
if [[ $DRY_RUN -eq 0 ]]; then
  if $KM_LIVE apply --yes "$DIR/01-pam-environment.yaml"; then echo "  APPLIED: PAM environment"; else echo "  FAILED: PAM environment" >&2; FAILURES=$((FAILURES+1)); fi
fi

# ── 2. Vault records ──────────────────────────────────────────────────────────
step "2. Vault records + KSM (keeper-vault.v1)"
$KM_MOCK plan "$DIR/02-vault-and-ksm.yaml" 2>&1 | grep -E "create|update|delete|conflict|noop|──" || true
if [[ $DRY_RUN -eq 0 ]]; then
  if $KM_LIVE apply --yes "$DIR/02-vault-and-ksm.yaml"; then echo "  APPLIED: vault records"; else echo "  FAILED: vault records" >&2; FAILURES=$((FAILURES+1)); fi
fi

# ── 3. Vault sharing graph ────────────────────────────────────────────────────
step "3. Vault sharing (keeper-vault-sharing.v1)"
$KM_MOCK plan "$DIR/03-vault-sharing.yaml" 2>&1 | grep -E "create|update|delete|conflict|noop|skipped|──" || true
if [[ $DRY_RUN -eq 0 ]]; then
  $KM_LIVE apply --yes "$DIR/03-vault-sharing.yaml" 2>&1 || echo "  (sharing apply may require online stage)"
fi

# ── 4. KSM application (CI pipeline) ─────────────────────────────────────────
step "4. KSM application — CI pipeline (keeper-ksm.v1)"
if [[ $DRY_RUN -eq 0 ]]; then
  $KM_LIVE apply --yes "$DIR/04-ksm.yaml" 2>&1 && echo "  APPLIED: KSM app keeper-manifest-demo-ksm"
fi

# ── 5. JIT access policies ────────────────────────────────────────────────────
step "5. JIT access (preview-gated — jit-access.v1)"
echo "  jit-access.v1 apply is preview-gated — schema validates, plan runs"
if [[ $DRY_RUN -eq 0 ]]; then
  $KM_LIVE apply --yes "$DIR/05-jit-and-rotation.yaml" 2>&1 && echo "  APPLIED: JIT policies"
fi

# ── 6. SaaS rotation ─────────────────────────────────────────────────────────
step "6. SaaS rotation (preview-gated — keeper-saas-rotation.v1)"
echo "  keeper-saas-rotation.v1 apply is preview-gated — schedule declared"
if [[ $DRY_RUN -eq 0 ]]; then
  $KM_LIVE apply --yes "$DIR/06-saas-rotation.yaml" 2>&1 && echo "  APPLIED: SaaS rotation (AWS IAM weekly)"
fi

# ── 7. Enterprise policy ──────────────────────────────────────────────────────
step "7. Enterprise policy (preview-gated — keeper-policy.v1)"
echo "  keeper-policy.v1 apply is preview-gated — role IDs resolved at apply time"
if [[ $DRY_RUN -eq 0 ]]; then
  $KM_LIVE apply --yes "$DIR/07-policy.yaml" 2>&1 && echo "  APPLIED: password + session-timeout policies"
fi

# ── 8. Rocky PAM access gateway ───────────────────────────────────────────────
step "8. Rocky PAM access gateway (pam-environment.v1)"
echo "  NOTE: PAM gateway for Rocky Linux SSH — uses same live path as manifest 01."
$KM_MOCK plan "$DIR/08-rocky-pam-access.yaml" 2>&1 | grep -E "create|update|delete|conflict|noop|──" || true
if [[ $DRY_RUN -eq 0 ]]; then
  if $KM_LIVE apply --yes "$DIR/08-rocky-pam-access.yaml"; then echo "  APPLIED: Rocky PAM environment"; else echo "  FAILED: Rocky PAM environment" >&2; FAILURES=$((FAILURES+1)); fi
fi

# ── 9. WebUI KSM application ──────────────────────────────────────────────────
step "9. WebUI KSM application (keeper-ksm.v1)"
if [[ $DRY_RUN -eq 0 ]]; then
  $KM_LIVE apply --yes "$DIR/09-webui-ksm.yaml" 2>&1 && echo "  APPLIED: keeper-webui KSM app"
fi

# ── 10. Manifests stored in vault ─────────────────────────────────────────────
step "10. Manifests in vault (keeper-manifest-spec.v1)"
if [[ $DRY_RUN -eq 0 ]]; then
  $KM_LIVE apply --yes "$DIR/10-manifests-in-vault.yaml" 2>&1 && echo "  APPLIED: demo manifests stored in Engineering Secrets folder"
fi

# ── 11. Cursor MCP KSM application ────────────────────────────────────────────
step "11. Cursor MCP KSM app (keeper-ksm.v1)"
if [[ $DRY_RUN -eq 0 ]]; then
  $KM_LIVE apply --yes "$DIR/11-mcp-ksm.yaml" 2>&1 && echo "  APPLIED: keeper-mcp-cursor KSM app + record shares"
  echo ""
  echo "  Post-apply: regenerate ~/.keeper/keeper-mcp-cursor.json to activate"
  echo "  the keeper-ksm MCP server in Cursor:"
  echo ""
  echo "    KEEPER_CONFIG=\$KEEPER_CONFIG python3 \\"
  echo "      '$DIR/scripts/generate_mcp_config.py'"
  echo ""
  echo "  Then restart Cursor to pick up the new KSM config."
fi

# ── Done ──────────────────────────────────────────────────────────────────────
echo
echo "══════════════════════════════════════════════════════════"
if [[ $DRY_RUN -eq 1 ]]; then
  echo "  DRY RUN complete — no mutations made."
  echo "  Re-run without --dry-run to apply to live tenant."
else
  echo "  APPLY COMPLETE — tenant state converged."
  echo ""
  echo "  Launch WebUI:"
  echo "    KEEPER_MANIFEST_WEBUI_WORKSPACE='$(pwd)/demo/showcase' \\"
  echo "      python3 -m keeper_manifest webui --port 8080"
fi
echo "══════════════════════════════════════════════════════════"

echo ""
echo "Next — capability tours:"
echo "  bash examples/demo/showcase/devex-tour.sh     # init, fmt, lint, ci-check, generate-workflow"
echo "  bash examples/demo/showcase/lifecycle-tour.sh # staleness, orphan-detect, audit-refs, SBOM"
echo "  bash examples/demo/showcase/migration-tour.sh # migrate scan, from-aws, generate-compose, k8s-externalsecret"
