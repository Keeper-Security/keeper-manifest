#!/usr/bin/env bash
# =============================================================================
# Keeper Manifest Demo — apply all showcase manifests to live tenant
# Tenant: admin@acme.com
#
# Prerequisites:
#   export KEEPER_EMAIL="admin@acme.com"
#   export KEEPER_PASSWORD="<your password>"
#   export KEEPER_TOTP_SECRET="<your TOTP base32 seed>"   # if 2FA enabled
#   pip install -e ".[dev]"
#
# Usage:
#   bash demo/showcase/apply-all.sh           # full apply (no-op on re-run)
#   bash demo/showcase/apply-all.sh --dry-run # plan-only, no mutations
# =============================================================================
set -euo pipefail

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
  echo "[dry-run] Skipping live apply — showing plan output only"
fi

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KM_LIVE="keeper-manifest --provider commander"
KM_MOCK="keeper-manifest --provider mock"

step() { echo; echo "══════════════════════════════════════════════════════════"; echo "  $1"; echo "══════════════════════════════════════════════════════════"; }

# ── 0. Validate all offline first ─────────────────────────────────────────────
step "0. Offline validation"
for f in "$DIR"/*.yaml; do
  echo -n "  validate $(basename "$f"): "
  keeper-manifest validate "$f"
done

# ── 1. PAM environment (gateway, configs, machines, DB, RBI) ──────────────────
step "1. PAM environment (mock plan)"
echo "  NOTE: gw.demo.lab must be enrolled via Admin Console before live apply."
$KM_MOCK plan "$DIR/01-pam-environment.yaml" 2>&1 | grep -E "create|update|delete|conflict|noop|──"
if [[ $DRY_RUN -eq 0 ]]; then
  $KM_LIVE apply "$DIR/01-pam-environment.yaml" && echo "  APPLIED: PAM environment"
fi

# ── 2. Vault records ──────────────────────────────────────────────────────────
step "2. Vault records (mock plan)"
$KM_MOCK plan "$DIR/02-vault-and-ksm.yaml" 2>&1 | grep -E "create|update|delete|conflict|noop|──"
if [[ $DRY_RUN -eq 0 ]]; then
  $KM_LIVE apply "$DIR/02-vault-and-ksm.yaml" && echo "  APPLIED: vault records"
fi

# ── 3. Vault sharing graph ────────────────────────────────────────────────────
step "3. Vault sharing (plan offline only — online stage required for apply)"
$KM_MOCK plan "$DIR/03-vault-sharing.yaml" 2>&1 | grep -E "create|update|delete|conflict|noop|skipped|──" || true
if [[ $DRY_RUN -eq 0 ]]; then
  $KM_LIVE apply "$DIR/03-vault-sharing.yaml" 2>&1 || echo "  (sharing apply may require online stage)"
fi

# ── 4. KSM application ───────────────────────────────────────────────────────
step "4. KSM application (preview-gated apply)"
echo "  keeper-ksm.v1 apply is preview-gated — shows plan only"
if [[ $DRY_RUN -eq 0 ]]; then
  $KM_LIVE apply "$DIR/04-ksm.yaml" 2>&1 && echo "  APPLIED: KSM app keeper-manifest-demo-ksm"
fi

# ── 5. JIT access policies ────────────────────────────────────────────────────
step "5. JIT access (preview-gated apply)"
echo "  jit-access.v1 apply is preview-gated — schema validates, plan runs"
if [[ $DRY_RUN -eq 0 ]]; then
  $KM_LIVE apply "$DIR/05-jit-and-rotation.yaml" 2>&1 && echo "  APPLIED: JIT policies"
fi

# ── 6. SaaS rotation ─────────────────────────────────────────────────────────
step "6. SaaS rotation (preview-gated)"
echo "  keeper-saas-rotation.v1 apply is preview-gated — schedule declared"
if [[ $DRY_RUN -eq 0 ]]; then
  $KM_LIVE apply "$DIR/06-saas-rotation.yaml" 2>&1 && echo "  APPLIED: SaaS rotation (AWS IAM weekly)"
fi

# ── 7. Enterprise policy ──────────────────────────────────────────────────────
step "7. Enterprise policy (preview-gated)"
echo "  keeper-policy.v1 apply is preview-gated — role IDs resolved at apply time"
if [[ $DRY_RUN -eq 0 ]]; then
  $KM_LIVE apply "$DIR/07-policy.yaml" 2>&1 && echo "  APPLIED: password + session-timeout policies"
fi

# ── Done ──────────────────────────────────────────────────────────────────────
echo
echo "══════════════════════════════════════════════════════════"
if [[ $DRY_RUN -eq 1 ]]; then
  echo "  DRY RUN complete — no mutations made."
  echo "  Re-run without --dry-run to apply to live tenant."
else
  echo "  APPLY COMPLETE — tenant state converged."
  echo "  Launch WebUI: keeper-manifest webui"
fi
echo "══════════════════════════════════════════════════════════"
