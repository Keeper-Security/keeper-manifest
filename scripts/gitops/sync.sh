#!/usr/bin/env bash
# Keeper Manifest GitOps sync script
# Runs keeper-manifest validate + plan + apply on all manifests in a directory.
# Used by ArgoCD resource hooks and Flux jobs.
#
# Usage: sync.sh [MANIFEST_DIR] [--dry-run] [--allow-delete]
# Env: KEEPER_EMAIL, KEEPER_PASSWORD, KEEPER_TOTP_SECRET (or KSM_CONFIG_FILE)

set -euo pipefail

MANIFEST_DIR="${1:-.}"
DRY_RUN=""
ALLOW_DELETE=""
EXIT_CODE=0
PROCESSED=0
TICKET_GATE=""
TICKET_SYSTEM="jira"
TICKET_STATUS="Approved"

shift || true
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN="--dry-run" ;;
    --allow-delete) ALLOW_DELETE="--allow-delete" ;;
    --ticket-gate=*) TICKET_GATE="${1#*=}" ;;
    --ticket-system=*) TICKET_SYSTEM="${1#*=}" ;;
    --ticket-status=*) TICKET_STATUS="${1#*=}" ;;
    *) echo "Unknown arg: $1" >&2 ;;
  esac
  shift
done

echo "Keeper Manifest GitOps sync: scanning $MANIFEST_DIR"

# Ticket gate check
if [[ -n "$TICKET_GATE" ]]; then
  echo "Ticket gate: verifying $TICKET_GATE ($TICKET_SYSTEM) is '$TICKET_STATUS'..."
  if ! python3 -c "import sys; from keeper_manifest.integrations.ticket_gate import check_ticket; check_ticket(sys.argv[1], sys.argv[2], sys.argv[3]); print('  gate: PASS')" "$TICKET_GATE" "$TICKET_SYSTEM" "$TICKET_STATUS" 2>&1; then
    echo "BLOCKED: ticket gate check failed - aborting apply"
    exit 3
  fi
fi

while IFS= read -r -d "" MANIFEST; do
  PROCESSED=$((PROCESSED + 1))
  echo ""
  echo "── $MANIFEST ──"
  
  # Validate
  if ! keeper-manifest validate "$MANIFEST" 2>&1; then
    echo "SKIP $MANIFEST (validate failed)"
    EXIT_CODE=1
    continue
  fi
  
  # Plan
  PLAN_EXIT=0
  PLAN_OUTPUT=$(keeper-manifest plan "$MANIFEST" --provider commander --json 2>&1) || PLAN_EXIT=$?
  
  if [[ $PLAN_EXIT -eq 0 ]]; then
    echo "  no changes"
    continue
  fi
  
  if [[ $PLAN_EXIT -eq 2 ]]; then
    echo "  changes detected - applying"
    # Apply
    if ! keeper-manifest apply "$MANIFEST" --provider commander --auto-approve $DRY_RUN $ALLOW_DELETE 2>&1; then
      echo "FAIL $MANIFEST (apply failed)"
      EXIT_CODE=1
    else
      echo "  OK applied"
    fi
    continue
  fi
  
  echo "SKIP $MANIFEST (plan exit $PLAN_EXIT)"
  EXIT_CODE=1
done < <(find "$MANIFEST_DIR" \
  \( -name "*.yaml" -o -name "*.yml" -o -name "*.json" \) \
  ! -path "*/__pycache__/*" \
  ! -name ".keeper-manifest-lock" \
  ! -name ".keeper-manifest-checkpoint" \
  -print0 | sort -z)

if [[ $PROCESSED -eq 0 ]]; then
  echo "No manifests found in $MANIFEST_DIR"
  exit 0
fi

echo ""
echo "Keeper Manifest GitOps sync complete (exit $EXIT_CODE)"
exit $EXIT_CODE
