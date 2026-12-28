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
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
  shift
done

if [[ "$MANIFEST_DIR" == -* ]]; then
  echo "Refusing MANIFEST_DIR starting with '-': $MANIFEST_DIR" >&2
  exit 2
fi
if [[ -L "$MANIFEST_DIR" || ! -d "$MANIFEST_DIR" ]]; then
  echo "MANIFEST_DIR must be an existing non-symlink directory: $MANIFEST_DIR" >&2
  exit 2
fi

MANIFEST_DIR_REAL="$(cd "$MANIFEST_DIR" && pwd -P)"
KM_BIN="$(command -v keeper-manifest || true)"
if [[ -z "$KM_BIN" ]]; then
  echo "keeper-manifest executable not found in PATH" >&2
  exit 127
fi
KM_DIR_REAL="$(cd "$(dirname "$KM_BIN")" && pwd -P)"
if [[ "$KM_DIR_REAL" == "$MANIFEST_DIR_REAL" || "$KM_DIR_REAL" == "$MANIFEST_DIR_REAL"/* ]]; then
  echo "Refusing keeper-manifest resolved inside MANIFEST_DIR: $KM_BIN" >&2
  exit 2
fi

echo "Keeper Manifest GitOps sync: scanning $MANIFEST_DIR"

PLAN_TMPDIR="$(mktemp -d)"
chmod 700 "$PLAN_TMPDIR"
PLAN_FILE=""
PLAN_ERR=""
cleanup_plan_artifacts() {
  if [[ -n "$PLAN_FILE" ]]; then
    rm -f -- "$PLAN_FILE"
  fi
  if [[ -n "$PLAN_ERR" ]]; then
    rm -f -- "$PLAN_ERR"
  fi
  if [[ -n "$PLAN_TMPDIR" && -d "$PLAN_TMPDIR" ]]; then
    rmdir -- "$PLAN_TMPDIR" 2>/dev/null || true
  fi
}
trap cleanup_plan_artifacts EXIT

# Ticket gate check
if [[ -n "$TICKET_GATE" ]]; then
  echo "Ticket gate: verifying $TICKET_GATE ($TICKET_SYSTEM) is '$TICKET_STATUS'..."
  if ! python3 -I -c "import sys; from keeper_manifest.integrations.ticket_gate import check_ticket; check_ticket(sys.argv[1], sys.argv[2], sys.argv[3]); print('  gate: PASS')" "$TICKET_GATE" "$TICKET_SYSTEM" "$TICKET_STATUS" 2>&1; then
    echo "BLOCKED: ticket gate check failed - aborting apply"
    exit 3
  fi
fi

while IFS= read -r -d "" MANIFEST; do
  if [[ -L "$MANIFEST" || ! -f "$MANIFEST" ]]; then
    echo "SKIP $MANIFEST (symlink or non-regular file)"
    EXIT_CODE=1
    continue
  fi
  PROCESSED=$((PROCESSED + 1))
  echo ""
  echo "── $MANIFEST ──"
  
  # Validate
  if ! "$KM_BIN" validate -- "$MANIFEST" 2>&1; then
    echo "SKIP $MANIFEST (validate failed)"
    EXIT_CODE=1
    continue
  fi
  
  # Plan (write 0600 prepared plan artifact inside private temp dir)
  PLAN_FILE="$PLAN_TMPDIR/prepared-plan.json"
  PLAN_ERR="$PLAN_TMPDIR/plan.err"
  rm -f -- "$PLAN_FILE" "$PLAN_ERR"
  PLAN_EXIT=0
  PLAN_ARGS=(plan --provider commander --json --out "$PLAN_FILE")
  if [[ -n "$ALLOW_DELETE" ]]; then
    PLAN_ARGS+=("$ALLOW_DELETE")
  fi
  PLAN_ARGS+=(-- "$MANIFEST")
  PLAN_OUTPUT=$(umask 077 && "$KM_BIN" "${PLAN_ARGS[@]}" 2>"$PLAN_ERR") || PLAN_EXIT=$?
  if [[ -s "$PLAN_ERR" ]]; then
    cat "$PLAN_ERR" >&2
  fi
  
  if [[ $PLAN_EXIT -eq 0 ]]; then
    echo "  no changes"
    rm -f -- "$PLAN_FILE" "$PLAN_ERR"
    continue
  fi
  
  if [[ $PLAN_EXIT -eq 2 ]]; then
    PLAN_SHA256=""
    if ! PLAN_SHA256="$(python3 -I - "$PLAN_FILE" "$PLAN_OUTPUT" <<'PY'
import hashlib, json, os, re, stat, sys
plan_path = sys.argv[1]
raw_stdout = sys.argv[2]
st = os.lstat(plan_path)
if not stat.S_ISREG(st.st_mode):
    raise SystemExit("prepared plan artifact is not a regular file")
if (st.st_mode & 0o077) != 0:
    raise SystemExit(f"prepared plan artifact permissions too broad: {oct(stat.S_IMODE(st.st_mode))}")
plan_summary = json.loads(raw_stdout)
digest = plan_summary.get("plan_sha256", "") if isinstance(plan_summary, dict) else ""
if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
    raise SystemExit("missing or invalid plan_sha256 in plan JSON output")
with open(plan_path, "r", encoding="utf-8") as fh:
    payload = json.load(fh)
canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
actual = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
if actual != digest:
    raise SystemExit("plan_sha256 does not match canonical prepared plan digest")
print(digest, end="")
PY
    )"; then
      echo "FAIL $MANIFEST (prepared plan verification failed)"
      rm -f -- "$PLAN_FILE" "$PLAN_ERR"
      EXIT_CODE=1
      continue
    fi
    echo "  changes detected - applying approved plan"
    APPLY_ARGS=(apply --provider commander --plan "$PLAN_FILE" --expected-plan-sha256 "$PLAN_SHA256" --auto-approve)
    if [[ -n "$DRY_RUN" ]]; then
      APPLY_ARGS+=("$DRY_RUN")
    fi
    if [[ -n "$ALLOW_DELETE" ]]; then
      APPLY_ARGS+=("$ALLOW_DELETE")
    fi
    APPLY_ARGS+=(-- "$MANIFEST")
    if ! "$KM_BIN" "${APPLY_ARGS[@]}" 2>&1; then
      echo "FAIL $MANIFEST (apply failed)"
      EXIT_CODE=1
    else
      echo "  OK applied"
    fi
    rm -f -- "$PLAN_FILE" "$PLAN_ERR"
    continue
  fi
  
  echo "SKIP $MANIFEST (plan exit $PLAN_EXIT)"
  rm -f -- "$PLAN_FILE" "$PLAN_ERR"
  EXIT_CODE=1
done < <(find -P "$MANIFEST_DIR" \
  -type f \
  \( -name "*.yaml" -o -name "*.yml" -o -name "*.json" \) \
  ! -path "*/.git/*" \
  ! -path "*/node_modules/*" \
  ! -path "*/__pycache__/*" \
  ! -name ".keeper-manifest-lock" \
  ! -name ".keeper-manifest-checkpoint" \
  ! -name ".keeper-manifest-journal" \
  ! -name ".keeper-manifest-state" \
  -print0 | sort -z)

if [[ $PROCESSED -eq 0 ]]; then
  echo "No manifests found in $MANIFEST_DIR"
  exit 0
fi

echo ""
echo "Keeper Manifest GitOps sync complete (exit $EXIT_CODE)"
exit $EXIT_CODE
