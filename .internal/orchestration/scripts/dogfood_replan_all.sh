#!/usr/bin/env bash
# Run NOOP re-plan for all 8 dogfood manifests after Phase 4 apply.
# Auth env vars must already be exported by the caller.
set -o pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$REPO_ROOT"

EVDIR=".internal/orchestration/evidence"
mkdir -p "$EVDIR"

declare -A MANIFESTS=(
  [tierA-msp-roles]="demo/msp-lab/manifests/dogfood-2026-05-15/01-msp-dogfood-roles.yaml"
  [tierA-msp-nodes]="demo/msp-lab/manifests/dogfood-2026-05-15/02-msp-dogfood-nodes.yaml"
  [tierA-msp-users]="demo/msp-lab/manifests/dogfood-2026-05-15/03-msp-dogfood-users.yaml"
  [tierA-msp-role-assignments]="demo/msp-lab/manifests/dogfood-2026-05-15/04-msp-dogfood-role-assignments.yaml"
  [tierB-craig-roles]=".internal/craig-review/manifests/dogfood/01-craig-dogfood-roles.yaml"
  [tierB-craig-nodes]=".internal/craig-review/manifests/dogfood/02-craig-dogfood-nodes.yaml"
  [tierB-craig-users]=".internal/craig-review/manifests/dogfood/03-craig-dogfood-users.yaml"
  [tierB-craig-role-assignments]=".internal/craig-review/manifests/dogfood/04-craig-dogfood-role-assignments.yaml"
)

OVERALL_PASS=true

for tag in tierA-msp-roles tierA-msp-nodes tierA-msp-users tierA-msp-role-assignments \
           tierB-craig-roles tierB-craig-nodes tierB-craig-users tierB-craig-role-assignments; do
  manifest="${MANIFESTS[$tag]}"
  out_raw="$EVDIR/dogfood-replan-${tag}.raw"
  out="$EVDIR/dogfood-replan-${tag}.json"
  err="$EVDIR/dogfood-replan-${tag}.stderr"

  echo "=== re-plan $tag ==="
  python3 -m keeper_manifest.cli.main plan "$manifest" --provider commander --json > "$out_raw" 2>"$err"
  rc=$?

  # strip spinner
  python3 - "$out_raw" "$out" <<'PY'
import sys
raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
idx = raw.find("{")
with open(sys.argv[2], "w") as fh:
    fh.write(raw[idx:] if idx >= 0 else raw)
PY
  rm -f "$out_raw"

  python3 - "$out" "$tag" <<'PY'
import json, sys
path, tag = sys.argv[1], sys.argv[2]
try:
    d = json.load(open(path))
    s = d.get("summary", {})
    mutating = s.get("create", 0) + s.get("update", 0) + s.get("delete", 0) + s.get("conflict", 0)
    status = "NOOP ✓" if mutating == 0 else f"NON-NOOP ✗ ({mutating} mutating)"
    print(f"  {tag}: {status} — summary={s}")
except Exception as e:
    print(f"  {tag}: parse error: {e}")
PY
done
echo "=== re-plan complete ==="
