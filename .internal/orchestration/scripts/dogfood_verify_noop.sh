#!/usr/bin/env bash
# Verify all 8 dogfood manifests are NOOP after Phase 4+5 apply.
# Auth env vars must already be exported by the caller.
set -o pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$REPO_ROOT"

EVDIR=".internal/orchestration/evidence"
mkdir -p "$EVDIR"

verify_one() {
  local tag="$1"
  local manifest="$2"
  local out="$EVDIR/dogfood-verify-noop-${tag}.json"
  local err="$EVDIR/dogfood-verify-noop-${tag}.stderr"

  echo -n "  $tag: "
  python3 -m keeper_manifest.cli.main plan "$manifest" --provider commander --json >"${out}.raw" 2>"$err"
  rc=$?
  # strip spinner
  python3 - "${out}.raw" "${out}" <<'PY'
import sys
raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
idx = raw.find("{")
with open(sys.argv[2], "w") as fh:
    fh.write(raw[idx:] if idx >= 0 else raw)
PY
  rm -f "${out}.raw"

  python3 - "$out" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    s = d.get("summary", {})
    mutating = s.get("create",0) + s.get("update",0) + s.get("delete",0) + s.get("conflict",0)
    if mutating == 0:
        print("NOOP OK")
    else:
        print(f"NON-NOOP (mutating={mutating}) {s}")
        sys.exit(1)
except Exception as e:
    print(f"parse error: {e}")
    sys.exit(2)
PY
}

PASS=true

verify_one tierA-msp-roles       "demo/msp-lab/manifests/dogfood-2026-05-15/01-msp-dogfood-roles.yaml"
verify_one tierA-msp-nodes       "demo/msp-lab/manifests/dogfood-2026-05-15/02-msp-dogfood-nodes.yaml"
verify_one tierA-msp-users       "demo/msp-lab/manifests/dogfood-2026-05-15/03-msp-dogfood-users.yaml"
verify_one tierA-msp-role-assignments "demo/msp-lab/manifests/dogfood-2026-05-15/04-msp-dogfood-role-assignments.yaml"
verify_one tierB-craig-roles     ".internal/craig-review/manifests/dogfood/01-craig-dogfood-roles.yaml"
verify_one tierB-craig-nodes     ".internal/craig-review/manifests/dogfood/02-craig-dogfood-nodes.yaml"
verify_one tierB-craig-users     ".internal/craig-review/manifests/dogfood/03-craig-dogfood-users.yaml"
verify_one tierB-craig-role-assignments ".internal/craig-review/manifests/dogfood/04-craig-dogfood-role-assignments.yaml"

echo "=== verify complete ==="
