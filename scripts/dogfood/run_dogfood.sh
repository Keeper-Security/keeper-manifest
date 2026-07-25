#!/usr/bin/env bash
# Offline dogfood: validate + mock plan on bundled examples (vault-first).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PYTHON="${REPO_ROOT}/.venv-e2e/bin/python"
EVIDENCE_DIR="${1:-/tmp/km-dogfood-evidence-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "${EVIDENCE_DIR}"

if [[ ! -x "${PYTHON}" ]]; then
  echo "missing ${PYTHON}; create .venv-e2e first" >&2
  exit 1
fi

KM=( "${REPO_ROOT}/.venv-e2e/bin/keeper-manifest" )
export KEEPER_MANIFEST_PROVIDER=mock

pass=0
fail=0
skip=0

run_case() {
  local name="$1"
  local manifest="$2"
  local out="${EVIDENCE_DIR}/${name}.log"
  echo "== ${name} ==" | tee -a "${EVIDENCE_DIR}/SUMMARY.md"
  if [[ "${name}" == pam_* ]] || [[ "${manifest}" == *pamMachine* ]]; then
    echo "SKIP offline mock PAM (${manifest})" | tee -a "${out}" "${EVIDENCE_DIR}/SUMMARY.md"
    skip=$((skip + 1))
    return 0
  fi
  if ! "${KM[@]}" validate "${manifest}" >"${out}" 2>&1; then
    echo "FAIL validate rc=$?" | tee -a "${EVIDENCE_DIR}/SUMMARY.md"
    fail=$((fail + 1))
    return 0
  fi
  set +e
  "${KM[@]}" plan "${manifest}" --json >"${out}.plan.json" 2>>"${out}"
  rc=$?
  set -e
  if [[ ${rc} -eq 0 ]]; then
    echo "PASS plan (no changes)" | tee -a "${EVIDENCE_DIR}/SUMMARY.md"
    pass=$((pass + 1))
    return 0
  fi
  if [[ ${rc} -eq 2 ]]; then
    conflicts="$("${PYTHON}" - <<'PY' "${out}.plan.json"
import json, sys
p = json.load(open(sys.argv[1]))
print(int(p.get("summary", {}).get("conflict", 0)))
PY
)"
    if [[ "${conflicts}" == "0" ]]; then
      echo "PASS plan exit 2 pending changes, conflict=0" | tee -a "${EVIDENCE_DIR}/SUMMARY.md"
      pass=$((pass + 1))
    else
      echo "FAIL plan conflicts=${conflicts}" | tee -a "${EVIDENCE_DIR}/SUMMARY.md"
      fail=$((fail + 1))
    fi
    return 0
  fi
  echo "FAIL plan rc=${rc}" | tee -a "${EVIDENCE_DIR}/SUMMARY.md"
  fail=$((fail + 1))
}

: > "${EVIDENCE_DIR}/SUMMARY.md"
echo "# keeper-manifest dogfood $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "${EVIDENCE_DIR}/SUMMARY.md"

run_case vault_ksm_minimal "${REPO_ROOT}/examples/ksm/minimal.yaml"
run_case vault_sharing "${REPO_ROOT}/examples/sharing.example.yaml"
run_case pam_machine "${REPO_ROOT}/examples/pamMachine.yaml"

{
  echo ""
  echo "totals: pass=${pass} fail=${fail} skip=${skip}"
  echo "evidence: ${EVIDENCE_DIR}"
} | tee -a "${EVIDENCE_DIR}/SUMMARY.md"

[[ ${fail} -eq 0 ]]
