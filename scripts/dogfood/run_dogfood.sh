#!/usr/bin/env bash
# Offline dogfood: validate + mock plan on bundled examples + alignment unit probes.
# Exit 0 only when fail=0. Plan exit 2 with conflict=0 counts as PASS.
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

# Record pin / tip context for lab reviewers
{
  echo "# keeper-manifest dogfood $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo ""
  echo "- repo: ${REPO_ROOT}"
  echo "- git: $(git -C "${REPO_ROOT}" rev-parse --short HEAD) ($(git -C "${REPO_ROOT}" branch --show-current))"
  echo "- keepercommander: $("${PYTHON}" -c 'import keepercommander as k; print(getattr(k,"__version__","?"))')"
  echo "- commander pin file: $(tr -d '\n' < "${REPO_ROOT}/.commander-pin")"
  echo "- provider: mock (offline)"
  echo ""
} > "${EVIDENCE_DIR}/SUMMARY.md"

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

run_pytest_case() {
  local name="$1"
  shift
  local out="${EVIDENCE_DIR}/${name}.log"
  echo "== ${name} ==" | tee -a "${EVIDENCE_DIR}/SUMMARY.md"
  set +e
  "${PYTHON}" -m pytest "$@" -q --tb=line >"${out}" 2>&1
  rc=$?
  set -e
  if [[ ${rc} -eq 0 ]]; then
    echo "PASS pytest $*" | tee -a "${EVIDENCE_DIR}/SUMMARY.md"
    pass=$((pass + 1))
  else
    echo "FAIL pytest rc=${rc} ($*)" | tee -a "${EVIDENCE_DIR}/SUMMARY.md"
    fail=$((fail + 1))
  fi
}

# --- vault / sharing offline examples ---
run_case vault_ksm_minimal "${REPO_ROOT}/examples/ksm/minimal.yaml"
run_case vault_sharing "${REPO_ROOT}/examples/sharing.example.yaml"
run_case vault_record_types "${REPO_ROOT}/examples/vault-record-types.yaml"
run_case pam_machine "${REPO_ROOT}/examples/pamMachine.yaml"

# --- alignment probes (release-tip wiring + pin hygiene) ---
run_pytest_case align_kc1361 tests/test_sharing_kc1361_owner.py
run_pytest_case align_tree_json tests/test_tree_share_discovery.py tests/test_commander_tree_json_probe.py
run_pytest_case align_property_file tests/test_vault_property_file_schema.py
run_pytest_case align_service_429 tests/test_service_mode_429_next_action.py
run_pytest_case align_nsf_fixtures tests/test_nsf_pam_action_fixture.py tests/test_sharing_nsf_fixtures.py

# --- WebUI migrate ack (from webui package) ---
if [[ -d "${REPO_ROOT}/keeper-manifest-webui/tests" ]]; then
  echo "== webui_migrate_ack ==" | tee -a "${EVIDENCE_DIR}/SUMMARY.md"
  set +e
  (
    cd "${REPO_ROOT}/keeper-manifest-webui"
    "${PYTHON}" -m pytest \
      tests/test_server.py::test_migrate_apply_defaults_to_dry_run \
      tests/test_server.py::test_migrate_apply_live_requires_ack \
      -q --tb=line
  ) >"${EVIDENCE_DIR}/webui_migrate_ack.log" 2>&1
  rc=$?
  set -e
  if [[ ${rc} -eq 0 ]]; then
    echo "PASS webui migrate apply dry-run + ack" | tee -a "${EVIDENCE_DIR}/SUMMARY.md"
    pass=$((pass + 1))
  else
    echo "FAIL webui migrate ack rc=${rc}" | tee -a "${EVIDENCE_DIR}/SUMMARY.md"
    fail=$((fail + 1))
  fi
fi

{
  echo ""
  echo "totals: pass=${pass} fail=${fail} skip=${skip}"
  echo "evidence: ${EVIDENCE_DIR}"
  echo ""
  echo "Lab tip (optional): install Commander from upstream/release and set"
  echo "KEEPER_MANIFEST_PREVIEW_TREE_JSON=1 to exercise tree JSON ACL fast-path live."
} | tee -a "${EVIDENCE_DIR}/SUMMARY.md"

[[ ${fail} -eq 0 ]]
