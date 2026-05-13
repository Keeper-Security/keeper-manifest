#!/usr/bin/env bash
# Plan or apply a single dogfood manifest with consistent evidence capture.
#
# Usage:
#   dogfood_plan_apply.sh plan  <tag> <manifest-path>
#   dogfood_plan_apply.sh apply <tag> <manifest-path>
#
# Writes:
#   .internal/orchestration/evidence/dogfood-<mode>-<tag>.{json,stderr}
#
# Auth context is inherited from the caller's env (KEEPER_CONFIG +
# KEEPER_MANIFEST_LOGIN_HELPER + KEEPER_MANIFEST_KSM_* must be set).
set -uo pipefail

mode="${1:-}"
tag="${2:-}"
manifest="${3:-}"

if [[ -z "${mode}" || -z "${tag}" || -z "${manifest}" ]]; then
  echo "usage: $0 plan|apply <tag> <manifest-path>" >&2
  exit 64
fi

if [[ ! -f "${manifest}" ]]; then
  echo "manifest not found: ${manifest}" >&2
  exit 65
fi

case "${mode}" in
  plan|apply) ;;
  *) echo "mode must be plan or apply (got ${mode})" >&2; exit 64 ;;
esac

evidence_dir=".internal/orchestration/evidence"
mkdir -p "${evidence_dir}"

out="${evidence_dir}/dogfood-${mode}-${tag}.json"
err="${evidence_dir}/dogfood-${mode}-${tag}.stderr"

echo "[$(date -u +%FT%TZ)] ${mode} ${tag}: ${manifest}"

cli_args=(--provider commander --json)
if [[ "${mode}" == "apply" ]]; then
  # ``apply`` does not accept --json (CLI doesn't surface it as of HEAD); the
  # apply audit-log + per-resource lines on stdout are the structured record.
  cli_args=(--provider commander --auto-approve)
fi

python3 -m keeper_manifest.cli.main "${mode}" "${manifest}" "${cli_args[@]}" > "${out}.raw" 2> "${err}"
rc=$?

# Strip Commander sync_down spinner prefix from stdout so the JSON is parseable.
# Pure ASCII spinner glyphs (\xe2\xa0\x8b family) + "Syncing..." get prepended
# to stdout when an MC switch triggers a cold sync. The structural payload
# begins at the first "{" character; everything before is decoration.
python3 - "$out.raw" "$out" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
with open(src, encoding="utf-8", errors="replace") as fh:
    raw = fh.read()
idx = raw.find("{")
if idx == -1:
    with open(dst, "w", encoding="utf-8") as fh:
        fh.write(raw)
else:
    with open(dst, "w", encoding="utf-8") as fh:
        fh.write(raw[idx:])
PY
rm -f "${out}.raw"

echo "  rc=${rc}"
echo "  stdout: ${out}"
echo "  stderr: ${err}"

if [[ -s "${out}" && "${mode}" == "plan" ]]; then
  python3 - <<PY
import json, sys
path = "${out}"
try:
    with open(path) as f:
        data = json.load(f)
except Exception as exc:
    print(f"  (not JSON: {exc})")
    sys.exit(0)
summary = data.get("summary") or {}
keys = ("create", "update", "delete", "noop", "conflict", "skip")
parts = [f"{k}={summary.get(k,0)}" for k in keys if k in summary or summary.get(k)]
print("  summary:", ", ".join(parts) if parts else summary)
PY
fi

if [[ -s "${out}" && "${mode}" == "apply" ]]; then
  # apply has no --json; the structured per-resource lines on stdout are the
  # apply audit. Print the tail so the operator can see what landed.
  echo "  apply stdout (tail):"
  tail -n 8 "${out}" | sed 's/^/    /'
fi

exit "${rc}"
