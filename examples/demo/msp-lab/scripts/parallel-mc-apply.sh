#!/usr/bin/env bash
# ============================================================
# parallel-mc-apply.sh — Phase 1 parallel MSP-admin process driver.
#
# Spawns one ``python3 -m keeper_manifest.cli.main`` invocation PER MC in
# parallel, each authenticating as the MSP admin (via with-msp-auth.sh KSM
# injection) but scoped to ONE manifest. Each subprocess: cold login →
# SwitchToMc (uses the L062 enterprise warmup in
# providers/_commander_mixins/msp.py:_with_mc_context) → plan/apply → exit.
# No SwitchToMsp restore needed — the process exits.
#
# Why this exists:
#   The single-Commander-session model serialises per-MC operations on the
#   implicit SwitchToMc → work → SwitchToMsp loop sharing one MSP-admin
#   login. With 5 MCs that's ~5 sequential cycles racing the same TOTP
#   window. This driver gives each MC its own process + its own login,
#   absorbing the multi-login TOTP race via the L063 in-source retry
#   envelope (helper.py:_keeper_login_with_totp_retry — present in BOTH
#   KsmLoginHelper.keeper_login and EnvLoginHelper.keeper_login).
#
# Phase 2 (designed only — see docs/msp/parallel-mc-provisioning.md):
#   Once G4-retry has stashed per-MC local-admin credentials, the same
#   driver shape can swap the auth wrapper to authenticate as the LOCAL
#   admin (no SwitchToMc at all). Phase 2 is NOT wired in this script.
#
# Usage:
#   parallel-mc-apply.sh [--dry-run] [--verb plan|apply]
#                         [--manifest-dir DIR] [-j N]
#                         [--evidence-prefix N] [--evidence-tag TAG]
#                         <mc-slug>...
#
# Defaults:
#   --verb plan
#   --manifest-dir examples/demo/msp-lab/manifests/01-mc-admin-bootstraps
#   -j 5
#   --evidence-prefix 100 (per-MC files start at this number, increment)
#   --evidence-tag w-parallel
#
# Per-MC evidence files written to examples/demo/msp-lab/evidence/:
#   <NN>-<TAG>-<slug>-<verb>-2026-05-14.json   (subprocess stdout)
#   <NN>-<TAG>-<slug>-<verb>-2026-05-14.err    (subprocess stderr)
#
# Summary table is printed to STDOUT. Caller redirects to capture.
#
# Exit status: 0 if all subprocesses exit 0 OR 2 (plan-with-changes is
# success for the plan verb). Non-zero if any subprocess fails.
#
# Concurrency model: backgrounded subshells with ``wait`` (not xargs -P)
# so per-process PIDs are addressable for capture. Honours ``-j N`` by
# bounding the in-flight count via a counted-semaphore loop.
# ============================================================

set -euo pipefail

# ------------------------------------------------------------
# Defaults
# ------------------------------------------------------------
VERB="plan"
MANIFEST_DIR="examples/demo/msp-lab/manifests/01-mc-admin-bootstraps"
JOBS=5
DRY_RUN=0
EVIDENCE_DIR="examples/demo/msp-lab/evidence"
EVIDENCE_PREFIX=100
EVIDENCE_TAG="w-parallel"
DATE_TAG="${DATE_TAG:-$(date +%Y-%m-%d)}"
WITH_MSP_AUTH="examples/demo/msp-lab/scripts/with-msp-auth.sh"

# ------------------------------------------------------------
# Arg parse
# ------------------------------------------------------------
SLUGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --verb)
      VERB="$2"
      shift 2
      ;;
    --manifest-dir)
      MANIFEST_DIR="$2"
      shift 2
      ;;
    -j|--jobs)
      JOBS="$2"
      shift 2
      ;;
    --evidence-prefix)
      EVIDENCE_PREFIX="$2"
      shift 2
      ;;
    --evidence-tag)
      EVIDENCE_TAG="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '2,55p' "$0"
      exit 0
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do SLUGS+=("$1"); shift; done
      ;;
    -*)
      echo "parallel-mc-apply.sh: unknown flag: $1" >&2
      exit 64
      ;;
    *)
      SLUGS+=("$1")
      shift
      ;;
  esac
done

if [[ ${#SLUGS[@]} -eq 0 ]]; then
  echo "parallel-mc-apply.sh: at least one <mc-slug> required" >&2
  echo "usage: parallel-mc-apply.sh [--dry-run] [--verb plan|apply] [--manifest-dir DIR] [-j N] <mc-slug>..." >&2
  exit 64
fi

case "$VERB" in
  plan|apply) ;;
  *)
    echo "parallel-mc-apply.sh: --verb must be plan|apply (got: $VERB)" >&2
    exit 64
    ;;
esac

if ! [[ "$JOBS" =~ ^[0-9]+$ ]] || [[ "$JOBS" -lt 1 ]]; then
  echo "parallel-mc-apply.sh: -j N must be a positive integer (got: $JOBS)" >&2
  exit 64
fi

if ! [[ "$EVIDENCE_PREFIX" =~ ^[0-9]+$ ]]; then
  echo "parallel-mc-apply.sh: --evidence-prefix must be integer (got: $EVIDENCE_PREFIX)" >&2
  exit 64
fi

# ------------------------------------------------------------
# Pre-flight: existence checks
# ------------------------------------------------------------
if [[ ! -d "$MANIFEST_DIR" ]]; then
  echo "parallel-mc-apply.sh: --manifest-dir not a directory: $MANIFEST_DIR" >&2
  exit 66
fi

if [[ $DRY_RUN -eq 0 && ! -x "$WITH_MSP_AUTH" ]]; then
  echo "parallel-mc-apply.sh: $WITH_MSP_AUTH not executable; chmod +x or run --dry-run" >&2
  exit 66
fi

if [[ ! -d "$EVIDENCE_DIR" ]]; then
  echo "parallel-mc-apply.sh: evidence dir missing: $EVIDENCE_DIR" >&2
  exit 66
fi

# Collect manifest paths and validate before launching anything (cheap fail-fast).
declare -a MANIFESTS
for slug in "${SLUGS[@]}"; do
  m="$MANIFEST_DIR/$slug.yaml"
  if [[ ! -r "$m" ]]; then
    echo "parallel-mc-apply.sh: manifest missing for slug=$slug → $m" >&2
    exit 66
  fi
  MANIFESTS+=("$m")
done

# ------------------------------------------------------------
# Build the per-MC evidence file map (deterministic, sequential).
# ------------------------------------------------------------
declare -a JSON_PATHS
declare -a ERR_PATHS
declare -a NUMBERS
n=$EVIDENCE_PREFIX
for slug in "${SLUGS[@]}"; do
  NN=$(printf "%03d" "$n")
  JSON_PATHS+=("$EVIDENCE_DIR/$NN-$EVIDENCE_TAG-$slug-$VERB-$DATE_TAG.json")
  ERR_PATHS+=("$EVIDENCE_DIR/$NN-$EVIDENCE_TAG-$slug-$VERB-$DATE_TAG.err")
  NUMBERS+=("$NN")
  n=$((n + 1))
done

# ------------------------------------------------------------
# Dry-run mode: print intended commands + per-process evidence paths, exit 0.
# ------------------------------------------------------------
if [[ $DRY_RUN -eq 1 ]]; then
  echo "parallel-mc-apply.sh DRY-RUN — would launch ${#SLUGS[@]} parallel ${VERB} processes (-j $JOBS):"
  echo
  for i in "${!SLUGS[@]}"; do
    slug="${SLUGS[$i]}"
    manifest="${MANIFESTS[$i]}"
    json="${JSON_PATHS[$i]}"
    err="${ERR_PATHS[$i]}"
    cat <<EOF
  [${NUMBERS[$i]}] slug=$slug
       cmd:   $WITH_MSP_AUTH python3 -m keeper_manifest.cli.main --provider commander $VERB $manifest --json
       json:  $json
       err:   $err
EOF
  done
  echo
  echo "DRY-RUN exit 0 (no subprocesses spawned, no live tenant traffic)."
  exit 0
fi

# ------------------------------------------------------------
# Live mode: spawn backgrounded subshells, bounded by -j JOBS.
# ------------------------------------------------------------
START_EPOCH=$(date +%s)
START_ISO=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
echo "parallel-mc-apply.sh START $START_ISO — verb=$VERB jobs=$JOBS slugs=${#SLUGS[@]}"
echo "parallel-mc-apply.sh manifest-dir=$MANIFEST_DIR evidence-dir=$EVIDENCE_DIR evidence-prefix=$EVIDENCE_PREFIX tag=$EVIDENCE_TAG"
echo

# Per-process state — collected via timing tmpfiles (PIDs cannot return ints).
TMPROOT=$(mktemp -d)
trap 'rm -rf "$TMPROOT"' EXIT

declare -a PIDS
declare -a LAUNCH_INDEX

run_one() {
  # $1 = slug, $2 = manifest, $3 = json out, $4 = err out, $5 = timing tmpfile
  local slug="$1" manifest="$2" json="$3" err="$4" tfile="$5"
  local t_start t_end exit_code
  t_start=$(date +%s)
  set +e
  "$WITH_MSP_AUTH" python3 -m keeper_manifest.cli.main \
      --provider commander "$VERB" "$manifest" --json \
      >"$json" 2>"$err"
  exit_code=$?
  set -e
  t_end=$(date +%s)
  printf "%s\t%d\t%d\t%d\n" "$slug" "$exit_code" "$t_start" "$t_end" >"$tfile"
}

# Bounded-concurrency launch loop.
in_flight=0
for i in "${!SLUGS[@]}"; do
  slug="${SLUGS[$i]}"
  manifest="${MANIFESTS[$i]}"
  json="${JSON_PATHS[$i]}"
  err="${ERR_PATHS[$i]}"
  tfile="$TMPROOT/$i.tsv"

  echo "  -> launching [${NUMBERS[$i]}] slug=$slug"
  run_one "$slug" "$manifest" "$json" "$err" "$tfile" &
  pid=$!
  PIDS+=("$pid")
  LAUNCH_INDEX+=("$i")
  in_flight=$((in_flight + 1))

  if [[ $in_flight -ge $JOBS ]]; then
    wait -n 2>/dev/null || true
    in_flight=$((in_flight - 1))
  fi
done

# Wait for any remaining subprocesses to finish.
for pid in "${PIDS[@]}"; do
  wait "$pid" 2>/dev/null || true
done

END_EPOCH=$(date +%s)
END_ISO=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
ELAPSED=$((END_EPOCH - START_EPOCH))

# ------------------------------------------------------------
# Aggregate per-process results.
# ------------------------------------------------------------
declare -a EXITS
declare -a STARTS
declare -a ENDS
declare -i max_per_proc=0
declare -i sum_per_proc=0
declare -i fail_count=0
declare -i totp_retry_count=0

for i in "${!SLUGS[@]}"; do
  slug="${SLUGS[$i]}"
  tfile="$TMPROOT/$i.tsv"
  err="${ERR_PATHS[$i]}"
  if [[ ! -r "$tfile" ]]; then
    EXITS+=("?")
    STARTS+=("?")
    ENDS+=("?")
    fail_count=$((fail_count + 1))
    continue
  fi
  IFS=$'\t' read -r tslug texit tstart tend <"$tfile"
  EXITS+=("$texit")
  STARTS+=("$tstart")
  ENDS+=("$tend")
  per=$((tend - tstart))
  sum_per_proc=$((sum_per_proc + per))
  if [[ $per -gt $max_per_proc ]]; then max_per_proc=$per; fi

  # plan exit 0 (no diff) and exit 2 (with-diff) are both successful.
  case "$VERB" in
    plan)
      if [[ "$texit" != "0" && "$texit" != "2" ]]; then
        fail_count=$((fail_count + 1))
      fi
      ;;
    apply)
      if [[ "$texit" != "0" ]]; then
        fail_count=$((fail_count + 1))
      fi
      ;;
  esac

  if [[ -r "$err" ]]; then
    rcount=$(grep -c "Retrying login after TOTP rotation race" "$err" 2>/dev/null || true)
    rcount=${rcount:-0}
    totp_retry_count=$((totp_retry_count + rcount))
  fi
done

# Avg per-process for sanity (not strictly meaningful at small N).
avg_per_proc=0
if [[ ${#SLUGS[@]} -gt 0 ]]; then
  avg_per_proc=$((sum_per_proc / ${#SLUGS[@]}))
fi

speedup_x="n/a"
if [[ $max_per_proc -gt 0 && $sum_per_proc -gt 0 ]]; then
  # ratio = serial-equivalent / parallel-elapsed; bash arithmetic is integer,
  # so multiply by 100 then format.
  ratio_pct=$((sum_per_proc * 100 / ELAPSED))
  speedup_x=$(printf "%d.%02dx" $((ratio_pct / 100)) $((ratio_pct % 100)))
fi

# ------------------------------------------------------------
# Print summary table.
# ------------------------------------------------------------
echo
echo "parallel-mc-apply.sh END   $END_ISO  elapsed_s=$ELAPSED"
echo
printf "  %-3s  %-18s  %-5s  %-9s  %s\n" "NN" "slug" "exit" "duration" "evidence (json)"
printf "  %-3s  %-18s  %-5s  %-9s  %s\n" "---" "------------------" "-----" "---------" "-----------------------"
for i in "${!SLUGS[@]}"; do
  slug="${SLUGS[$i]}"
  texit="${EXITS[$i]}"
  tstart="${STARTS[$i]}"
  tend="${ENDS[$i]}"
  if [[ "$tstart" == "?" || "$tend" == "?" ]]; then
    dur="?"
  else
    dur="$((tend - tstart))s"
  fi
  printf "  %-3s  %-18s  %-5s  %-9s  %s\n" \
      "${NUMBERS[$i]}" "$slug" "$texit" "$dur" "${JSON_PATHS[$i]}"
done

echo
echo "  SUMMARY"
echo "    total_elapsed_s        : $ELAPSED"
echo "    sum_per_proc_s         : $sum_per_proc  (serial-equivalent estimate)"
echo "    max_per_proc_s         : $max_per_proc  (slowest single MC)"
echo "    avg_per_proc_s         : $avg_per_proc"
echo "    parallel_speedup_ratio : $speedup_x"
echo "    L063_totp_retry_count  : $totp_retry_count   (across all .err files)"
echo "    failures               : $fail_count / ${#SLUGS[@]}"

if [[ $fail_count -gt 0 ]]; then
  echo
  echo "  FAILED slugs (exit ∉ {0,2} for plan / ∉ {0} for apply):"
  for i in "${!SLUGS[@]}"; do
    slug="${SLUGS[$i]}"
    texit="${EXITS[$i]}"
    case "$VERB" in
      plan)  ok=0; [[ "$texit" == "0" || "$texit" == "2" ]] && ok=1 ;;
      apply) ok=0; [[ "$texit" == "0" ]] && ok=1 ;;
    esac
    if [[ $ok -eq 0 ]]; then
      echo "    - $slug (exit=$texit, err=${ERR_PATHS[$i]})"
    fi
  done
  exit 1
fi

exit 0
