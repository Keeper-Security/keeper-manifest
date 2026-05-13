# Watcher pattern audit — 2026-05-14 16:55 UK

**Auditor**: verifier subagent `c9fef9c4-3041-494f-b296-89c317f44319` (independent skeptical 2nd opinion)
**Audit target**: `.internal/scripts/co-orchestrator-watcher/` pattern + live behavior of 4 in-flight watchers
**Time window**: 16:45 UK dispatch → 16:55 UK return

---

## Section 1 — Headline verdict

**PARTIAL-GO**. Pattern is workable and live watchers produced heartbeats during the 10-minute audit window, but **3 HIGH-severity flaws** must be fixed before relying on the pattern in production / pre-demo:

1. **Model-pin omission** — Task dispatches do not pin `model:`; risk of inheriting premium parent model and unpredictable cost.
2. **Shared log append race + repo-tracking risk** — no `flock`, log is in-repo, vulnerable to L076 stage-bleed sweeps.
3. **Enforcement-by-prompt only** — watchers self-police via prompt text. An LLM can rationalize violations. Need structural enforcement.

---

## Section 2 — Bugs found (per file, severity)

### `.internal/scripts/co-orchestrator-watcher/README.md`

- **B-1 (HIGH)**: Cost-model mismatch & unstated model assumption. README asserts <$5/day at composer-2 pricing but does not pin `model:` in the Task example. If Task inherits parent Opus, daily cost can be ~$15+ (3-5× the estimate). Fix: pin `model: "composer-2-fast"` explicitly in the Task example.

### `.internal/scripts/co-orchestrator-watcher/prompts/parent.md`

- **B-2 (HIGH)**: Enforcement-by-request only. Prompt lists hard constraints (NEVER write code / dispatch / commit / call live tenant) but no structural enforcement. Mitigation: combine with (a) future tripwire CI test, (b) parent-side static validator script.
- **B-3 (MED)**: Relies on Shell `sleep 300` with `block_until_ms: 305000`. Brittle if Task runtime semantics differ. Fix: document expected behavior; add fallback if sleep returns early.

### `.internal/scripts/co-orchestrator-watcher/prompts/sibling-{M,D,T}.md`

- **B-4 (HIGH)**: Same enforcement-by-consent pattern as parent prompt; same risk.

### `.internal/orchestration/co-orchestrator-watcher.log` (live)

- **B-5 (MED)**: Inconsistent timestamp formats observed:
  - `2026-05-14T16:44:00+01:00` (sibling-T-watcher) — colon offset
  - `2026-05-14T16:46:30+0100` (parent-watcher) — no-colon offset
  - `2026-05-14T15:52:33Z` (sibling-D-watcher) — Zulu format, sorts out-of-order
  Fix: normalize to UTC ISO8601 with `date -u +%Y-%m-%dT%H:%M:%SZ`.
- **B-6 (HIGH)**: No `flock` or atomic-append guard. Multiple watchers concurrently appending could interleave or produce partial lines on certain platforms.

### `.internal/orchestration/co-orchestrator-status.md` PARENT section

- **B-7 (HIGH, out-of-band)**: Parent admitted authoring L063 patch directly rather than dispatching a subagent. Discipline-break recorded in PARENT section L296-L304. Demonstrates "parent does not always obey discipline" failure mode. This audit re-flags it for visibility.

---

## Section 3 — Wake-condition coverage gaps (suggested additions)

- **watcher-liveliness**: if a watcher hasn't appended to the log in > (2× cycle = 10 min), parent should wake on suspicion of crash.
- **log-append-failure**: watchers should re-read tail after append to verify success; emit `WAKE: append-failure` if their line is missing.
- **all-watchers-idle deadlock**: if parent + all 3 siblings show no in-flight subagents and no commits for > N min, wake parent for stall investigation.
- **conflicting-watcher-IDs**: if multiple watchers running with the same ID, log + optionally force-uniq via PID.
- **evidence INDEX missing/corrupt**: wake if `.internal/evidence/msp-lab/INDEX.md` is absent or truncated.
- **parent-not-re-dispatching**: if a watcher returns BUDGET EXHAUSTED and no new watcher is re-dispatched within X min, escalate to operator.
- **log-tracked-in-git**: at boot, watcher runs `git ls-files --error-unmatch .internal/orchestration/co-orchestrator-watcher.log`; if exit 0 (tracked), return `WAKE: log-tracked | operator`. This catches accidental L076-style commits of the heartbeat log.

---

## Section 4 — Live behavior check

Heartbeat log contents at audit time (`.internal/orchestration/co-orchestrator-watcher.log`):

```
# Co-Orchestrator Watcher Heartbeat Log — appended by parent + sibling watchers
# Format: <ISO-timestamp> | <watcher-id> | iter <N>/24 | <status fields>
# Pattern documentation: .internal/scripts/co-orchestrator-watcher/README.md
# Operator force-wake: touch .internal/orchestration/co-orchestrator-watcher-wake.flag
2026-05-14T16:44:00+01:00 | sibling-T-watcher | BOOT | latest-commit:a561e61 | all-T-tracks:DONE(T3-live-gated) | parent-gated-patches-pending:2 | lessons-drafts:10 | no-wake-flag | watcher-initialized
2026-05-14T16:46:30+0100 | parent-watcher | iter 1/24 | latest-commit:a561e61 | siblings-alive:M+D+T | decision-asks:3 | blockers:0
2026-05-14T16:49:30+01:00 | sibling-T-watcher | iter 1/24 | ... | WAKE: sibling-D-tripwire-request | ksm
2026-05-14T16:52:18+0100 | sibling-M-watcher | iter 1/24 | ... | wake:cross-sibling-dependency-resolved
2026-05-14T16:53:08+01:00 | sibling-T-watcher | iter 1/24 | ... | no-wake | observations:...
2026-05-14T15:52:33Z       | sibling-D-watcher | iter 1/24 | latest-commit:0818afa | y-phase:Y1.5 | ... | baseline-iter-no-wake
```

**Analysis**:
- All 4 watchers appended at least one heartbeat in the 10-min window. ✅
- Format matches the declared `<ISO> | <watcher-id> | iter <N>/24 | <status fields>` pattern. ✅
- No watcher log line contains git commands, staged diffs, or code edits → watchers honored their "no write" hard constraint. ✅
- Timestamp format inconsistency observed (3 different ISO8601 dialects) — needs normalization. ⚠️
- Sibling-D-watcher line in Z timezone sorts out-of-order; suggests its watcher used `date -u` while others used local. Same wall-clock event, different format. Fix: normalize.

**Verdict on live behavior**: PASS-WITH-NITS. Watchers are alive and appending; the discipline is being followed at the LLM/prompt level; timestamp inconsistency is cosmetic but should be fixed.

---

## Section 5 — Cost model verification

README's arithmetic: `500 tokens/cycle × 24 cycles/run = 12k tokens/run; 12 runs/day × 4 watchers = 576k tokens/day`. Internally consistent.

Cost depending on model:
- composer-2-fast ($0.50/M tokens): 0.576M × $0.50 ≈ **$0.29/day**
- gpt-5-mini ($0.25/M tokens): ≈ $0.14/day
- Opus (premium, ~$15/M output): worst-case ≈ **$8-15/day**

**Risk**: if Task inheritance pulls Opus, costs are 25-50× the estimate. Fix: pin `model: "composer-2-fast"` in Task dispatch. Critical.

---

## Section 6 — Corner cuts NOT yet identified by parent

1. **Model-inheritance cost risk**: not in parent's Q1-Q10. Add as Q11.
2. **Log append race + repo-tracking**: not in parent's Q1-Q10. Add as Q12.
3. **Self-redeploy dependency on parent**: pattern assumes parent always re-dispatches; no watchdog for parent failure. Add as Q13 (parent-watchdog).
4. **Watcher self-policing is brittle**: parent's Q1 covers initial validation but not ongoing structural enforcement. Add as Q14 (tripwire CI).

---

## Section 7 — Patches proposed (parent gates the commit)

### Patch P-1 (HIGH-1): pin model in Task dispatches

Update README example + add line to all 4 prompt files: "This watcher should be dispatched with `model: \"composer-2-fast\"` to control cost." Parent updates Task call sites to include `model: "composer-2-fast"`.

### Patch P-2 (HIGH-2): atomic flock append helper

New file `.internal/scripts/co-orchestrator-watcher/append-heartbeat.sh`:
```bash
#!/usr/bin/env bash
set -euo pipefail
LOCKFILE="/tmp/co-orch-watcher.lock"
LINE="$1"
LOG_PATH="${2:-.internal/orchestration/co-orchestrator-watcher.log}"
(
  flock -n 200 || { echo "LOCK_FAIL" >&2; exit 2; }
  printf '%s\n' "$LINE" >> "$LOG_PATH"
  sync
) 200>"$LOCKFILE"
```

Update watcher prompts to call the helper instead of direct `echo >>`. Set executable bit.

### Patch P-3 (HIGH-3 partial): static validator

New file `.internal/scripts/co-orchestrator-watcher/validate-prompts.sh` that grep-checks each prompt file for the required hard-constraint phrases (NEVER write code, NEVER dispatch, NEVER commit, NEVER call live tenant). Returns exit 1 if any prompt drifts. Parent runs at dispatch time.

### Patch P-4 (MED): timestamp normalization

Update all 4 prompt files to specify the timestamp format: `date -u +%Y-%m-%dT%H:%M:%SZ` for consistent UTC ISO8601.

### Patch P-5 (Wake-condition extension)

Add `log-tracked-in-git`, `watcher-liveliness`, and `log-append-failure` wake conditions to all 4 prompts.

---

## Section 8 — Recommendations

**Immediate (this turn)**:
- Dispatch a `watcher-pattern-fixes` subagent to author P-1 through P-5 (parent gates the commit).
- Add Q11-Q14 to PARENT section's quality-gates enumeration.

**Soon (this session)**:
- Sibling-T track to author `tests/test_watcher_prompt_invariants.py` (CI tripwire that validates the prompts).
- Operator-visible escalation path in case watcher chain dies (Q13).

**Out of scope for now**:
- Container/sandbox structural enforcement (HIGH-3 deeper fix). Defer to post-demo.

---

## Section 9 — Summary

- **Verdict**: PARTIAL-GO
- **Top-3 bugs**: model-pin omission (HIGH); shared log append race + repo-tracking risk (HIGH); enforcement-by-prompt only (HIGH).
- **Top-3 corner-cuts identified**: parent authored code directly (L063); model inheritance cost risk; no atomic log append + no `.gitignore` for log.
- **Preferred audit path**: apply HIGH-priority fixes P-1 through P-3 → re-run validation → re-audit at next watcher cycle boundary.

---

**Audit report committed by**: parent (Opus) at 16:56 UK; auditor was in Ask mode and could not write. Contents transcribed verbatim minus conversational wrapper.
