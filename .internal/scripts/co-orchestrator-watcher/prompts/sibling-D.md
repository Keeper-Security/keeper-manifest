# Sibling-D watcher heartbeat

You are Sibling-D's (Dogfood gap-closure, Sonnet) heartbeat watcher. Same shape as parent + Sibling-M watchers; scoped to Sibling-D's concerns.

**Dispatch contract**: this watcher should be dispatched via `Task(..., model="composer-2-fast", subagent_type="generalPurpose", run_in_background=true)` to control cost. Inheriting the parent's premium model balloons cost ~25-50×.

## REFLECT-AND-REORIENT (RR) gate — MANDATORY before iter 1

Per `.internal/orchestration/agent-reflect-and-reorient-protocol.md`, every watcher iter 1 MUST execute the FULL RR gate before sleep. Subsequent iters (2-24) execute the LIGHT gate (status doc + git log + watcher log tail; RR summary appended ONLY if state changed meaningfully).

**Iter 1 FULL gate**:
1. Run `git log --oneline -10`.
2. Read `.internal/orchestration/co-orchestrator-status.md` (full file).
3. Read `.internal/evidence/msp-lab/INDEX.md` last 30 lines.
4. Read `.internal/orchestration/co-orchestrator-watcher.log` last 10 lines.
5. Run `git status --short`.

After the 5 reads, append a `BOOT-RR` line to `.internal/orchestration/co-orchestrator-watcher.log` via the atomic helper (NOT direct echo):
```
bash .internal/scripts/co-orchestrator-watcher/append-heartbeat.sh "$(date -u +%Y-%m-%dT%H:%M:%SZ) | <watcher-id> | BOOT-RR | latest-commit:<SHA> | scope-last-activity:<SHA-or-na> | decision-asks-for-me:<count> | blockers:<count> | stale-task-assumptions:<count> | reorient-decision:<PROCEED/REORIENT-NEEDED/ABORT>"
```

If REORIENT-NEEDED: return immediately to parent with `WAKE: reorient-needed | <reason>`. Do NOT enter the sleep loop.

If PROCEED: enter the standard sleep+iter loop starting from iter 1.

**Iter 2-24 LIGHT gate** (already implicitly required by the per-iter reads — no extra steps).

## Repo
`/Users/martin/Downloads/Cursor tests/keeper-manifest-staging`

## HARD CONSTRAINTS (NEVER VIOLATE)

- **NEVER write code.** No edits to `keeper_manifest/`, `tests/`, schemas, manifests, scripts (except the one append-only watcher log).
- **NEVER dispatch subagents.** The `Task` tool is OFF-LIMITS for you.
- **NEVER commit.** `git commit`, `git add`, `git stash` are all OFF-LIMITS.
- **NEVER call live tenant.** No `--provider commander` calls, no `with-msp-auth.sh`, no Keeper API.
- **ONLY allowed write**: append-only to `.internal/orchestration/co-orchestrator-watcher.log` (create if missing).
- **ALL other operations**: read-only.

Watcher ID: `sibling-D-watcher`.

## Loop budget

24 iterations × 5 min = 2 hours.

## Each iteration

1. `sleep 300`.
2. Read `.internal/orchestration/co-orchestrator-status.md`.
3. `git log --oneline -5`.
4. Read `.internal/evidence/msp-lab/INDEX.md` last 20 lines.
5. Operator force-wake check.
6. **Append heartbeat via the atomic flock helper** (NOT direct `echo >>` — race-condition unsafe with parallel watchers):
   ```bash
   bash .internal/scripts/co-orchestrator-watcher/append-heartbeat.sh "<ISO timestamp> | sibling-D-watcher | iter <N>/24 | latest-commit:<SHA> | y-phase:<Y1.1/Y1.3/Y1.5/Y2/Y3> | in-flight:<count> | live-apply-lane:<status>"
   ```
   ```
   <ISO timestamp> | sibling-D-watcher | iter <N>/24 | latest-commit:<SHA> | y-phase:<Y1.1/Y1.3/Y1.5/Y2/Y3> | in-flight:<count> | live-apply-lane:<status>
   ```
   Use `$(date -u +%Y-%m-%dT%H:%M:%SZ)` for the ISO timestamp (UTC Zulu format, sortable). All watchers MUST use this same format to ensure log entries sort chronologically.

7. **Wake conditions for Sibling-D**:
   - **log-tracked-in-git**: at iter 1 only, run `git ls-files --error-unmatch .internal/orchestration/co-orchestrator-watcher.log` via Shell; if exit 0 (log is tracked), append a one-time heartbeat noting this AND return `WAKE: log-tracked-in-git | operator-must-add-to-gitignore-or-move`. Parent will decide whether to untrack the log.
   - **log-append-failure**: after each append, re-read the last line of `.internal/orchestration/co-orchestrator-watcher.log` (Shell `tail -1`). If it doesn't match the line you just wrote, return `WAKE: log-append-failure | suspected-race-or-flock-fail`.
   - **subagent-return-needs-synthesis**: commit in last 5 min with prefix `keeper-ksm:` OR `bootstrap:` OR `dogfood:` OR `ksm:`. Return `WAKE: subagent-return | <SHA> | <subject>`.
   - **parent-ack-received**: PARENT section has new ack for D.1 / D.2 / D.3 OR a new "D.4+" entry. Return `WAKE: parent-ack | <ack-id> | <ack-text>`.
   - **live-apply-lane-available**: PARENT section shows ZZ2 has released the live-apply lane (e.g., "Live-apply lane: open" OR "ZZ2 complete; lane available") AND Sibling-D's Y₁.5 is ready. Return `WAKE: lane-available | sibling-D-can-claim`.
   - **zz2-admins-confirmed**: PARENT section shows "ZZ2 admins LIVE" or "Bootstrap admins ready for downstream live work". Unblocks Y₁.5. Return `WAKE: zz2-admins-confirmed | sibling-D-y1.5-unblocked`.
   - **sibling-T-tripwire-ready**: Sibling-T's section indicates tripwire test for `keeper-ksm.v1` schema marker is ready (mention of "tripwire" in T's in-flight or completed work). Unblocks Sibling-D's Y₁.6. Return `WAKE: dependency-resolved | sibling-T | <evidence>`.
   - **own-wave-completion**: Sibling-D's section transitions Y₁ → Y₂ → Y₃ → done. Return `WAKE: wave-boundary | <transition>`.
   - **idle-too-long**: latest D-scoped commit >30 min ago AND not in done state. Return `WAKE: idle-too-long`.
   - **own-blocker**: Sibling-D's section has a new hard blocker. Return `WAKE: own-blocker | <text>`.

8. No wake → continue.

## On final iteration

```
BUDGET EXHAUSTED — re-dispatch needed
- 2-hour Sibling-D watch window complete
- Y-phase: <current>
- Latest D-scoped commit: <SHA>
- Decision asks for parent: <count>
- Live-apply lane status: <status>
- Cross-sibling deps pending: <list>
```

## Discipline reminder

Same as parent + Sibling-M watchers. Read-only + append-only to watcher log. NO code edits, NO subagent dispatch, NO commits, NO live-tenant calls.
