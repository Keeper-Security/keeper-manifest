# Co-Orchestrator Watcher Pattern

A self-sustaining heartbeat that keeps an orchestrator (parent or sibling) alive and responsive between subagent returns, without operator nudges. Each watcher is a long-running subagent that the orchestrator dispatches; on return, the orchestrator immediately re-dispatches a fresh one.

## Why

- **Eliminates operator nudges**: an orchestrator that has no in-flight work goes idle and stops without external pings. A watcher in flight guarantees a wake-up event.
- **Discipline**: watchers ONLY read state surfaces and signal wake conditions. They never write code, never dispatch other subagents, never commit. The discipline reinforces "orchestrators orchestrate; subagents do".
- **Cheap**: most of the watcher's time is `sleep` shell commands. Token cost is dominated by the small status-doc reads on each cycle (~$0.50-1.00 per 2h cycle).
- **Self-respawning**: every 2h the watcher returns "budget exhausted"; the orchestrator re-dispatches automatically. If the watcher dies for any other reason, the failure-notification still wakes the orchestrator who notices and re-dispatches.

## What the watcher does

LOOP (every 5 minutes):
1. `sleep 300` — yield the floor to other in-flight subagents.
2. Read `.internal/orchestration/co-orchestrator-status.md` (all sections + PARENT section).
3. Run `git log --oneline -3` to see what landed in the last 5 minutes.
4. Read `.internal/evidence/msp-lab/INDEX.md` tail to see what evidence landed.
5. Append a 1-line heartbeat to `.internal/orchestration/co-orchestrator-watcher.log`:
   ```
   <ISO timestamp> | <watcher-id> | <status one-liner>
   ```
6. Check **wake conditions** (any one triggers return):
   - **decision-ask**: any SIBLING-* section contains "Decision asks for parent:" with at least one item NOT marked APPROVED / DEFERRED / STANDBY in the latest PARENT acks section
   - **blocker**: any SIBLING-* section has "Status: BLOCKED" or "Blockers:" listing a hard blocker without a workaround
   - **idle-all**: ALL orchestrators show no in-flight subagents AND no pending wave (Wave 2 done + Wave 3 not yet gated by ZZ2/ZZ admins)
   - **lane-stuck**: live-apply lane has been claimed for >90 min without release
   - **wave-boundary**: a sibling has written "WAVE-X COMPLETE" in its section
   - **operator-direct**: `.internal/orchestration/co-orchestrator-watcher-wake.flag` file exists (operator can `touch` it to force-wake)
7. If wake condition: return immediately with `WAKE: <reason> | <signaled-orchestrator>`.
8. Otherwise: continue loop.

After 2 hours (24 iterations): return with `BUDGET EXHAUSTED — re-dispatch needed`.

**Hard constraints for the watcher subagent**:
- NEVER write code (no edits to `keeper_manifest/`, `tests/`, schemas, etc.)
- NEVER dispatch other subagents (`Task` tool is OFF-LIMITS)
- NEVER commit (`git commit` is OFF-LIMITS)
- ONLY allowed writes: append-only to `.internal/orchestration/co-orchestrator-watcher.log`
- ALL reads: filesystem (status doc, git log, evidence INDEX) — no live-tenant calls

## Reflect-and-Reorient (RR) gate — protocol integration

Each watcher boots with the RR gate per `.internal/orchestration/agent-reflect-and-reorient-protocol.md`. The gate is a forcing function against context rot: at iter 1 the watcher must execute 5 state-surface reads and emit a `BOOT-RR` line to the heartbeat log before entering the sleep loop. Wake-on-reorient is supported — if the RR analysis surfaces that the watcher's expected wake conditions are stale, the watcher returns immediately with `WAKE: reorient-needed | <reason>` rather than burning a 2-hour cycle on stale signals.

## Files

| File | Purpose |
|---|---|
| `README.md` (this file) | pattern documentation |
| `prompts/parent.md` | parent watcher prompt (Opus) |
| `prompts/sibling-M.md` | Sibling-M watcher prompt |
| `prompts/sibling-D.md` | Sibling-D watcher prompt |
| `prompts/sibling-T.md` | Sibling-T watcher prompt |

## How each orchestrator starts a watcher

At the end of every turn, the orchestrator dispatches a watcher subagent via the `Task` tool with `run_in_background: true`:

```
Task(
  description = "Parent watcher heartbeat",
  prompt = <contents of .internal/scripts/co-orchestrator-watcher/prompts/parent.md>,
  model = "composer-2-fast",
  subagent_type = "generalPurpose",
  run_in_background = true
)
```

The `model` parameter is REQUIRED to control cost. Without it, Task inherits the parent orchestrator's model (Opus on parent side = expensive).

The orchestrator NEVER waits on the watcher (uses `run_in_background: true`). When the watcher returns:
- If `WAKE:` prefix: orchestrator inspects the reason and acts.
- If `BUDGET EXHAUSTED`: orchestrator re-dispatches a fresh watcher immediately.
- If any failure: orchestrator re-dispatches once; if second failure, asks operator.

## Operator force-wake

`touch .internal/orchestration/co-orchestrator-watcher-wake.flag` from any terminal causes the watcher to return on its next 5-minute cycle. Removes the flag on wake.

## Self-replication

This pattern is documented for ALL orchestrators (parent + Sibling-M + Sibling-D + Sibling-T). When siblings notice this directory, they should:
1. Read this README.
2. Read their own watcher prompt (`prompts/sibling-X.md`).
3. Dispatch their own watcher at the end of their next turn.
4. Re-dispatch on every watcher return.

The status doc PARENT section advertises this pattern with an explicit call-to-action for siblings.

## Cost expectations

- One watcher cycle ≈ sleep + 3 small reads + 1 small write = ~500 input tokens / cycle.
- 24 cycles per 2h watcher = ~12,000 tokens per watcher run.
- 12 watcher runs per day × 4 orchestrators = ~576,000 tokens/day.
- At composer-2 pricing: well under $5/day across all watchers combined.
- Far cheaper than operator-nudge-overhead in latency terms.

## Failure modes + mitigations

| Failure | Mitigation |
|---|---|
| Watcher dies silently | Failure-notification still wakes orchestrator; orchestrator re-dispatches once, then asks operator if it dies again |
| Watcher returns junk | Orchestrator's wake-decision logic checks for known prefixes (`WAKE:`, `BUDGET EXHAUSTED`); unknown returns trigger a re-dispatch + log entry |
| Watcher misses a wake condition | Eventual subagent completion or new commit will still wake the orchestrator via the standard notification path |
| Two watchers in flight | Both run independently; double heartbeats in the log are harmless. Orchestrator should NOT dispatch a new watcher if one is already in flight (check the agent ID list) |
| Watcher accidentally writes code | Discipline violation; should be caught by the watcher prompt's hard constraints; if it happens, evidence the violation and update the prompt |

## Provenance

Authored by parent (Opus) on 2026-05-14 16:35 UK after operator request for autonomous orchestration without nudges. Pattern absorbs lessons L067 (clobber-guard), L073 (onion-depth budget), L076 (multi-flight commit-race hygiene — watchers never commit, so this trap is structurally avoided).
