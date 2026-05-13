# Agent Reflect-and-Reorient Protocol

**Mandate (operator, 2026-05-14 17:06 UK)**: *"force boot sequences to pause and reflect and to reorient, instead of suffering context rot from time to time."*

Every subagent, sibling orchestrator, watcher cycle, and parent turn MUST execute the Reflect-and-Reorient (RR) gate BEFORE taking any action. Skipping the gate is a discipline violation on par with L076.

---

## Why

Context rot is the silent killer of multi-agent orchestration. Symptoms observed in this session:

- Subagents acting on stale task descriptions (e.g., the parent watcher cycle 1 woke on D.4 even though D.4 was already in flight at dispatch time).
- Subagents using `git add -A` because their prompts didn't include the L076 hygiene directive that landed AFTER their dispatch was scheduled (3 L076 incidents, then a 4th caught by Sibling-T's tripwire).
- Watchers re-firing on conditions already resolved by other siblings between cycles.
- Parent (Opus) violating the orchestrator-only rule on the L063 patch because the cost-of-dispatch felt high in the moment.

Each is a different shape of "didn't pause to re-check the world before acting." The RR gate fixes the shape, not the symptom.

---

## The Gate

Every agent (subagent, sibling orchestrator, watcher, parent) must do this BEFORE ANY ACTION on EVERY ACTIVATION:

### Step 1 — Read state surfaces (forced)

In this exact order:

```bash
# 1. Latest commits
git log --oneline -10

# 2. Status doc full read
cat .internal/orchestration/co-orchestrator-status.md   # OR equivalent Read tool

# 3. Evidence INDEX recent
tail -30 .internal/evidence/msp-lab/INDEX.md

# 4. Watcher log recent (if applicable)
tail -10 .internal/orchestration/co-orchestrator-watcher.log

# 5. Working-tree status
git status --short
```

Skipping any of these is a violation.

### Step 2 — Output a RR summary (VISIBLE — forced)

Every agent's FIRST OUTPUT after activation must be a structured RR summary BEFORE any tool calls that change state. Format:

```
## REFLECT-AND-REORIENT (boot/cycle <N>)

**Latest commit observed**: <SHA> "<subject>"
**My scope's last activity**: <SHA or "n/a"> ("<subject>" or "never")
**Decision asks for me**: <list or "none">
**Blockers in my scope**: <list or "none">
**Cross-stream changes since my task was scoped**: <list>
**Stale assumptions in my task description**: <list or "none">
**Reorient decision**: <PROCEED / REORIENT-NEEDED / ABORT> | <reason>
```

If REORIENT-NEEDED: return to parent with the summary and a proposed adjustment. Do NOT proceed.
If ABORT: return to parent with the summary and an explanation. Do NOT proceed.
If PROCEED: proceed to the actual task.

### Step 3 — Act (only after Steps 1+2)

Only after Step 2's PROCEED can the agent execute its task. The RR summary is a forcing function: visible to operator + parent + sibling reviewers via the agent's first message.

---

## When the RR gate fires

| Trigger | Agent type | Gate strictness |
|---|---|---|
| Subagent boot (first activation) | Any subagent | FULL gate (all 5 reads + summary) |
| Watcher cycle iter 1 boot | Watcher subagent | FULL gate |
| Watcher cycle iter N (N>1) | Watcher subagent | LIGHT gate (status doc + git log + watcher log; summary only if state changed) |
| Sibling orchestrator boot | Sibling-M/D/T orchestrator | FULL gate + scope verification (read own handoff section) |
| Parent turn-resume after subagent return | Parent (Opus) | FULL gate (silent; output internal-only) |
| Subagent re-dispatch (same task type, new instance) | Same subagent type | FULL gate |
| Post-failure retry | Any agent | FULL gate + explicit failure-cause analysis |

---

## Subagent prompt template — RR preamble (MANDATORY)

Every subagent dispatch prompt MUST start with this preamble before the task description:

```
## REFLECT-AND-REORIENT GATE (mandatory; run BEFORE any task action)

Before executing this task, perform the Reflect-and-Reorient (RR) gate per
`.internal/orchestration/agent-reflect-and-reorient-protocol.md`:

1. Run `git log --oneline -10` and read the output.
2. Read `.internal/orchestration/co-orchestrator-status.md` (full file).
3. Read `.internal/evidence/msp-lab/INDEX.md` last 30 lines.
4. Read `.internal/orchestration/co-orchestrator-watcher.log` last 10 lines (if relevant to your scope).
5. Run `git status --short` and read the output.

OUTPUT the following structured RR summary as your FIRST message:

## REFLECT-AND-REORIENT (boot/cycle 1)
**Latest commit observed**: <SHA> "<subject>"
**My scope's last activity**: <SHA or "n/a"> ("<subject>" or "never")
**Decision asks for me**: <list or "none">
**Blockers in my scope**: <list or "none">
**Cross-stream changes since my task was scoped**: <list>
**Stale assumptions in my task description**: <list or "none">
**Reorient decision**: <PROCEED / REORIENT-NEEDED / ABORT> | <reason>

If REORIENT-NEEDED or ABORT: return to parent immediately with this summary. Do NOT proceed.

If PROCEED: proceed to the task description below.
```

---

## Parent's own RR ritual (Opus, every turn-resume) — EXPLICIT

**Revised 17:17 UK (operator directive: "implement it for yourself, too. the rr protocol")**: parent's RR ritual is now EXPLICIT and VISIBLE, not silent. The earlier "internal-only" exemption was a corner cut on the discipline parent demands of subagents — removed.

Every time parent resumes after a subagent return or operator message, parent executes the FULL RR gate AS THE FIRST CONTENT BLOCK of its response:

1. **Read state surfaces**: the same 5 reads as subagents (git log, status doc, evidence INDEX tail, watcher log tail, working-tree status). Performed via Shell + Read tool calls BEFORE any other tool calls that change state.

2. **Output the structured RR summary** as the first markdown block of the response, in this exact format:

```markdown
## REFLECT-AND-REORIENT (parent, turn <ISO timestamp>)

- **Latest commit observed**: <SHA> "<subject>"
- **My scope's last activity**: <SHA> "<subject>"
- **Decision asks for me**: <list or "none">
- **Blockers in my scope**: <list or "none">
- **Cross-stream changes since my last reflection (<prior parent commit SHA>)** — <N> commits:
  - <SHA> <subject>
  - <SHA> <subject>
  - ...
- **Stale assumptions in user's task**: <list or "none">
- **Reorient decision**: PROCEED / REORIENT-NEEDED / ABORT → <brief next action>
```

3. **Decision gate**: same PROCEED/REORIENT-NEEDED/ABORT semantics as subagents.
   - **PROCEED**: continue with the planned response/action.
   - **REORIENT-NEEDED**: rewrite the planned response to incorporate the changed state; explain the pivot in the next paragraph.
   - **ABORT**: stop and ask operator how to proceed.

4. **Light gate** (rare): when parent is in a tight reply chain (3+ subagent returns in <60 sec), the RR summary may be COMPRESSED to a 1-line `## RR: latest=<SHA> | asks:<N> | blockers:<N> | PROCEED` — but the 5 reads still happen. Operator may flag if parent abuses the light gate.

5. **Commit-message awareness**: parent commit messages should reference "since last reflection point" framing — readers can trace state-of-knowledge at each commit.

### Why explicit, not silent

- **Visibility**: operator can see parent's situational awareness at every turn, and call out drift.
- **Discipline modeling**: parent embodies the discipline it demands. Subagents follow the example.
- **Audit trail**: the RR summaries form a per-turn checkpoint history. Useful for post-mortem if context rot strikes.
- **Cost**: parent's RR overhead is ~5 Shell/Read calls + ~150 tokens of summary output per turn. Negligible.

### Failure mode

If parent skips the RR gate (no summary in first content block), that's a discipline violation. Operator may call it out. Sibling-T may add a CI-style tripwire that scans parent transcripts for missing RR summaries.

---

## Sibling orchestrator boot — RR preamble in boot prompts

Every sibling orchestrator boot prompt (currently at `.internal/orchestration/boot-prompts-archive/sibling-{M,D,T}.md`) MUST have the RR preamble at the top, immediately after the title and ownership statement.

Bootstrap order for siblings:
1. Read own handoff section (file-scope + wave-plan + stop-conditions).
2. Read status doc (all sections).
3. Execute the RR gate (5 reads + summary).
4. Confirm scope is still intact (no other sibling has reached into my files).
5. Then dispatch first subagent.

---

## Watcher cycle — RR gate

Watcher subagents already do most of the work (read status doc + git log + evidence INDEX every 5 min). The RR gate formalizes this:

- **Iter 1 (boot)**: FULL gate + RR summary appended to watcher log as `BOOT` line.
- **Iter N (N>1)**: LIGHT gate (read status doc + git log + watcher log tail); RR summary as separate `RR` line ONLY if state has changed meaningfully (new commit, new PARENT ack, new sibling status).
- **Pre-wake-return**: when about to return on a wake condition, RE-READ the same surfaces (state may have changed during the cycle's sleep); if the wake condition is no longer valid, downgrade to no-wake.

---

## Crisis reflect (when something fails)

Failure types:

- Subagent crash / hang / unexpected output
- Test failure after fix attempt
- Live tenant call failure (operator-gate violation)
- L076-class stage-bleed incident
- Mutex/lock contention
- Operator-visible blocker

When a failure occurs, the FULL gate fires:
- All 5 reads.
- Plus failure-cause analysis: re-read the failing artifact in full (not just stack trace).
- Plus cross-stream check: did another sibling's commit cause this? Did parent's update?
- Plus stop-and-ask if uncertain: defer to operator rather than guess.

---

## Cost

The RR gate adds ~1500 input tokens per subagent boot (5 reads). At composer-2-fast pricing (~$0.50/M), that's <$0.001 per boot. Negligible.

The gate ELIMINATES ~5-15 minutes of context-rot debugging per incident. The 3 L076 incidents in this session alone cost ~30-45 min of parent + sibling cleanup. RR pays for itself within 1 incident prevented.

---

## Enforcement

- **Self-enforcement**: every subagent prompt embeds the RR preamble. Parent + siblings author prompts with the preamble at the top, ALWAYS.
- **Tripwire CI (future)**: Sibling-T to author `tests/test_subagent_prompt_rr_gate.py` that scans this session's prompt-archive (or equivalent) for missing RR preambles. Same shape as `test_l076_stage_hygiene_tripwire.py`.
- **Visible output**: the RR summary is the first thing operator sees in a subagent's return. If missing, that's a discipline violation worth flagging.

---

## Implementation checklist (this session)

- [x] Author this protocol document.
- [ ] Subagent dispatched to update 4 watcher prompts (`.internal/scripts/co-orchestrator-watcher/prompts/{parent,sibling-M,sibling-D,sibling-T}.md`) with RR preamble.
- [ ] Same subagent updates 3 sibling boot prompts (`.internal/orchestration/boot-prompts-archive/sibling-{M,D,T}.md`) with RR preamble.
- [ ] Same subagent adds RR preamble template + reference to the README (`.internal/scripts/co-orchestrator-watcher/README.md`).
- [ ] Parent commits the protocol with status doc PARENT section update declaring the new rule.
- [ ] All FUTURE subagent dispatches in this session must include the RR preamble.
- [ ] Sibling-T track to author `tests/test_subagent_prompt_rr_gate.py` (CI tripwire — queued for next Sibling-T cycle).

---

## Authored by

Parent (Opus) on 2026-05-14 17:08 UK in response to operator directive "force boot sequences to pause and reflect and to reorient." Codified after observing 4 L076 incidents and 1 false-positive watcher wake (D.4 already in flight at watcher iter 1) — both shapes of context rot the RR gate prevents.
