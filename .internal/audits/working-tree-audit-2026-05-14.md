# Working tree audit — Q10 gate 6 pre-flight (2026-05-14)

**Scope**: Read-only inventory of the repository working tree at audit time. **No cleanup executed** in this subagent run; parent owns execution.

**Pre-audit `HEAD`**: `ff06e7450d88886fed7f2fbf1fa07ff7fe2a2063` (SHA when RR gate reads began).  
**Audit commit**: `2445e3eeed4339b6aef1eaf2ccea6590235a4cf0` (this file only — verify with `git log -1`).  
**Note**: Runbook narrative may reference `b695445`; reconcile SHAs with operator expectation before force-push.

**RR reconciliation — `LESSONS.md`**: The mandatory RR `git status --short` showed ` M LESSONS.md`; `git diff` removed the L084–L085 sections vs `ff06e745`. Immediately before handoff, `git diff HEAD -- LESSONS.md` was **empty** (tree matched `HEAD`). **Re-run** `git status` / `git diff HEAD -- LESSONS.md` on the push host; if `M` reappears, use Section 2.
**Gate 6 definition** (from `.internal/runbooks/q10-force-push-preflight.md` §2): `git status --short` must be **empty**, or only changes that are **explicitly intentional** and **committed before push** (no stray `M` / `??` WIP).

**Sibling-T context** (from `.internal/orchestration/co-orchestrator-status.md` §SIBLING-T): Intentional deliverables include `.internal/lessons-drafts-archive/`, audit docs under `.internal/audits/`, `demo/msp-lab/scripts/teardown_orphans_rpc.py`, tripwire and teardown tests under `tests/`, and `.internal/audits/scraper-tls-fix-2026-05-14.md`. Parent section notes these paths were **approved** as working surfaces but several remain **untracked** until parent commits — a known L076 hazard if anyone uses `git add -A`.

---

## Section 1: Inventory

| Path | Status (M/A/??) | Owner (parent/M/D/T/unknown) | Disposition (commit/stash/discard/ignore/keep-untracked) | Notes |
|------|-----------------|--------------------------------|------------------------------------------------------------|--------|
| `demo/msp-lab/scripts/teardown_orphans_rpc.py` | ?? | T | **commit** | Sibling-T Track 3 RPC-bypass helper; status doc marks DONE + operator live test gated. |
| `.internal/audits/capability-error-truth-table-2026-05-14.md` | ?? | T | **commit** | T5a audit deliverable (104 raises inventory). |
| `.internal/audits/msp-unsupported-reason-2026-05-14.md` | ?? | T | **commit** | T5c audit deliverable. |
| `.internal/audits/workspace-wheel-schema-parity-2026-05-14.md` | ?? | T | **commit** | T5b audit deliverable (wheel schema parity). |
| `.internal/lessons-drafts-archive/L073-onion-layer-halts.md` | ?? | T | **commit** | Lesson draft working surface; parent ack T.2 approves directory. |
| `.internal/lessons-drafts-archive/L074-read-cross-scope-vs-write-owning-scope.md` | ?? | T | **commit** | Same. |
| `.internal/lessons-drafts-archive/L075-tripwire-literal-assertions.md` | ?? | T | **commit** | Same. |
| `.internal/lessons-drafts-archive/L076-multi-flight-commit-race-staging-hygiene.md` | ?? | T | **commit** | Same. |
| `.internal/lessons-drafts-archive/L077-mcp-as-operator-interface.md` | ?? | T | **commit** | Same. |
| `.internal/lessons-drafts-archive/L078-migration-as-source-tree-absorption.md` | ?? | T | **commit** | Same. |
| `.internal/lessons-drafts-archive/L079-hack-vs-proper-fix.md` | ?? | T | **commit** | Same. |
| `.internal/lessons-drafts-archive/L080-namespace-coexistence.md` | ?? | T | **commit** | Same. |
| `.internal/lessons-drafts-archive/L081-sibling-distribution-as-architectural-surface.md` | ?? | T | **commit** | Same. |
| `.internal/lessons-drafts-archive/L082-cli-vs-in-process-shim-divergence.md` | ?? | T | **commit** | Same. |
| `.internal/lessons-drafts-archive/L083-apply-plan-mc-framing-parity.md` | ?? | T | **commit** | Same. |
| `.internal/lessons-drafts-archive/L084-ansi-c-quoting-in-shell-parsers.md` | ?? | T | **commit** | Draft filename aligns with codified L084 theme; still a draft until promoted. |
| `.internal/lessons-drafts-archive/_index.md` | ?? | T | **commit** | Index for drafts. |
| `.internal/audits/scraper-tls-fix-2026-05-14.md` | ?? | T | **commit** | Track 6 investigation-only doc; parent ack T.3. |
| `tests/test_keeper_enterprise_schema_tripwire.py` | ?? | T | **commit** | Tripwire parity (keeper-enterprise.v1 marker). |
| `tests/test_l063_concurrency_detection.py` | ?? | T | **commit** | L063 investigation tests. |
| `tests/test_msp_target_admin_bootstrap_schema_tripwire.py` | ?? | T | **commit** | Tripwire parity (msp-target-admin-bootstrap.v1). |
| `tests/test_teardown_orphans_rpc.py` | ?? | T | **commit** | Track 3 unit tests (live test operator-gated). |

**Counts — current working tree (verify locally)**: **0** modified paths, **23** untracked paths (`git status --short -uall`) as of final verification after the audit commit.

---

## Section 2: Modified files

### `LESSONS.md` (conditional — only if `git status` shows `M` again)

Observed once during RR gate: working tree deleted L084–L085 vs index/`HEAD`.

| Question | Assessment |
|----------|------------|
| L076 leak risk (subagent commit omitted this file)? | **Unlikely in the “forgot to git add” sense** — pattern was **local-only deletion** of two lesson sections vs `HEAD`. Reads more like **accidental revert** or editor mishap than a missing staged file from a sibling commit. |
| Meaningful vs transient? | **Meaningful** — removes ~30 lines (full L084 and L085 sections). Not formatting-only. |
| Recommended action | **`git restore --source=HEAD -- LESSONS.md`** **unless** parent explicitly intends to drop L084/L085 from canon (would fail Q10 gate 2 / contradict status doc narrative). Default: **restore**. |

---

## Section 3: Untracked files

| Category | Assessment |
|----------|------------|
| Legitimate Sibling-T / audit deliverables? | **Yes** — paths match `.internal/orchestration/co-orchestrator-status.md` SIBLING-T “In-flight work” / “Track outcomes” / PARENT acks (T.2 lessons-drafts, T.5 audits, tripwire tests, teardown script + tests, scraper TLS note). |
| Transient scratch? | **No** — these are structured repo artifacts (tests, docs, script), not `.tmp` or editor backups. |
| Belong in `.gitignore`? | **No** — `.gitignore` does not ignore these patterns; ignoring them would **hide** intentional test and doc deliverables. **Do not** add broad `lessons-drafts` ignore without operator decision (contradicts T.2 ack). |
| Recommended action | **Single L076-clean commit** (or a small set of scoped commits) staging **only** explicit paths — never `git add -A` while `LESSONS.md` is dirty. Alternatively **stash** untracked with `git stash push -u` if push must proceed before sibling bundles land (see Section 4). |

---

## Section 4: Cleanup plan (parent-only — do not run blindly)

**Goal**: `git status --short` empty (or only operator-approved exceptions per Section 5).

```bash
cd "/Users/martin/Downloads/Cursor tests/keeper-manifest-staging"

# 1) WHY: ONLY if `git status` shows LESSONS.md modified — local deletions of L084/L085 break Q10 gate 2 narrative vs canon unless intentional.
git diff LESSONS.md   # verify scope
git restore --source=HEAD -- LESSONS.md

# 2) WHY: Stage Sibling-T + approved audit/test/script deliverables with explicit paths — avoids L076 stage-bleed from git add -A.
git add \
  demo/msp-lab/scripts/teardown_orphans_rpc.py \
  .internal/audits/capability-error-truth-table-2026-05-14.md \
  .internal/audits/msp-unsupported-reason-2026-05-14.md \
  .internal/audits/workspace-wheel-schema-parity-2026-05-14.md \
  .internal/audits/scraper-tls-fix-2026-05-14.md \
  docs/lessons-drafts \
  tests/test_keeper_enterprise_schema_tripwire.py \
  tests/test_l063_concurrency_detection.py \
  tests/test_msp_target_admin_bootstrap_schema_tripwire.py \
  tests/test_teardown_orphans_rpc.py

# 3) WHY: L076 verification — ensure ONLY intended paths are staged (repeat restore --staged until clean).
git diff --cached --stat

# 4) WHY: Record sibling deliverables before force-push; message should reflect scope (sibling-T bundle or split commits per operator preference).
git commit -m "chore: land Sibling-T offline deliverables (drafts, audits, tripwires, teardown helper)"

# --- OR: stash path if push timing forces a clean tree without committing sibling bundle yet ---
# WHY: Moves all WIP (including untracked) off the indexable tree without deleting files — use when operator must push from a clean tree before sibling-T commit is reviewed.
# git stash push -u -m "pre-Q10-stash-sibling-T-bundle" -- \
#   demo/msp-lab/scripts/teardown_orphans_rpc.py \
#   .internal/audits/capability-error-truth-table-2026-05-14.md \
#   ... (same explicit list as git add above, plus any other approved paths)
```

**After**: Re-run **Section 6** smoke sequence.

---

## Section 5: Gate 6 satisfaction criteria

**Minimum acceptable**: `git status --short` produces **no output**.

**Known-good exceptions** (only if operator **explicitly documents** before push — default is **none**):

- None recommended. Leaving **intentional** untracked sibling tests in tree while pushing violates gate 6 as written (“no stray `??` WIP”) unless the operator redefines “intentional” in writing for this push.

If operator insists on **keep-untracked** for `.internal/lessons-drafts-archive/` only (draft-only policy): still fails gate 6 literal; mitigation is **commit** or **stash -u** before push, or operator formally waives gate 6 (not recommended).

---

## Section 6: Pre-push smoke test

```bash
cd "/Users/martin/Downloads/Cursor tests/keeper-manifest-staging"

git status --short    # expect: empty (or operator-approved-only; default empty)
git log -1            # confirm intended tip SHA / message
git diff HEAD~5..HEAD --stat   # confirm last 5 commits are intentional
```

**Additional Q10 gates** (not repeated in full here): runbook §2 gates 1–5, 7–10 remain separate checklist items.

---

## Audit artifact

- **Produced by**: working-tree-audit subagent (read-only inventory + plan).
- **Committed alone** (L076-clean): this file under `.internal/audits/working-tree-audit-2026-05-14.md` only.
