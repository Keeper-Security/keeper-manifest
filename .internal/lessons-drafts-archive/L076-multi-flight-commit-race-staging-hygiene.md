# L076 — Multi-Flight Commit-Race Staging Hygiene

## Context

Today's session ran Sibling-M, Sibling-D, Sibling-T, plus parent
sub-dispatches (AA, BB, ZZ) all committing to the same branch
(`chore/initial-drop`) in parallel. The co-orchestrator handoff doc §4.3
notes the daybook clobber risk and the L067 lesson on parallel writes to
journal-like files.

A closely related risk is at the git staging level: if a subagent (or
sibling) runs `git add -A` or `git add .` from the repo root, it will
stage ALL untracked and modified files from ALL parallel dispatches —
including files from other siblings that are in-flight and not yet
committed. This creates an unintended cross-contamination commit.

## Trap

The natural `git commit` incantation from any subagent:
```bash
git add -A && git commit -m "prefix: my work"
```

This stages every pending change in the working tree, including:
- Other siblings' in-progress files
- Partially-written schema or test files from a concurrent dispatch
- Config or evidence files from a dispatch that hasn't finished yet

The resulting commit is a mix of two siblings' work under one prefix,
which breaks the commit-history semantics, confuses `git bisect`, and
makes rollback of one sibling's work entangle the other's.

## Lesson

**When N parallel subagents commit to the same branch, each MUST `git add`
only its own files (explicit paths, never `git add -A` or `git add .`
from the repo root). Document the exact file list in the subagent dispatch
prompt.**

Concrete rules:
1. Dispatch prompts MUST list the explicit `git add <path>` commands for
   the files the subagent is expected to create or modify.
2. Subagents MUST verify `git diff --staged` after staging to confirm no
   foreign files are staged before committing.
3. Subagents MUST check `git status` for unexpected staged files and
   unstage them before committing.
4. Parent commits cross-scope changes (e.g., schema changes requiring
   multiple siblings' test updates) as a single coordinated commit, not
   as concurrent sibling commits.

## Mechanism

`git add -A` stages based on the working-tree diff, which is shared across
all concurrent processes. The git index is a single file (`<repo>/.git/index`)
and is not process-safe for concurrent modifications. Even without index
corruption, concurrent `git add` followed by `git commit` can result in:

- Commit A capturing B's files (if B's `git add` ran before A's commit)
- Commit B being empty (B's files were already committed by A)

The explicit-path discipline sidesteps this by treating the staging area
as a per-sibling concern rather than a global accumulator.

For the status doc (`.internal/orchestration/co-orchestrator-status.md`): each sibling owns
exactly one `## SIBLING-X` section. Staging must be done with
`git add .internal/orchestration/co-orchestrator-status.md` AND a post-stage diff check
(`git diff --staged .internal/orchestration/co-orchestrator-status.md`) to confirm only the
owning section changed.

## Examples

1. **Status doc clobber risk** (L067, earlier today): parallel writes to
   `JOURNAL.md`-equivalent files race. The mitigation is per-section
   ownership + `git diff --staged` verification before commit.

2. **Tripwire test + schema bump in the same window**: when Sibling-D bumps
   `msp-target-admin-bootstrap.v1` schema status to `partial-live` AND
   Sibling-T adds `test_msp_target_admin_bootstrap_schema_tripwire.py`,
   both changes MUST land in a coordinated single commit (or via parent
   gate) — not as two concurrent sibling commits where one races past the
   other.

3. **Evidence files**: evidence files in `.internal/evidence/msp-lab/` are
   staged per-sibling using the numeric range prefix (e.g.,
   `git add .internal/evidence/msp-lab/500-*`). If a sibling does `git add
   .internal/evidence/msp-lab/` it will capture all other siblings' evidence.

## Tripwire / Test

Pre-commit hook addition (propose to parent for implementation):
```bash
# Fail if any staged file is outside the current sibling's declared scope.
# Sibling identity encoded in SIBLING_SCOPE env var (set by dispatch wrapper).
```

Manual pre-commit checklist in dispatch prompt template:
```
Before every git commit:
1. git status | head -30  # confirm no unexpected tracked changes
2. git add <explicit paths only>  # from your OWN scope
3. git diff --staged | head -50   # verify staged content
4. git commit -m "prefix: ..."
```

## Cross-refs

- Lesson L067 (daybook clobber-guard — same principle applied to journal files)
- Handoff doc §4.3 (daybook clobber-guard, commit discipline)
- Handoff doc §4.4 (commit discipline — each sibling commits its own work)

## Codification status

[DRAFT — Sibling-T 2026-05-14] → [REVIEW — Parent] → [CODIFIED]
