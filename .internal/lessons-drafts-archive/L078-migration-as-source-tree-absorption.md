# L078 — Migration as Source-Tree-Absorption Pattern

## Context

BB's dispatch (`a6ec7d21`, `d42e740`) produced a source inventory and
migration plan for DSK → keeper-manifest. The inventory revealed that the
two repos share significant conceptual overlap but NOT code overlap: DSK
has `blast_radius`, `policy_check`, `refusal_explain`, `propose_*` functions
and MCP tools; keeper-manifest has the same concepts differently implemented
(Commander-backed, not in-memory). BB's finding (per parent T.3 context):
a "migration" that looks like "copy DSK into keeper-manifest" is actually
95% conceptual reconciliation + 5% literal code absorption.

AA's live exercise of the DSK MCP tools (evidence 150-167) provided the
ground truth: what the tools DO (shape, semantics, return values) that
any port must preserve.

Sibling-M's Wave 2 (CC/DD/EE/FF) operationalizes this migration: the
governance façade (`keeper_manifest/governance/`), MCP server
(`keeper_manifest/mcp/`), and pyproject changes.

## Trap

The natural framing for "migrate X into Y" is:
> "Port X's code into Y's tree. It's an absorption. The output is Y + X's
> code."

This framing works when X and Y share no conceptual overlap. When they do
share overlap (as DSK and keeper-manifest do), the "absorption" framing
produces:
1. **Duplicate implementations** of the same concept (two blast_radius
   functions, two policy engines).
2. **Naming collisions** that require renames (DSK's `governance.py` vs.
   keeper-manifest's existing `core/governance.py`).
3. **Feature regressions** where the ported code loses Commander-backed
   fidelity by naively copying an in-memory prototype.

The correct framing is: **audit the target state first**. Map every
source-file to its counterpart in the target (if any), identify
reconciliation points, and only THEN decide which code to absorb vs.
rewrite vs. discard.

## Lesson

**Before planning any codebase migration, audit the TARGET state against
the SOURCE to identify conceptual overlap. A "migration" may be 95%
reconciliation (adapting existing target code) and only 5% literal
code absorption.**

Migration planning steps:
1. **Inventory source**: list every module, class, function, and concept
   in the source repo.
2. **Inventory target**: list the same in the target repo.
3. **Map overlaps**: for each source concept, find its counterpart in the
   target (exact match / partial match / absent).
4. **Classify each item**:
   - `absorb`: source code can be copied as-is (no overlap in target).
   - `reconcile`: source concept exists in target; port by adapting target
     code to match source semantics.
   - `discard`: source concept is superseded by target implementation.
5. **Port spec FIRST**: document the post-migration target shape before
   writing any code. The port spec is the dispatch input for subagents.

For naming collisions (e.g., `governance.py`): prefer docstring
disambiguation over rename when the collision is human-readable confusion,
not Python-import collision (see L080).

## Mechanism

Source-tree absorption without reconciliation silently downgrades the
target. DSK's `propose_rotation` works against an in-memory fixture; a
naive copy into keeper-manifest would bypass the Commander-backed provider.
Operators would get a working MCP tool that produces proposals against
stale in-memory data rather than live Commander state.

The reconciliation step surfaces this risk before any code is written.
BB's inventory identified the exact gap: DSK's governance engine lacks
Commander context; keeper-manifest's providers have Commander context but
lack governance verbs. The reconciled design (AA's dossier, Sibling-M's
CC/DD) creates a new `keeper_manifest/governance/` package that wraps the
providers with governance semantics — neither pure DSK nor pure prior-art.

## Examples

1. **DSK → keeper-manifest governance façade** (CC, Sibling-M): Not a
   copy-paste of DSK's `blast_radius.py`. A new module that calls
   keeper-manifest's existing diff engine + manifest validator to compute
   blast radius in the Commander-backed context.

2. **DSK → keeper-manifest MCP server** (DD, Sibling-M): 9 tools ported
   verbatim where shape matches (read-only tools); refactored where
   keeper-manifest naming is canonical (governance propose tools use
   `keeper_manifest.governance` not `dsk.governance`).

3. **DSK `mcp-secrets-binding.v1`** (AA finding, evidence 150-167): JSON
   Schema file missing from keeper-manifest tree even though the family is
   typed. This is a reconciliation gap that would be invisible without the
   inventory step.

## Tripwire / Test

Pre-migration checklist (process-level):
```
□ Source inventory complete (BB's output or equivalent)
□ Target inventory complete
□ Overlap map produced (absorb / reconcile / discard per item)
□ Port spec document produced and reviewed before first CC dispatch
□ Naming collision analysis done; preferred resolution documented
```

Code-level: the CC/DD governance tests MUST verify that governance verbs
call into the Commander-backed providers (not an in-memory stub) when
`--provider commander` is active.

## Cross-refs

- Commits: `d42e740` (BB source inventory + migration plan), `4f7a00a`
  (AA MCP demo climax + design dossier)
- Evidence: 150-167 (AA MCP demo — ground truth for governance semantics)
- `docs/migration/dsk-to-keeper-manifest-2026-05-14.md` (BB output)
- Related lessons: L077 (MCP-as-operator-interface), L080 (namespace
  coexistence), L081 (sibling distribution surface)

## Codification status

[DRAFT — Sibling-T 2026-05-14] → [REVIEW — Parent] → [CODIFIED]
