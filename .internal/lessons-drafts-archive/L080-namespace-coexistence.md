# L080 — Namespace Coexistence: Package-Name vs. Sibling-Module-Name

## Context

BB's source inventory (commit `d42e740`) surfaced a naming collision
question (BB Q6): `keeper_manifest.governance` (the NEW top-level package
being created by Sibling-M's CC dispatch) vs. `keeper_manifest.core.governance`
(the existing module that implements ownership-transfer governance logic).

The parent decision (J.4 in Sibling-M's status section) confirmed: the new
façade lives at `keeper_manifest/governance/__init__.py` (a new top-level
package). The existing `keeper_manifest/core/governance.py` is NOT renamed.
No Python-import collision exists (they are at different import paths:
`keeper_manifest.governance` vs. `keeper_manifest.core.governance`).

The collision is human-readable confusion, not a Python-level error. A
future agent reading the codebase might infer that `governance` means
`core.governance` when it actually means the new `governance` package.

## Trap

The default response to any naming collision is:
> "Rename one of them to eliminate the confusion."

But rename has costs:
- Rename of `core/governance.py` → `core/ownership_transfer.py` requires
  updating all import sites (grep + edit across the codebase).
- Rename of the new `governance/` package → `governance_engine/` or
  `policies/` loses semantic parity with DSK's naming (AA's design dossier
  uses `governance` as the natural name).
- Rename creates a commit that is exclusively mechanical (no semantic change)
  and can conflict with in-flight work from all siblings.

The benefit: reduces ambiguity for future readers. The cost: broad import-site
churn and merge risk.

**When the collision is human-readable confusion only (not a Python-import
error), prefer docstring documentation over rename.** The cost-benefit
favors documentation.

## Lesson

**Distinguish Python-import collisions from human-readable confusions. For
human-readable-only collisions, prefer docstring disambiguation over rename.
Document the coexistence pattern explicitly in the module docstrings.**

Concrete rule:
1. If `from keeper_manifest.X import Y` is unambiguous in Python (no
   `ImportError` or shadowing), it is NOT a Python-import collision.
2. If a human reader could confuse which `X` is meant in documentation or
   code comments, add a docstring note clarifying the distinction.
3. Only rename if: (a) the collision causes actual Python import errors or
   test failures, OR (b) the semantic overlap is so deep that coexistence
   actively misleads future maintainers about the system's design.

Template docstring disambiguation:

```python
# keeper_manifest/governance/__init__.py
"""Governance façade: proposal generators, blast_radius, policy_check.

Note: This package (``keeper_manifest.governance``) is the MCP-facing
governance surface (propose_*, blast_radius, policy_check, refusal_explain).
It is distinct from ``keeper_manifest.core.governance``, which implements
the ownership-transfer model (governed transfer of vault records between
principals). The names intentionally reflect different layers of the same
governance concern.
"""
```

## Mechanism

Python's import system resolves `keeper_manifest.governance` and
`keeper_manifest.core.governance` as completely separate objects — there is
no shadowing, no `__init__.py` conflict, and no test interference. The only
risk is a human reading "governance" in a docstring or code comment and
resolving it to the wrong module.

Docstring disambiguation is cheap (~3 lines), durable (travels with the
file), and searchable (`grep "distinct from"`). It costs a minute to write
and prevents hours of confusion.

Rename, by contrast, has a blast radius measured in grep hits across the
entire codebase, a merge risk proportional to concurrent in-flight work,
and a review cost for a change that has zero functional impact.

## Examples

1. **`governance/` vs. `core/governance.py`** (this session, BB Q6): parent
   decision J.4 confirmed coexistence. Docstring disambiguation added to
   `keeper_manifest/governance/__init__.py` by Sibling-M CC dispatch.

2. **`auth/helper.py` vs. `auth/__init__.py`**: `auth/__init__.py` re-exports
   `KsmLoginHelper`, `EnvLoginHelper`. The module and the package share a
   `helper` name at different levels. Coexistence is documented in `auth/__init__`
   docstring; no rename needed.

3. **Anti-example — `core/governance.py` rename proposal**: If renamed to
   `core/ownership_transfer.py`, every import site (`from
   keeper_manifest.core.governance import GovernedTransfer`) would need
   updating. Given 3 siblings in flight, this would create a merge-conflict
   surface across all three. Parent ruled: rename deferred.

## Tripwire / Test

No automated tripwire needed for human-readable-only collisions. The
docstring IS the tripwire — if a future agent edits the docstring to remove
the disambiguation, the loss of clarity is visible in `git diff`.

Process tripwire: the post-migration LLM_SCAFFOLD.md entry for the
`governance` package MUST reference BOTH modules and clarify their
distinction (see L081 — LLM_SCAFFOLD as the architectural surface doc).

## Cross-refs

- BB Q6 (naming collision question in migration map, commit `d42e740`)
- Parent decision J.4 (Sibling-M status section — confirmed coexistence)
- Related lessons: L078 (migration reconciliation), L081 (sibling
  distribution surface — LLM_SCAFFOLD is where architectural coexistence
  is documented for AI agents)

## Codification status

[DRAFT — Sibling-T 2026-05-14] → [REVIEW — Parent] → [CODIFIED]
