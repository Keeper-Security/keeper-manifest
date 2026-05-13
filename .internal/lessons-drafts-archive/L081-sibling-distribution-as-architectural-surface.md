# L081 — Sibling Distribution as Architectural Surface

## Context

BB's inventory (commit `d42e740`) answered BB Q1: the `keeper-manifest-mcp-server/`
directory at the repo root is a SEPARATE sub-distribution (`pyproject.toml` in
that subdirectory, separate `pip install`), not part of the main
`keeper-manifest` wheel. Similarly, `keeper-manifest-drift-watch/`,
`backstage-plugin-keeper-manifest/`, and `backstage-plugin-keeper-manifest-backend/`
are separate distributions in the same repo.

AA's live exercise (evidence 150-167) confirmed that the currently wired MCP
server in the Cursor workspace is `user-dsk-mcp` (`keeper-manifest-mcp-server/`
sibling sub-distribution) — NOT a tool inside the main `keeper-manifest` wheel.

Sibling-M's DD dispatch is creating a NEW `keeper_manifest/mcp/` package
INSIDE the main wheel, potentially creating a second MCP server in the same
repo (the sibling sub-distribution + the new in-tree one).

Parent decision 1 (from BB's Q1, per Sibling-M status J.1): in-tree MCP
package (`keeper_manifest/mcp/__init__.py` shim only) coexists with the
sibling sub-distribution. The sibling distribution remains the primary until
Sibling-M's Wave 3 GG smoke confirms the new in-tree server works.

The LLM_SCAFFOLD.md did NOT document the sibling sub-distributions as
separate distributions. Future AI agents reading the repo would infer a
monolithic structure and propose redundant in-tree packages without knowing
the sibling distributions exist.

## Trap

The default AI agent inference from a mono-repo layout:
> "Everything under this root is one project. If I need an MCP server,
> I create `keeper_manifest/mcp/server.py` as a new module."

This misses:
1. The existing `keeper-manifest-mcp-server/` sibling distribution that
   already IS the MCP server.
2. The fact that the sibling has its own pyproject, its own entry-point,
   and its own install path.
3. The risk of creating TWO MCP server implementations in the same repo
   that silently diverge.

The same trap fires for `drift-watch` (Backstage backstage plugin):
an agent might create `keeper_manifest/drift/watch.py` without knowing
`keeper-manifest-drift-watch/` already ships a Backstage plugin.

## Lesson

**When a repo ships separate-pyproject sub-distributions alongside the main
package, document the surface explicitly in LLM_SCAFFOLD.md so future
migrations and AI agents don't propose redundant in-tree packages.**

LLM_SCAFFOLD entry format for sibling distributions:

```markdown
## Sibling distributions (separate pyproject.toml, separate pip install)

| Directory | Package name | Purpose | Install |
|-----------|--------------|---------|---------|
| `keeper-manifest-mcp-server/` | `keeper-manifest-mcp-server` | MCP server (primary, current) | `pip install keeper-manifest-mcp-server` |
| `keeper-manifest-drift-watch/` | `keeper-manifest-drift-watch` | Backstage plugin (backend) | `pip install keeper-manifest-drift-watch` |
| `backstage-plugin-keeper-manifest/` | N/A (JS) | Backstage frontend plugin | `yarn add @keeper-security/backstage-plugin-keeper-manifest` |
| `backstage-plugin-keeper-manifest-backend/` | N/A (JS) | Backstage backend plugin | `yarn add ...` |

Note: The main `keeper-manifest` wheel (this directory's `pyproject.toml`)
is the primary Python package. Sibling distributions extend it with
ecosystem-specific integrations. Do NOT create new `keeper_manifest/`
subpackages for functionality already covered by a sibling distribution
without first checking this table.
```

## Mechanism

AI agents (including subagents in this session) reason from directory
structure + `pyproject.toml` presence. If `LLM_SCAFFOLD.md` does not
explicitly map the distributions, each new agent session infers a clean
slate and may propose redundant implementations.

The LLM_SCAFFOLD.md is the purpose-built document for this: "A map of the
repository for AI agents." Documenting sibling distributions there is the
direct application of its stated purpose.

The coexistence rule for DD (Sibling-M's in-tree MCP package):
- `keeper_manifest/mcp/` = in-tree, main-wheel, Wave-3-tested.
- `keeper-manifest-mcp-server/` = sibling, currently wired in Cursor.
- Both exist during Wave 2-3. Wave 3 GG smoke determines which becomes
  the long-term primary. LLM_SCAFFOLD.md MUST document the transition
  state.

## Examples

1. **BB Q1** (commit `d42e740`): BB's inventory found `keeper-manifest-mcp-server/`
   as a separate distribution — a finding that shaped the entire DD dispatch
   design. Without the inventory, DD would have created `keeper_manifest/mcp/`
   without knowing the sibling existed.

2. **AA finding** (evidence 150-167): `user-dsk-mcp` in the Cursor workspace
   IS `keeper-manifest-mcp-server/`. AA's MCP demo used the sibling
   distribution, not any in-tree package. This is correct — but a future
   agent with no LLM_SCAFFOLD entry for the sibling would not know this.

3. **Anti-example**: If `keeper_manifest/mcp/server.py` (DD's output) ships
   and the LLM_SCAFFOLD is not updated, the next AI agent session might
   create `keeper_manifest/mcp/drift.py` for drift watching without realizing
   `keeper-manifest-drift-watch/` already covers that.

## Tripwire / Test

LLM_SCAFFOLD.md MUST have a "Sibling distributions" section before Wave 3.
Process tripwire: Sibling-M's FF dispatch (README + LLM_SCAFFOLD polish) is
responsible for adding this section. Parent review of FF output MUST confirm
the sibling distributions table is present.

Code-level: No automated test (LLM_SCAFFOLD is not machine-read today).
Future: a test that parses `LLM_SCAFFOLD.md` and asserts a "Sibling
distributions" section exists.

## Cross-refs

- BB Q1 (sibling distribution discovery, commit `d42e740`)
- AA finding (user-dsk-mcp = `keeper-manifest-mcp-server/`, evidence 150)
- Parent decision 1 (J.1 in Sibling-M status — in-tree shim + sibling coexist)
- `LLM_SCAFFOLD.md` (Sibling-M FF — responsible for adding the table)
- Related lessons: L078 (migration reconciliation), L077 (MCP-as-operator-interface)

## Codification status

[DRAFT — Sibling-T 2026-05-14] → [REVIEW — Parent] → [CODIFIED]
