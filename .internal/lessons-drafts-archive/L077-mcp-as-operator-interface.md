# L077 — MCP-as-Operator-Interface Pattern

## Context

AA's MCP demo climax dispatch (evidence 150-167) exercised all 9 DSK MCP
tools against the workspace `user-dsk-mcp` server. The experience revealed
a clear pattern: the MCP server is the natural operator-facing surface for
governance verbs — `propose_rotation`, `propose_revoke`, `propose_offboard`,
`blast_radius`, `refusal_explain`, `policy_check` — because it exposes them
as named, parameterised, composable tool calls that an LLM agent can invoke
while keeping the human in the loop at the proposal/approval gate.

AA's design dossier (`docs/msp/mcp-demo-climax-design-2026-05-14.md`) makes
this concrete: the MCP server is "NOT a CLI wrapper — it's the operator
surface." Sibling-M's DD dispatch is porting 9 DSK MCP tools + adding 5
native keeper-manifest tools.

## Trap

The natural default for a CLI-first tool is:
> "MCP is just another way to call the CLI. The CLI is the real interface;
> MCP is a thin wrapper."

This conflates the implementation mechanism (Commander verbs, provider
mixins) with the operator surface (how humans and agents interact with the
tool). The MCP layer is NOT a thin wrapper — it is a purpose-built
governance interface with different semantics:

1. **Propose, don't apply**: MCP tools return plans + receipts (SCITT-style
   audit anchors), not side effects. Human approval is required before
   apply.
2. **LLM-composable**: tools are designed for LLM composition (`blast_radius`
   before `propose_rotation`, `policy_check` before any mutation).
3. **Redactor built-in**: `secret_value` never surfaces through MCP tools
   (evidence 154 — `inspect_record` returns `redacted: true`).

Treating MCP as "CLI + JSON" misses all three semantics.

## Lesson

**Design MCP tools as governance verbs, not CLI proxies. The MCP surface
is operator-facing; the CLI surface is developer/automation-facing. Govern
the separation explicitly.**

Rules for MCP tool design:
1. MCP tools MUST return proposals + receipts, not final mutations, unless
   explicitly annotated as `mutation: true` (gated by `--enable-mutations`
   flag or equivalent).
2. MCP tools MUST NOT surface secret values — all credential fields pass
   through the redactor before appearing in tool responses.
3. MCP tool names SHOULD be governance verbs (`propose_*`, `blast_radius`,
   `policy_check`, `refusal_explain`) not CRUD verbs (`create_*`,
   `delete_*`, `update_*`).
4. Cross-tool composition SHOULD be documented in the tool description
   (`blast_radius` output → input to `propose_rotation`).
5. `km_apply_dry` (the only native apply-adjacent tool) is dry-run only;
   full apply is gated by operator flag.

## Mechanism

The MCP protocol is naturally suited to human-in-the-loop workflows because
each tool call is a discrete, observable action. The Cursor agent (or any
MCP client) calls a tool, reads the result, and decides next steps. This
maps exactly to the governance model: propose → review → approve → apply.

CLI verbs (`keeper-manifest apply`) are designed for automation pipelines
where human review happens at the CI gate level, not per-command. They're
harder to compose interactively.

By making MCP the primary interactive surface, the operator can:
- Inspect (`list_records`, `list_principals`, `inspect_record`)
- Assess blast radius (`blast_radius`)
- Propose (`propose_rotation`, `propose_revoke`, `propose_offboard`)
- Check policy (`policy_check`, `refusal_explain`)
- Apply dry-run (`km_apply_dry`)

...all within a single Cursor agent session without touching the CLI at all.

## Examples

1. **AA's 9-tool demo** (evidence 150-167): Full governance workflow executed
   via `CallMcpTool` in sequence — read, inspect, blast_radius, propose ×3,
   policy_check, refusal_explain — without any CLI invocations.

2. **`REFUSE.SHARED_CREDENTIAL` trigger** (evidence 164-166): The refusal
   fixture (`fixtures-aa-150/over-shared-credential.yaml`) triggered the
   refusal gate through the MCP tool, not through a CLI flag. This is the
   canonical demo of MCP-as-governance-surface.

3. **DD design** (Sibling-M Wave 2): 5 native keeper-manifest tools added
   alongside 9 ported DSK tools. `km_validate`, `km_plan`, `km_apply_dry`,
   `km_list_families`, `km_describe_family` — all read/propose, no mutations.

## Tripwire / Test

For every new MCP tool:
- Test that `mutation: false` appears in the tool's response schema (or
  is enforced by the tool implementation when `--enable-mutations` is absent).
- Test that no `secret_value` appears in any tool response fixture.
- Test that governance verb tools return a `plan_object` + `receipt` dict,
  not a bare result.

## Cross-refs

- Evidence: 150-167 (AA MCP demo climax)
- `docs/msp/mcp-demo-climax-design-2026-05-14.md` (AA's design dossier)
- `keeper_manifest/mcp/server.py` (Sibling-M DD — NEW)
- Related lessons: L078 (DSK→keeper-manifest migration; MCP server is the
  migration's capstone), L081 (sibling distribution surface)

## Codification status

[DRAFT — Sibling-T 2026-05-14] → [REVIEW — Parent] → [CODIFIED]
