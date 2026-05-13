# 153 — `dsk.list_principals` interpretation

**Tool**: `dsk.list_principals` (read-only). **Args**: `{}`. **Status**: green.

Returned three principals (2 users + 1 team), each with a denormalised `grants_count` showing how many records the principal currently appears on. `team.ops` shows `grants_count: 2` (granted on both records) — exactly what the operator-facing flow needs to scope an "offboard this team" proposal. This is the second pillar of agent-led reasoning: combined with `list_records` it gives the LLM a complete principal⇄record adjacency view without ever exposing credential material. For the dogfood demo, swapping `KEEPER_MANIFEST_MCP_MANIFEST` to a per-MC manifest will populate this from each MC's test-user matrix once X's `04/05/06` manifests are applied.
