# 167 — `dsk.policy_check` interpretation

**Tool**: `dsk.policy_check` (read-only; aggregator). **Args**: `manifest_path=<yaml>`. **Status**: green (both paths).

`policy_check` is the **operator one-liner**: instead of asking "what refusals does this manifest produce?", ask "is this manifest acceptable?". It wraps `refusal_explain` and emits a top-level `status` field (`ok` or `refused`) plus `pack: baseline-2026` provenance and a hard `mutation: false` assertion. For an AI agent in a CI loop, this is the single tool to gate apply on — if `status == "refused"`, the agent must surface the violations and refuse to compose an apply plan.

This concludes the 9-tool exercise: **9/9 green**. All proposal tools return identical receipt envelopes (sha256/timestamp/tool/inputs/signed_by_server). All read tools return `redacted: true`. The MCP server's `assert_no_apply()` chokepoint was hit on every call (it runs in `tool_response()` — see `keeper-manifest-mcp-server/keeper_manifest_mcp_server/safety.py`).
