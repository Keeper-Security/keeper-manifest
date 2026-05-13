# 159 — `dsk.propose_rotation` interpretation

**Tool**: `dsk.propose_rotation` (propose). **Args**: `record_uid="rec.api.deploy"`, `reason=…`. **Status**: green.

This is the **first propose tool** and proves the receipt contract. The MCP returns three artefacts in one response:
1. A human-reviewable `plan` (YAML text, declares `applied: false`).
2. A structured `plan_object` (machine-readable, identical content).
3. An **unsigned SCITT-style receipt** (`sha256`, `timestamp`, `tool`, `inputs`, `signed_by_server: false`).

The receipt is the audit anchor — its hash binds the inputs to a timestamp deterministically, so when the human-gated `keeper-manifest apply` later runs, the receipt can be counter-signed and stored as evidence. `applied: false` + `provider: MockProvider` + `mock_provider_only: true` form a triple-redundant assertion that nothing mutated Keeper state. The `next_action` field explicitly tells the calling LLM that the apply step is **out-of-band, human-driven, in a separate CLI session**. This is the safety contract that no PAM vendor's REST API ships.
