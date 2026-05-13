# SCAFFOLD — `keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/`

## Purpose

Per-tool implementations exposed via FastMCP. Each module owns one tool: input schema, logic, redaction, and unit-of-work boundary. Tools are read-or-propose only; mutation is impossible because `safety.assert_no_apply()` runs at every entrypoint.

## Files

| File | Tool | Role |
|---|---|---|
| `manifest_inspect.py` | `keeper_manifest.list_records`, `keeper_manifest.inspect_record` | Inspect manifest contents (redacted). |
| `plan_propose.py` | `keeper_manifest.plan_propose` | Mock-only plan proposal; emits an unsigned receipt. |
| `blast_radius.py` | `keeper_manifest.blast_radius` | Read-only blast-radius scoring for a candidate change. |
| `refusal_explain.py` | `keeper_manifest.refusal_explain` | Explains why a policy refusal occurred (no policy mutation). |

## Where to land new work

| Change | Land here |
|---|---|
| New read tool | new `<tool>.py` with input schema + dispatcher; register in `../server.py`; add `../tests/test_<tool>.py`. |
| New propose tool | same as above; route mutation intent through `mock_provider`. |
| New tool field returned | extend tool module; add a redaction test before shipping. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| Every tool calls `safety.assert_no_apply()` first | available | tested by `../tests/test_protocol_compliance.py`. |
| Every tool's output passes through `redact.py` | available | dispatcher chokepoint in `../server.py`. |
| No tool imports live provider modules | available | static-import test in `../tests/`. |

## Sibling pointers

- Parent package: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Tests: [`../../tests/SCAFFOLD.md`](../../tests/SCAFFOLD.md)
- Sample session: [`../../examples/sample_session.md`](../../examples/sample_session.md)

## Reasoning notes

Tools are small on purpose. If a tool grows beyond ~150 LOC, split it; the safety + redaction contract is easier to audit when each module owns one concern.
