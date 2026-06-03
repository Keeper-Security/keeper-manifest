# SCAFFOLD — `keeper-manifest-mcp-server/tests/`

## Purpose

Pytest suite for the MCP server. Covers protocol compliance, tool-level behaviour, and redaction. Runs without network and without a Keeper session.

## Files

| File | Role |
|---|---|
| `conftest.py` | Shared fixtures (sample manifest, in-process MCP harness). |
| `helpers.py` | Lightweight helpers for invoking tools and asserting redaction. |
| `test_protocol_compliance.py` | Asserts tool registration, schemas, and apply-blocking invariants. |
| `test_manifest_inspect.py` | Behaviour of `list_records` / `inspect_record`. |
| `test_redaction.py` | Asserts every secret-shaped value is redacted in tool output. |

## Where to land new work

| Change | Land here |
|---|---|
| New tool test | `test_<tool>.py` mirroring tool module name. |
| New redaction case | `test_redaction.py`; add a row per pattern. |
| New protocol invariant | `test_protocol_compliance.py`. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| No network calls | available | tests use the in-process MCP harness from `conftest.py`. |
| No Keeper session required | available | `mock_provider` is the only backend. |
| Redaction asserted at output boundary | available | `helpers.assert_redacted()` used by every tool test. |

## Sibling pointers

- Parent package: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Implementation: [`../keeper_manifest_mcp_server/SCAFFOLD.md`](../keeper_manifest_mcp_server/SCAFFOLD.md)

## Reasoning notes

Protocol compliance is the foundational test: regressions there are user-visible regressions for every MCP client. Keep the tests fast (whole suite < 5s) so they can run on every change to the package.
