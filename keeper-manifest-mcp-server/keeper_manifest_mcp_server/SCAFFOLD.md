# SCAFFOLD — `keeper-manifest-mcp-server/keeper_manifest_mcp_server/`

## Purpose

Implementation package for the read-only MCP server. Owns server registration, redaction, mock-only proposal backend, unsigned receipts, and the apply-blocking safety layer.

## Files

| File | Role |
|---|---|
| `__init__.py` | Package marker + version. |
| `server.py` | MCP registration, tool dispatch, and `--test-list-tools` entry. |
| `safety.py` | Apply-blocking invariants; `assert_no_apply()` is the single chokepoint. |
| `redact.py` | Redacts passwords, tokens, TOTP seeds, controlled keys, KSM IDs. |
| `mock_provider.py` | Proposal-only provider; cannot reach a live tenant. |
| `receipt.py` | SCITT-style unsigned receipts for read/propose interactions. |
| `tools/` | Per-tool implementations. See [`tools/SCAFFOLD.md`](tools/SCAFFOLD.md). |
| `sample.yaml` | Default fixture used when `KEEPER_MANIFEST_MCP_MANIFEST` is unset. |

## Where to land new work

| Change | Land here |
|---|---|
| New tool | `tools/<tool>.py` + register in `server.py`; cover with a `tests/test_<tool>.py`. |
| New redaction rule | `redact.py` + `tests/test_redaction.py`. |
| New safety check | `safety.py`; call from every new tool. |
| New receipt field | `receipt.py`; mirror in `docs/SECURITY_BOUNDARIES.md` of this package. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| `APPLY_BLOCKED=True` is invariant | available | `safety.py::assert_no_apply()` and `tests/test_protocol_compliance.py`. |
| All tool output passes through `redact.py` | available | enforced at the dispatch layer in `server.py`. |
| Mock-provider only for proposals | available | `mock_provider.py` does not import live providers. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Tools: [`tools/SCAFFOLD.md`](tools/SCAFFOLD.md)
- Tests: [`../tests/SCAFFOLD.md`](../tests/SCAFFOLD.md)
- Local-dev walkthrough: [`../../examples/05-mcp-server-local-dev/SCAFFOLD.md`](../../examples/05-mcp-server-local-dev/SCAFFOLD.md)

## Reasoning notes

The package is intentionally small: the safety contract is the product. Anything that broadens the surface (new returned fields, new tool, new manifest source) must add a regression test before shipping.
