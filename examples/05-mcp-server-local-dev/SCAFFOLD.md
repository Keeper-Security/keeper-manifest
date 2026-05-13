# SCAFFOLD — `examples/05-mcp-server-local-dev/`

## Purpose

Walkthrough #5: run the read-only `keeper-manifest-mcp-server` against a local fixture and call its `list_records` / `inspect_record` tools. Demonstrates the redaction posture and the boundary that keeps mutation in the trusted CLI tier.

## Files

| File | Role |
|---|---|
| `README.md` | Step-by-step walkthrough (10–15 min). |
| `fixtures/mcp-manifest.yml` | Tiny manifest (1 user, 1 team, 2 records) with secret values intentionally absent. |

## Run it

```bash
cd keeper-manifest-mcp-server && pip install -e ".[dev,test]"
export KEEPER_MANIFEST_MCP_MANIFEST=$PWD/../examples/05-mcp-server-local-dev/fixtures/mcp-manifest.yml
keeper-manifest-mcp-server --test-list-tools
```

## Where to land new work

| Change | Land here |
|---|---|
| New MCP tool example | extend `README.md`; mirror tool wiring in `keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/SCAFFOLD.md`. |
| New fixture record type | edit `fixtures/mcp-manifest.yml`; values must remain non-secret. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Previous: [`../04-audit-log-forensics/SCAFFOLD.md`](../04-audit-log-forensics/SCAFFOLD.md)
- Sibling at #5: [`../05-msp-target-admin-bootstrap/SCAFFOLD.md`](../05-msp-target-admin-bootstrap/SCAFFOLD.md)
- MCP server: [`../../keeper-manifest-mcp-server/SCAFFOLD.md`](../../keeper-manifest-mcp-server/SCAFFOLD.md)

## Reasoning notes

The MCP server is the untrusted-agent tier. The fixture is non-secret on purpose; the redaction layer is exercised in `keeper-manifest-mcp-server/tests/test_redaction.py`. Mutation never lives here — the walkthrough's tooling list verifies the absence of any `apply`-like verb.
