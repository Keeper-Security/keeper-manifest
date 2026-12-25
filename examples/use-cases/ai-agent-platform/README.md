# AI Platform - NHI + MCP allowlist

This checkout packages **`nhi-agent.v1`** and **`mcp-server-allowlist.v1`** schemas.  
`ai-token.v1` / `ai-agent.v1` examples are **not** bundled in this sparse tree - use published wheels or upstream `examples/ai-tokens/` when those schemas ship alongside the CLI you install.

- **`acme-nhi-governance.yaml`** - automation + ML agent rows with ACME scopes.
- **`acme-mcp-allowlist.yaml`** - approved MCP server entry with SHA/pin fields.

## Commands

```bash
python3 -P -m keeper_manifest.cli validate acme-nhi-governance.yaml
python3 -P -m keeper_manifest.cli plan acme-nhi-governance.yaml --provider mock --json
python3 -P -m keeper_manifest.cli apply acme-nhi-governance.yaml --provider mock --dry-run
```

Repeat for `acme-mcp-allowlist.yaml`.

## Evidence

Mock captures exit `2` on plan / dry-run - rehearsal graphs still show actionable deltas against an empty mock backend.
