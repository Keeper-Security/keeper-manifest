# MCP Server Local Dev

Time: 10-15 minutes.

This example starts the read-only `keeper-manifest-mcp-server`, points it at a local
manifest, and runs a read-only inspection.

## Fixture

`fixtures/mcp-manifest.yml` is a small manifest with one user, one team, and
two records. Secret values are intentionally absent.

## Step 1: install the server from this repository

```bash
cd keeper-manifest-mcp-server
uv sync --extra dev --extra test
keeper-manifest-mcp-server --test-list-tools
```

Expected result: the tool list includes `keeper_manifest.list_records`,
`keeper_manifest.inspect_record`, and the `keeper.migrate_*` dry-run helpers.

## Step 2: point the server at this fixture

```bash
export KEEPER_MANIFEST_MCP_MANIFEST=/var/lib/keeper-manifest/examples/05-mcp-server-local-dev/fixtures/mcp-manifest.yml
export KEEPER_MANIFEST_MCP_JSON_LOGS=1
export KEEPER_MANIFEST_MCP_CORRELATION_ID=local-dev-example
keeper-manifest-mcp-server --test-list-tools 2>/tmp/keeper-manifest-mcp-events.jsonl
tail -20 /tmp/keeper-manifest-mcp-events.jsonl
```

Tool metadata goes to stdout. Structured logs go to stderr and include the
correlation ID.

## Step 3: run a read-only operation without an MCP client

```bash
python - <<'PY'
from keeper_manifest_mcp_server.tools.manifest_inspect import inspect_record, list_records

print(list_records())
print(inspect_record("rec.api.deploy"))
PY
```

Expected result: records and principals are returned with `redacted: True`, and
no `apply` or mutation command is available.

## Step 4: point an agent at the local server

For Claude Desktop or another MCP client, use a config entry like:

```json
{
  "mcpServers": {
    "keeper-manifest-local": {
      "command": "keeper-manifest-mcp-server",
      "args": [],
      "env": {
        "KEEPER_MANIFEST_MCP_MANIFEST": "/var/lib/keeper-manifest/examples/05-mcp-server-local-dev/fixtures/mcp-manifest.yml",
        "KEEPER_MANIFEST_MCP_JSON_LOGS": "1",
        "KEEPER_MANIFEST_MCP_CORRELATION_ID": "agent-local-dev"
      }
    }
  }
}
```

Ask the agent to call `keeper_manifest.list_records` or `keeper_manifest.inspect_record`. Do not expose
this untrusted tier to live apply operations; live mutation remains in the
trusted Keeper Manifest CLI path.
