# MCP Server Local Dev

Time: 10-15 minutes.

This example starts the read-only `keeper-manifest-mcp-server`, points it at a local
manifest, and runs a read-only inspection.

## Fixture

`fixtures/mcp-manifest.yml` is a small manifest with one user, one team, and
two records. Secret values are intentionally absent.

## Step 1: install the server from this repository

```bash
uv sync --all-packages --extra dev
source .venv/bin/activate
keeper-manifest-mcp-server --test-list-tools
```

Expected result: the tool list includes `keeper-manifest.list_records`
and `keeper-manifest.inspect_record`, and no apply tool.

## Step 2: point the server at this fixture

```bash
export KEEPER_MANIFEST_MCP_MANIFEST="$PWD/examples/05-mcp-server-local-dev/fixtures/mcp-manifest.yml"
```

The server reads manifests only from its working directory, or from
`KEEPER_MANIFEST_WORKSPACE_ROOT` if you set it. Run these steps from the
repository root.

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
        "KEEPER_MANIFEST_WORKSPACE_ROOT": "/path/to/keeper-manifest",
        "KEEPER_MANIFEST_MCP_MANIFEST": "/path/to/keeper-manifest/examples/05-mcp-server-local-dev/fixtures/mcp-manifest.yml"
      }
    }
  }
}
```

Ask the agent to call `keeper-manifest.list_records` or `keeper-manifest.inspect_record`. Do not expose
this untrusted tier to live apply operations; live mutation remains in the
trusted Keeper Manifest CLI path.
