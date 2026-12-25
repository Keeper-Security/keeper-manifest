---
title: MCP setup
description: Install and configure the Keeper Manifest MCP server.
---

# Setup

## Install

```bash
uv tool install keeper-manifest-mcp-server
```

This installs the `keeper-manifest-mcp-server` command and the Keeper Manifest package it needs.

## Configure your MCP host

Add a server entry to your MCP host configuration file (location depends on the product - see that product's MCP documentation).

```json
{
  "mcpServers": {
    "keeper-manifest": {
      "command": "keeper-manifest-mcp-server",
      "env": {
        "KEEPER_MANIFEST_WORKSPACE_ROOT": "/path/to/your/manifests"
      }
    }
  }
}
```

Restart the host application. The Keeper Manifest tools should appear in the tool list.

## Remote server (SSH)

If your manifests live on a remote machine, set the variable in the remote command. SSH does not pass on variables from the `env` block.

```json
{
  "mcpServers": {
    "keeper-manifest": {
      "command": "ssh",
      "args": [
        "-i", "/path/to/key",
        "-p", "22",
        "user@hostname",
        "KEEPER_MANIFEST_WORKSPACE_ROOT=/home/user/manifests keeper-manifest-mcp-server"
      ]
    }
  }
}
```

## Environment variables

| Variable | Purpose |
| --- | --- |
| `KEEPER_MANIFEST_WORKSPACE_ROOT` | The only directory the server may read manifests from. Defaults to the directory it starts in. |
| `KEEPER_MANIFEST_MCP_MANIFEST` | Manifest to use when a tool call does not name one |
| `KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS` | Set to `1` to allow read-only planning against your live tenant. Off by default. |

## Plan against a live tenant

By default the server plans against the offline mock, so it cannot see your tenant. To compare with live state, set `KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS=1` and give the server process a Keeper login (see [Authentication](../start/LOGIN.md)). It still cannot apply. Turn this on only for assistants you trust with details of your tenant.

## See also

- [Using with an MCP assistant](using-with-mcp-assistant.md)
- [MCP server reference](../mcp/MCP_SERVER.md)
