---
title: MCP setup
description: Install and configure the Keeper Manifest MCP server.
---

# Setup

## Install

```bash
uv pip install keeper-manifest-mcp-server
```

The MCP server can run through `keeper-manifest mcp serve` or the standalone `keeper-manifest-mcp-server` package. Both expose the same read and plan tools.

## Configure your MCP host

Add a server entry to your MCP host configuration file (location depends on the product - see that product's MCP documentation).

```json
{
  "mcpServers": {
    "keeper-manifest": {
      "command": "keeper-manifest-mcp-server",
      "env": {
        "KEEPER_MANIFEST_WORKSPACE": "/path/to/your/manifests"
      }
    }
  }
}
```

Restart the host application. The Keeper Manifest tools should appear in the tool list.

## Remote server (SSH)

If your manifests and Keeper session live on a remote machine:

```json
{
  "mcpServers": {
    "keeper-manifest": {
      "command": "ssh",
      "args": [
        "-i", "/path/to/key",
        "-p", "22",
        "user@hostname",
        "keeper-manifest-mcp-server"
      ],
      "env": {
        "KEEPER_MANIFEST_WORKSPACE": "/home/user/manifests"
      }
    }
  }
}
```

## Environment variables

| Variable | Purpose |
| --- | --- |
| `KEEPER_MANIFEST_WORKSPACE` | Directory the server scans for manifest files |
| `KEEPER_CONFIG` | Path to Commander config (for live plan operations) |

## See also

- [Using with an MCP assistant](using-with-mcp-assistant.md)
- [MCP server reference](../mcp/MCP_SERVER.md)
