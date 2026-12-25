---
description: Let assistants read and plan safely, without apply access.
---

# AI Assistant Integration

## AI assistant integration - read and plan, never blind-apply

**Who this is for:** teams that want an AI assistant to help manage Keeper safely.

**What you get:** an MCP server that exposes read, validate, and plan tools to an assistant. `apply` is not exposed.

### The safety model

> The MCP server can look and propose. It cannot change your tenant.

The server has tools for validate, plan, dry-run, and proposals. There is no `apply` tool.

An assistant can:

* Read your manifests. Live state needs an [explicit opt-in](../ai-assistant/setup.md#plan-against-a-live-tenant).
* Validate a manifest you are drafting.
* Run a `plan` and explain the diff.

The actual `keeper-manifest apply` stays in human or CI hands.

### Start the server

```bash
uv tool install keeper-manifest-mcp-server
keeper-manifest-mcp-server
```

Your MCP client normally starts it for you. Running it by hand only checks that it is installed.

### Wire it into an assistant

Add it to your MCP client config:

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

### Typical loop

1. Draft a manifest.
2. Run `validate`.
3. Run `plan`.
4. Review and apply through your normal workflow.

### Gotchas

* No apply over MCP by design.
* Agents that need secrets at runtime should use KSM. See [Which Tool When](../integrations/WHICH_TOOL_WHEN.md).
* MCP responses return redacted output. Live credential values are never exposed.

### See also

* [MCP server reference](../mcp/MCP_SERVER.md)
* [Using with an MCP assistant](../ai-assistant/using-with-mcp-assistant.md)
