---
description: Let assistants read and plan safely, without apply access.
---

# AI Assistant Integration

## AI assistant integration - read and plan, never blind-apply

**Who this is for:** teams that want an AI assistant to help manage Keeper safely.

**What you get:** an MCP server that exposes read, validate, and plan tools to an assistant. `apply` is not exposed.

### The safety model

> The MCP server can look and propose. It cannot change your tenant.

The server exposes stdio JSON-RPC tools for validate, plan, dry-run, and KSM bus operations. There is no `apply` tool.

An assistant can:

* Read your manifests and live state.
* Validate a manifest you are drafting.
* Run a `plan` and explain the diff.

The actual `keeper-manifest apply` stays in human or CI hands.

### Start the server

```bash
keeper-manifest mcp serve
```

### Wire it into an assistant

Add it to your MCP client config:

```json
{
  "mcpServers": {
    "keeper-manifest": {
      "command": "keeper-manifest",
      "args": ["mcp", "serve"]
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
* For agents that need runtime secrets, combine this with [Agent Broker (`run`)](../integrations/agent-broker-run.md).
* MCP responses return redacted output. Live credential values are never exposed.

### See also

* [MCP server reference](../mcp/MCP_SERVER.md)
* [Using with an MCP assistant](../ai-assistant/using-with-mcp-assistant.md)
