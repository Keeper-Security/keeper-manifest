# MCP positioning (keeper-manifest)

Keeper offers more than one MCP server. They do different jobs and have different access, so do not swap one for another.

| Server | What it is for | Can it change anything? |
|---------|------|---|
| **Keeper Manifest MCP server** | Reading manifests, planning, policy checks, and proposals | No. Apply is not available |
| **Keeper Desktop MCP** | Working with a signed-in user's vault through Keeper Desktop | See its own documentation |
| **KSM MCP servers** | Reading and managing records shared with a KSM application | Yes, within the application's scope |

Use the Keeper Manifest server when an assistant should help plan tenant changes that a person or CI job will apply. Use a KSM server when an agent needs to work with secrets.

## See also

- [MCP server reference](../mcp/MCP_SERVER.md)
- [Set up an assistant](../ai-assistant/setup.md)
