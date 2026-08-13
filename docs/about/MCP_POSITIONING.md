# MCP positioning (keeper-manifest)

Keeper Manifest ships **read + propose** MCP tools (`keeper-manifest-mcp-server`) that wrap validate/plan/dry-run - never silent apply.

| Surface | Role |
|---------|------|
| Manifest MCP | Tenant-scoped manifest ops for agents; policy_check + propose_* |
| Keeper Desktop MCP (AI-388) | Vault/session tools inside Desktop - different trust boundary |
| Public KSM MCP servers | Record CRUD against KSM apps - not manifest lifecycle |
| Agent Kit / governance FEAT | Role-policy AI Agent Access + ARAM telemetry - align manifest `ai-agent.v1` / allowlists with that spec |

Design rule: manifest MCP stays **declarative** (plan evidence, refusal explain). Desktop MCP stays **interactive vault**. Do not conflate them in customer docs.
