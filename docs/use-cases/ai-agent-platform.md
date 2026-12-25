# AI Platform Lead - non-human principals, MCP governance, guarded execution

**Who this is for:** Engineers building fleets of assistants, pipelines, or agents that consume secrets through Keeper-backed identities. They need schema-level contracts with clear Commander API arrival paths.

## What works today

| You want to... | Use | Status |
|---|---|---|
| Let an assistant read, check, and propose | [MCP server](../mcp/MCP_SERVER.md) | Supported. It cannot apply. |
| Count and review non-human identities | `report nhi-audit` and `audit nhi` | Supported |
| Record agents, allowed MCP servers, and skill policies | `nhi-agent.v1`, `mcp-server-allowlist.v1`, `agentic-skill-policy.v1` | Preview. Stored as documents; Keeper does not enforce them on the agent. |
| Record which records an MCP server uses | `mcp-secrets-binding.v1` | Preview. Offline only. |
| Run a command under a declared identity | `keeper-manifest run` with `ai-token.v1` | Preview. It stops unless you opt into forwarding your existing KSM configuration. |
| Model agent runtimes and memory | `ai-agent.v1`, `agent-memory-policy.v1` | Roadmap. Offline only. |

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) has the limits of each family.

## Snapshot your existing tenant

Tenant export covers live Keeper objects. Future-state AI identities live in manifests as declared intent.

Seed governance from [`examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml) `nhi-agent.v1` plus [`acme-mcp-allowlist.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ai-agent-platform/acme-mcp-allowlist.yaml) `mcp-server-allowlist.v1` (both ship packaged schemas in this tree). [`examples/templates/nhi-governance.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/templates/nhi-governance.yaml) remains the long-form template reference. For tokens, start from [`examples/ai-tokens/acme-ai-tokens.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/ai-tokens/acme-ai-tokens.yaml).

Optional live signal (vault cross-check):

```
python3 -P -m keeper_manifest.cli scan nhi-drift --manifests ./manifests/ai --live
```

## A first apply

```
python3 -P -m keeper_manifest.cli validate manifests/ai/nhi.yaml
python3 -P -m keeper_manifest.cli plan manifests/ai/nhi.yaml --json
```

Read the plan before a live apply. Anything Keeper does not support stops with a capability error.

**Brokered execution** with explicit identity cards:

```
python3 -P -m keeper_manifest.cli run --identity ci-pipeline-bot --manifest examples/agent-kit/keeper-manifest-run-ci-bot.yaml --dry-run -- echo ok
```

`run` binds an `ai-token.v1` document, prepares audit metadata (`--audit-sink` optional), then starts your command. Without `--dry-run` it currently stops with exit code `2`. See [its limits](../families/KEEPER_MANIFEST_RUN.md).

To connect an assistant, see [MCP setup](../ai-assistant/setup.md).

## Combining families

Link `ai-token.v1` rows to PAM or vault `uid_ref` values, so reviewers can see which automation identity uses which resource:

```yaml
schema: ai-token.v1
name: build-agent-tokens
tokens:
  - name: build-agent
    agent_uid_ref: nhi.build-agent
    ttl_seconds: 900
    resources:
      - uid_ref: res.corp-ent.pg-core
        scope: read
```

Keep `mcp-secrets-binding.v1` and `mcp-server-allowlist.v1` files in the same folder, so one review covers the agent, its servers, and its secrets.

## Where to go next

- [`../families/NHI_GOVERNANCE.md`](../families/NHI_GOVERNANCE.md)
- [`../families/KEEPER_MANIFEST_RUN.md`](../families/KEEPER_MANIFEST_RUN.md)
- [`../mcp/MCP_SERVER.md`](../mcp/MCP_SERVER.md)
- [`../integrations/AI_INTEGRATION.md`](../integrations/AI_INTEGRATION.md)

## Verification status

[`examples/use-cases/ai-agent-platform/evidence/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ai-agent-platform/evidence/)
