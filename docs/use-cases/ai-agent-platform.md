# AI Platform Lead — non-human principals, MCP governance, guarded execution

**Who this is for:** Engineers building fleets of assistants, pipelines, or agents that consume secrets through Keeper-backed identities. They need schema-level contracts with clear Commander API arrival paths.

## Current operating surface

`nhi-agent.v1`, `ai-agent.v1`, and `ai-token.v1` ship JSON Schema plus deterministic offline planners. **`apply` with Keeper Commander stays upstream-gap**: these schemas align with Keeper NHI / AI governance roadmap work, but Commander 18.0.3 does not expose declarative lifecycle writers yet. `ai-token.v1` uses REST/env providers without Commander mixins (see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) and matrix rows). **Production-usable now:** strict `validate` / `plan` loops, `keeper-manifest run` for brokered child processes, `keeper-manifest mcp serve` for trusted governance integrations, and families such as `mcp-secrets-binding.v1` for declaring integration intent. `agent-memory-policy.v1`, `agentic-skill-policy.v1`, and `mcp-server-allowlist.v1` surface **mock plan/apply** while Keeper ships the required Commander policy-engine APIs.

## What works, preview, and gap

| Lane | Status | What to use today |
|---|---|---|
| `validate` / `plan` for `nhi-agent.v1`, `ai-agent.v1`, `ai-token.v1` | Works | Schema review, Git review, CI policy checks, mock-provider rehearsals |
| `keeper-manifest run` | Works | Broker a child process from an identity card, redact argv/env, emit audit records |
| MCP governance | Works | Read, validate, plan, and dry-run trusted manifests; MCP does not hot-apply |
| `mcp-secrets-binding.v1`, `mcp-server-allowlist.v1`, agent policy families | Preview | Mock apply and documentation of intended control plane until Keeper policy APIs land |
| Commander-backed NHI / AI lifecycle apply | Gap | Commander 18.0.3 has useful reporting primitives, but no declarative create/update/delete/readback surface for these objects |
| `ai-token.v1` live minting | REST/env lane | Configure endpoint env vars when the Keeper AI capability-token service is available; otherwise it remains mock-plan only |

## Snapshot your existing tenant

Tenant export covers live Keeper objects. Future-state AI identities live in manifests as declared intent.

Seed governance from [`examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml) `nhi-agent.v1` plus [`acme-mcp-allowlist.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ai-agent-platform/acme-mcp-allowlist.yaml) `mcp-server-allowlist.v1` (both ship packaged schemas in this tree). [`examples/templates/nhi-governance.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/templates/nhi-governance.yaml) remains the long-form template reference. Published installs pair [`examples/ai-tokens/acme-ai-tokens.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/ai-tokens/acme-ai-tokens.yaml) once the `ai-token.v1` schema is bundled alongside your CLI wheel.

Optional live signal (vault cross-check):

```
python3 -m keeper_manifest.cli scan nhi-drift --manifests ./manifests/ai --live
```

## A first apply

```
python3 -m keeper_manifest.cli validate manifests/ai/nhi.yaml
python3 -m keeper_manifest.cli plan manifests/ai/nhi.yaml --json
```

`apply --provider commander` stops with `CapabilityError` until Commander exposes the upstream identity and policy surfaces. Use mock rehearsals for policy review.

**Brokered execution** with explicit identity cards:

```
python3 -m keeper_manifest.cli run --identity ci-bot --manifest examples/agent_kit/keeper-manifest-run-ci-bot.yaml --dry-run -- echo ok
```

`run` binds an `ai-token.v1` document, prepares audit metadata (`--audit-sink` optional), then execs your helper — treat `--dry-run` as mandatory when rehearsing pipelines.

Dual MCP posture:

```
python3 -m keeper_manifest.cli mcp serve
```

Trusted tools ship inside this repo ([`../mcp/MCP_SERVER.md`](../mcp/MCP_SERVER.md)). Companion governance-heavy tools live in `keeper-manifest-mcp-server` and must be pinned independently for read/propose segregation ([`../../keeper-manifest-mcp-server/README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper-manifest-mcp-server/README.md)). Untrusted LLM clients stay on read/propose-class tools; **`auto_approve` stays off** for apply shims without explicit human approval workflows.

## Combining families

**AI tokens + vault records.** Link `ai-token.v1` scopes to `keeper-vault.v1` record `uid_ref` values so auditors trace which automation identity reads which vault row.

**MCP surface area.** Co-locate `mcp-secrets-binding.v1` and `mcp-server-allowlist.v1` documents where Commander enforcement awaits policy-engine APIs. This records intent for the Commander policy plane.

```
schema: ai-token.v1
tokens:
  - name: build-agent
    ttl_seconds: 900
    scope:
      pam_resources:
        - res.corp-ent.pg-core
```

## Where to go next

- [`../families/NHI_AI_AGENT_DESIGN.md`](../families/NHI_AI_AGENT_DESIGN.md)
- [`../families/NHI_GOVERNANCE.md`](../families/NHI_GOVERNANCE.md)
- [`../families/KEEPER_MANIFEST_RUN.md`](../families/KEEPER_MANIFEST_RUN.md)
- [`../mcp/MCP_SERVER.md`](../mcp/MCP_SERVER.md)
- [`../integrations/AI_INTEGRATION.md`](../integrations/AI_INTEGRATION.md)

## Verification status

[`examples/use-cases/ai-agent-platform/evidence/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ai-agent-platform/evidence/)
