### AI Platform Lead — non-human principals, MCP governance, guarded execution

**Who this is for:** Engineers building fleets of assistants, pipelines, or agents that consume secrets through Keeper-backed identities. They need schema-level contracts today even when upstream Commander APIs lag.

### What you can do today

`nhi-agent.v1`, `ai-agent.v1`, and `ai-token.v1` all ship JSON Schema + deterministic offline planners, yet **`apply` with Keeper Commander stays upstream-gap**: NHI payloads await GA APIs, AI agents remain mock-backed, and `ai-token.v1` uses REST/env providers without Commander mixins (see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) and matrix rows). **What is production-usable now:** strict `validate` / `plan` loops, `keeper-manifest run` for brokered child processes, `keeper-manifest mcp serve` for trusted governance integrations, and families such as `mcp-secrets-binding.v1` for declaring integration intent (Commander apply still gated). `agent-memory-policy.v1`, `agentic-skill-policy.v1`, and `mcp-server-allowlist.v1` currently surface **mock plan/apply** with Commander hooks explicitly **not planned** until product surfaces exist.

### Snapshot your existing tenant

There is no tenant export that enumerates future-state AI identities — manifests express intent only.

Seed governance from [`examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml`](../../examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml) **`nhi-agent.v1`** plus [`acme-mcp-allowlist.yaml`](../../examples/use-cases/ai-agent-platform/acme-mcp-allowlist.yaml) **`mcp-server-allowlist.v1`** (both ship packaged schemas in this tree). [`examples/templates/nhi-governance.yaml`](../../examples/templates/nhi-governance.yaml) remains the long-form template reference. Published installs may still pair [`examples/ai-tokens/acme-ai-tokens.yaml`](../../examples/ai-tokens/acme-ai-tokens.yaml) once the `ai-token.v1` schema is bundled alongside your CLI wheel.

Optional live signal (vault cross-check):

```
python3 -m keeper_manifest.cli scan nhi-drift --manifests ./manifests/ai --live
```

### A first apply (honest stages)

```
python3 -m keeper_manifest.cli validate manifests/ai/nhi.yaml
python3 -m keeper_manifest.cli plan manifests/ai/nhi.yaml --json
```

Expect `apply --provider commander` to stop with `CapabilityError` until upstream capabilities land; use mock rehearsals for policy review.

**Brokered execution** with explicit identity cards:

```
python3 -m keeper_manifest.cli run --identity ci-bot --manifest examples/agent_kit/keeper-manifest-run-ci-bot.yaml --dry-run -- echo ok
```

`run` binds an `ai-token.v1` document, prepares audit metadata (`--audit-sink` optional), then execs your helper — treat `--dry-run` as mandatory when rehearsing pipelines.

Dual MCP posture:

```
python3 -m keeper_manifest.cli mcp serve
```

Trusted tools ship inside this repo ([`../mcp/MCP_SERVER.md`](../mcp/MCP_SERVER.md)). Companion governance-heavy tools live in **`keeper-manifest-mcp-server`** and must be pinned independently for read/propose segregation ([`../../keeper-manifest-mcp-server/README.md`](../../keeper-manifest-mcp-server/README.md)). Untrusted LLM clients should stay on read/propose-class tools; **`auto_approve` must stay off** for apply shims absent explicit human approval workflows.

### Combining families

**AI tokens + vault records.** Link `ai-token.v1` scopes to `keeper-vault.v1` record `uid_ref` values so auditors can trace which automation identity reads which vault row.

**MCP surface area.** Co-locate `mcp-secrets-binding.v1` and `mcp-server-allowlist.v1` documents even when Commander cannot enforce them yet — this records intent for future Commander policy engines.

```
schema: ai-token.v1
tokens:
  - name: codex-agent
    ttl_seconds: 900
    scope:
      pam_resources:
        - res.corp-ent.pg-core
```

### Where to go next

- [`../families/NHI_AI_AGENT_DESIGN.md`](../families/NHI_AI_AGENT_DESIGN.md)
- [`../families/NHI_GOVERNANCE.md`](../families/NHI_GOVERNANCE.md)
- [`../families/KEEPER_MANIFEST_RUN.md`](../families/KEEPER_MANIFEST_RUN.md)
- [`../mcp/MCP_SERVER.md`](../mcp/MCP_SERVER.md)
- [`../integrations/AI_INTEGRATION.md`](../integrations/AI_INTEGRATION.md)

### Verified dogfood

[`examples/use-cases/ai-agent-platform/evidence/`](../../examples/use-cases/ai-agent-platform/evidence/)
