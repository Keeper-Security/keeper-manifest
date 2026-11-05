# AI and automation hosts - MCP, LangChain, and bus patterns

**Integration target:** Model Context Protocol (MCP) clients, LangChain-style agents, and optional KSM inter-agent messaging  
**Support classification:** **mixed** - **MCP server** + **inter-agent bus** behaviours are `supported` per [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md); dedicated AI policy/token families (`keeper-ai-policy.v1`, `ai-token.v1`) remain **REST/env driven / upstream-gap** (`Siem`-class pattern summarized as not Commander-backed). Treat agent-facing flows as `validate → plan → apply(dry-run)` by default unless live apply is explicitly approved.

## What this gives you

Expose the Keeper Manifest toolchain to MCP-capable assistants over stdio JSON-RPC: manifests validate offline, `plan` returns structured deltas, and companion servers dispatch `apply --dry-run` through subprocesses while blocking hot applies from MCP tool surfaces (`KEEPER_MANIFEST_CAPABILITY_MATRIX.md` + [`src/keeper-manifest-mcp-server/README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper-manifest-mcp-server/README.md) spell out posture).

Pair with Keeper Secrets Manager tooling when agents coordinate privileged operations outside MCP; anything that touches production tenants converges through audited CLI/GitOps approvals.

[`docs/mcp/MCP_SERVER.md`](../mcp/MCP_SERVER.md) documents the `keeper-manifest-mcp` in-process integration for operators who intentionally wire lifecycle tooling (including guarded apply behaviours) aligned with Hosted service / `CommanderServiceProvider` notes there.

LangChain adapters wrap `get_keeper_manifest_tools()` for bespoke automation hosts running beside your tenancy.

## When you'd reach for it

Reach for MCP when assistants already drive infra operations and need the same deterministic diff envelope humans see in CLI sessions.

Defer live `apply` to tightly scoped credentials, human approval integrations (`slack-approval-gate.v1`, `itsm-approval-gate.v1`), or policy automation you trust.

## Shape

Minimal MCP host excerpt mirrors [`src/keeper-manifest-mcp-server/examples/claude_desktop_config.json`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper-manifest-mcp-server/examples/claude_desktop_config.json):

```json
{
  "mcpServers": {
    "keeper-manifest-mcp": {
      "command": "keeper-manifest-mcp-server",
      "args": [],
      "env": {
        "KEEPER_MANIFEST_MCP_MANIFEST": "/path/to/acme-declared-intent.yaml"
      }
    }
  }
}
```

Install the MCP extra (`keeper-manifest[mcp]` or the `keeper-manifest-mcp-server` package) so the `keeper-manifest-mcp-server` console script resolves on `PATH`.

Python integration hook:

```python
from keeper_manifest.integrations.langchain import get_keeper_manifest_tools

tools = get_keeper_manifest_tools()
# Wire tools into your LangChain-compatible agent orchestration.
```

## What's supported today

- **MCP transports:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) lists the **supported** MCP stdio surfaces (lifecycle subsets, reporting, KSM bus) - consume [`docs/mcp/MCP_SERVER.md`](../mcp/MCP_SERVER.md) for `keeper-manifest-mcp`, vs [`keeper-manifest-mcp-server`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper-manifest-mcp-server/) for the companion subprocess server that asserts `assert_no_apply` yet still shells out `keeper-manifest apply --dry-run` when wired.
- **KSM inter-agent bus primitives:** `supported` CAS helpers for offline/agent coordination workloads.
- **LangChain-compatible tool getters** bridging manifest validators/planners inside Python agent loops (`keeper_manifest.integrations.langchain`).

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) `Not planned` section lists **`ai-token.v1` / `keeper-ai-policy.v1`** as lacking Commander mixin implementations - mirror that honesty for agent credential families.

[`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) rows for AI-adjacent scaffolds use **planned** or **REST-only** where mocks exist but Commander writers do not.

## What's still upstream

Native Commander hooks for REST-only governance families (`AiTokenProvider`, `AiPolicyProvider`) referenced in `CAPABILITY_STATUS.md`.

Agent-assisted **high-impact deletes** remain protected by CLI guards (`--allow-delete`, reviewer workflow) irrespective of MCP exposure.

## How it combines

- Pair with `PRE_COMMIT_INTERCEPT.md` so agents modifying repo sandboxes hit the same leakage gates as humans.
- Route approvals through `SLACK_APPROVAL_GATE.md` / `ITSM_APPROVAL_GATE.md` before MCP-triggered `apply` in automated loops.
- Read persona guidance in [`docs/use-cases/ai-agent-platform.md`](../use-cases/ai-agent-platform.md).

## Try it

```bash
keeper-manifest --provider mock plan examples/use-cases/pam-administrator/acme-pam-baseline.yaml --json \
  | jq '.summary'

keeper-manifest-mcp-server --help
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/ai-agent-platform.md`](../use-cases/ai-agent-platform.md), [`docs/use-cases/security-architect.md`](../use-cases/security-architect.md)
- **Capability tour:** [`TOUR.md`](../capabilities/TOUR.md#plug-keeper-into-your-existing-toolchain)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

## Design notes

MCP ergonomics prioritize dry-run `apply` and explicit JSON payloads so hosts can summarize risk before humans click through. Offline verification keeps fixtures aligned with deterministic CLI transcripts; live credentials load from secret stores instead of ephemeral env exports in unattended agents. Maintain guardrails aligning assistant identity with Keeper audit expectations - distinct service accounts simplify traceability versus shared human credentials.
