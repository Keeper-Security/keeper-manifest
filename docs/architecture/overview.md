# Architecture Overview

This page shows the high-level Keeper Manifest context. Keeper Manifest is the
declarative layer operators use to validate, plan, apply, and import Keeper
tenant state. Commander remains the primary live execution surface; KSM stores
operator secrets; keeperCMD produces migration run-dirs consumed by
`keeper-manifest import-from-keepercmd`.

**Figure 1. Keeper Manifest system context.**

```mermaid
flowchart LR
    operator[Operator / Keeper engineer]
    agent[AI agent / MCP client]
    keeper_manifest[Keeper Manifest CLI]
    mcp[Keeper Manifest trusted MCP]
    mcpSafe[keeper-manifest-mcp-server<br/>untrusted read/propose tier]
    commander[Keeper Commander 18.0.0]
    backend[Keeper backend]
    ksm[Keeper Secrets Manager]
    rundir[keeperCMD run-dir]

    operator -->|validate / plan / apply| keeper_manifest
    operator -->|migration evidence| rundir
    agent -->|trusted automation| mcp
    agent -->|read/propose only| mcpSafe
    mcp --> keeper_manifest
    mcpSafe -->|forced read or dry-run commands| commander
    keeper_manifest -->|subprocess / service provider| commander
    keeper_manifest -->|credential lookup| ksm
    commander --> backend
    keeper_manifest -->|consume and verify| rundir
```

Keeper Manifest intentionally separates operator intent from live mutation. Manifests are
reviewable YAML; plans are explicit deltas; applies require the selected
provider and approval flags. The MCP topology mirrors that separation: the main
Keeper Manifest repo can expose trusted apply-capable tools, while `keeper-manifest-mcp-server` exposes
only read/propose surfaces suitable for untrusted LLM contexts.

## Design Anchors

- Provider interfaces isolate Commander subprocess and future library paths.
- Library-provider direct library integration is gated by `KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE`.
- keeperCMD run-dir import verifies audit chains and hash sidecars before
  consuming migration artifacts.
- KSM is treated as the source for secrets, not Git or run-dir files.
- Agent-facing tools must preserve trust-tier boundaries.

## See also

- [Data flow](data-flow.md) for run-dir and MCP sequence diagrams.
- [Audit chain](audit-chain.md) for audit-log verification and tamper evidence.
- [Threat model](../security/threat-model.md) for the security controls tied to this architecture.
