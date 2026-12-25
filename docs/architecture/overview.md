# Architecture Overview


**Figure 1. Keeper Manifest system context.**

```mermaid
flowchart LR
    operator[Operator / Keeper engineer]
    agent[AI agent / MCP client]
    keeper_manifest[Keeper Manifest CLI]
    mcpSafe[keeper-manifest-mcp-server<br/>17 read/propose tools, APPLY_BLOCKED]
    commander[Keeper Commander CLI / Service Mode]
    backend[Keeper backend]
    ksm[Keeper Secrets Manager]
    rundir[legacy migration run-dir]

    operator -->|validate / plan / apply| keeper_manifest
    operator -->|migration evidence| rundir
    agent -->|read/propose only| mcpSafe
    mcpSafe -->|child CLI validate / plan / dry-run| keeper_manifest
    keeper_manifest -->|subprocess / service provider| commander
    keeper_manifest -->|credential lookup| ksm
    commander --> backend
    keeper_manifest -->|consume and verify| rundir
```

Keeper Manifest intentionally separates operator intent from live mutation. Manifests are
reviewable YAML; plans are explicit deltas; applies require the selected
provider and approval flags. The single MCP server (`keeper-manifest-mcp-server`, also launched via
`keeper-manifest mcp serve`) preserves that boundary by exposing 17 read-only and propose-only tools
with `APPLY_BLOCKED = True`, keeping `keepercommander` out of the MCP parent process, and delegating
`validate`, `plan`, and `apply --dry-run` to a child `keeper-manifest` CLI process.

![Operator, Keeper Manifest, MCP, Commander, Keeper Cloud, and KSM architecture](../assets/keeper-manifest-architecture-overview.svg)

## Design Anchors

- Provider interfaces isolate Commander subprocess and future library paths.
- Library-provider direct library integration is gated by `KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE`.
- Legacy migration run-dir import verifies audit chains and hash sidecars before
  consuming migration artifacts.
- KSM is treated as the source for secrets, not Git or run-dir files.
- Agent-facing tools must preserve trust-tier boundaries.

## See also

- [Data flow](data-flow.md) for run-dir and MCP sequence diagrams.
- [Audit chain](audit-chain.md) for audit-log verification and tamper evidence.
- [Threat model](../security/threat-model.md) for the security controls tied to this architecture.
