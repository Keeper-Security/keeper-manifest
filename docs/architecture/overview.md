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

## Implementation Boundaries

This repository is migrating incrementally toward consolidated internal boundaries. Current code state (do not assume broader coverage than listed):

- `GatewayExecutor` (`src/keeper_manifest/providers/_gateway/executor.py`) is instantiated directly in **2** production modules (`_pam_core_apply.py`, `workflow_epm_workflow.py`), and `execute_sealed_operation` is called across **15 non-gateway production modules** (**45** AST call sites): `_commander/enterprise.py` (2), `_commander_handlers/{_ksm_apply (1), _ksm_helpers (3), _sharing_apply (4), _sharing_discover (1), _vault_apply (1), _vault_folders (4), _vault_records (9), keeper_drive (5), ksm (6), msp_target_admin_bootstrap (1)}`, `_commander_mixins/_workflow_epm_bridges_cloud.py` (3), `ai_token_provider.py` (2), `keeper_manifest_spec_provider.py` (2), and `secrets/bootstrap.py` (1). The legacy `execute_verified_write` helper remains strictly allowlisted in **3** deferred modules (**4** call sites) tracked in `src/keeper_manifest/providers/_gateway/_deferred_routes.py`: `_commander/pam_fast_batch.py` (`_flush_records_add`), `_commander_handlers/enterprise.py` (`EnterpriseHandler._run_verified_scim_create`), and `k8s_eso_provider.py` (`K8sEsoProvider.apply`, 2 sites).
- **Shared builder ↔ gateway verb/flag schema:** `src/keeper_manifest/providers/_gateway/vault_argv_schema.py` defines `VAULT_VERB_SPECS` covering all 10 `ALLOWED_VAULT_MUTATION_VERBS` (`mkdir`, `rmdir`, `rndir`, `mv`, `nsf-move`, `nsf-convert`, `nsf-convert-folder`, `upload-attachment`, `pam-rotation-script-add`, `pam-rotation-edit`). Both `_commander_cli_builders.py` and `providers/_gateway/vault_effects.py` import this single schema so emitted and accepted flags cannot drift apart.
- `ReadSnapshotCache` (`src/keeper_manifest/providers/_gateway/read_cache.py`) transparently caches only `enterprise-info` and `msp-info` snapshot reads in `src/keeper_manifest/providers/_commander_mixins/transport.py` (lines 829–830). Other read paths execute directly unless explicitly cached, and structural SCIM discovery uses content-verified enterprise sidecar binding.
- `_CoreDomainShimFinder` (`src/keeper_manifest/core/__init__.py`) aliases **101** legacy `keeper_manifest.core.<stem>` imports across 14 domains onto `keeper_manifest.core.domains.<domain>.<stem>` for backward compatibility.

## See also

- [Data flow](data-flow.md) for run-dir and MCP sequence diagrams.
- [Audit chain](audit-chain.md) for audit-log verification and tamper evidence.
- [Threat model](../security/threat-model.md) for the security controls tied to this architecture.
