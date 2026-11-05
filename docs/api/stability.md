# API Stability

This page records the wider Keeper Manifest API stability baseline (Tier 2 surface).
The narrow Tier 1 surface - names exported from `keeper_manifest.__all__` plus the
documented `keeper_manifest.shim` wrappers - is contracted in
[`LIBRARY_API.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/docs/reference/LIBRARY_API.md). When the two differ,
`LIBRARY_API.md` is authoritative.

## Stability Markers

Docstring tags:

- `:public:` means the documented surface is intended for external use and is
  protected by same-major semver compatibility.
- `:internal:` marks surfaces outside the stable compatibility contract.

Naming rules:

- Underscore-prefixed modules, classes, functions, constants, and attributes are
  internal.
- Names exported from `keeper_manifest.__all__` are Tier 1 stable API.
- Names exported from `keeper_manifest.core.__all__` and `keeper_manifest.providers.__all__` remain
  Tier 2 best-effort API unless listed as preview, deprecated, or internal.
- CLI command names, option names, and exit-code meanings are public even when
  their Python callback functions are internal.
- Generated schemas under `src/keeper_manifest/core/schemas/` are public data contracts once
  documented under `docs/`.

## Public API Counts

Measured from `__all__` on 2026-05-10:

| Module | Export Count | Stability |
|---|---:|---|
| `keeper_manifest` | 6 | Tier 1 stable API |
| `keeper_manifest.core` | 163 | Tier 2 best-effort unless preview/deprecated below |
| `keeper_manifest.providers` | 11 | Tier 3 internal / provider-specific caveats |
| `keeper_manifest.cli` | 1 | stable console entry point |

Unique exported Python names: approximately 181 before duplicate removal across
re-export layers. The release process compares `__all__` deltas instead of
hard-code this number.

## Root Package

Public API surface; see `docs/reference/SEMVER.md` for stability rules.

Public exports from `keeper_manifest`:

- `shim`
- `VaultManifestV1`
- `SharingManifestV1`
- `KsmManifestV1`
- `PolicyManifestV1`
- `__version__`

Deprecations:

- none in `keeper-manifest`.

## Core API

Public API surface; see `docs/reference/SEMVER.md` for stability rules.

Stable categories:

- Manifest loading and dumping: `load_manifest`,
  `load_declarative_manifest`, `dump_manifest`, `read_manifest_document`.
- Validation: `load_schema`, `load_schema_for_family`,
  `packaged_schema_families`, `resolve_manifest_family`,
  `validate_manifest`.
- Graph and planning: `build_graph`, `execution_order`, `Plan`,
  `build_plan`.
- Diff model: `Change`, `ChangeKind`, `compute_diff`.
- Provider protocols: `Provider`, `MetadataStore`, `Renderer`.
- Error taxonomy: `ManifestError`, `SchemaError`, `CapabilityError`,
  `CollisionError`, `DeleteUnsupportedError`, `OwnershipError`, `RefError`,
  `UnsupportedFamilyError`.
- Ownership metadata: `MARKER_FIELD_LABEL`, `encode_marker`, `decode_marker`.
- Redaction: `redact`.
- Import/export normalization: `from_pam_import_json`,
  `to_pam_import_json`.

Public manifest families and model loaders:

- `keeper-vault.v1`: `VaultManifestV1`, `VaultRecord`,
  `load_vault_manifest`, `build_vault_graph`, `vault_record_apply_order`,
  `compute_vault_diff`.
- `keeper-vault-sharing.v1`: `SharingManifestV1`, `SharingFolder`,
  `SharingSharedFolder`, `SharingRecordShare`, `SharingShareFolder`,
  `Grantee`, `RecordPermissions`, `FolderGranteePermissions`,
  `load_sharing_manifest`, `build_sharing_graph`, `sharing_apply_order`,
  `compute_sharing_diff`.
- `msp-environment.v1`: `MspManifestV1`, `ManagedCompany`, `Addon`,
  `load_msp_manifest`, `build_msp_graph`, `msp_apply_order`,
  `compute_msp_diff`.
- `keeper-integrations-identity.v1`: `IdentityManifestV1`,
  `IdentityDomain`, `IdentityOutboundEmail`, `IdentityScimProvisioning`,
  `IdentitySsoProvider`, `load_identity_manifest`,
  `compute_identity_diff`.
- `keeper-pam-extended.v1`: `PamExtendedManifestV1`,
  `PamExtendedManifest`, `PamExtendedGatewayConfig`,
  `PamExtendedResource`, `PamExtendedDiscoveryRule`,
  `PamExtendedRotationSchedule`, `PamExtendedServiceMapping`,
  `load_pam_extended_manifest`, `compute_pam_extended_diff`.
- `keeper-terraform.v1`: `TerraformIntegrationManifestV1`,
  `TerraformResourceMapping`, `load_terraform_manifest`.
- `keeper-k8s-eso.v1`: `K8sEsoManifestV1`, `EsoStore`,
  `ExternalSecret`, `ExternalSecretData`, `load_k8s_eso_manifest`.
- `keeper-siem.v1`: `SiemManifestV1`, `SiemFilter`, `SiemRoute`,
  `SiemSink`, `load_siem_manifest`, `compute_siem_diff`.
- `keeper-workflow.v1`: `WorkflowManifestV1`, `WorkflowApprover`,
  `WorkflowConfig`, `WorkflowRequest`, `WorkflowState`,
  `load_workflow_manifest`.
- `keeper-privileged-access.v1`: `PrivilegedAccessManifestV1`,
  `PrivilegedGroup`, `PrivilegedGroupMembership`, `PrivilegedUser`,
  `load_privileged_access_manifest`.
- `keeper-tunnel.v1`: `TunnelManifestV1`, `TunnelConfig`,
  `TunnelGatewayBinding`, `TunnelHostMapping`, `load_tunnel_manifest`.
- `keeper-saas-rotation.v1`: `SaaSRotationManifestV1`,
  `SaaSRotationBinding`, `SaaSRotationConfig`,
  `load_saas_rotation_manifest`.
- `keeper-policy.v1`: `PolicyManifestV1`, `load_policy_manifest`,
  `compute_policy_diff`, `policy_apply_order`.
- `pqc-policy.v1`: `PqcPolicyManifestV1`, `PqcAlgorithm`,
  `PqcComplianceFramework`, `PqcMigrationStatus`,
  `PqcResourceRequirement`, `load_pqc_manifest`.
- `spiffe-binding.v1`: `SpiffeBindingManifestV1`,
  `SpiffeIdentityRule`, `SpiffeMatchMode`, `SpiffeResourceBinding`,
  `load_spiffe_manifest`, `SpiffeRuntime`, `SpiffeRuntimeError`,
  `SpiffeVerifyResult`.

Preview or conditional exports:

- `compute_pam_extended_diff` is `None` when controlled PAM extended support is
  stripped from a public build. Treat this as preview/conditional.
- Library-provider Commander-library types are preview until an operator explicitly
  promotes the provider.

Deprecations:

- none in `keeper_manifest`.

## Providers API

Public API surface; see `docs/reference/SEMVER.md` for stability rules.

Public exports from `keeper_manifest.providers`:

- `AiPolicyProvider`
- `AiTokenProvider`
- `CommanderCliProvider`
- `CommanderServiceProvider`
- `IntegrationsEventsProvider`
- `IntegrationsIdentityProvider`
- `K8sEsoProvider`
- `KsmMockProvider`
- `MockProvider`
- `SiemProvider`
- `TerraformProvider`

Provider caveats:

- `MockProvider` and `KsmMockProvider` are stable offline test providers.
- `CommanderCliProvider` is the current production Commander-backed provider.
  The class name and constructor are public; module-level helper functions are
  internal.
- `CommanderServiceProvider` is public for service-mode integrations.
- `CommanderLibraryProvider` is exported from its module for preview/testing,
  but is not exported from `keeper_manifest.providers` and must not become the live default
  without explicit operator approval.

## CLI API

Public API surface; see `docs/reference/SEMVER.md` for stability rules.

Stable command surface:

- `keeper-manifest validate`
- `keeper-manifest plan`
- `keeper-manifest diff`
- `keeper-manifest apply`
- `keeper-manifest import`
- `keeper-manifest export`
- `keeper-manifest adopt`
- `keeper-manifest verify`
- `keeper-manifest audit explain`
- `keeper-manifest report ...`
- `keeper-manifest run`
- `keeper-manifest mcp serve`
- `keeper-manifest refusal`

Exit codes remain as documented in `AGENTS.md` and the CLI help:

- `0` success / clean plan
- `1` unexpected error
- `2` schema invalid or changes present depending on subcommand
- `3` unresolved reference / cycle
- `4` plan conflicts
- `5` provider/capability/integrity failure

CLI callback functions such as `validate()`, `plan()`, and `apply()` in
`keeper_manifest.cli.main` are internal. External callers should invoke the console script
or import stable core APIs.

### CLI JSON Output

`--json` is a stable machine-readable mode, not a guarantee that every command
uses the same envelope. The current behavior is:

- Core lifecycle commands (`validate`, `plan`, `diff`, `apply`) emit raw,
  command-specific payloads. For example, `plan --json` exposes
  `manifest_name`, `summary`, `changes`, `warnings`, and `next_action`
  directly at the top level.
- Report and evidence commands documented as envelopes (`report ... --json`,
  `export`, `audit`, `verify`, and `keeper-manifest-spec.v1 pull`) emit
  `keeper-manifest.v1.envelope` with `schema`, `command`, `result`,
  `warnings`, and `next_action`.
- The roadmap item is a global envelope mode for lifecycle commands behind an
  explicit compatibility flag or a versioned contract change. Do not wrap the
  existing lifecycle payloads silently; characterization tests lock the raw
  payload shape.

## Internal Modules With Public-Looking Names

These modules lack a leading underscore but are internal implementation modules
unless their names are re-exported above:

- `keeper_manifest.cli.main`
- `keeper_manifest.cli.cmd_adopt`
- `keeper_manifest.cli.cmd_rehearse_report`
- `keeper_manifest.cli.cmd_verify`
- `keeper_manifest.cli.audit_chain`
- `keeper_manifest.cli.cmd_*`
- `keeper_manifest.providers.commander_cli`
- `keeper_manifest.providers.commander_version`
- `keeper_manifest.providers.service_client`
- `keeper_manifest.providers.pam_workflow_argv`
- `keeper_manifest.providers.rest_provider_base`
- `keeper_manifest.providers._commander_*`
- `keeper-manifest-mcp-server.*`
- `keeper_manifest.secrets.*`
- `keeper_manifest.integrations.*`
- `keeper-manifest-drift-watch.*`
- `(extras dropped from initial drop)`
- `keeper_manifest.policy.*`

Internal count baseline:

- 15 public-looking implementation module families listed above.
- All underscore-prefixed helpers/classes/constants inside them are internal by
  rule even when imported by tests.

## Deprecation Policy

Same-major releases must not remove public exports without a deprecation window.

Minimum process:

1. Add a deprecation note here and in `CHANGELOG.md`.
2. Emit a runtime warning when practical.
3. Keep the deprecated name for at least one minor release.
4. Remove only in the next major release unless security requires faster action.

## Release Gate

Before tagging a release:

1. Diff `keeper_manifest.__all__`, `keeper_manifest.core.__all__`, `keeper_manifest.providers.__all__`, and
   console script names against the previous release.
2. Classify each delta as additive, deprecated, or breaking.
3. Update this page for any additive public API.
4. Fail the release if a breaking change is present without a major bump or
   explicit operator sign-off.
