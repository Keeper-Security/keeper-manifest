# SCAFFOLD

This file is the repository map for Keeper Manifest. Use it to find the package, docs, examples, integrations, and sibling distributions without relying on local workspace history.

## Repository Tree

```text
keeper-manifest/
├── keeper_manifest/ # main Python package
├── keeper-manifest-mcp-server/ # MCP sibling distribution
├── keeper-manifest-webui/ # WebUI sibling distribution
├── keeper-manifest-drift-watch/ # drift-watch sibling distribution
├── backstage-plugin-keeper-manifest/ # Backstage frontend plugin
├── backstage-plugin-keeper-manifest-backend/# Backstage backend plugin
├── crossplane/ # Crossplane XRDs and compositions
├── deploy/ # container and install recipes
├── docs/ # public docs and runbooks
├── examples/ # runnable manifests and walkthroughs
├── keeper-alignment/ # Keeper-native alignment notes
├── kubernetes/ # operator, ESO, Flux, Argo CD assets
├── pulumi/ # Pulumi dynamic provider
├── scripts/ # smoke, coverage, GitOps, and harness helpers
├── terraform/ # Terraform module and examples
└── tests/ # pytest suite
```

## Top-Level Layout

| Path | Scaffold | Purpose |
|---|---|---|
| `keeper_manifest/` | [`keeper_manifest/SCAFFOLD.md`](./keeper_manifest/SCAFFOLD.md) | Main SDK package. |
| `keeper_manifest/cli/` | [`keeper_manifest/cli/SCAFFOLD.md`](./keeper_manifest/cli/SCAFFOLD.md) | Click entrypoint and command modules. |
| `keeper_manifest/core/` | [`keeper_manifest/core/SCAFFOLD.md`](./keeper_manifest/core/SCAFFOLD.md) | Schemas, models, diff, planner, validation, and metadata. |
| `keeper_manifest/providers/` | [`keeper_manifest/providers/SCAFFOLD.md`](./keeper_manifest/providers/SCAFFOLD.md) | Mock, Commander, and service providers. |
| `keeper_manifest/auth/` | [`keeper_manifest/auth/SCAFFOLD.md`](./keeper_manifest/auth/SCAFFOLD.md) | Login helper contracts. |
| `keeper_manifest/secrets/` | [`keeper_manifest/secrets/SCAFFOLD.md`](./keeper_manifest/secrets/SCAFFOLD.md) | KSM bootstrap and secret/message-bus helpers. |
| `keeper_manifest/integrations/` | [`keeper_manifest/integrations/SCAFFOLD.md`](./keeper_manifest/integrations/SCAFFOLD.md) | Slack, ticket, ESO, CSPM, scanner, and LangChain bridges. |
| `keeper_manifest/migrate/` | [`keeper_manifest/migrate/SCAFFOLD.md`](./keeper_manifest/migrate/SCAFFOLD.md) | Automated migration from a legacy codebase to KSM — scan → plan → apply → inject-sdk. Powers `keeper-manifest migrate`. |
| `keeper_manifest/crossplane/` | [`keeper_manifest/crossplane/SCAFFOLD.md`](./keeper_manifest/crossplane/SCAFFOLD.md) | Python boundary for Crossplane helpers. |
| `tests/` | [`tests/SCAFFOLD.md`](./tests/SCAFFOLD.md) | Unit, integration, live, property, performance, and security tests. |
| `docs/` | [`docs/README.md`](./docs/README.md) | User-facing docs index; subdirectory map in [`docs/reference/SCAFFOLD.md`](./docs/reference/SCAFFOLD.md). |
| `examples/` | [`examples/SCAFFOLD.md`](./examples/SCAFFOLD.md) | Canonical manifests and walkthroughs. |
| `scripts/` | [`scripts/SCAFFOLD.md`](./scripts/SCAFFOLD.md) | Local helper scripts. |
| `crossplane/` | [`crossplane/SCAFFOLD.md`](./crossplane/SCAFFOLD.md) | Crossplane XRD and Composition stubs. |
| `kubernetes/` | [`kubernetes/SCAFFOLD.md`](./kubernetes/SCAFFOLD.md) | Kubernetes operator and GitOps assets. |
| `pulumi/` | [`pulumi/SCAFFOLD.md`](./pulumi/SCAFFOLD.md) | Pulumi dynamic provider. |
| `terraform/` | [`terraform/SCAFFOLD.md`](./terraform/SCAFFOLD.md) | Terraform/OpenTofu wrappers. |
| `backstage-plugin-keeper-manifest/` | [`backstage-plugin-keeper-manifest/SCAFFOLD.md`](./backstage-plugin-keeper-manifest/SCAFFOLD.md) | Backstage frontend plugin. |
| `backstage-plugin-keeper-manifest-backend/` | [`backstage-plugin-keeper-manifest-backend/SCAFFOLD.md`](./backstage-plugin-keeper-manifest-backend/SCAFFOLD.md) | Backstage backend plugin. |
| `keeper-manifest-mcp-server/` | [`keeper-manifest-mcp-server/SCAFFOLD.md`](./keeper-manifest-mcp-server/SCAFFOLD.md) | MCP stdio JSON-RPC server. |
| `keeper-manifest-webui/` | [`keeper-manifest-webui/SCAFFOLD.md`](./keeper-manifest-webui/SCAFFOLD.md) | Local browser inspector. |
| `keeper-manifest-drift-watch/` | [`keeper-manifest-drift-watch/SCAFFOLD.md`](./keeper-manifest-drift-watch/SCAFFOLD.md) | Drift detector daemon. |
| `deploy/` | [`deploy/SCAFFOLD.md`](./deploy/SCAFFOLD.md) | Docker and install recipes. |
| `keeper-alignment/` | [`keeper-alignment/SCAFFOLD.md`](./keeper-alignment/SCAFFOLD.md) | Keeper-native overlap and positioning notes. |
| `.github/` | [`.github/SCAFFOLD.md`](./.github/SCAFFOLD.md) | CI workflows, templates, and composite actions. |

## Manifest Families

`msp-target-admin-bootstrap.v1` landed via commits `425d0fe` (G1 schema + model + registry) and `ecadb52` (G2 provider wire + diff + discovery). The packaged registry exposes **51** family identifiers (`SCHEMA_RESOURCE_BY_FAMILY`) as of 2026-05-14. The authoritative family×verb matrix is [`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](./docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md); the public support contract is [`docs/capabilities/CAPABILITY_STATUS.md`](./docs/capabilities/CAPABILITY_STATUS.md); the upstream Commander surface snapshot (auto-generated by `scripts/sync_upstream.py`, not a per-family matrix) is [`docs/capabilities/CAPABILITY_MATRIX.md`](./docs/capabilities/CAPABILITY_MATRIX.md). Per-family parity-bar status: [`docs/capabilities/PAM_PARITY_PROGRAM.md`](./docs/capabilities/PAM_PARITY_PROGRAM.md).

## Where To Land Work

| Change | Land here | Copy first |
|---|---|---|
| New resource type | `keeper_manifest/core/models.py`, `keeper_manifest/core/normalize.py`, `scripts/smoke/scenarios.py` | Existing PAM resource family. |
| New manifest family | `keeper_manifest/core/schemas/<family>/`, model module, loader registration, examples, tests | A small recent family in `keeper_manifest/core/`. |
| New provider behavior | `keeper_manifest/providers/` | `keeper_manifest/providers/mock.py`. |
| New validate stage | `keeper_manifest/cli/main.py`, `docs/reference/VALIDATION_STAGES.md`, tests | Existing validation stage. |
| New CLI command | `keeper_manifest/cli/`, `AGENTS.md`, docs, tests | `import` or `report` command pattern. |
| New example | `examples/<family>/` | Nearest family example. |
| New docs | Under `docs/<section>/`, linked from [`docs/README.md`](./docs/README.md) | [`docs/start/LOGIN.md`](./docs/start/LOGIN.md) pattern. |
| New live-smoke scenario | `scripts/smoke/scenarios.py`, `tests/test_smoke_scenarios.py` | Existing `pamDirectory` scenario. |

## Doc Boundary

Public docs should explain product behavior, operator workflows, API contracts, and support status. Local orchestration notes, release cycle memos, and personal workspace history do not belong in this repository.
