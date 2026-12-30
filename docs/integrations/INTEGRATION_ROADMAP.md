# Integration roadmap - surfaced repositories and readiness work

**Integration target:** Cross-cutting map of scaffolded tooling (composite Actions, IaC shells, MCP, drift helpers) beside core Keeper Manifest families  
**Support classification:** **meta** - roadmap entries inherit per-surface classifications from `CAPABILITY_STATUS.md` + [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md); this file makes no incremental support claims beyond those sources.

## What this gives you

A single checklist enumerates directories already present (GitHub Actions, Terraform/OpenTofu scaffolding, Crossplane manifests, Kubernetes operator prototypes, MCP packages, drift helper) paired with pragmatic follow-ups (owners, hygiene, packaging plan).

Treat this file as staffing and prioritization scaffolding, not an externally binding SLA.

## When you'd reach for it

Kick off stewardship exercises when integrations multiply - releases need owners, proof cadences, and customer-facing wording aligned with capability matrix honesty.

Defer publishing marketing statements until Capability Status cites live proofs for each surfaced integration.

## Shape

Representative excerpt (consult repository for authoritative paths):

| Surface | Repo path |
| ------ | --------- |
| GitHub Actions composites | `.github/actions/keeper-manifest-plan`, `.github/actions/keeper-manifest-drift` |
| Terraform/OpenTofu scaffolding | [`terraform/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/terraform/) |
| Pulumi skeleton (preview) | [`preview/pulumi/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/preview/pulumi/) |
| Crossplane manifests (preview) | [`preview/crossplane/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/preview/crossplane/) |
| Kubernetes operator prototype | [`kubernetes/operator/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/kubernetes/operator/) |
| ESO manifests + helpers | [`kubernetes/eso/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/kubernetes/eso/), [`src/keeper_manifest/integrations/k8s/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper_manifest/integrations/k8s/) |
| Backstage plugins | Removed in the current release line - see [`CHANGELOG.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/CHANGELOG.md). |
| MCP companion | [`src/keeper-manifest-mcp-server/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper-manifest-mcp-server/) |
| Drift helper daemon | [`keeper-manifest-drift-watch/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper-manifest-drift-watch/) |

## What's supported today

Each linked directory exists in tree with docs mirroring Capability Status - for example composites documented in `GITHUB_ACTIONS.md`, Terraform honesty in `TERRAFORM_INTEGRATION.md`.

## What's still upstream

Assign named owners per integration lane, certify which roadmap families graduate to Supported narrative (`CAPABILITY_STATUS.md`), broaden automated smoke tenants for Commander-backed composites, finalize package publishing pipelines for MCP + drift artefacts when distribution leaves monorepo-only adopters.

## How it combines

- Cross-check individual briefs in this folder for operator instructions (not this index alone).
- Persona arcs in [`docs/use-cases/README.md`](../use-cases/README.md) tell you which integrations each role reaches for during onboarding.

## Try it

```bash
python3 scripts/sync_upstream.py --check   # when extending Commander-derived capability surfaces
keeper-manifest validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
```

Adapt commands to whichever validation your change touches.

## Where to go next

- **Persona anchor:** [`docs/use-cases/README.md`](../use-cases/README.md)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)
- **Matrix:** [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)
- **Capability surface extractor:** [`scripts/sync_upstream.py`](https://github.com/Keeper-Security/keeper-manifest/blob/main/scripts/sync_upstream.py) (see [`COMMANDER.md`](../capabilities/COMMANDER.md#automated-capability-mirror))

## Design notes

Release engineering annotates each surfaced integration with versioning + distribution channel expectations (PyPI vs Helm vs Git submodule). Maintain alignment between roadmap tables and sanitized evidence in [docs/capabilities/LIVE_TEST_RESULTS.md](../capabilities/LIVE_TEST_RESULTS.md) before expanding external claims.
