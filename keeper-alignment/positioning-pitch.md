# Positioning — Keeper Manifest external pitch

External-facing positioning for partner conversations, RFP responses, and analyst briefings. Frames Keeper Manifest as a declarative provisioning + ecosystem layer that extends Keeper Security's KeeperPAM and Keeper Secrets Manager surfaces — not a replacement.

For internal-audience overlap analysis, see [`overlap-and-orthogonal.md`](./overlap-and-orthogonal.md). For the capability-gap inventory, see [`where-keeper-manifest-enhances-keeper.md`](./where-keeper-manifest-enhances-keeper.md). For per-family status, [`docs/CAPABILITY_STATUS.md`](../docs/capabilities/CAPABILITY_STATUS.md) is canonical.

## One-line pitch

Keeper Manifest turns a YAML manifest into idempotent provisioning, drift detection, and ecosystem integration for the entire KeeperPAM and Keeper Secrets Manager surface — bringing Keeper into the same GitOps / Terraform / Kubernetes / Backstage workflows where the rest of the platform stack already lives.

## 30-second pitch

Keeper Manifest is a manifest-driven control plane. You describe tenant posture in YAML or JSON, run `validate → plan → apply`, and converge live state against that contract with field-level diff, redacted plan output, and stable exit codes for CI. It drops into pipelines and controllers your teams already operate — Terraform shims ([`terraform/`](../terraform/)), GitOps cron hooks ([`scripts/gitops/sync.sh`](../scripts/gitops/sync.sh), [`kubernetes/argocd/`](../kubernetes/argocd/), [`kubernetes/flux/`](../kubernetes/flux/)), Crossplane composites ([`crossplane/`](../crossplane/)), Backstage plugins ([`backstage-plugin-keeper-manifest/`](../backstage-plugin-keeper-manifest/), [`backstage-plugin-keeper-manifest-backend/`](../backstage-plugin-keeper-manifest-backend/)), a Kubernetes operator ([`kubernetes/operator/`](../kubernetes/operator/)), and Pulumi ([`pulumi/`](../pulumi/)).

It wraps the same Commander and KSM execution paths Keeper ships today ([`keeper_manifest/providers/commander_cli.py`](../keeper_manifest/providers/commander_cli.py)) — it does not replace Commander. It fills patterns that do not appear on Keeper's public integrations catalog: declarative tenancy, CRDs, operator loops, MCP tool surfaces ([`keeper-manifest-mcp-server/`](../keeper-manifest-mcp-server/)), and typed External Secrets scaffolding ([`keeper_manifest/integrations/k8s/eso.py`](../keeper_manifest/integrations/k8s/eso.py)).

## 2-minute pitch

Keeper's capability surface spans PAM, vault records, MSP managed companies, KSM applications, rotation, enterprise directory semantics, SCIM-aligned pushes, and reports. Operators reach that surface chiefly through the Commander CLI and product UIs ([`docs/COMMANDER.md`](../docs/capabilities/COMMANDER.md)). Platform engineering teams increasingly expect desired state in Git, merge-request review of plans, deterministic automation in CI, and the same toolchain they use for cloud and cluster infrastructure. That gap is not a criticism of Commander; it reflects a different job to be done.

Keeper Manifest introduces a single manifest contract over those domains, modeled in typed packages under [`keeper_manifest/core/`](../keeper_manifest/core/). The lifecycle is `validate → plan → apply` with optional `diff`, `import` (ownership adoption), and `export` from Commander-shaped project JSON. Plans expose structured before/after with redaction ([`keeper_manifest/core/redact.py`](../keeper_manifest/core/redact.py)); ownership markers ensure only managed records are mutated; exit codes are stable for pipelines ([`docs/VALIDATION_STAGES.md`](../docs/reference/VALIDATION_STAGES.md); command table in [`AGENTS.md`](../AGENTS.md)). Some families execute live today; others are schema-forward or blocked on upstream Commander verbs — see [`docs/CAPABILITY_STATUS.md`](../docs/capabilities/CAPABILITY_STATUS.md) for the honest per-family table.

Keeper Manifest extends Keeper by invoking Commander class hooks already present in Keeper's stack — `KSMCommand`, `MSPAddCommand`, `MSPUpdateCommand`, `MSPRemoveCommand`, `ScimPushCommand`, `PAMCreateRecordRotationCommand`, PAM edit verbs, sharing commands, record CRUD primitives — enumerated per family in [`capability-matrix.md`](./capability-matrix.md). Against Keeper's [public integrations catalog](https://www.keepersecurity.com/integrations.html), Keeper Manifest adds capabilities Keeper has not productised into first-party integration tiles: GitOps manifests for PAM/vault posture, Crossplane composites, Kubernetes operator CRDs/controllers, Backstage UI + backend bundles, MCP stdio tooling for convergence-oriented agents, Pulumi dynamic providers, Terraform-as-runner shims, plus contract artefacts Commander does not expose as a single product (packaged JSON schemas, deterministic planner, machine-parseable `plan --json`, `export` / `import` adoption flows, `discover`, `drift-watch`, and the Slack/ticket pre-apply gates).

## Audience-tailored framings

### Platform / SRE leaders

Position Keeper Manifest as **IaC discipline for Keeper posture**, not duplicate secret injection. Manifests inherit branch protection, reviewers, rollback semantics, CODEOWNERS, and compliance tooling already applied to infrastructure repositories. Operators run `keeper-manifest plan --json` in CI with the same semantics as workstations.

| Concern | In-repo hook |
|---|---|
| GitOps / hooks | [`scripts/gitops/sync.sh`](../scripts/gitops/sync.sh), [`kubernetes/argocd/`](../kubernetes/argocd/), [`kubernetes/flux/`](../kubernetes/flux/) |
| Control-plane portability | [`crossplane/`](../crossplane/), [`pulumi/`](../pulumi/), [`terraform/`](../terraform/) |
| Portal surfacing | [`backstage-plugin-keeper-manifest/`](../backstage-plugin-keeper-manifest/), [`backstage-plugin-keeper-manifest-backend/`](../backstage-plugin-keeper-manifest-backend/) |
| Drift + discovery | [`keeper-manifest-drift-watch/`](../keeper-manifest-drift-watch/), `keeper-manifest discover` |

### Security / compliance leaders

Frame governance as **version control plus machine-readable evidence**. Planned changes appear as reviewable artefacts; `plan` / `diff` emit structured deltas with systematic redaction ([`keeper_manifest/core/redact.py`](../keeper_manifest/core/redact.py)). `keeper-manifest report` reuses Commander-backed password / compliance / security-audit payloads while layering sanitisation and leak signalling (exit code 1 on suspected leak).

| Control | Implementation | Doc |
|---|---|---|
| Slack approval polls | [`slack_gate.py`](../keeper_manifest/integrations/slack_gate.py); schema `slack-approval-gate.v1` | [`docs/SLACK_APPROVAL_GATE.md`](../docs/integrations/SLACK_APPROVAL_GATE.md) |
| Jira / ServiceNow ticket readiness | [`ticket_gate.py`](../keeper_manifest/integrations/ticket_gate.py); schema `itsm-approval-gate.v1` | [`docs/TICKET_GATE.md`](../docs/integrations/TICKET_GATE.md) |

Keeper-native Slack/Jira/ServiceNow integrations focus on collaboration paths and alerting. Keeper Manifest's gates occupy the provisioning pipeline, not conversational vault retrieval.

### Developer-experience leaders

Frame Keeper Manifest as **surfacing Keeper in developer portals and AI coding workflows**:

| Experience | Artefacts |
|---|---|
| Backstage | [`backstage-plugin-keeper-manifest/`](../backstage-plugin-keeper-manifest/), [`backstage-plugin-keeper-manifest-backend/`](../backstage-plugin-keeper-manifest-backend/), [`docs/BACKSTAGE_INTEGRATION.md`](../docs/integrations/BACKSTAGE_INTEGRATION.md) |
| MCP tooling | [`keeper-manifest-mcp-server/`](../keeper-manifest-mcp-server/); CLI registration in [`keeper_manifest/cli/main.py`](../keeper_manifest/cli/main.py); design in [`docs/MCP_SERVER.md`](../docs/mcp/MCP_SERVER.md) |
| LangChain bridging | [`keeper_manifest/integrations/langchain.py`](../keeper_manifest/integrations/langchain.py) |

Keeper documents runtime secret SDK paths for application code (the language SDKs on the integrations catalog). Keeper Manifest complements those — it encodes privileged topology and tenancy manifests adjacent to ordinary application-secret consumption.

### Analyst / industry conversations

Secrets and privileged-access categories increasingly expose desired-state artefacts (Terraform modules, CSI drivers, operators, hyperscaler IaC bindings). Keeper's differentiated stack — cryptography posture, KeeperPAM breadth, MSP coverage, SSO density, SIEM destinations — is unchanged. Keeper Manifest answers the IaC-plane question on top of Commander.

Catalog cross-check: Kubernetes CLI injection, Terraform secret retrieval, MCP Anthropic/agent read integrations, SSO/SCIM depth, SIEM breadth — none authored as declarative KeeperPAM GitOps operators or Crossplane / Backstage / MCP converge servers in the way Keeper Manifest ships them in this repo.

## Coexistence with existing Keeper integrations

| Native integration | Keeper Manifest counterpart | Relationship |
|---|---|---|
| [Slack](https://www.keepersecurity.com/integrations/slack/) (vault collaboration in chat) | `slack-approval-gate.v1` + [`slack_gate.py`](../keeper_manifest/integrations/slack_gate.py) (apply approval polling) | Different persona, different verb (approve vs browse). |
| [Terraform](https://www.keepersecurity.com/integrations/terraform/) (KSM secret retrieval into TF executions) | [`terraform/`](../terraform/) (Terraform invokes Keeper Manifest manifests) | Inverted direction — provisioning, not consumption. |
| [Kubernetes](https://www.keepersecurity.com/integrations/kubernetes/) (KSM CLI injection into pods) | [`kubernetes/operator/`](../kubernetes/operator/) + [`keeper_manifest/integrations/k8s/eso.py`](../keeper_manifest/integrations/k8s/eso.py) | Cluster-side convergence + typed YAML beyond read-only mounts. |
| [SCIM](https://www.keepersecurity.com/integrations/scim/) (IdP → Keeper push substrate) | `keeper-scim.v1` ([`keeper_manifest/core/models_scim.py`](../keeper_manifest/core/models_scim.py); `ScimPushCommand`) | Versions the desired graph beside other infrastructure artefacts. |
| Keeper SSO catalog (24+ tiles) | None — Keeper Manifest has no IdP substitution story | Operator sessions follow [`docs/LOGIN.md`](../docs/start/LOGIN.md). |

Pattern: separate **consumer vs operator workflows** and **read vs converge verbs**. Cite [`overlap-and-orthogonal.md`](./overlap-and-orthogonal.md) when the matrix needs to answer SKU-level coexistence.

## What Keeper Manifest does NOT do

1. **Alternative authentication substrate.** Credential acquisition follows Keeper-documented Commander/KSM workflows ([`docs/LOGIN.md`](../docs/start/LOGIN.md)); there is no bespoke auth plane.
2. **Alternative vault cryptography or storage backend.** Keeper remains custodian; the Commander provider invokes upstream semantics.
3. **Replacement for end-user desktop / browser / mobile Keeper experiences.** Keeper Manifest deliberately targets engineering platforms.
4. **Replacement Keeper SIEM program.** Keeper's catalog lists ~22 SIEM connectors; ARAM and native exports remain authoritative. `keeper-siem.v1` aligns schema intent only.
5. **Replacement Keeper IGA integrations.** SailPoint / Saviynt / ConductorOne / Lumos / Opal partnerships remain Keeper's. Keeper Manifest does not compete with those alliances.

Pair external claims to the per-family taxonomy in [`docs/CAPABILITY_STATUS.md`](../docs/capabilities/CAPABILITY_STATUS.md) before signing RFP attestations.

## Stakeholder FAQ

| Question | Short answer | Cite |
|---|---|---|
| Does Keeper Manifest fork Keeper? | No — Commander provider shells out to existing classes. | [`keeper_manifest/providers/commander_cli.py`](../keeper_manifest/providers/commander_cli.py) |
| Will it confuse our Terraform team? | Keeper TF plugin still injects secrets; Keeper Manifest TF tree runs plans for tenant artefacts. | [`terraform/`](../terraform/) |
| Does this replace our enterprise Slack rollout? | No — Slack tile is end-user; Keeper Manifest Slack gate is approve-to-apply. | [`slack_gate.py`](../keeper_manifest/integrations/slack_gate.py) |
| How do we satisfy auditors? | Plans + reports + markers; leak-aware exit codes. | [`AGENTS.md`](../AGENTS.md), [`keeper_manifest/core/redact.py`](../keeper_manifest/core/redact.py) |
| Which families are production today? | [`docs/CAPABILITY_STATUS.md`](../docs/capabilities/CAPABILITY_STATUS.md) is canonical — never improvise. | (see link) |
| Can we run offline CI gates? | Yes — mock provider + packaged schemas. | [`keeper_manifest/providers/mock.py`](../keeper_manifest/providers/mock.py), [`keeper_manifest/core/schemas/`](../keeper_manifest/core/schemas/) |

## Terminology

| Term | Meaning | Pointer |
|---|---|---|
| Manifest | Versioned YAML/JSON describing desired Keeper-side resources. | Families under [`keeper_manifest/core/`](../keeper_manifest/core/) |
| `uid_ref` | Stable symbolic identifier wiring graph edges between manifest resources. | [`AGENTS.md`](../AGENTS.md) (exit 3 semantics) |
| Ownership marker | Metadata ensuring automation mutates only intentional records. | [`keeper_manifest/core/metadata.py`](../keeper_manifest/core/metadata.py) |
| Capability conflict | Plan row surfacing an unsupported Commander hook with `next_action` text. | [`docs/VALIDATION_STAGES.md`](../docs/reference/VALIDATION_STAGES.md) (exit 4/5) |
| Mock provider | Offline deterministic graph for CI without live credentials. | [`keeper_manifest/providers/mock.py`](../keeper_manifest/providers/mock.py) |
| Commander provider | Live tenant reconcile path. | [`keeper_manifest/providers/commander_cli.py`](../keeper_manifest/providers/commander_cli.py) |

## Closing

Keeper Manifest is positioned as **an additive orchestration layer**. Keeper buyers continue using Commander, SSO paths, the Slack collaboration app, Terraform secret retrieval, SIEM exporters, vault clients, and Keeper Connection Manager. They **add** manifest discipline where GitOps-era platform teams insist on convergence contracts. The medium-term aspiration is Keeper product leadership elevating manifest semantics upstream so declarative provisioning becomes native — Keeper Manifest contributes working reference implementations and an exhaustive schema inventory today aligned with Keeper's authoritative Commander roadmap ([`docs/COMMANDER.md`](../docs/capabilities/COMMANDER.md)).
