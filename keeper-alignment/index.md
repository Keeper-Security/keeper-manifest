# Keeper alignment — overview

One-page answer to: "what does Keeper Manifest add to Keeper, where does it overlap, and where does it duplicate something Keeper already ships?"

## Three-question summary

### 1. Does Keeper Manifest duplicate the Keeper Slack app, the Jira integration, the Terraform plugin, the Kubernetes integration, or the SCIM provider?

**No.** Every "Keeper Manifest does X but Keeper already has X" question resolves to a different audience or a different verb. The five most-asked overlaps:

| Apparent overlap | Keeper-native (end-user / pull) | Keeper Manifest (operator / declarative) | Verdict |
|---|---|---|---|
| Slack | [Vault credential access in Slack](https://www.keepersecurity.com/integrations/slack/) | Pre-apply approval gate ([`slack_gate.py`](../keeper_manifest/integrations/slack_gate.py)) | orthogonal |
| Jira | [Credential request workflow](https://www.keepersecurity.com/integrations/jira-workflow/) + [alert-to-ticket](https://www.keepersecurity.com/integrations/jira-itsm/) | Declarative workflow definition + pre-apply gate ([`ticket_gate.py`](../keeper_manifest/integrations/ticket_gate.py)) | orthogonal |
| Terraform | [Read-only KSM secret retrieval](https://www.keepersecurity.com/integrations/terraform/) | TF orchestrates `keeper-manifest plan`/`apply` ([`terraform/`](../terraform/)) | orthogonal |
| Kubernetes | [KSM CLI injection for pods](https://www.keepersecurity.com/integrations/kubernetes/) | Operator + CRDs ([`kubernetes/operator/`](../kubernetes/operator/)) + ESO YAML rendering ([`keeper_manifest/integrations/k8s/eso.py`](../keeper_manifest/integrations/k8s/eso.py)) | orthogonal |
| SCIM | [IdP-side push provider](https://www.keepersecurity.com/integrations/scim/) | Declarative manifest of nodes/teams/users/roles to be pushed (`keeper-scim.v1`) | extends |

Full overlap analysis: [`overlap-and-orthogonal.md`](./overlap-and-orthogonal.md).

### 2. Where does Keeper Manifest genuinely overlap with Keeper Commander?

**Five real overlaps. Same backend, different UX.** Vault record CRUD, MSP managed-company lifecycle, SCIM push, PAM rotation, and reports. In every case Keeper Manifest wraps Commander class imports — Commander remains the execution backend. Keeper Manifest adds: the manifest contract, structured diff with redaction, ownership markers, stable exit codes, and the capability-conflict registry.

Row-by-row matrix: [`capability-matrix.md`](./capability-matrix.md).

### 3. Where does Keeper Manifest fill a capability Keeper has nothing equivalent for?

**Eighteen gaps in four categories** ([`where-keeper-manifest-enhances-keeper.md`](./where-keeper-manifest-enhances-keeper.md)):

- **Contract layer (9 gaps, no upstream Keeper changes needed):** declarative manifest contract, field-level structured diff with redaction, ownership-marker contract, stable CI exit codes, capability-conflict reporting with `next_action`, cross-tenant export/import, JSON-Schema package per family for offline validation, apply checkpoints, leak-check exit on reports.
- **Ecosystem reach (7 gaps, integrations Keeper has not productised):** GitOps (ArgoCD/Flux), Backstage developer portal, Crossplane, Pulumi dynamic provider, Kubernetes operator with CRDs, K8s ESO `ClusterSecretStore` YAML rendering, MCP server.
- **Operational tooling (2 gaps):** drift-watch daemon, discovery + skeleton manifest emit.
- **Preview surfaces (5 gaps, awaiting upstream Commander work):** workflow declarative model, SaaS rotation declarative model, NHI / AI-agent governance, Cedar policy live engine, enterprise structural write.

## Where Keeper Manifest sits

Keeper Manifest is an **additive layer** on top of Keeper. It does not fork the vault, run an alternative auth backend, replace the end-user UX, or compete with Keeper's SIEM destinations or IGA partnerships.

**Keeper Manifest relies on Keeper for:** authentication (Commander login or KSM as credential source), the vault backend (secrets stay in Keeper Vault), end-user UX (desktop apps, browser extensions, mobile, the Slack app, the Jira request app, Keeper Connection Manager), SIEM destinations (Keeper's ARAM coverage of 22 platforms), IGA (SailPoint / Saviynt / ConductorOne / Lumos / Opal partnerships), and the Commander backend that Keeper Manifest invokes for actual tenant mutation.

**Keeper Manifest adds on top of Keeper:** a single YAML/JSON manifest contract over PAM, vault, sharing, MSP, KSM, rotation, SCIM, enterprise (validate-only), workflow (live), and the schema-only future families ([`capability-matrix.md`](./capability-matrix.md)); idempotent `validate → plan → apply` with field-level redacted diff, ownership markers, and stable exit codes; ecosystem integrations Keeper has not packaged (Backstage, Crossplane, Kubernetes operator, Pulumi, GitOps, MCP server); pre-apply gates (Slack, Jira, ServiceNow) that are orthogonal to Keeper's existing end-user Slack/Jira/SN integrations; operational tooling Keeper does not provide (drift detection daemon, discovery-to-manifest, apply checkpoints).

## Maturity at a glance (0.1.0)

Of the 51 registered manifest families (50 active + 1 dropped-design retained for validation only):

- **Live Commander-backed apply:** `pam-environment.v1`, `keeper-vault-sharing.v1`, `keeper-ksm.v1`, `rotation-policy.v1`, `jit-access.v1`, `keeper-workflow.v1`, `keeper-saas-rotation.v1`, `keeper-policy.v1` (non-audit enforcement rows).
- **Mock + Commander, awaiting live tests or full Commander wiring:** `keeper-vault.v1`, `msp-environment.v1`, `keeper-enterprise.v1` (validate-only apply), `keeper-scim.v1` (push-only), `keeper-privileged-access.v1`, `ai-agent.v1`, `nhi-agent.v1`.
- **Schema-only:** the remaining ~35 families ship Pydantic models + JSON Schema for offline `validate`. `plan` / `apply` raise `CapabilityError` with `upstream-gap` until the corresponding Commander verb lands.

Authoritative per-family status: [`docs/CAPABILITY_STATUS.md`](../docs/capabilities/CAPABILITY_STATUS.md). Test surface at 0.1.0: 2,724 passing pytest tests (2,895 collected; 106 deselected as live-only; 69 skipped on optional dependencies).

## Where to read next

1. **Row-by-row matrix:** [`capability-matrix.md`](./capability-matrix.md).
2. **Apparent overlaps deep-dive:** [`overlap-and-orthogonal.md`](./overlap-and-orthogonal.md).
3. **Capability-gap inventory:** [`where-keeper-manifest-enhances-keeper.md`](./where-keeper-manifest-enhances-keeper.md).
4. **External positioning:** [`positioning-pitch.md`](./positioning-pitch.md).
5. **Maintainer assumptions to validate:** [`assumptions.md`](./assumptions.md).
