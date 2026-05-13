# Keeper Manifest Market Research — Keeper Position + Customer Pain Points

This document explains a Keeper Manifest capability, workflow, or maintenance boundary for first-time readers.
# Market Research

---

## Where Keeper stands (2025-2026)

### Analyst recognition
- **2025 Gartner Magic Quadrant for PAM** — recognized for Ability to Execute + Completeness of Vision
- **2025 EMA Top-Rated PAM** — outperformed Idira (formerly CyberArk), BeyondTrust, Delinea, StrongDM on key metrics:
 - Deploy "very easy": 60% (vs 22% competitor avg)
 - Zero-trust/zero-knowledge: 60% (vs 35%)
 - Dedicated staff needed: 15% (vs 40%)
 - "Very satisfied": 75% (vs 54%)
 - Planning to switch: 0% (vs 5%)

### Keeper's own 2026 focus areas
- **MCP for AI agents** — embedding context in every AI agent request (least privilege)
- **NHI management** — NHIs now 50:1–100:1 vs human identities in enterprise
- **Slack app** — credential workflow requests/approvals in Slack (zero standing privilege)
- **ServiceNow integration** — automated security alert → ITSM ticket creation
- **Automation commands** — unified PAM user creation + rotation + delivery

### Keeper Manifest alignment with Keeper roadmap
Keeper Manifest is already ahead of the public roadmap on:
- MCP server yes ships today
- NHI governance schema yes
- AI agent safety (validate -> plan -> apply) yes
- Automation of PAM provisioning yes core Keeper Manifest

---

## Customer pain points (PeerSpot, G2, Gartner reviews)

| Pain point | Severity | Keeper Manifest addresses? | How |
|---|---|---|---|
| PAM setup complexity ("challenging to deploy") | HIGH | yes YES | `keeper-manifest apply` converges declaratively — no manual UI |
| Integration complexity (rated 3/5) | HIGH | yes YES | GH Actions, Terraform, LangChain, ESO, K8s |
| Onboarding slow for new admins | HIGH | yes YES | Manifest = self-documenting state; no UI archaeology |
| Requires scripting/automation knowledge | HIGH | yes YES | Keeper Manifest replaces ad-hoc scripts with reproducible manifests |
| Multi-domain/multi-tenant deployment | MEDIUM | yes YES | MSP environment support |
| Add-on pricing fatigue (SSO, reporting) | MEDIUM | no No | Pricing/licensing out of scope |
| SCIM provisioning delays/async | MEDIUM | planned | SCIM manifest family |
| No GitOps-native workflow | HIGH | yes YES | drift-watch + GH Actions |

---

## Market opportunity: IaC for PAM

- IaC market: **$2.1B in 2026**, 28.2% annual growth → $3.3B by 2030
- Terraform: 76% enterprise market dominance (3,000+ providers)
- Pulumi: 45% YoY growth — developer-native, TypeScript/Python
- OpenTofu: CNCF-backed Terraform fork, growing rapidly
- **78% of Fortune 500 use GitOps** — PAM needs to be GitOps-native

No PAM vendor has published a Terraform provider covering PAM resources.
Keeper Manifest's Terraform module fills this gap TODAY.

---

## Next build priorities (derived from research)

### AA1 — Pulumi provider (HIGH priority)
- 45% YoY growth, developer-native
- TypeScript + Python = natural fit with Keeper Manifest Python core
- `@keeper-security/pulumi-keeper-pam` package wrapping Keeper Manifest via subprocess

### AA2 — OpenTofu support
- Same HCL as Terraform, different registry
- Keeper Manifest Terraform module works unchanged — just needs `opentofu/keeper-pam` source alias
- Effort: low (registry entry + docs update)

### AA3 — Slack integration for drift-watch
- Keeper already building Slack app (2026 roadmap)
- Keeper Manifest drift-watch can post drift alerts to Slack channel instead of (or alongside) GitHub PR
- `--slack-webhook` flag on `keeper-manifest drift-watch`
- Directly complementary to Keeper's own Slack roadmap

### AA4 — ServiceNow webhook
- Keeper already has ServiceNow integration (2026)
- Keeper Manifest drift-watch can open ServiceNow incidents on drift detection
- `--servicenow-instance` + `--servicenow-api-key` flags
- Shows Keeper Manifest plugs into enterprise ITSM as-is

### AA5 — SCIM provisioning manifest (`keeper-scim.v1`)
- SCIM delays are a real customer pain point
- Declarative manifest: define teams, users, role assignments
- `keeper-manifest apply scim-manifest.yaml` → calls SCIM API to provision
- Directly addresses "onboarding slow" and "SCIM provisioning delays"

### AA6 — Manifest template library
- "Complex setup" pain: new admins don't know what to declare
- Ship 10 reference manifests: `examples/aws-prod/`, `examples/azure-dev/`,
 `examples/multi-domain-msp/`, `examples/minimal-lab/`
- Each pre-validated, with comments explaining every field
- Directly addresses "onboarding slow" pain point

---

## Competitive moat Keeper Manifest builds for Keeper

| Capability | Keeper + Keeper Manifest | Idira | BeyondTrust | Delinea | HashiCorp |
|---|---|---|---|---|---|
| Declarative PAM lifecycle | yes ships | no | no | no | Partial (Vault) |
| Terraform/OpenTofu provider | yes | no | no | no | N/A (they are TF) |
| Pulumi provider | planned | no | no | no | yes |
| GitHub Actions PAM CI | yes | no | no | no | no |
| AI agent (MCP + LangChain) | yes ships | no | no | no | no |
| NHI governance declarative | yes | yes (Venafi $1.54B) | Partial | no | no |
| Policy-as-Code (OPA) | yes | no | no | no | yes (Sentinel) |
| Drift remediation daemon | yes | no | no | no | no |
| K8s operator (CRD) | yes | Partial | no | no | yes (VSO) |
| ESO backend (K8s secrets) | yes | no | no | no | yes |
| Slack drift alerts | planned | no | no | no | no |
| ServiceNow integration | planned | yes | yes | yes | no |
| SCIM manifest | planned | Partial | Partial | Partial | no |
| HCL/YAML/JSON manifests | yes | no | no | no | yes (HCL only) |

---

## Continuous research cadence

Next research pass scheduled after AA1-AA6 land. Focus areas:
- Keeper changelog updates (MCP, Slack, ServiceNow GA status)
- Idira/BeyondTrust new announcements
- CNCF Security TAG PAM working group (new standards)
- Gartner 2026 updates
