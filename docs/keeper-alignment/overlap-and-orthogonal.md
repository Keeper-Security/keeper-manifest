# Overlap and orthogonal - Keeper Manifest alongside Keeper-native integrations

Pre-empts the question: "Keeper already ships X - does Keeper Manifest duplicate it?" For each high-overlap area: the Keeper-native surface, the Keeper Manifest surface, who each is built for, and how they coexist.

## TL;DR

Most naming collisions resolve to **orthogonal responsibilities**, not duplicate products. Keeper-native integrations give end users and service accounts frictionless ways to authenticate, read secrets, request access, and receive alerts inside tools they already use. Keeper Manifest targets operators and pipelines that need a versioned manifest, `validate → plan → apply` semantics, ownership markers, and stable CI exit codes on top of the same Commander-backed APIs. Genuine overlaps sit where both surfaces intentionally call the same Commander command classes or SCIM plumbing - vault record lifecycle and sharing, MSP managed-company administration, SCIM push, PAM rotation, and bundled reports. In those cases Keeper Manifest does not replace Keeper's UX; it wraps the identical backend with a declarative contract and operator gates.

## Section 1 - Genuine overlaps (same backend, both surfaces exist)

For each row below, Keeper ships a native UX or CLI verb and Keeper Manifest exposes a manifest family or CLI wrapper that ultimately invokes the same Commander implementation (or the same SCIM endpoint semantics). Both can coexist in one tenant because they optimise for different control planes - interactive administration vs automated convergence.

When Commander lacks a hook, Keeper Manifest labels the row `upstream-gap` or `preview-gated` rather than implying parity (see [`docs/CAPABILITY_STATUS.md`](../docs/capabilities/CAPABILITY_STATUS.md)).

### 1.1 Vault record CRUD

Keeper's vault model is universal across clients - records are created, moved, edited, and shared through vault apps and through Commander ([Commander overview](https://docs.keeper.io/en/v/secrets-manager/commander-cli/overview)). Those flows are imperative.

Keeper Manifest's [`keeper-vault.v1`](../../src/keeper_manifest/core/vault_models.py) family expresses the same operations as declarative state: desired folders, `login` records, and field-level drift compile into a plan, redacted diffs render for review, and apply executes through the Commander provider's in-process hooks ([`keeper_manifest/providers/commander_cli.py`](../../src/keeper_manifest/providers/commander_cli.py): `RecordAddCommand`, discovery via `ls` / `get`, marker-aware edits). Sharing graphs live in [`keeper-vault-sharing.v1`](../../src/keeper_manifest/core/sharing_models.py), mapping folder topology and ACL edges to `share-record` / `share-folder`.

Both surfaces remain useful: vault users keep working in Keeper clients; platform teams gain idempotent convergence, ownership markers, structured diff, and CI integration via [`keeper-manifest plan`](../AGENTS.md) / [`keeper-manifest apply`](../AGENTS.md). Undeclared drift surfaces as plan churn until the manifest or the live record is reconciled.

### 1.2 MSP managed-company lifecycle

MSP admins create and maintain managed companies through Commander MSP verbs.

Keeper Manifest represents the same lifecycle in [`msp-environment.v1`](../../src/keeper_manifest/core/msp_models.py), backed during apply by `MSPAddCommand`, `MSPUpdateCommand`, and `MSPRemoveCommand` (see [`docs/COMMANDER_COVERAGE.md`](../docs/capabilities/COMMANDER_COVERAGE.md)). The manifest captures desired managed-company topology in Git rather than shell history.

Both surfaces remain valuable: MSP helpdesk runs Commander fixes during incidents; an automation team pins authoritative MSP structure beside Terraform or GitOps.

### 1.3 SCIM provisioning

Keeper Enterprise exposes native SCIM so identity providers can push users, teams, and roles ([Keeper SCIM integration](https://www.keepersecurity.com/integrations/scim/)). That integration is the backbone for dozens of SSO/IGA catalog entries.

Keeper Manifest's [`keeper-scim.v1`](../../src/keeper_manifest/core/models_scim.py) describes nodes, teams, users, and roles declaratively, then executes push-only sync via Commander's `ScimPushCommand`. The overlap is real - the SCIM bridge is still Keeper's - but Keeper Manifest adds schema validation, Git-based review, and planner integration so SCIM payloads come from manifests rather than bespoke scripts.

Customers typically keep IdP-driven SCIM for ongoing HR churn while letting Keeper Manifest emit structured pushes for migration waves or regulated environments that need an artifact trail. Two autonomous SCIM writers can race - declare ownership per lifecycle domain (IdP vs automation) or run [`keeper-manifest plan`](../AGENTS.md) reviews before each Keeper Manifest push.

### 1.4 PAM rotation

PAM rotation in Keeper is operationalised through Commander verbs such as `pam rotation edit`, which binds schedules and targets at the record level. Operators use those hooks interactively or from narrow automation.

Keeper Manifest packages rotation intent in [`rotation-policy.v1`](../../src/keeper_manifest/core/models_rotation.py), translating declarative policies into `PAMCreateRecordRotationCommand` invocations during apply. Same backend, but Keeper Manifest batches policies, ties them to manifest `uid_ref`s, and surfaces capability conflicts when Commander lacks a verb.

Interactive rotation remains indispensable for incident response. Declarative rotation captures steady-state policy: schedules, target scopes, and linkage to PAM records modelled elsewhere in the manifest graph.

### 1.5 Reports

Commander ships reports for passwords, compliance posture, and security audits. Those reports underpin Keeper Security Cloud analytics consumed by administrators.

Keeper Manifest exposes the same reporting entrypoints through `keeper-manifest report` (`password-report`, `compliance-report`, `security-audit-report`, plus auxiliary tenant summaries documented in [`AGENTS.md`](../AGENTS.md)), adding redaction, optional UID fingerprinting, and **exit code 1 on leak detection** so CI can fail closed if sensitive material escapes the envelope. The overlap is intentional automation hygiene, not a parallel analytics stack.

Operators still launch native Commander or UI reports for exploratory analysis; Keeper Manifest wraps them when pipelines need deterministic failure semantics.

## Section 2 - Orthogonal (same name, different audience or use case)

These pairings often alarm product managers because the nouns match Slack, Jira, Terraform, or Kubernetes. In each case Keeper's integration satisfies **consumer workflows inside that product**, while Keeper Manifest satisfies **operator control loops around manifest apply**.

One disciplined phrase covers it: **Keeper integrations shorten the path from human to secret; Keeper Manifest lengthens the deliberation path from automation to mutation.**

### 2.1 Slack

Keeper's Slack integration delivers vault access, sharing, and security notifications inside a customer's Slack workspace ([Keeper Slack](https://www.keepersecurity.com/integrations/slack/)). Employees authenticate and retrieve secrets without leaving chat.

Keeper Manifest never tries to be that experience. Instead [`slack_gate.py`](../../src/keeper_manifest/integrations/slack_gate.py) polls Slack's Web API so an `apply` cannot proceed until designated humans acknowledge an approval message. Schema lives in `slack-approval-gate.v1` ([`docs/SLACK_APPROVAL_GATE.md`](../docs/integrations/SLACK_APPROVAL_GATE.md)). The verbs are **gate / attest**, not **read / share**.

| Aspect | Keeper-native | Keeper Manifest |
|---|---|---|
| Audience | End users and vault admins inside Slack | Operators / SRE / DevOps guarding automation |
| When | Daily collaboration | Immediately before `keeper-manifest apply` |
| Verb | Read / share / notify | Gate / declare / converge |
| Backend | Keeper vault APIs via Slack app | Slack Web API + Commander session |

### 2.2 Jira

Keeper offers [Jira Workflow](https://www.keepersecurity.com/integrations/jira-workflow/) for credential requests tied to issues and [Jira ITSM](https://www.keepersecurity.com/integrations/jira-itsm/) for turning Keeper alerts into ITSM tickets. Both focus on human-facing access orchestration.

Keeper Manifest's [`keeper-workflow.v1`](../../src/keeper_manifest/core/models_workflow.py) describes automation-centric workflow definitions (approvers, windows, bindings) - distinct from end-user ticket filing. Separately, [`ticket_gate.py`](../../src/keeper_manifest/integrations/ticket_gate.py) performs REST status checks against Jira (or ServiceNow) prior to apply ([`docs/TICKET_GATE.md`](../docs/integrations/TICKET_GATE.md)). Neither component replaces Jira as a request portal.

| Aspect | Keeper-native | Keeper Manifest |
|---|---|---|
| Audience | Employees requesting access | Pipeline operators enforcing approvals |
| When | Filing or servicing issues | During CI/CD or controlled apply windows |
| Verb | Request / fulfil / alert | Gate / validate ticket state |
| Backend | Keeper ↔ Jira integration apps | Jira REST + Commander-backed apply |

### 2.3 ServiceNow

Keeper's ServiceNow catalog spans MID Server credential retrieval ([Keeper ServiceNow](https://www.keepersecurity.com/integrations/servicenow/)) and ServiceNow ITSM ingestion for alerts/incidents. These optimise ServiceNow as the system of engagement.

Keeper Manifest's [`ticket_gate.py`](../../src/keeper_manifest/integrations/ticket_gate.py) flips the emphasis: ServiceNow becomes a checkpoint that must show an approved change record before infrastructure mutation proceeds. Event-forwarding manifests such as [`keeper-integrations-events.v1`](../../src/keeper_manifest/core/models_integrations_events.py) model outbound webhook payloads for ITSM/SIEM sinks (validation-focused today; see [`docs/SIEM_INTEGRATION.md`](../docs/integrations/SIEM_INTEGRATION.md)).

MID Server workflows excel when ServiceNow orchestration needs secrets inside ServiceNow. Keeper Manifest never attempts that injection path; it reads ticket metadata via REST to bless external automation.

### 2.4 Terraform

HashiCorp lists the Keeper Terraform provider as **read-only secret retrieval** for plans and applies ([Keeper Terraform](https://www.keepersecurity.com/integrations/terraform/)). Terraform consumes secrets; it does not declare entire Keeper tenants.

Keeper Manifest's [`terraform/`](../integrations/terraform/README.md) shim inverts the pattern: Terraform (or compatible tooling) orchestrates `keeper-manifest plan` / `keeper-manifest apply` so IaC pipelines drive Keeper manifests. Typed configuration lives in [`keeper-terraform.v1`](../../src/keeper_manifest/core/models_terraform.py); design notes in [`docs/TERRAFORM_INTEGRATION.md`](../docs/integrations/TERRAFORM_INTEGRATION.md). The naming overlap hides orthogonal layers - **secret injection vs tenant provisioning**.

Platform architects routinely adopt **both layers** in one pipeline: Terraform pulls short-lived credentials via the Keeper provider while a later stage shells into Keeper Manifest to converge long-lived PAM objects. State backends differ (Terraform `.tfstate` vs Git-tracked YAML) so document boundaries to avoid confusing ephemeral secrets with declarative tenant graphs.

| Aspect | Keeper-native | Keeper Manifest |
|---|---|---|
| Audience | Application builders referencing secrets | Platform teams provisioning Keeper/PAM constructs |
| When | `terraform plan` resource reads | Pipeline stages wrapping Keeper Manifest convergence |
| Verb | Fetch secret values | Declare tenant graph / gate apply |
| Backend | KSM / vault via TF provider | Commander CLI + manifest engine |

### 2.5 Kubernetes

Keeper documents Kubernetes integration as KSM CLI injection for read-only secret access inside pods ([Keeper Kubernetes](https://www.keepersecurity.com/integrations/kubernetes/)). Pods consume secrets; they do not reconcile Keeper PAM state.

Keeper Manifest maintains a [`kubernetes/operator/`](../integrations/kubernetes/operator/) prototype aimed at cluster-driven convergence of Keeper resources - broader than sidecar injection ([`docs/K8S_OPERATOR_DESIGN.md`](../docs/integrations/K8S_OPERATOR_DESIGN.md)). For External Secrets Operator ([Keeper ESO listing](https://www.keepersecurity.com/integrations/kubernetes-external-secrets-operator/)), [`keeper_manifest/integrations/k8s/eso.py`](../../src/keeper_manifest/integrations/k8s/eso.py) renders typed `ClusterSecretStore` / `ExternalSecret` YAML from [`keeper-k8s-eso.v1`](../../src/keeper_manifest/core/models_k8s_eso.py); [`eso_bridge.py`](../../src/keeper_manifest/integrations/eso_bridge.py) supplies webhook bridging when clusters cannot reach Commander directly.

| Aspect | Keeper-native | Keeper Manifest |
|---|---|---|
| Audience | Application workloads | Cluster platform engineers / operators |
| When | Pod startup / rotation hooks | GitOps reconciliation or operator loops |
| Verb | Pull secret material | Render secrets / reconcile CRDs |
| Backend | KSM injector / ESO datasource APIs | Kubernetes API + Keeper Manifest integrations |

### 2.6 SSO / SCIM at catalog scale

Keeper's SSO and SCIM portfolio spans dozens of IdPs and protocols that authenticate users into the vault. Customers choose Okta, Entra ID, Ping, SAML, and many others as authentication and inbound provisioning planes.

Keeper Manifest's [`keeper-scim.v1`](../../src/keeper_manifest/core/models_scim.py) is **not** another IdP connector. It models what must exist inside Keeper once authentication is settled - teams, nodes, roles - and executes SCIM pushes via Commander. Think of Keeper SSO integrations as front doors and Keeper Manifest SCIM manifests as interior layouts maintained through automation.

| Aspect | Keeper-native | Keeper Manifest |
|---|---|---|
| Audience | IAM admins configuring login | Automation authors codifying org structure |
| When | User authentication sessions | Batch provisioning / migration windows |
| Verb | Authenticate / SSO / inbound SCIM | Declare org nodes / push SCIM payloads |
| Backend | Keeper SSO / SCIM endpoints | Commander `ScimPushCommand` + manifest validation |

## Section 3 - Coexistence pattern

Both planes stay active. Everyday users remain in Keeper clients and catalog integrations; Keeper Manifest anchors canonical infrastructure definitions in Git with mandatory reviews. A Slack-heavy enterprise keeps Keeper's Slack app for password sharing and alerts; the platform team configures [`slack_gate.py`](../../src/keeper_manifest/integrations/slack_gate.py) so production PAM mutations wait for a narrow approvals channel. Same Slack, different bots, different tokens.

Terraform pipelines keep using Keeper's provider for application secrets while a sibling workspace module shells out to [`terraform/`](../integrations/terraform/) for `keeper-manifest apply` when provisioning new gateways or vault folders.

SCIM from Okta may stay the source of truth for user lifecycle while Keeper Manifest emits supplemental pushes for regulated snapshots or MSP templates. Conflicts reduce to operational discipline: pick a writer-of-record per object class.

## Section 4 - How to decide

Choose **Keeper-native integrations** when the goal is to embed Keeper inside an existing product experience for humans (chat, ITSM, IDE, mobile) and operations are interactive or notification-driven.

Choose **Keeper Manifest** when the goal is versioned tenant state, multi-step approvals around automation, manifest-driven MSP or vault migrations, or CI/CD gates with structured exit codes.

Heuristic: if the artifact leaving Keeper is a short-lived credential consumed by an application, default to catalog integrations (KSM injection paths). If the artifact is a multi-record mutation plan affecting MSP companies, vault folders, or PAM gateways, default to [`keeper-manifest plan`](../AGENTS.md).

## What this doc does not cover

For capability gaps where Keeper Manifest introduces artifacts without a Keeper-catalog counterpart (drift detection, GitOps helpers, MCP tooling), see [`where-keeper-manifest-enhances-keeper.md`](where-keeper-manifest-enhances-keeper.md). For an exhaustive row-by-row reconciliation of modeled families vs Commander hooks, see [`capability-matrix.md`](capability-matrix.md) alongside [`docs/CAPABILITY_MATRIX.md`](../docs/capabilities/CAPABILITY_MATRIX.md). Commercial packaging (SKU mapping, entitlement overlap, support tiering) lives with product leadership.
