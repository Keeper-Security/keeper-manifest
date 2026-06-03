# Keeper Manifest — external pitch

**Audience:** open-source users, enterprise platform teams, and security leaders evaluating GitOps-style control of Keeper PAM, vault, KSM, and adjacent identity surfaces.

**Companion documents:** the honest support-vs-preview posture lives in [`Capability status`](../capabilities/CAPABILITY_STATUS.md). The hands-on loop lives in [`Quick start`](../start/QUICK_START.md).

---

## In one paragraph

Keeper Manifest is a declarative substrate for Keeper. You describe what your tenant should look like in YAML. You run `validate`, then `plan`, then `apply`. The tool makes the live tenant match the file, and only touches records it can prove it owns. That is the same loop Kubernetes uses for workloads, GitOps uses for deployment, and Terraform uses for cloud platforms. Keeper Manifest is the one for secrets and non-human identity.

## Why now

Ten demo identities work easily by hand. Past that you need a declarative layer.

Every identity vendor that scaled had to build one. Okta has lifecycle management. Entra has access packages. SailPoint has policies. Even AWS IAM grew into CloudFormation. The declarative substrate is table stakes for identity at scale, not a feature.

PAM is ready for this model. The buyer split is the reason it matters. PAM sells to security teams. Declarative tooling sells to platform teams. The agent era is pushing those teams together, because agents need credentials and credentials need to be inventoried, scoped, rotated, and reviewable in Git the same way infrastructure is.

Keeper Manifest is the lane for that convergence. Plan before change. Validate before plan. Drift detection. Permission checks. KeeperAI Guardian watches behaviour at runtime. Keeper Manifest gives you planned, granular control before runtime.

## What you actually do

You commit a YAML file describing intended state. You open a pull request. You run `keeper-manifest plan` in CI to see the diff. A human reviews and merges. CI runs `keeper-manifest apply` against the live tenant.

The same three commands cover PAM resources, vault records, MSP managed companies, KSM applications, sharing graphs, and policy families. The exit codes are stable integers so CI can branch on them without parsing prose.

| Code | Meaning                                                                                |
|------|----------------------------------------------------------------------------------------|
| 0    | success or clean plan                                                                  |
| 1    | unexpected error                                                                       |
| 2    | schema invalid (validate) or changes present (plan, diff). Disambiguate by subcommand. |
| 3    | unresolved `uid_ref` or cycle in the manifest graph                                    |
| 4    | plan has conflicts. `plan --json` carries the reasons.                                 |
| 5    | provider or capability error. `stderr` carries the next action.                        |

See [`Validation stages`](../reference/VALIDATION_STAGES.md) for the full disambiguation table.

## What is shipping today, with honest limits

Keeper Manifest ships a typed manifest schema for the Keeper surfaces below. Every family is classified `supported`, `preview-gated`, or `upstream-gap` in [`Capability status`](../capabilities/CAPABILITY_STATUS.md). Nothing silently drops. Preview families fail loudly at apply time with a typed `CapabilityError` and a `next_action` string.

**Live-proven against a real Keeper tenant** (`validate`, `plan`, and `apply` all work, per [`Capability status`](../capabilities/CAPABILITY_STATUS.md) "Supported Today"):

- `pam-environment.v1` — gateways, PAM configurations, machines, databases, directories, remote browsers, nested users.
- `keeper-vault.v1` — login records (L1) with field-level diff.
- `keeper-vault-sharing.v1` — shared folders and grants.
- `keeper-ksm.v1` — KSM apps, clients, shares, and bootstrap helpers.
- `msp-environment.v1` — managed-company add, update, remove.
- `jit-access.v1` — supports plan and apply through `pam project import`. Readback is upstream-gap.
- `rotation-policy.v1` — supports apply through `PAMCreateRecordRotationCommand`. Readback is upstream-gap.

CAPABILITY_STATUS.md is the authoritative roster. If a family is not listed there as Supported Today, treat it as not live, regardless of any older marketing copy elsewhere in the tree.

**Schema-only or preview-gated families** that produce useful `validate` and `plan` output but refuse `apply` because the Keeper API or external integration is not GA yet:

- Compliance evidence: `compliance-bundle.v1`, `continuous-evidence-stream.v1`, `cmmc-profile.v1`, `dora-profile.v1`, `ai-act-profile.v1`, `pqc-policy.v1`.
- AI and NHI governance: `nhi-agent.v1`, `ai-token.v1`, `ai-agent-trust-chain.v1`, `keeper-ai-policy.v1`, `mcp-secrets-binding.v1`, `mcp-server-allowlist.v1`, `agentic-skill-policy.v1`, `agent-memory-policy.v1`.
- Approval gates and bridges: `slack-approval-gate.v1`, `itsm-approval-gate.v1`, `workflow-gate.v1`, `secret-scanner-bridge.v1`, `cspm-remediation.v1`, `pipeline-ephemeral-environment.v1`.
- Other: `cloud-jit.v1`, `db-access-policy.v1`, `gateway-ha.v1`, `pam-connection-profile.v1`, `keeper-scim.v1`, `spiffe-binding.v1`.

This is a roadmap, not a moat. Read the linked plan before quoting family counts.

## Where Keeper Manifest fits next to the things you already use

| You already use | Keeper Manifest relationship |
|---|---|
| Keeper Commander | Keeper Manifest calls Commander to execute mutations. Keeper Manifest does not bypass it. |
| Keeper Terraform provider | Complementary. Use the Terraform provider where it covers your resources. Use Keeper Manifest for resources outside Terraform coverage today, or when you want a Python-native loop. |
| GitHub Actions, GitLab CI | A bundled GitHub Action runs `keeper-manifest plan` and `keeper-manifest apply` from a pull request. |
| Kubernetes | A Kubernetes operator prototype reconciles a `PamEnvironment` CRD. |
| Backstage | Removed for v0.1.0; keep this out of support claims until a new product-owned plugin exists. |
| OPA, Cedar, Sentinel | Plan output is JSON. Bring your policy engine. |

## Quick demo

Save as `acme-prod.yaml`:

```yaml
schema: pam-environment.v1
version: "1"
name: acme-prod
gateways:
  - uid_ref: gw.prod
    name: Production Gateway
    mode: reference_existing
pam_configurations:
  - uid_ref: cfg.prod
    title: Prod PAM
    gateway_uid_ref: gw.prod
    environment: local
resources:
  - uid_ref: db.prod-mysql
    type: pamDatabase
    title: prod-mysql
    pam_configuration_uid_ref: cfg.prod
    database_type: mysql
    database_id: prod-mysql-1
    host: db.prod.acme.internal
    port: "3306"
```

```bash
keeper-manifest validate acme-prod.yaml          # schema and reference check
keeper-manifest plan    acme-prod.yaml --json    # preview changes (exit 2 = changes pending)
keeper-manifest apply   acme-prod.yaml           # converge live tenant
keeper-manifest diff    acme-prod.yaml           # field-level drift
keeper-manifest import  acme-prod.yaml --dry-run # adopt existing resources
```

## Getting started

```bash
pip install -e ".[dev]"  # from git clone
export KEEPER_EMAIL='you@example.com'
export KEEPER_PASSWORD='...'
export KEEPER_TOTP_SECRET='...'
keeper-manifest doctor
keeper-manifest --provider commander plan my-env.yaml
```

Install from source before the v0.1.0 GA release. PyPI publication is part of that release step.

For contributor or Git installs, see [`README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/README.md) and [`Installation`](../start/INSTALLATION.md). Prefer `--provider mock` in CI until credentials and scopes are pinned.

## What we are not claiming

Keeper Manifest is in beta. Some of the families listed above are spec-first and depend on Keeper APIs that are not GA yet. Those families are labelled honestly in [`Capability status`](../capabilities/CAPABILITY_STATUS.md). If a family is not listed there with `supported` status, do not put it on a slide as live.

## Roadmap

**2026-05 — capability 2 available:** `keeper-manifest run --identity <id> -- <command>` is live. The agent identity broker resolves an `ai-token.v1` manifest into a process-scoped credential and execs the child. See `docs/families/KEEPER_MANIFEST_RUN.md`.

- **v1.0 GA.** Full PAM, vault, MSP, and KSM with live proof, hardened tests, and a documentation site that matches the support classifications.
- **v1.1.** Pulumi provider, OpenTofu compatibility, broader rotation apply, deeper SCIM apply.
- **v2.0.** Stateful service provider, Kubernetes operator GA, compliance streaming GA.
