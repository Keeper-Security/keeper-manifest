---
title: Home
description: Keeper Manifest. Describe your Keeper tenant in YAML, plan changes, apply them safely.
---

# Keeper Manifest

Manage your Keeper setup as code — write a file, preview the change, apply it.

## What this is

Describe your Keeper tenant once, in YAML.

Every change becomes a pull-request diff, a `keeper-manifest plan` preview, and a `keeper-manifest apply` that only touches the records you own — the same rhythm platform teams already use for Kubernetes, without a Terraform state file for secrets.

That is the same loop Kubernetes uses for workloads, GitOps uses for deployment, and Terraform uses for cloud platforms. Keeper Manifest is the one for secrets and non-human identity.

## Why this matters

Ten demo identities work easily by hand. Past that you need a declarative layer. Every identity vendor that scaled has had to build one: Okta lifecycle management, Entra access packages, SailPoint policies, AWS IAM with CloudFormation. The declarative substrate is table stakes for identity at scale, not a feature.

PAM is ready for this model. PAM sells to security teams. Declarative tooling sells to platform teams. The agent era is pushing those teams together, and Keeper Manifest gives Keeper customers a single lane for both.

## How it fits with other Keeper tools

Keeper Manifest is a component of KeeperPAM. It wraps Commander; it does not replace it.

| Tool | What it does |
| --- | --- |
| Keeper Admin Console | Interactive web UI for day-to-day administration |
| Keeper Commander | Imperative CLI and automation toolkit |
| Keeper Terraform Provider | Read-only secret retrieval in Terraform plans |
| Keeper Manifest | Declarative GitOps layer over Commander: write YAML, review plans, apply reproducibly |

## The three commands

You write a manifest listing the gateways, configurations, machines, databases, vault records, KSM apps, MSP companies, and policies you want. You then run three commands.

| Command | What it does | Plain-English meaning |
|---------|--------------|-----------------------|
| `keeper-manifest validate` | Schema, reference, and capability checks | "Is this file even legal?" |
| `keeper-manifest plan`     | Compares manifest to live tenant         | "What would change if I applied this?" |
| `keeper-manifest apply`    | Executes the plan                        | "Make the tenant match the file." |

Keeper Manifest is complementary to the official Keeper Terraform provider, not a replacement. See [Terraform side-by-side](integrations/TERRAFORM_INTEGRATION.md) for ownership boundaries.

---

## Why use it

- **Reviewable change.** Every mutation is a YAML diff in a pull request.
- **Safe by default.** `plan` is dry-run. `apply` requires `--auto-approve` or an interactive prompt. Deletes need explicit `--allow-delete`.
- **Mock provider for CI.** Run the full loop offline against a fake tenant. No Keeper credentials needed in pull-request checks.
- **Live provider for supported slices.** When you are ready, point the same manifests at a real Keeper tenant through the bundled Commander integration; Preview rows carry limits, and Gap rows fail closed.
- **Typed exit codes.** CI pipelines branch on integers, not regexes.
- **Built for AI agents.** Every command has a `--json` mode and a documented JSON contract; core lifecycle commands use raw payloads, while evidence/report commands use envelopes.

---

## Install

```bash
pip install -e ".[dev]"  # from git clone
keeper-manifest --version
keeper-manifest doctor
```

Install from source before the v0.1.0 GA release. PyPI publication is part of that release step.

Need a specific git ref or extras (HCL, MCP, KSM)? See [`INSTALLATION.md`](start/INSTALLATION.md).

---

## Minimal example

```yaml
# pam-minimal.yaml
schema: pam-environment.v1
version: "1"
name: acme-quickstart
gateways:
  - uid_ref: gw.lab
    name: Quickstart Gateway
    mode: reference_existing
pam_configurations:
  - uid_ref: cfg.lab
    environment: local
    title: Quickstart Config
    gateway_uid_ref: gw.lab
resources:
  - uid_ref: res.lab
    type: pamMachine
    title: quickstart-host
    pam_configuration_uid_ref: cfg.lab
    host: 10.0.0.10
```

Run the loop offline against the mock provider (no credentials needed):

```bash
keeper-manifest --provider mock validate pam-minimal.yaml
keeper-manifest --provider mock plan     pam-minimal.yaml
keeper-manifest --provider mock apply    pam-minimal.yaml --auto-approve
```

When you are ready to point at the real tenant, drop `--provider mock` and export credentials. See [`LOGIN.md`](start/LOGIN.md).

---

## Common tasks

| Task | Command |
|------|---------|
| Preview changes only | `keeper-manifest plan acme.yaml --json` |
| Field-level diff | `keeper-manifest diff acme.yaml` |
| Adopt records that already exist | `keeper-manifest import acme.yaml --auto-approve` |
| Lift an existing tenant into YAML | `keeper-manifest export project.json -o acme.yaml` |
| Watch for drift | `KEEPER_MANIFEST_PREVIEW=drift-watch keeper-manifest drift-watch *.yaml` |
| Compliance evidence bundle | `keeper-manifest bundle acme.yaml -o evidence/` |
| Run a Keeper report (redacted) | `keeper-manifest report password-report --quiet` |
| Link a manifest field to a KSM record | `keeper-manifest ksm-ref inject acme.yaml --interactive` |
| Migrate a legacy codebase to KSM | `keeper-manifest migrate scan .` then `migrate plan` / `migrate apply` |

## Credential handling — zero values in git

Three tiers prevent credentials from ever reaching a committed file:

| Tier | Pattern | Use when |
|---|---|---|
| **0** | `generate: true` on the field | New records — the provider generates a strong value at apply time. |
| **1** | `sealed: true` manifest applied with `--ack-sealed` | One-time bulk import; apply, then delete the file. |
| **2** | `password_ksm_ref:` / `value_ksm_ref:` / `*_env_ref:` notation | Steady-state — the manifest cites KSM or env, `apply` resolves at runtime. |

For legacy codebases with hardcoded secrets, `keeper-manifest migrate scan / plan / apply / inject-sdk` performs an end-to-end migration without manual file editing. The vault-import manifest it generates always uses Tier 0 (`generate: true`); the source files are rewritten to env-var references (default) or KSM notation strings.

See [`docs/security/credential-handling.md`](security/credential-handling.md) for the full model and [`docs/start/MIGRATION.md`](start/MIGRATION.md) for the migration walkthrough.

The five-minute walkthrough lives at [`Quick start`](start/QUICK_START.md). A copy-paste recipe book lives in the [`README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/README.md) "Common tasks" section. For a structured examples index, see [`Examples`](reference/EXAMPLES.md).

---

## Capabilities at a glance

| Area | Status | What ships |
|------|--------|------------|
| Manifest families | Mixed | 58 registered family identifiers (58 with packaged schemas) across PAM, vault, MSP, KSM, NHI, AI governance, compliance, and integration bridges. The current contract is 20 Supported Commander-backed families, 18 Preview partial Commander families, 2 REST/env providers, 2 external CLI shims, and 16 upstream gaps. [`Capability status`](capabilities/CAPABILITY_STATUS.md) owns the exact per-family claim. |
| Surface coverage | Supported / Preview mix | PAM, vault, MSP, and KSM in one CLI and one mental model. Per-family limits live in [`Capability status`](capabilities/CAPABILITY_STATUS.md). |
| Providers | Supported | `mock` for offline CI, `commander` for live tenants. Same code path. |
| CLI loop | Status follows family | `validate` then `plan` then `apply`. `plan` is the delta. `apply` converges Supported/Preview state and raises `CapabilityError` for Gap rows. |
| Compliance | Preview / Gap | Policy and evidence-oriented families: `compliance-bundle.v1`, `cmmc-profile.v1`, `dora-profile.v1`, `ai-act-profile.v1`, `pqc-policy.v1`, `continuous-evidence-stream.v1`. Evidence/mapping paths work where labelled; tenant-policy writers remain upstream-gapped where noted. |
| AI governance | REST/env / Gap | NHI agents, MCP secret bindings, AI tokens, trust chains, and AI policy. `ai-token.v1` and `keeper-ai-policy.v1` use REST/env providers today. NHI / AI families align with Keeper roadmap work; Commander 18.0.3 does not expose declarative lifecycle writers yet. |

---

## Where to read next

| Topic | Doc |
|-------|-----|
| Install and verify | [`INSTALLATION.md`](start/INSTALLATION.md) |
| Examples index (paths + Terraform note) | [`EXAMPLES.md`](reference/EXAMPLES.md) |
| Five-minute walkthrough | [`QUICK_START.md`](start/QUICK_START.md) |
| Reviewer-grade walkthrough (15 min, laptop) | [`DEMO_BUNDLE.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/DEMO_BUNDLE.md) |
| Keeper engineer demo | [`DEMO.md`](start/DEMO.md) |
| Credentials & providers | [`LOGIN.md`](start/LOGIN.md) |
| Credential handling (3-tier model) | [`credential-handling.md`](security/credential-handling.md) |
| Migrate a legacy codebase to KSM | [`MIGRATION.md`](start/MIGRATION.md) |
| `migrate` / `ksm-ref` command reference | [`MIGRATE.md`](reference/MIGRATE.md) |
| Exit codes & stages | [`VALIDATION_STAGES.md`](reference/VALIDATION_STAGES.md) |
| Honest capability matrix | [`CAPABILITY_STATUS.md`](capabilities/CAPABILITY_STATUS.md) |
| Terraform side-by-side | [`TERRAFORM_INTEGRATION.md`](integrations/TERRAFORM_INTEGRATION.md) |
| I3 audit-chain extension | [`AUDIT_CHAIN_EXTENSION.md`](security/AUDIT_CHAIN_EXTENSION.md) |
| Glossary and naming conventions | [`glossary.md`](glossary.md) |
| Threat model | [`security/threat-model.md`](security/threat-model.md) |
| Control mapping | [`compliance/control-mapping.md`](compliance/control-mapping.md) |
| Maintainer / agent contract | [`AGENTS.md` on GitHub](https://github.com/Keeper-Security/keeper-manifest/blob/main/AGENTS.md) |

## Deeper References

| Area | Related docs |
|------|--------------|
| Architecture | [`architecture/overview.md`](architecture/overview.md), [`architecture/data-flow.md`](architecture/data-flow.md), [`architecture/audit-chain.md`](architecture/audit-chain.md), [`architecture/extension-api-proposal.md`](architecture/extension-api-proposal.md), [`api/stability.md`](api/stability.md) |
| Operations | [`operations/observability.md`](operations/observability.md), [`operations/runbooks/01-routine-verification.md`](operations/runbooks/01-routine-verification.md), [`operations/runbooks/02-incident-suspect-marker.md`](operations/runbooks/02-incident-suspect-marker.md), [`operations/runbooks/03-rollback-after-failed-import.md`](operations/runbooks/03-rollback-after-failed-import.md), release readiness checklist |
| Quality | [`operations/testing.md`](operations/testing.md), [`quality/coverage-gap-analysis.md`](quality/coverage-gap-analysis.md), [`quality/fuzz-coverage.md`](quality/fuzz-coverage.md), [`quality/dependency-hygiene.md`](quality/dependency-hygiene.md), [`quality/typing.md`](quality/typing.md) |
| Migration evidence | [`migration-from-raw-migrate.md`](integrations/migration-from-raw-migrate.md), [`AUDIT_CHAIN_EXTENSION.md`](security/AUDIT_CHAIN_EXTENSION.md), [`operations/output-contract-runbook.md`](operations/output-contract-runbook.md), [`require-output-signature.md`](security/require-output-signature.md), [`security/resource-limits-audit.md`](security/resource-limits-audit.md) |

The [GitHub repository](https://github.com/Keeper-Security/keeper-manifest)
is the source of truth for issues and releases.
