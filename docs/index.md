---
title: Home
description: Keeper Manifest. Describe your Keeper tenant in YAML, plan changes, apply them safely.
---

# Keeper Manifest

![Keeper Manifest](assets/keeper-manifest-banner.png)

Manage your Keeper setup as code - write a file, preview the change, apply it.

Designed for platform engineers and DevOps teams managing Keeper at scale.

```text
write  →  validate  →  plan  →  apply
```

![Write, validate, plan, apply](assets/keeper-manifest-lifecycle.svg)

## Three workflows

Pick the path that matches your job. Each follows the same loop; only the starting manifest and review gate differ.

### 1. PAM as code

Declare gateways, PAM configurations, machines, databases, rotation, and workflows in YAML. Review the plan in CI, apply on merge.

**Start here:** [PAM administrator use case](use-cases/pam-administrator.md), [Quick start (vault record)](start/QUICK_START.md), [PAM family overview](capabilities/TOUR.md#manage-pam-declaratively)

### 2. Safe adoption

Export what you already have, tighten the YAML in Git, then `import` to write ownership markers - without rebuilding the tenant from scratch.

**Start here:** [Adopt an existing tenant](operations/adopt-existing-tenant.md), [`export` / `discover` / `import` in the command reference](reference/CLI_REFERENCE.md)

### 3. AI-safe planning

Connect an MCP-compatible assistant for **validate** and **plan** only. `apply` stays with humans or CI - the MCP server does not expose it.

**Start here:** [AI assistant integration](use-cases/ai-assistant-mcp.md), [MCP server reference](mcp/MCP_SERVER.md)

---

## Start here (first visit)

- New to Keeper Manifest? [Quick start](start/QUICK_START.md)
- Need the model first? [Mental model](concepts/mental-model.md)
- Pick a role? [Use cases](use-cases/README.md)

## Family maturity (what works today)

Do not guess from schema count alone. Every manifest family is labelled **Supported**, **Preview**, or **Schema-only** in the capability contract.

| Tier | Count | Meaning |
| --- | ---: | --- |
| **Supported** | 44 | Commander-backed apply is live-proven for the documented slice. |
| **Preview** | 14 | Wired and test-covered; external system dependency or readback gaps noted per row. |
| **Schema-only / gap** | 0 | Validates and mock-plans; no Commander apply yet, or delivery via REST/CLI shim only. |

**58** families are registered in the schema registry (including compatibility aliases excluded from support counts). See [Capability status](capabilities/CAPABILITY_STATUS.md) for the authoritative per-family table - not a marketing total.

## How it fits with other Keeper tools

Keeper Manifest is a declarative control plane backed by Keeper Commander. It complements Keeper's other IaC, CLI, and SDK tools rather than replacing them:

| Tool | What it does |
| --- | --- |
| Keeper Commander (CLI & Service Mode) | Imperative CLI, automation toolkit, and optional REST API middleware (`service-create -q y`) |
| Keeper Terraform Providers (`secretsmanager`, `keeper`, `commander`) | HCL-native secret injection (`ephemeral` resources via KSM) and Terraform-managed enterprise, PAM, KEPM, and MSP resources |
| Keeper SDKs (KSM Developer SDKs, Commander SDK, PowerCommander) | Programmatic secret retrieval in app code/CI (KSM) and custom enterprise/vault automation in Python, .NET, and PowerShell |
| **Keeper Manifest** | Declarative GitOps layer over Commander: YAML manifests, reviewable plans, Vault-backed ownership markers, and zero plaintext `.tfstate` |

See [Which Tool When](integrations/WHICH_TOOL_WHEN.md) for the complete IaC decision matrix, and [Terraform vs. Keeper Manifest](about/TERRAFORM_INTEROP.md) for side-by-side HCL handoff patterns.

## Features

- Ownership markers - no marker, no edit; accidental overwrite of hand-built records is blocked
- Field-level plan and diff before any live change
- Credential safety - passwords do not belong in Git (`generate: true`, KSM refs, sealed one-time import)
- CI workflow generation - GitHub Actions, GitLab CI, CircleCI
- MCP server - read and plan tools for assistants; apply is structurally excluded

## Requirements

- Python 3.11 or later
- A Keeper Enterprise account with admin privileges for live apply
- Keeper Commander (installed automatically as a dependency; version pinned in `pyproject.toml`)

## Get started

- Install: [Installation](start/INSTALLATION.md) and [Authentication](start/LOGIN.md)
- First manifest: [Quick start](start/QUICK_START.md)
- Automation: [CI/CD integration](integrations/GITHUB_ACTIONS.md)
- Ongoing ops: [Adopt](operations/adopt-existing-tenant.md), [Drift watch](operations/drift-watch.md), [Reports](operations/reports.md)

## Help and feedback

**Using Keeper Manifest in your organization:** open a ticket with **Keeper Support** or your account team. Do not post tenant details or manifests in public channels.

**Contributing or filing engineering defects:** use the [GitHub repository](https://github.com/Keeper-Security/keeper-manifest) issue tracker when you have access; otherwise route through Keeper Support so the request reaches engineering.

---

## Maintainer references

| Topic | Doc |
| --- | --- |
| Provider modes | [`concepts/provider-modes.md`](concepts/provider-modes.md) |
| Family maturity detail | [`concepts/family-maturity.md`](concepts/family-maturity.md) |
| Complete command reference | [`reference/CLI_REFERENCE.md`](reference/CLI_REFERENCE.md) |
| Capability matrix | [`capabilities/CAPABILITY_STATUS.md`](capabilities/CAPABILITY_STATUS.md) |
| Threat model | [`security/threat-model.md`](security/threat-model.md) |
| Agent / maintainer contract | [`AGENTS.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/AGENTS.md) |

Customer-facing pages above are aligned with [docs.keeper.io Keeper Manifest](https://docs.keeper.io/keeperpam/keeper-manifest/). Internal evidence, ADRs, and live-proof notes remain repo-native.
