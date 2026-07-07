---
title: Home
description: Keeper Manifest. Describe your Keeper tenant in YAML, plan changes, apply them safely.
---

# Keeper Manifest

Manage your Keeper setup as code — write a file, preview the change, apply it.

Keeper Manifest helps platform, DevOps, and IT teams manage Keeper at scale.

## Start here

- New to Keeper Manifest? Start with [Quick start](start/QUICK_START.md).
- Need the model first? Read [Concepts](concepts/mental-model.md).
- Want a role-based path? Jump to [Use cases](use-cases/README.md).

```text
write  →  validate  →  plan  →  apply
```

Common use cases for Keeper Manifest include:

- Configuring PAM environments, including gateways, machines, databases, users, and rotation policies, from a single file
- Creating and managing vault records, shared folders, and access grants without clicking through the Admin Console
- Provisioning enterprise users, roles, and nodes as code, reviewable and audited in Git
- Managing MSP managed-company topology and bootstrapping across multiple customer tenants

See [Use cases](use-cases/README.md) for more paths.

## Features

Key capabilities include:

- MCP server for AI assistant integration: read-only and propose-only, with apply structurally blocked
- Native GitHub Actions, GitLab CI, and CircleCI workflow generation
- Ownership markers prevent accidental overwrite of resources not created by Keeper Manifest
- 50+ supported resource families, including PAM, vault, KSM, enterprise, SCIM, MSP, rotation, and more
- Every change previewed as a field-level diff before anything is modified
- Credential safety by design: passwords never appear in YAML, Git history, or terminal output

## How it fits with other Keeper tools

Keeper Manifest is a component of KeeperPAM. It wraps Commander. It does not replace it.

| Tool | What it does |
| --- | --- |
| Keeper Admin Console | Interactive web UI for day-to-day administration |
| Keeper Commander | Imperative CLI and automation toolkit |
| Keeper Terraform Provider | Read-only secret retrieval in Terraform plans |
| **Keeper Manifest** | Declarative GitOps layer over Commander: write YAML, review plans, and apply reproducibly |

## Requirements

- Python 3.11 or later
- A Keeper Enterprise account with admin privileges
- Keeper Commander (a tested, pinned version is installed automatically as a dependency)

## Get started

Ready to get started with Keeper Manifest?

- Install and authenticate in [Installation](start/INSTALLATION.md) and [Authentication](start/LOGIN.md).
- Run your first manifest in [Quick start](start/QUICK_START.md).
- Move into automation with [CI/CD integration](integrations/GITHUB_ACTIONS.md).
- Use the operational guides in [Ongoing operations](operations/adopt-existing-tenant.md).

---

## Maintainer and deep-dive references

The sections below mirror internal engineering docs. Customer-facing pages above are aligned with [docs.keeper.io Keeper Manifest](https://docs.keeper.io/keeperpam/keeper-manifest/).

| Topic | Doc |
|-------|-----|
| Provider modes | [`concepts/provider-modes.md`](concepts/provider-modes.md) |
| Complete command reference | [`reference/CLI_REFERENCE.md`](reference/CLI_REFERENCE.md) |
| Honest capability matrix | [`capabilities/CAPABILITY_STATUS.md`](capabilities/CAPABILITY_STATUS.md) |
| Credential handling (3-tier model) | [`security/credential-handling.md`](security/credential-handling.md) |
| Threat model | [`security/threat-model.md`](security/threat-model.md) |
| Terraform side-by-side | [`integrations/TERRAFORM_INTEGRATION.md`](integrations/TERRAFORM_INTEGRATION.md) |
| Glossary (extended) | [`glossary.md`](glossary.md) |
| Maintainer / agent contract | [`AGENTS.md` on GitHub](https://github.com/Keeper-Security/keeper-manifest/blob/main/AGENTS.md) |

### Capabilities at a glance

| Area | Status | What ships |
|------|--------|------------|
| Manifest families | Mixed | 58 registered family identifiers across PAM, vault, MSP, KSM, NHI, AI governance, compliance, and integration bridges. [`Capability status`](capabilities/CAPABILITY_STATUS.md) owns the exact per-family claim. |
| Providers | Supported | `mock` for offline CI, `commander` for live tenants, `service` for Commander Service Mode. |
| CLI loop | Status follows family | `validate` then `plan` then `apply`. Gap rows fail closed. |

The [GitHub repository](https://github.com/Keeper-Security/keeper-manifest) is the source of truth for issues and releases.
