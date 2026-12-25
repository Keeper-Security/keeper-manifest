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

Export the tenant you already have, review the YAML in Git, then `import` it. You do not have to rebuild anything. This covers records, PAM, folders and shares, KSM applications, the enterprise, and managed companies.

**Start here:** [Adopt an existing tenant](operations/adopt-existing-tenant.md), [`export` and `import` in the command reference](reference/CLI_REFERENCE.md)

### 3. AI-safe planning

Connect an MCP-compatible assistant for **validate** and **plan** only. `apply` stays with humans or CI - the MCP server does not expose it.

**Start here:** [AI assistant integration](use-cases/ai-assistant-mcp.md), [MCP server reference](mcp/MCP_SERVER.md)

---

## Start here (first visit)

- New to Keeper Manifest? [Quick start](start/QUICK_START.md)
- Need the model first? [Mental model](concepts/mental-model.md)
- Pick a role? [Use cases](use-cases/README.md)

## What works today

Support varies by manifest family, so check yours before a live apply.

| Tier | What it means |
| --- | --- |
| **Supported** | Live apply is available for the documented fields. |
| **Preview** | It works, with known limits. Test it in a non-production tenant. |
| **Roadmap** | It validates and plans offline. Live apply is refused. |

Most families are Supported. The rest are in preview or on the roadmap. [Capability status](capabilities/CAPABILITY_STATUS.md) lists every family and its limits.

## Is this the right tool?

Use Keeper Manifest to manage the Keeper tenant itself from Git, with a plan to review before anything changes. Records it did not create or adopt are left alone, so people can keep editing the rest of the vault by hand.

| You want to... | Use |
| --- | --- |
| Change one thing now | Admin Console or Keeper Commander |
| Give an app or pipeline a secret | Keeper Secrets Manager |
| Build cloud infrastructure | Terraform, with a Keeper provider |
| Manage the Keeper tenant from Git | **Keeper Manifest** |

[Which Tool When](integrations/WHICH_TOOL_WHEN.md) covers the rest, including when not to use Keeper Manifest.

## Features

- Ownership markers - no marker, no edit; accidental overwrite of hand-built records is blocked
- Field-level plan and diff before any live change
- Credential safety - passwords do not belong in Git (`generate: true`, KSM refs, sealed one-time import)
- CI workflow generation - GitHub Actions, GitLab CI, CircleCI
- MCP server - read and plan tools for assistants; apply is structurally excluded

## Requirements

- Python 3.11 or later
- A Keeper Enterprise account with admin privileges for live apply
- Keeper Commander (installed automatically as a dependency; at the version this release supports)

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
| Contributor guide | [`CONTRIBUTING.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/CONTRIBUTING.md) |

Customer-facing pages above are aligned with [docs.keeper.io Keeper Manifest](https://docs.keeper.io/keeperpam/keeper-manifest/). 
