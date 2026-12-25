---
title: Which Tool When
description: Pick the right Keeper automation tool in one minute, including when not to use Keeper Manifest.
---

# Which Tool When

Find the row that matches your job. If two rows match, use the first one.

| You want to... | Use |
|---|---|
| Change one thing now, or handle an incident | Admin Console or [Keeper Commander](https://docs.keeper.io/en/keeperpam/commander-cli) |
| Give an app, container, or pipeline a secret at runtime | Keeper Secrets Manager (KSM): SDKs, `ksm` CLI, or a CI/Kubernetes integration |
| Build cloud infrastructure that needs secrets from Keeper | Terraform or OpenTofu with the `Keeper-Security/secretsmanager` provider |
| Manage Keeper itself, and your team already lives in Terraform | Terraform with the `Keeper-Security/commander` provider |
| Manage Keeper itself from Git, with plain YAML and a plan to review before anything changes | **Keeper Manifest** |
| Let an AI assistant read, check, and propose changes without applying them | Keeper Manifest MCP server |
| Write your own portal, HR connector, or Windows admin script | Commander SDK or PowerCommander |

## When Keeper Manifest is the wrong choice

Use something else if any of these is true:

- **Your tenant is small and rarely changes.** The Admin Console is quicker than a reviewed plan.
- **Nobody reviews changes in Git.** The main benefit is a plan that someone reads before it runs.
- **You want to take over existing vault records, roles, or managed companies.** Live adoption covers PAM environments only. For anything else, Keeper Manifest manages what it creates.
- **The family you need is not Supported.** Check [Capability status](../capabilities/CAPABILITY_STATUS.md) first. Many families are supported, some are in preview, and a few only validate offline.
- **Your application just needs a password.** That is what KSM is for. Do not give a running app admin credentials.
- **You are creating cloud networks, servers, or databases.** That is Terraform's job.

## Keeper Manifest or the Terraform Commander provider?

Both can manage Keeper as code. Choose by how your team works.

| Question | Keeper Manifest fits when... | `Keeper-Security/commander` fits when... |
|---|---|---|
| What does your team review today? | YAML plans in pull requests | Terraform plans |
| Are you taking over something that already exists? | It is a PAM environment. You can export and adopt it in one go. Adoption does not cover other families yet. | You are happy to import resources into Terraform state, one address at a time |
| Do people also edit the vault by hand? | Yes. Records without an ownership marker are never changed. | No, or Terraform is the only writer |
| Where should state live? | In the vault, as ownership markers. There is no separate state file. | In your Terraform state backend, encrypted and access-controlled |
| What has to run? | The CLI, on a workstation or CI runner | Terraform, plus a Commander Service Mode endpoint it can reach |
| Do you need Keeper objects in the Terraform graph? | No. Pass hostnames across with `terraform output`. | Yes |

Many teams use both: Terraform for infrastructure, Keeper Manifest for the Keeper tenant. The next section explains how to keep them apart.

There is also an older provider, `Keeper-Security/keeper`, for nodes, teams, and roles. For new work, start with `Keeper-Security/commander`.

## One writer per object

Never let two tools change the same Keeper object.

Before you automate an area, name the one tool that writes to it. Everything else that touches it should be read-only, or used only in an emergency.

| Area | Watch out for |
|---|---|
| Users and groups | If your identity provider pushes users through SCIM, let it own joiners and leavers. |
| Shared folders and records | People edit these in the vault. Only adopt the ones you want managed. |
| PAM resources | An emergency fix in Commander shows up as drift. Copy it into the manifest or the next apply reverts it. |
| Keeper objects already in Terraform | Run `terraform state rm`, then adopt with `keeper-manifest import`. Do not leave them in both. |

## A setup that works

1. **Terraform** creates the infrastructure and outputs hostnames and endpoints, never secrets.
2. **Keeper Manifest** uses those values to manage folders, access, PAM, and policy in Keeper.
3. **KSM** hands secrets to running applications.
4. **Commander** stays available for diagnostics and emergencies.
5. **The MCP server** lets assistants propose changes. People or CI apply them.

## See also

- [Tool comparison](TOOL_COMPARISON.md): authentication, state, and drift for every tool
- [Terraform providers and Keeper Manifest](../about/TERRAFORM_INTEROP.md)
- [Terraform and OpenTofu integration](TERRAFORM_INTEGRATION.md)
- [Adopt an existing tenant](../operations/adopt-existing-tenant.md)
- [Capability status](../capabilities/CAPABILITY_STATUS.md)
