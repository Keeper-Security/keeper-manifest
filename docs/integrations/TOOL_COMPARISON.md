---
title: Tool comparison
description: Authentication, state, and drift behavior for each Keeper automation tool.
---

# Tool comparison

This is the detailed reference. To choose a tool, start with [Which Tool When](WHICH_TOOL_WHEN.md).

## How each tool behaves

| Tool | Style | Signs in as | Where state lives | Drift detection |
|---|---|---|---|---|
| **Keeper Manifest** | Declarative YAML: `validate`, `plan`, `diff`, `apply` | Admin session through Commander; Service Mode API key for a limited record subset; nothing for `mock` | Ownership markers in the vault, plus a local apply journal. No `.tfstate`. | `plan`, `diff`, and preview `drift-watch` compare with the live tenant |
| **Terraform: `Keeper-Security/secretsmanager`** | Declarative HCL | KSM application, limited to the folders shared with it | Terraform state. `ephemeral` resources keep fetched secrets out of it. | `terraform plan` |
| **Terraform: `Keeper-Security/commander`** | Declarative HCL | Service Mode URL and API key, backed by one Commander session | Terraform state | `terraform plan` |
| **Terraform: `Keeper-Security/keeper`** | Declarative HCL for nodes, roles, and teams | Commander config file | Terraform state | `terraform plan` |
| **Commander CLI** | One command at a time, or batch | User or admin session | None beyond local config | None |
| **Commander Service Mode** | Commander commands over HTTP | One session behind an API key and allowlists | Held by the service | None |
| **KSM SDKs and `ksm` CLI** | Code or shell calls at runtime | KSM application, limited to the folders shared with it | None beyond local config | None |
| **Commander SDK and PowerCommander** | Your own code | User or admin session | Whatever you build | Whatever you build |
| **Keeper Manifest MCP server** | Read and propose only | `mock` by default; live planning needs an explicit opt-in | None | Can run `plan`; cannot apply |

## Which tool for which part of Keeper

| You are managing | Usual choice | Alternative |
|---|---|---|
| Nodes, roles, teams, enforcements | Keeper Manifest | `Keeper-Security/commander` for Terraform teams |
| Shared folders, records, access grants | Keeper Manifest | `Keeper-Security/commander`, or `Keeper-Security/secretsmanager` for records owned by one KSM application |
| KSM applications and shares | Keeper Manifest | `Keeper-Security/commander`; Commander CLI for a one-off |
| PAM gateways, configurations, resources, rotation | Keeper Manifest | `Keeper-Security/commander` |
| Endpoint privilege policies | Keeper Manifest | `Keeper-Security/commander` |
| MSP managed companies | Keeper Manifest | `Keeper-Security/commander` |
| Users joining and leaving | Your identity provider, through SCIM | Commander for exceptions |

Support varies by family. Check [Capability status](../capabilities/CAPABILITY_STATUS.md) before you commit to Keeper Manifest for any row. Provider coverage changes too, so check the [Terraform Registry](https://registry.terraform.io/namespaces/Keeper-Security) for current resources.

## See also

- [Terraform providers and Keeper Manifest](../about/TERRAFORM_INTEROP.md)
- [Provider modes](../concepts/provider-modes.md)
- [Commander Service Mode limits](../capabilities/COMMANDER_SERVICE_MODE.md)
- [MCP positioning](../about/MCP_POSITIONING.md)
