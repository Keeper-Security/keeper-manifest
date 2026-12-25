# Terraform providers and Keeper Manifest

Terraform builds infrastructure. Keeper Manifest manages the Keeper tenant. They work well side by side as long as each Keeper object has one owner.

To choose between them, start with [Which Tool When](../integrations/WHICH_TOOL_WHEN.md). This page covers how the two approaches differ and how to combine them.

## The three Keeper providers

Keeper publishes three Terraform providers. They are not interchangeable.

| Provider | Use it for | Signs in with |
|---|---|---|
| `Keeper-Security/secretsmanager` | Reading secrets into Terraform runs, and managing records that a KSM application can see | A KSM application |
| `Keeper-Security/commander` | Managing the tenant in HCL: enterprise, folders, records, PAM, endpoint privilege, and MSP (for example `commander_managed_company`) | A Commander Service Mode URL and API key |
| `Keeper-Security/keeper` | Nodes, teams, and roles. This is the older provider; start new work with `commander`. | A Commander config file |

### Notes for `Keeper-Security/commander`

- You host the Commander Service Mode endpoint it connects to. The provider's own setup command, `terraform-app-setup`, prepares one.
- If you start Service Mode yourself, enable queue mode (`keeper service-create -q y`) so parallel Terraform requests run one at a time.
- Most resources support `terraform import`.

### Notes for `Keeper-Security/secretsmanager`

- `ephemeral` resources read a secret during a run without writing it to state. They need provider 1.4.0 or later, and Terraform or OpenTofu 1.10 or later.
- Ordinary `resource` blocks still write their attributes to state.
- After `terraform import`, read the plan before you apply. If the resource also declares password generation, the next apply can replace a working password.

## How the approaches differ

| | Terraform providers | Keeper Manifest |
|---|---|---|
| **Taking over what already exists** | Import resources into state, for any type that supports it | PAM environments only: `export` to YAML, review, then `import` to write ownership markers |
| **Records people edit by hand** | Terraform changes whatever is in its state | Records without a marker are left alone |
| **State** | A state file that you store and protect | Markers in the vault and a local apply journal |
| **Drift** | `terraform plan` refreshes state and compares it with your configuration | `plan` and `diff` compare YAML with the live tenant; preview `drift-watch` does so on a schedule |
| **Language** | HCL, in the same graph as your infrastructure | YAML, one schema family per file |
| **What has to run** | Terraform, plus Service Mode for the `commander` provider | The `keeper-manifest` CLI |
| **AI assistants** | Not part of the providers | A read-only and propose-only MCP server |

Neither approach removes the need to protect credentials. Use an encrypted backend with tight access for Terraform state. Keep sealed seed files and the Commander session away from untrusted CI jobs.

## Combine them

1. **Terraform** creates networks, servers, databases, and gateway hosts.
2. Export only non-secret values, such as hostnames, with `terraform output -json`.
3. **Keeper Manifest** uses those values to manage folders, access, PAM resources, and policy.
4. Applications read their secrets through KSM.

### Hand an object from Terraform to Keeper Manifest

This works for every family that [adoption covers](../operations/adopt-existing-tenant.md#what-is-covered).

1. Agree on the change with whoever owns the Terraform stack.
2. Run `terraform state rm`, then remove the resource block, so Terraform forgets the resource without deleting it.
3. Describe the object in a manifest, or use `export --tenant`, and check the result with `keeper-manifest --provider commander import <file> --dry-run`.
4. Run the import without `--dry-run`, then confirm that `plan` is clean.

## Record who owns what

`keeper-terraform.v1` writes the agreement down and can generate matching HCL. It never edits Terraform state.

```yaml
schema: keeper-terraform.v1
resource_mappings:
  - keeper_manifest_family: keeper-vault.v1
    tf_resource_type: secretsmanager_login
    direction: keeper_manifest_source
  - keeper_manifest_family: keeper-enterprise.v1
    tf_resource_type: keeper_role
    direction: keeper_manifest_source
  - keeper_manifest_family: pam-environment.v1
    tf_resource_type: secretsmanager_pam_machine
    direction: tf_source
```

`direction` is `tf_source`, `keeper_manifest_source`, or `bidirectional`. Avoid `bidirectional` for anything that both tools could write.

## See also

- [Which Tool When](../integrations/WHICH_TOOL_WHEN.md)
- [Tool comparison](../integrations/TOOL_COMPARISON.md)
- [Terraform and OpenTofu integration](../integrations/TERRAFORM_INTEGRATION.md)
- [Adopt an existing tenant](../operations/adopt-existing-tenant.md)
