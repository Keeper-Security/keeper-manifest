# keeper_pam_environment Terraform Module

Terraform module that wraps the `keeper-manifest` CLI for declarative Keeper PAM environment management.

## Usage

```hcl
module "pam_env" {
  source        = "./modules/keeper_pam_environment"
  manifest_path = "${path.root}/manifests/pam-env.yaml"
  keeper_manifest_command   = "apply"
  auto_approve  = true
}
```

## Credentials (IMPORTANT - security)

**Do not** pass Keeper credentials as Terraform variables or `.tfvars` files.
They would be stored in plaintext in the Terraform state file (`.tfstate`) and surfaced in plan output.

Instead, export them as environment variables before running Terraform:

```bash
export KEEPER_EMAIL="you@example.com"
export KEEPER_PASSWORD="..."
export KEEPER_TOTP_SECRET="JBSWY3DPEHPK3PXP"   # base32, not a 6-digit code
terraform plan
```

Or use a secrets manager integration (Vault, AWS Secrets Manager, KSM) to inject them into the environment.

## Variables

| Name | Type | Default | Description |
|------|------|---------|-------------|
| `manifest_path` | string | - | Path to the Keeper Manifest manifest YAML file |
| `keeper_manifest_command` | string | `"plan"` | Keeper Manifest command: `validate\|plan\|apply` |
| `auto_approve` | bool | `false` | Pass `--auto-approve` to `keeper-manifest apply` |
| `allow_delete` | bool | `false` | Pass `--allow-delete` to `keeper-manifest apply` |
| `provider_name` | string | `"commander"` | Keeper Manifest provider: `commander\|kpr\|service\|mock` |
| `python_executable` | string | `"python3"` | Python interpreter used to run the stdlib-only bridge script |
| `keeper_manifest_bin` | string | `"keeper-manifest"` | Path or command name of the `keeper-manifest` CLI binary |
| `config_path` | string | `""` | Optional Commander config path (`--config`) |
| `folder_uid` | string | `""` | Optional target Vault folder UID (`--folder-uid`) |
| `target_mc` | string | `""` | Unsupported (must remain empty; rejected by module validation and bridge). Declare `target_mc` in the manifest YAML or use a target MC-scoped `KEEPER_CONFIG`. |
| `extra_args` | string | `""` | Extra shell-quoted CLI arguments forwarded to `keeper-manifest` |
| `fail_on_conflict` | bool | `true` | Fail on exit code `4` (set `false` to inspect `has_conflicts`) |
| `destroy_behavior` | string | `"none"` | Destroy behavior: `"none"` or `"apply_destroy_manifest"` |
| `destroy_manifest_path` | string | `""` | Companion manifest applied on destroy when `destroy_behavior = "apply_destroy_manifest"` |

**Trust boundary:** `terraform plan` executes `python_executable` to start this
module's bridge, which then runs `keeper_manifest_bin`; apply and configured
destroy hooks also run the selected Keeper Manifest executable. These variables
are executable selectors, not ordinary data. Use reviewed Terraform
configuration, operator-controlled absolute executable paths, and a controlled
`PATH`. Do not run a privileged Terraform plan against an untrusted pull request
or PR-controlled variable file. The basename check on `keeper_manifest_bin` is
not proof that a binary with that name is trusted.

## Outputs

| Name | Description |
|------|-------------|
| `plan_summary` | Keeper Manifest plan summary map (`create/update/delete/conflict/noop/skip/exit_code/plan_digest`) |
| `has_changes` | `true` when plan exit code is 2 (changes present) |
| `has_conflicts` | `true` when plan exit code is 4 (reachable when `fail_on_conflict = false`) |

## Bridge script (`scripts/keeper_manifest_tf_bridge.py`)

The bridge script is the external data source program.  It:

1. Reads a JSON query from stdin (Terraform external data source protocol).
2. Runs `keeper-manifest plan <manifest> --json --provider <provider>`.
3. Returns a stringified JSON map to stdout (all values must be strings per the protocol).
4. **Propagates Keeper Manifest exit codes** - exits non-zero for error codes (3, 4, 5, 1), allowing Terraform to see plan failures. Exit 2 (changes present) is treated as informational.

Previous version silently swallowed all errors and returned `exit_code: "0"` even on failures.

## Keeper Manifest exit codes

| Code | Meaning |
|------|---------|
| 0 | Success / clean plan |
| 2 | Changes present (informational - Terraform continues) |
| 3 | Unresolved uid_ref / cycle |
| 4 | Plan conflicts |
| 5 | Provider / capability error |
