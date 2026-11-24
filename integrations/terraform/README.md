# Keeper PAM - Terraform Integration

Status: Preview design. Review support status before treating this as a committed feature.
> See `docs/integrations/INTEGRATION_ROADMAP.md` for release plan.

> **Versioning:** This Terraform adapter follows the keeper-manifest release tag (current: v0.4.1).

Integrates [Keeper Manifest](../../README.md) with Terraform via an external data source bridge.

## How it works

```
Terraform plan → keeper_manifest_tf_bridge.py (stdlib-only) → keeper-manifest plan --json → plan summary + plan_digest back to TF
Terraform apply → null_resource local-exec → keeper-manifest apply → PAM state converged
```

No custom provider binary needed. Works with any Terraform version ≥ 1.0.

## Quick start

```bash
cd integrations/terraform/examples/acme-lab
export KEEPER_EMAIL=you@example.com
export KEEPER_PASSWORD=...
export KEEPER_TOTP_SECRET=...    # or set KEEPER_CONFIG=/path/to/config.json
export ACME_LAB_LINUX1_ROOT_PASSWORD=...
terraform init
terraform plan   # shows Keeper Manifest plan summary
terraform apply  # runs keeper-manifest apply
```

## Directory layout

```
integrations/terraform/
  modules/
    keeper_pam_environment/
      main.tf                    # module definition (variables, data sources, resources, outputs)
      versions.tf                # Terraform / OpenTofu version + required_providers
      opentofu.tf                # OpenTofu-oriented entrypoint (comments; same module as TF)
      scripts/
        keeper_manifest_tf_bridge.py         # stdlib-only external data source bridge (stdin JSON → keeper-manifest plan/validate --json → stdout JSON)
  examples/
    acme-lab/
      main.tf                    # example module invocation
      manifest.yaml              # acme-lab-minimal Keeper Manifest manifest
  README.md                      # this file
```

## Module variables

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `manifest_path` | string | required | Path to the Keeper Manifest YAML file |
| `keeper_manifest_command` | string | `"plan"` | Command: `validate`, `plan`, or `apply` |
| `provider_name` | string | `"commander"` | Provider: `commander`, `kpr`, `service`, or `mock` |
| `auto_approve` | bool | `false` | Pass `--auto-approve` to `keeper-manifest apply` |
| `allow_delete` | bool | `false` | Pass `--allow-delete` to `keeper-manifest apply` |
| `python_executable` | string | `"python3"` | Python interpreter used to execute the stdlib-only bridge script |
| `keeper_manifest_bin` | string | `"keeper-manifest"` | Path or command name of the `keeper-manifest` CLI binary |
| `config_path` | string | `""` | Optional Commander / `kpr` config file path (exported as `KEEPER_CONFIG`) |
| `folder_uid` | string | `""` | Optional target Vault folder UID (`--folder-uid`) |
| `target_mc` | string | `""` | Optional MSP Managed Company name or enterprise ID (recorded in trigger scope) |
| `extra_args` | string | `""` | Additional shell-quoted CLI flags appended to `keeper-manifest` invocations |
| `fail_on_conflict` | bool | `true` | Fail the external data source on exit code `4` (set `false` to inspect `has_conflicts`) |
| `reapply_on_drift` | bool | `false` | When `true`, remote drift (`exit_code == 2`) triggers re-apply automatically; defaults to `false` so 0-drift plans converge immediately |
| `drift_remediation_nonce` | string | `""` | Optional operator/CI token to explicitly trigger one-shot remote drift remediation without triggering destroy |
| `destroy_behavior` | string | `"none"` | On `terraform destroy`: `"none"` (leave Keeper state intact) or `"apply_destroy_manifest"` (isolated on `keeper_manifest_destroy_hook`) |
| `destroy_manifest_path` | string | `""` | Companion manifest applied with `--allow-delete` when `destroy_behavior = "apply_destroy_manifest"` (must declare matching `manifest_name`) |

## Security notes

- **Never** pass Keeper credentials as Terraform variables (`TF_VAR_*`) or `.tfvars` files — supply `KEEPER_EMAIL`, `KEEPER_PASSWORD`, `KEEPER_TOTP_SECRET` (or `KEEPER_CONFIG`) via environment variables at execution time only
- `keeper_manifest_tf_bridge.py` is 100% Python stdlib-only (runs cleanly under `python3 -I` without `keeper_manifest` installed in the system Python) and never logs credential values
- Use Terraform Cloud / HCP Vault / OIDC secret injection in CI
- `integrations/terraform/` ships as a reference implementation alongside the main package

## Exit code contract

| Keeper Manifest exit | Meaning | Terraform behaviour |
|----------|---------|---------------------|
| 0 | clean / no changes | `has_changes = false` |
| 2 | changes present (valid JSON with `summary`) | `has_changes = true` (bridge fails non-zero if stdout JSON is missing or unparseable) |
| 4 | conflicts | fails non-zero when `fail_on_conflict = true`; returns `has_conflicts = true` when `fail_on_conflict = false` |
| 5 | provider/capability error | bridge exits non-zero and surfaces stderr |

## OpenTofu compatibility

This module is fully compatible with [OpenTofu](https://opentofu.org/) (CNCF Terraform fork):

```bash
# With OpenTofu:
tofu init
tofu plan
tofu apply
```

No changes needed - same HCL, same provider sources (hashicorp/null + hashicorp/external),
same bridge script. OpenTofu >= 1.6 supported.
## State handling

Terraform outputs include plan summaries (resource names only). Store state in an encrypted remote backend (for example S3 with SSE-KMS and `encrypt = true`). Keeper credentials never belong in state - supply them via environment variables at apply time only.
