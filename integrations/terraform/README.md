# Keeper PAM - Terraform Integration

Status: Preview design. Review support status before treating this as a committed feature.
> See `docs/integrations/INTEGRATION_ROADMAP.md` for release plan.

> **Versioning:** This Terraform adapter follows the keeper-manifest release tag. v0.1.0 of this adapter
> is compatible with keeper-manifest v0.1.0.

Integrates [Keeper Manifest](../../README.md) with Terraform via an external data source bridge.

## How it works

```
Terraform plan → keeper_manifest_tf_bridge.py → keeper-manifest plan --json → plan summary back to TF
Terraform apply → null_resource local-exec → keeper-manifest apply → PAM state converged
```

No custom provider binary needed. Works with any Terraform version ≥ 1.0.

## Quick start

```bash
cd terraform/examples/acme-lab
export TF_VAR_keeper_email=you@example.com
export TF_VAR_keeper_password=...
export TF_VAR_keeper_totp_secret=...
terraform init
terraform plan   # shows Keeper Manifest plan summary
terraform apply  # runs keeper-manifest apply
```

## Directory layout

```
terraform/
  modules/
    keeper_pam_environment/
      main.tf                    # module definition (variables, data sources, resources, outputs)
      versions.tf                # Terraform / OpenTofu version + required_providers
      opentofu.tf                # OpenTofu-oriented entrypoint (comments; same module as TF)
      scripts/
        keeper_manifest_tf_bridge.py         # external data source bridge (stdin JSON → keeper-manifest plan --json → stdout JSON)
  examples/
    acme-lab/
      main.tf                    # example module invocation
      manifest.yaml              # acme-lab-minimal Keeper Manifest manifest
  README.md                      # this file
```

## Security notes

- Keeper credentials passed as Terraform sensitive variables only
- `keeper_manifest_tf_bridge.py` never logs credential values
- Use Terraform Cloud / HCP Vault to inject vars in CI
- `terraform/` ships as a reference implementation alongside the main package

## Exit code contract

| Keeper Manifest exit | Meaning | Terraform behaviour |
|----------|---------|---------------------|
| 0 | clean / no changes | `has_changes = false` |
| 2 | changes present | `has_changes = true` |
| 4 | conflicts | `has_conflicts = true` |
| 5 | provider/capability error | bridge surfaces stderr |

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
