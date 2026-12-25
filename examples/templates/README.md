# Keeper Manifest Manifest Templates

Ready-to-use reference manifests for common Keeper PAM scenarios.
Copy, customize, validate, apply.

| Template | Use case | Family |
|---|---|---|
| minimal-lab.yaml | Hello world - 1 gateway + machine | pam-environment.v1 |
| aws-production.yaml | AWS prod - RDS + EC2 + rotation | pam-environment.v1 |
| azure-devops.yaml | Azure DevOps pipelines | pam-environment.v1 |
| multi-domain-msp.yaml | MSP multi-customer | msp-environment.v1 |
| kubernetes-cluster.yaml | K8s cluster access | pam-environment.v1 |
| database-rotation.yaml | DB rotation focus | pam-environment.v1 |
| vault-records-basic.yaml | Vault records + shared folders | keeper-vault.v1 |
| ksm-application.yaml | KSM app setup | keeper-ksm.v1 |
| enterprise-full.yaml | Full enterprise PAM slice (all PAM resource kinds) | pam-environment.v1 |
| nhi-governance.yaml | NHI governance (preview) | nhi-agent.v1 |

`enterprise-full.yaml` is intentionally PAM-only (one schema per file). Pair it with `vault-records-basic.yaml` and `ksm-application.yaml` for the full vault + KSM surface.

## Quick start

```bash
cp examples/templates/minimal-lab.yaml my-environment.yaml
# Edit uid_refs, titles, and gateway/config settings
keeper-manifest validate my-environment.yaml
keeper-manifest --provider mock plan my-environment.yaml        # offline rehearsal
keeper-manifest --provider commander plan my-environment.yaml   # compare with your tenant
keeper-manifest --provider commander apply my-environment.yaml
```

## Offline validation note

`load_manifest_string()` in the Python API is **PAM-only**. For templates that declare `keeper-vault.v1`, `keeper-ksm.v1`, `msp-environment.v1`, or `nhi-agent.v1`, use `keeper-manifest validate` or `load_declarative_manifest_string()` so the correct family loader runs.
