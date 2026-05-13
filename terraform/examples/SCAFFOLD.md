# SCAFFOLD — `terraform/examples/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Example Terraform root modules that call Keeper Manifest bridge modules against placeholder manifests.

## Files
| File | Role |
|---|---|
| `acme-lab/` | Example root module with `main.tf` and `manifest.yaml`. |

## Where new work lands
| Change | Land here |
|---|---|
| New example | A new subfolder with `main.tf` and a non-secret manifest. |
| Acme lab tweak | `acme-lab/`; keep provider inputs placeholder-safe. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../modules/SCAFFOLD.md`](../modules/SCAFFOLD.md), [`../../examples/SCAFFOLD.md`](../../examples/SCAFFOLD.md)
