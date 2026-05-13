# SCAFFOLD — `terraform/modules/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Reusable Terraform modules that invoke Keeper Manifest through stable local bridge scripts.

## Files
| File | Role |
|---|---|
| `keeper_pam_environment/` | Module wrapping a Keeper Manifest PAM environment plan/apply bridge. |

## Where new work lands
| Change | Land here |
|---|---|
| Module implementation | `keeper_pam_environment/`; keep scripts under that module's `scripts/`. |
| New module | A sibling module folder with README, versions, and example coverage. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../examples/SCAFFOLD.md`](../examples/SCAFFOLD.md), [`../../keeper_manifest/providers/SCAFFOLD.md`](../../keeper_manifest/providers/SCAFFOLD.md)
