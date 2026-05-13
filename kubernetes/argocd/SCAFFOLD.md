# SCAFFOLD — `kubernetes/argocd/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
ArgoCD sync hook sample for running Keeper Manifest checks during GitOps reconciliation.

## Files
| File | Role |
|---|---|
| `keeper-manifest-sync-hook.yaml` | ArgoCD hook Job manifest for Keeper Manifest sync/plan execution. |

## Where new work lands
| Change | Land here |
|---|---|
| ArgoCD hook change | `keeper-manifest-sync-hook.yaml`; keep hook phase and credentials explicit. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../flux/SCAFFOLD.md`](../flux/SCAFFOLD.md), [`../../scripts/gitops/SCAFFOLD.md`](../../scripts/gitops/SCAFFOLD.md)
