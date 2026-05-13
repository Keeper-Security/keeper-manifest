# SCAFFOLD — `kubernetes/flux/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Flux-oriented GitOps wrapper for scheduled Keeper Manifest sync runs.

## Files
| File | Role |
|---|---|
| `keeper-manifest-sync-cronjob.yaml` | CronJob sample that runs Keeper Manifest sync/plan workflow under Flux control. |

## Where new work lands
| Change | Land here |
|---|---|
| Flux schedule change | `keeper-manifest-sync-cronjob.yaml`; keep credentials as Kubernetes Secret refs, not literals. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../argocd/SCAFFOLD.md`](../argocd/SCAFFOLD.md), [`../../scripts/gitops/SCAFFOLD.md`](../../scripts/gitops/SCAFFOLD.md)
