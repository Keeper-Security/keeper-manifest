# SCAFFOLD — `kubernetes/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Kubernetes deployment surfaces for Keeper Manifest: operator prototype, ESO examples, Flux job, and ArgoCD hook.

## Files
| File | Role |
|---|---|
| `README.md` | Operator-facing Kubernetes integration summary and versioning note. |
| `operator/` | Kopf operator and CRD; see `operator/SCAFFOLD.md`. |
| `eso/` | External Secrets Operator examples; see `eso/SCAFFOLD.md`. |
| `flux/` | Flux CronJob wrapper; see `flux/SCAFFOLD.md`. |
| `argocd/` | ArgoCD sync hook; see `argocd/SCAFFOLD.md`. |

## Where new work lands
| Change | Land here |
|---|---|
| Operator behavior | `operator/` for Python/CRD changes. |
| Secret delivery sample | `eso/` for ESO manifests. |
| GitOps hook | `flux/` or `argocd/` by controller. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../keeper_manifest/integrations/k8s/SCAFFOLD.md`](../keeper_manifest/integrations/k8s/SCAFFOLD.md), [`../terraform/SCAFFOLD.md`](../terraform/SCAFFOLD.md), [`../crossplane/SCAFFOLD.md`](../crossplane/SCAFFOLD.md)
- Children: [`operator/SCAFFOLD.md`](./operator/SCAFFOLD.md), [`eso/SCAFFOLD.md`](./eso/SCAFFOLD.md), [`flux/SCAFFOLD.md`](./flux/SCAFFOLD.md), [`argocd/SCAFFOLD.md`](./argocd/SCAFFOLD.md)
