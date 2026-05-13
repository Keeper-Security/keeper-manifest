# SCAFFOLD — `scripts/gitops/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
GitOps sync script wrappers used by Kubernetes/Flux/ArgoCD examples.

## Files
| File | Role |
|---|---|
| `sync.sh` | Shell entrypoint for Keeper Manifest sync/plan/apply in GitOps contexts. |

## Where new work lands
| Change | Land here |
|---|---|
| Sync behavior | `sync.sh`; preserve fail-fast shell options and secret redaction. |
| Controller sample | Use `kubernetes/flux/` or `kubernetes/argocd/`. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../smoke/SCAFFOLD.md`](../smoke/SCAFFOLD.md), the other `scripts/*/SCAFFOLD.md` peers
