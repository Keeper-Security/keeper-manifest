# SCAFFOLD — `kubernetes/eso/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
External Secrets Operator sample manifests for Keeper-backed secret retrieval.

## Files
| File | Role |
|---|---|
| `cluster-secret-store.yaml` | ClusterSecretStore example for Keeper/ESO integration. |
| `example-external-secret.yaml` | ExternalSecret example mapping Keeper values into Kubernetes Secret data. |

## Where new work lands
| Change | Land here |
|---|---|
| ESO backend config | `cluster-secret-store.yaml`; do not embed real tenant IDs or tokens. |
| Secret mapping sample | `example-external-secret.yaml`; keep values placeholders. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../operator/SCAFFOLD.md`](../operator/SCAFFOLD.md), [`../../keeper_manifest/integrations/k8s/SCAFFOLD.md`](../../keeper_manifest/integrations/k8s/SCAFFOLD.md)
