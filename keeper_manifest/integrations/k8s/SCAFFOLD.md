# SCAFFOLD — `keeper_manifest/integrations/k8s/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Kubernetes manifest renderers used by integration bridges; currently focused on External Secrets Operator output.

## Files
| File | Role |
|---|---|
| `__init__.py` | Package marker for Kubernetes integration helpers. |
| `eso.py` | Renders ESO ExternalSecret/SecretStore-compatible documents from Keeper Manifest bridge inputs. |

## Where new work lands
| Change | Land here |
|---|---|
| ESO shape update | `eso.py`; keep output deterministic for snapshot-style tests. |
| New K8s renderer | A sibling module under this folder, plus tests near the bridge that calls it. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../../providers/SCAFFOLD.md`](../../providers/SCAFFOLD.md), [`../../../kubernetes/SCAFFOLD.md`](../../../kubernetes/SCAFFOLD.md)
