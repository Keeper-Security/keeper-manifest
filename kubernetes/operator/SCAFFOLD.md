# SCAFFOLD — `kubernetes/operator/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Kopf operator prototype and CustomResourceDefinition for declarative PAM environment reconciliation.

## Files
| File | Role |
|---|---|
| `crd.yaml` | PamEnvironment CRD shape consumed by the operator prototype. |
| `operator.py` | Kopf handlers that translate CR changes into Keeper Manifest lifecycle calls. |

## Where new work lands
| Change | Land here |
|---|---|
| CRD schema | `crd.yaml`; keep OpenAPI fields aligned with Keeper Manifest manifest schema names. |
| Controller behavior | `operator.py`; keep mutations explicit and testable offline first. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../eso/SCAFFOLD.md`](../eso/SCAFFOLD.md), [`../../keeper_manifest/providers/SCAFFOLD.md`](../../keeper_manifest/providers/SCAFFOLD.md)
