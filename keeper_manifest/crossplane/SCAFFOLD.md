# SCAFFOLD — `keeper_manifest/crossplane/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Python shim for Crossplane composition integration, kept separate from static YAML under repo-root `crossplane/`.

## Files
| File | Role |
|---|---|
| `__init__.py` | Package marker for Crossplane helpers. |
| `provider.py` | Crossplane composition/provider shim for Keeper Manifest-backed resources. |

## Where new work lands
| Change | Land here |
|---|---|
| Crossplane provider behavior | `provider.py`; static XRD/Composition YAML stays in repo-root `crossplane/`. |
| New static resource kind | Root [`../../crossplane/`](../../crossplane/) plus schema tests. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../../crossplane/SCAFFOLD.md`](../../crossplane/SCAFFOLD.md), [`../providers/SCAFFOLD.md`](../providers/SCAFFOLD.md)
