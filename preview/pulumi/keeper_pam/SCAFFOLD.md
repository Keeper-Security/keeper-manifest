# SCAFFOLD — `pulumi/keeper_pam/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Pulumi Python dynamic provider package for Keeper PAM resources backed by Keeper Manifest lifecycle calls.

## Files
| File | Role |
|---|---|
| `__init__.py` | Dynamic provider/resource implementation and exported Pulumi surface. |
| `setup.py` | Minimal package metadata for local Pulumi provider use. |

## Where new work lands
| Change | Land here |
|---|---|
| Provider behavior | `__init__.py`; keep Keeper Manifest subprocess invocation deterministic and redacted. |
| Package metadata | `setup.py`; avoid broad dependency churn. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../examples/SCAFFOLD.md`](../examples/SCAFFOLD.md), [`../../keeper_manifest/providers/SCAFFOLD.md`](../../keeper_manifest/providers/SCAFFOLD.md)
