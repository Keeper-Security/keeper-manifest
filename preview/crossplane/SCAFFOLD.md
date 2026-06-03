# SCAFFOLD — `crossplane/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Crossplane static resource definitions and compositions for Keeper Manifest-backed Keeper resources.

## Files
| File | Role |
|---|---|
| `README.md` | Operator-facing Crossplane integration summary and versioning note. |
| `compositions/` | Composition YAMLs; see `compositions/SCAFFOLD.md`. |
| `xrds/` | CompositeResourceDefinition YAMLs; see `xrds/SCAFFOLD.md`. |

## Where new work lands
| Change | Land here |
|---|---|
| New Crossplane kind | Add XRD under `xrds/` and matching composition under `compositions/`. |
| Python shim behavior | Package code under [`../keeper_manifest/crossplane/`](../keeper_manifest/crossplane/). |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../keeper_manifest/crossplane/SCAFFOLD.md`](../keeper_manifest/crossplane/SCAFFOLD.md), [`../terraform/SCAFFOLD.md`](../terraform/SCAFFOLD.md)
- Children: [`compositions/SCAFFOLD.md`](./compositions/SCAFFOLD.md), [`xrds/SCAFFOLD.md`](./xrds/SCAFFOLD.md)
