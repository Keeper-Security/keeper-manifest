# SCAFFOLD — `crossplane/compositions/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Crossplane Composition templates that bind high-level Keeper resources to provider-managed outputs.

## Files
| File | Role |
|---|---|
| `keeperrecord.composition.yaml` | Composition for Keeper record resources. |
| `keepersharedfolder.composition.yaml` | Composition for Keeper shared-folder resources. |

## Where new work lands
| Change | Land here |
|---|---|
| New composition | `<kind>.composition.yaml`; pair with an XRD in `../xrds/`. |
| Composition patch | Keep field paths aligned with the corresponding XRD schema. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../xrds/SCAFFOLD.md`](../xrds/SCAFFOLD.md), [`../../keeper_manifest/crossplane/SCAFFOLD.md`](../../keeper_manifest/crossplane/SCAFFOLD.md)
