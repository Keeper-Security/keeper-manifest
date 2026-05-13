# SCAFFOLD — `crossplane/xrds/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Crossplane CompositeResourceDefinition schemas for Keeper record and shared-folder resources.

## Files
| File | Role |
|---|---|
| `keeperrecord.xrd.yaml` | XRD schema for Keeper record resources. |
| `keepersharedfolder.xrd.yaml` | XRD schema for Keeper shared-folder resources. |

## Where new work lands
| Change | Land here |
|---|---|
| New XRD | `<kind>.xrd.yaml`; pair with a composition in `../compositions/`. |
| Schema field change | Keep OpenAPI names close to Keeper Manifest manifest field names. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../compositions/SCAFFOLD.md`](../compositions/SCAFFOLD.md), [`../../keeper_manifest/crossplane/SCAFFOLD.md`](../../keeper_manifest/crossplane/SCAFFOLD.md)
