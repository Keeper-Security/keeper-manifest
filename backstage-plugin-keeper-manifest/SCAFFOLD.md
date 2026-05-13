# SCAFFOLD — `backstage-plugin-keeper-manifest/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Backstage frontend plugin prototype that surfaces Keeper Manifest plan/catalog context in a Backstage entity view.

## Files
| File | Role |
|---|---|
| `package.json` | Frontend plugin package metadata and scripts. |
| `src/` | TypeScript source; see `src/SCAFFOLD.md`. |

## Where new work lands
| Change | Land here |
|---|---|
| Frontend plugin code | `src/`; keep exported plugin API stable. |
| Package script/dependency | `package.json`; keep Backstage peer expectations explicit. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../backstage-plugin-keeper-manifest-backend/SCAFFOLD.md`](../backstage-plugin-keeper-manifest-backend/SCAFFOLD.md), [`../keeper_manifest/integrations/SCAFFOLD.md`](../keeper_manifest/integrations/SCAFFOLD.md)
- Child: [`src/SCAFFOLD.md`](./src/SCAFFOLD.md)
