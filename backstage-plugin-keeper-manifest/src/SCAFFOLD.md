# SCAFFOLD — `backstage-plugin-keeper-manifest/src/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Frontend plugin source for Keeper Manifest catalog UI registration and plan card rendering.

## Files
| File | Role |
|---|---|
| `index.ts` | Frontend public exports. |
| `plugin.ts` | Backstage plugin registration and routable extension wiring. |
| `components/` | UI components, currently `KeeperManifestPlanCard`. |

## Where new work lands
| Change | Land here |
|---|---|
| Plugin export | `index.ts` and `plugin.ts`. |
| Catalog UI | `components/KeeperManifestPlanCard/`; keep backend contract mirrored with backend router. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../../backstage-plugin-keeper-manifest-backend/src/SCAFFOLD.md`](../../backstage-plugin-keeper-manifest-backend/src/SCAFFOLD.md)
