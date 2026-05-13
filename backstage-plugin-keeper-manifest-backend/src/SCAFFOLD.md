# SCAFFOLD — `backstage-plugin-keeper-manifest-backend/src/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Backend plugin source for Keeper Manifest router registration and API responses consumed by the frontend plugin.

## Files
| File | Role |
|---|---|
| `index.ts` | Backend public exports. |
| `plugin.ts` | Backstage backend plugin registration. |
| `router.ts` | HTTP router that serves Keeper Manifest plan/catalog data. |

## Where new work lands
| Change | Land here |
|---|---|
| New route | `router.ts`; keep response shape documented in frontend consumer. |
| Backend plugin wiring | `plugin.ts` and `index.ts`. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../../backstage-plugin-keeper-manifest/src/SCAFFOLD.md`](../../backstage-plugin-keeper-manifest/src/SCAFFOLD.md)
