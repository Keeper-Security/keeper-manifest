# SCAFFOLD — `backstage-plugin-keeper-manifest-backend/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Backstage backend plugin prototype exposing Keeper Manifest plan data to the frontend catalog plugin.

## Files
| File | Role |
|---|---|
| `package.json` | Backend plugin package metadata and scripts. |
| `src/` | TypeScript backend source; see `src/SCAFFOLD.md`. |

## Where new work lands
| Change | Land here |
|---|---|
| Backend endpoint | `src/router.ts`; keep command execution redacted and bounded. |
| Plugin registration | `src/plugin.ts` and package metadata. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../backstage-plugin-keeper-manifest/SCAFFOLD.md`](../backstage-plugin-keeper-manifest/SCAFFOLD.md), the sibling `keeper-manifest-mcp-server` distribution
- Child: [`src/SCAFFOLD.md`](./src/SCAFFOLD.md)
