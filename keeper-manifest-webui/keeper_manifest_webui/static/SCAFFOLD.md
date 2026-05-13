# SCAFFOLD — `webui/static/`

## Purpose
Static browser assets for the Keeper Manifest web console.

## Files
| File | Role |
|---|---|
| `index.html` | Single-page shell for the console UI. |
| `app.js` | Client-side command, SSE, manifest editing, and UI state logic. |
| `styles.css` | Keeper-aligned theme token block (`--brand-gold`, charcoal, focus ring), console layout, and component styling. |
| `img/logo.svg` | Gold "M" on charcoal square used by the sidebar brand block and favicon. |

## Where new work lands
| Change | Land here |
|---|---|
| UI behavior | `app.js`; keep server API paths aligned with `../server.py`. |
| Visual styling | `styles.css`; preserve responsive console layout. |
| Static asset | `img/`; keep files small, cache-safe, and brand-adjacent without Keeper lock/key glyphs. |

## Sibling pointers

- Parent: [`../../SCAFFOLD.md`](../../SCAFFOLD.md)
- Adjacent: [`../../tests/SCAFFOLD.md`](../../../tests/SCAFFOLD.md)
