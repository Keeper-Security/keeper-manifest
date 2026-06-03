# SCAFFOLD — `keeper-manifest-mcp-server/examples/`

## Purpose

Client-facing examples for the MCP server. Used directly in operator docs as paste-ready snippets.

## Files

| File | Role |
|---|---|
| `claude_desktop_config.json` | Paste-ready Claude Desktop registration entry for `keeper-manifest-mcp-server`. |
| `sample_session.md` | Expected tool-interaction shape (request/response) for a typical agent session. |

## Where to land new work

| Change | Land here |
|---|---|
| New client integration | new `<client>_config.json`; reference from package README. |
| New example session | extend `sample_session.md` or add a sibling `<scenario>.md`. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Local-dev walkthrough: [`../../examples/05-mcp-server-local-dev/SCAFFOLD.md`](../../examples/05-mcp-server-local-dev/SCAFFOLD.md)

## Reasoning notes

These artefacts are read directly by humans wiring the server into agent clients. Keep them runnable: any change to `KEEPER_MANIFEST_MCP_*` env names or tool surface must be reflected here in the same change.
