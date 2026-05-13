# MCP configs — Craig review dual-scope lab

Four starter configs ship beside this README:

| File | Scope |
| --- | --- |
| `claude-desktop-msp.json` | MSP parent tenant discovery |
| `claude-desktop-mc.json` | Managed company `craig-review` only (`KEEPER_MANIFEST_TARGET_MC`) |
| `cursor-msp.json` | Same as Claude MSP variant + Cursor-required `type` fields |
| `cursor-mc.json` | Same as Claude MC variant + Cursor-required `type` fields |

## Install paths

- **Claude Desktop (macOS)**: merge the desired stanza into `~/Library/Application Support/Claude/claude_desktop_config.json` under the top-level `mcpServers` object (create nested keys if missing).
- **Cursor**: either paste into global `~/.cursor/mcp.json` **or** project-local `.cursor/mcp.json`. Cursor documents **`type": "stdio"`** as mandatory for CLI MCP servers ([Cursor MCP docs](https://cursor.com/docs/context/mcp)); Claude Desktop tolerates omission.

Use `"command": "keeper-manifest"` only when the CLI is on `PATH`. Alternatively swap for `"python3"` with args `["-m", "keeper_manifest.cli", "mcp", "serve"]`.

## Config interpolation

Committed JSON uses the literal placeholder `/PATH/TO/.keeper/msplab-msp-admin.json` so offline `python3 -c 'json.load(...)'` checks pass. After copying into Cursor you may replace that string with `${userHome}` per [Cursor interpolation rules](https://cursor.com/docs/context/mcp).

## Trust posture

Keeper Manifest MCP surfaces **validate/plan/refusal/report** workflows; hosted APPLY paths remain operator-gated (`APPLY_BLOCKED` trust tier). Treat Claude/Cursor attachments as read-mostly orchestration—never grant destructive Provider roles to assistant sessions.

## Smoke verification

After restarting Claude/Cursor:

1. Confirm MCP logs show the server starts without import errors.
2. Prompt the assistant to call `keeper_manifest_family_list` (or ask “list Keeper Manifest families”). Expect ~51 manifest families on current builds.

## Env knobs

| Variable | Purpose |
| --- | --- |
| `KEEPER_CONFIG` | Commander JSON session for MSP lab operator |
| `KEEPER_MANIFEST_TARGET_MC` | Forces MC-scoped discovery/plan framing (`craig-review`) |

`KEEPER_MANIFEST_TARGET_MC` is honored by downstream tooling in this demo narrative even though `keeper-manifest mcp serve --help` does not expose a `--target-mc` flag yet—watch release notes for parity.
