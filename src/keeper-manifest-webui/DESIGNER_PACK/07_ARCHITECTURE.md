
# Keeper Manifest Architecture

One-line mental model:
> A manifest is the **source of truth**. A `plan` is the **delta** between manifest and tenant. `apply` executes the plan and writes ownership markers. The SDK never edits records it does not own.

## Lifecycle
Canonical flow from `AGENTS.md` and `LLM_SCAFFOLD.md`:
- `validate` -> `plan` -> `apply`
- side verbs: `diff`, `import`, `export`, `discover`
- apply/import write ownership markers; validate/plan/diff stay preflight

Canonical exit codes:
| Code | Meaning |
| --- | --- |
| `0` | Success / clean plan. |
| `1` | Unexpected error. |
| `2` | Schema invalid for `validate`, or changes present for `plan` / `diff`. |
| `3` | Unresolved `uid_ref` or dependency cycle. |
| `4` | Plan conflicts. |
| `5` | Provider / capability error. |

## Monorepo layout
- Core package: `keeper_manifest/`
- Web UI sibling: `keeper-manifest-webui/`
- MCP sibling: `keeper-manifest-mcp-server/`
- Drift watch sibling: `keeper-manifest-drift-watch/`

The repo ships one CLI, then sibling surfaces that wrap or expose the same core contract.

## Provider modes
| Mode | What it does | When to use |
| --- | --- | --- |
| `mock` | In-memory offline simulation; default provider. | Designer loop, tests, schema fuzzing, offline validation. |
| `commander` | Uses `keepercommander` for real tenant reads/writes. | Operator workflows and live tenant mutation. |
| `service` | HTTP client to Commander Service Mode daemon. | When a Service Mode sidecar/daemon already exists. |

## Manifest families
The repo currently documents **58** manifest families. Use `docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md` as the authoritative matrix instead of restating all families in design docs.

## Where WebUI sits
The WebUI is a **thin wrapper** around the CLI.
- It shells `keeper-manifest <verb>` or streaming `/api/run` wrappers.
- It forwards redacted JSON / structured output.
- It preserves the CLI exit-code contract instead of re-implementing lifecycle logic.
- Security posture is loopback-first, bearer-token optional, host-header checked, CORS off by default.

## Where the MCP server sits
The MCP server is **read + propose only**.
- It exposes inspect / validate / plan / `apply --dry-run` style tools.
- It enforces `assert_no_apply()` and does not register a live apply tool.
- Mode A assistant uses this runtime for tool loops.
- Mode B exports MCP client config so Cursor / Claude Desktop can talk to the same server externally.

## AI Assistant placement
- **Mode A**: in-app chat inside WebUI, backed by read-only MCP tool execution.
- **Mode B**: copy-paste MCP client config for external AI clients.
- Both modes stay on the read-only / dry-run side of the product boundary.

## Diagrams
![Keeper Manifest full architecture](assets/architecture.svg)

![WebUI view map](assets/webui-view-map.svg)
