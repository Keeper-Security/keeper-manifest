# SCAFFOLD - `keeper-manifest-mcp-server/` (MCP server for Keeper Manifest (9 tools, read+propose, never apply))

**Audience:** any LLM agent working inside `keeper-manifest-mcp-server/`.
**Status:** active
**Pair with:** `README.md` and the repository-root `README.md`.

## Purpose (1 paragraph)

`keeper-manifest-mcp-server/` is a local MCP server that lets AI assistants inspect Keeper Manifest/Keeper PAM manifests, explain policy refusals, and propose reviewable changes without ever applying them. It serves AI assistant and Claude Desktop integrations that need redacted, agent-safe read and propose tools. The safety contract is the core product: `APPLY_BLOCKED=True`, proposals use the mock provider, and live mutation must stay outside this server. Start here when adding MCP tools, redaction behavior, receipts, or protocol tests.

## Read order (numbered)

1. `README.md` - safety contract, install, tool list, and manifest configuration.
2. `keeper_manifest_mcp_server/server.py` - MCP registration and tool dispatch.
3. `keeper_manifest_mcp_server/safety.py` - apply-blocking invariants.
4. `keeper_manifest_mcp_server/redact.py` - output redaction rules.
5. `tests/test_protocol_compliance.py` - protocol and registration expectations.

## Layout (compact tree)

```text
keeper-manifest-mcp-server/
  README.md - user-facing server overview and safety contract
  SCAFFOLD.md - this agent landing page
  pyproject.toml - package metadata and dependencies
  demo.sh - local demo helper
  keeper_manifest_mcp_server/ - implementation package
  keeper_manifest_mcp_server/server.py - MCP server and tool registration
  keeper_manifest_mcp_server/tools/ - individual tool implementations
  keeper_manifest_mcp_server/mock_provider.py - safe proposal backend
  keeper_manifest_mcp_server/redact.py - redaction helpers
  keeper_manifest_mcp_server/receipt.py - unsigned receipt generation
  keeper_manifest_mcp_server/safety.py - apply-blocking checks
  tests/ - protocol, manifest, and redaction tests
  examples/ - Claude Desktop config and sample session
```

## Per-folder pointers (table)

| Folder / file | Purpose |
| --- | --- |
| `keeper_manifest_mcp_server/server.py` | Registers the 9 tools and wires command-line/test modes. |
| `keeper_manifest_mcp_server/tools/` | Tool-specific read/propose implementations. |
| `keeper_manifest_mcp_server/safety.py` | `assert_no_apply()` and hard apply-blocking checks. |
| `keeper_manifest_mcp_server/redact.py` | Redacts passwords, tokens, TOTP seeds, controlled keys, and KSM IDs. |
| `keeper_manifest_mcp_server/mock_provider.py` | Proposal-only provider; do not replace with live apply logic. |
| `keeper_manifest_mcp_server/receipt.py` | SCITT-style unsigned receipt generation. |
| `tests/` | Regression tests for protocol compliance, manifest inspection, and redaction. |
| `examples/claude_desktop_config.json` | Paste-ready Claude Desktop registration example. |
| `examples/sample_session.md` | Expected tool interaction shape. |

## Where to land new work (decision matrix)

| New work type | Land here | Sibling to copy |
| --- | --- | --- |
| New MCP read tool | `keeper_manifest_mcp_server/tools/` plus `server.py` | Existing list/inspect/policy tools |
| New propose tool | `keeper_manifest_mcp_server/tools/`, `mock_provider.py`, `receipt.py` | Existing rotation/revoke/offboard proposals |
| Safety invariant | `keeper_manifest_mcp_server/safety.py` and tests | `assert_no_apply()` call sites |
| Redaction rule | `keeper_manifest_mcp_server/redact.py` and `tests/test_redaction.py` | Existing secret token patterns |
| Protocol/test fixture | `tests/` | `test_protocol_compliance.py`, `test_manifest_inspect.py` |
| Client config example | `examples/` | `claude_desktop_config.json`, `sample_session.md` |

## Cross-cutting reminders

- Invariant tag to keep in view: `[mcp][read-propose-never-apply]`.
- Never add live `keeper-manifest apply`, Commander mutation, KSM write, or vault write behavior to this server; humans apply plans separately.
- Tool output must remain redacted; add a failing test before widening any returned fields.
- Keep compatibility with plain local invocation; client-specific registration (Claude Desktop, etc.) lives in `examples/`.
- Use the repository-root `README.md` for repository navigation and this package README for package-level operational commands.

## Reconciliation note

The README remains the package-level safety contract.
