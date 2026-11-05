### Keeper Manifest MCP Server

Companion package exposing a **read-only and propose-only** slice of Keeper Manifest through the [Model Context Protocol](https://modelcontextprotocol.io/) so AI clients (Claude Desktop, Cursor, ChatGPT, custom agents) can inspect manifests, run `validate` / `plan` / `apply --dry-run` via the same CLI entrypoint customers already use, and return mock governance proposals without embedding a bespoke integration. Trust split: the server keeps Commander out of the MCP process (`assert_no_apply`), shells out to `python -m keeper_manifest.cli` for native verbs, and never registers an apply tool. For lifecycle tools, reports, and KSM bus calls that run in-process inside the main repo, see [`docs/mcp/MCP_SERVER.md`](../../docs/mcp/MCP_SERVER.md).

### About this companion

[Model Context Protocol](https://modelcontextprotocol.io/) (MCP) is a JSON-RPC over stdio convention between a host (the AI product) and a server that advertises typed tools. This package implements one such server for Keeper Manifest: helpers that list and inspect records on a YAML manifest, explain refusal-pack style checks, aggregate policy checks, propose rotation / revoke / offboard plans with unsigned receipts, and dispatch `validate`, `plan`, and `apply --dry-run` to the installed `keeper-manifest` CLI. Inspect and propose paths use an offline `MockProvider`; they do not mutate tenants. The CLI dispatch path runs in a subprocess and can use `provider=mock` (default) or `provider=commander` for **plan** and **apply --dry-run** when your environment has Commander credentials configured for that child process - still no MCP-exposed apply.

The server ships next to the core `keeper-manifest` distribution so teams can adopt the CLI without pulling in MCP. Install `keeper-manifest` in the same Python environment as this package: the wheel does not declare a hard dependency, but family registry tools import `keeper_manifest.core.schema` and the subprocess-backed `validate` / `plan` / `apply --dry-run` tools invoke `keeper_manifest.cli`.

### Installation

```
uv pip install keeper-manifest-mcp-server
uv tool install keeper-manifest
```

Or from a checkout of this repository:

```
git clone https://github.com/Keeper-Security/keeper-manifest.git
cd keeper-manifest/src/keeper-manifest-mcp-server
uv sync --extra dev
```

Requires Python 3.11 or newer.

### Starting the server

Run the console script with no arguments; transport is stdio for MCP hosts.

```
keeper-manifest-mcp-server
```

Equivalent module entry:

```
python3 -m keeper_manifest_mcp_server.server
```

Use `--test-list-tools` to print registered tool metadata as JSON and exit. Point your MCP client at this process; configuration is client-specific (Claude Desktop, Cursor, and so on each document their `mcpServers` or MCP panel format).

### Tools available

Registered tool names use the `keeper-manifest.` prefix (fourteen tools). Implementations map 1:1 to the modules under `keeper_manifest_mcp_server/tools/` (including `km_validate` / `km_plan` / `km_apply_dry` for CLI dispatch).

1. **Manifest inspection (YAML on disk)** - `keeper-manifest.list_records`, `keeper-manifest.inspect_record`, `keeper-manifest.list_principals`, `keeper-manifest.blast_radius`: load the manifest from `KEEPER_MANIFEST_MCP_MANIFEST` or the bundled sample, list or open records with grants and metadata redacted at the boundary, and compute blast-radius style relationships. See [`docs/families/`](../../docs/families/) for schema context by family.

2. **Policy and refusal** - `keeper-manifest.refusal_explain`, `keeper-manifest.policy_check`: read a manifest path and return refusal rows (for example shared-credential grant counts) and an aggregated pack status.

3. **Propose-only governance** - `keeper-manifest.propose_rotation`, `keeper-manifest.propose_revoke`, `keeper-manifest.propose_offboard`: build YAML-serialized plans from `MockProvider` only, plus unsigned receipts; nothing is applied.

4. **Validate and plan** - `keeper-manifest.validate_manifest`, `keeper-manifest.plan_manifest`, `keeper-manifest.apply_manifest_dry`: subprocess to `python -m keeper_manifest.cli validate|plan|apply --dry-run`; `plan_manifest` and `apply_manifest_dry` accept `provider` (`mock` default, `commander` optional for live planning or dry-run rehearsal against authenticated sessions in the child). Output is captured as structured fields and passed through the package redactor.

5. **Family discovery** - `keeper-manifest.list_families`, `keeper-manifest.describe_family`: sorted IDs from `SCHEMA_RESOURCE_BY_FAMILY` and a short description with schema resource path (and a best-effort example path when running from a full repo checkout). Current registry size matches the core package (**55** families; see [`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../../docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) for the authoritative list). See [`docs/capabilities/CAPABILITY_STATUS.md`](../../docs/capabilities/CAPABILITY_STATUS.md) for support tier per family.

This package does **not** expose compliance report envelopes or KSM bus tools; those ship on the MCP surface documented in [`docs/mcp/MCP_SERVER.md`](../../docs/mcp/MCP_SERVER.md) inside the main `keeper-manifest` install.

### Trust and security

`APPLY_BLOCKED` is fixed `True`. On startup and after each tool handler, `assert_no_apply()` ensures the `keepercommander` package is not loaded in the **MCP server** process - live SDK code cannot be pulled in there by design. There is no `--allow-writes` flag: mutation is out of scope; real apply remains a separate human-driven `keeper-manifest apply` (or the in-repo MCP server, which is a different product surface). Proposal tools are mock-only and return plans and receipts, not tenant writes. Tool descriptions are the static strings registered in `server.py` (no runtime prompt injection from remote definitions). All structured tool results are passed through the redactor for secret-shaped fields.

### Configuration

- **`KEEPER_MANIFEST_MCP_MANIFEST`**: optional path to the YAML manifest used by inspection and propose tools; when unset, a bundled `sample.yaml` next to the package is used.
- **Commander / `keeper-manifest`**: for `plan_manifest` or `apply_manifest_dry` with `provider=commander`, configure the child CLI the same way you would for normal Commander sessions (environment variables and session files as documented in [`docs/start/QUICK_START.md`](../../docs/start/QUICK_START.md)).

### Integrations

**Claude Desktop** - Add a server entry that runs this package's executable. Example:

```json
{
  "mcpServers": {
    "keeper-manifest-mcp": {
      "command": "keeper-manifest-mcp-server",
      "args": [],
      "env": {
        "KEEPER_MANIFEST_MCP_MANIFEST": "/path/to/acme-lab.yaml"
      }
    }
  }
```

**Cursor** - In the MCP settings UI or project JSON, register a stdio server with the same `command` / `args` / `env` pattern your version expects (Cursor documents the exact file location for your edition).

**Custom agents** - Any MCP-compatible host can spawn `keeper-manifest-mcp-server` and list tools per the protocol spec linked from [modelcontextprotocol.io](https://modelcontextprotocol.io/).

### Running tests

```
cd keeper-manifest-mcp-server
uv run pytest -q
```

The repository's capability doc also suggests `pytest -q src/keeper-manifest-mcp-server/tests/ -k 'not live'` when running from the monorepo root.

### Where to read next

- [`docs/capabilities/TOUR.md`](../../docs/capabilities/TOUR.md) - capability overview for the underlying Keeper Manifest (this companion exposes a subset).
- [`docs/use-cases/ai-agent-platform.md`](../../docs/use-cases/ai-agent-platform.md) - AI platform persona: MCP posture, guarded execution, and how this package fits next to the main repo MCP server.
- [`docs/mcp/MCP_SERVER.md`](../../docs/mcp/MCP_SERVER.md) - in-repo MCP server tools (`validate` / `plan` / `apply`, reports, bus) for customers who need that surface.
- [`docs/families/`](../../docs/families/) - design notes and briefs for manifest families tools may mention.

### About Keeper Security

Keeper Security is the creator of KeeperPAM - the zero-trust and zero-knowledge privileged access management ("PAM") platform for securing and managing access to your critical infrastructure.
- [Keeper Security Homepage](https://keepersecurity.com)
- [Privileged Access Management](https://www.keepersecurity.com/privileged-access-management/)
- [Endpoint Privilege Manager](https://www.keepersecurity.com/endpoint-privilege-management/)
- [Encryption and Security Model](https://docs.keeper.io/en/enterprise-guide/keeper-encryption-model)
- [Downloads](https://www.keepersecurity.com/download.html?t=d)
