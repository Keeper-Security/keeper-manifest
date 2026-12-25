# Keeper Manifest MCP Server

`keeper-manifest-mcp-server` is the single Model Context Protocol server shipped with Keeper Manifest. It exposes **read-only and propose-only tools** over stdio JSON-RPC so AI clients can inspect manifests, evaluate refusal and policy packs, generate unsigned governance and migration proposals, look up every registered manifest family, and run `validate`, `plan`, or `apply --dry-run` through a child CLI boundary.

Live mutation is structurally unavailable through MCP (`APPLY_BLOCKED = True`). It complements Keeper's KSM MCP servers: KSM MCP handles secret records and runtime secret retrieval, while Keeper Manifest MCP handles read-only and propose-only PAM infrastructure governance.

## Architecture

| Layer | Role |
|---|---|
| KSM MCP | Secret records, app configs, and runtime secret retrieval. |
| `keeper-manifest-mcp-server` | Read-only and propose-only MCP tools (`APPLY_BLOCKED = True`): manifest inspection, policy/refusal checks, unsigned proposals, family discovery, migration/NHI helpers, and subprocess `validate` / `plan` / `apply --dry-run`. |
| `keeper-manifest` CLI | Operator- or CI-driven `apply` against Keeper Commander once proposals are reviewed and approved. |

The MCP server runs `keeper_manifest_mcp_server.server:main` over stdio JSON-RPC:

- **Parent process isolation**: `safety.assert_no_apply()` runs at startup and after every tool call to verify `APPLY_BLOCKED is True` and that `keepercommander` is never imported in the MCP server process.
- **Metadata and proposal helpers**: inspection, policy/refusal, family-descriptor lookup (`keeper_manifest.core.capabilities`), and governance/migration proposal tools run offline against YAML manifests or `MockProvider` without importing `keepercommander`.
- **Subprocess CLI boundary**: `keeper-manifest.validate_manifest`, `keeper-manifest.plan_manifest`, and `keeper-manifest.apply_manifest_dry` invoke `python -P -m keeper_manifest.cli` in a separate child process (`provider="mock"` by default, or `provider="commander"` for read-only planning and dry-run rehearsal when `KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS=1` is set and the child CLI has credentials).

## Setup

The server and the core package must share one Python environment. This installs both:

```bash
uv tool install keeper-manifest-mcp-server
keeper-manifest-mcp-server
```

From a source checkout:

```bash
uv sync --all-packages --extra dev
uv run keeper-manifest-mcp-server
uv run python -P -m keeper_manifest_mcp_server.server
```

`keeper-manifest mcp serve` starts the same server. Before version 1.2.0 it failed with `unrecognized arguments`; use `keeper-manifest-mcp-server` there.

AI assistant / Claude Desktop style configuration:

```json
{
  "mcpServers": {
    "keeper-manifest": {
      "command": "keeper-manifest-mcp-server",
      "args": [],
      "env": {
        "KEEPER_MANIFEST_MCP_MANIFEST": "/path/to/acme-lab.yaml"
      }
    }
  }
}
```

When `KEEPER_MANIFEST_MCP_MANIFEST` is unset, inspection and proposal tools fall back to the bundled `sample.yaml` fixture when `manifest_path` is omitted.

Manifest paths must be inside `KEEPER_MANIFEST_WORKSPACE_ROOT`, or inside the server's working directory when that is unset.

## Tools

All registered tools use the `keeper-manifest.` namespace:

| Tool | Parameters | Output |
|---|---|---|
| `keeper-manifest.list_records` | `scope=None`, `kind=None`, `limit=50`, `offset=0`, `manifest_path=None` | Redacted record summaries, pagination counts, and scope filter metadata. |
| `keeper-manifest.inspect_record` | `record_uid`, `manifest_path=None` | Redacted record metadata, rotation posture, and grants for `record_uid`. |
| `keeper-manifest.list_principals` | `kind=None`, `limit=50`, `offset=0`, `manifest_path=None`, `scope=None` | Redacted principals and grant relationships declared in the manifest. |
| `keeper-manifest.blast_radius` | `record_uid`, `manifest_path=None` | Principals, shared folders, and downstream dependencies referencing `record_uid`. |
| `keeper-manifest.refusal_explain` | `manifest_path` | Refusal-pack diagnostics (for example shared-credential blast-radius findings). |
| `keeper-manifest.policy_check` | `manifest_path` | Truthful 4-state policy evaluation (`decision`: `allowed`, `refused`, `unavailable`, or `error`; `status`; `pack`; `refusals`; `violations`; `external_policy`; SHA-256 `provenance`; `mutation=False`). |
| `keeper-manifest.propose_rotation` | `record_uid`, `reason`, `manifest_path=None` | Mock-only YAML rotation plan and unsigned proposal receipt (`APPLY_BLOCKED = True`). |
| `keeper-manifest.propose_revoke` | `principal_uid`, `reason`, `manifest_path=None` | Mock-only YAML access revocation plan and unsigned proposal receipt. |
| `keeper-manifest.propose_offboard` | `principal_uid`, `manifest_path=None` | Mock-only YAML principal offboarding plan and unsigned proposal receipt. |
| `keeper-manifest.validate_manifest` | `manifest_path` | Structured result from child `python -P -m keeper_manifest.cli validate`. |
| `keeper-manifest.plan_manifest` | `manifest_path`, `provider="mock"` | Redacted plan summary and changes from child `python -P -m keeper_manifest.cli plan --json`. |
| `keeper-manifest.apply_manifest_dry` | `manifest_path`, `provider="mock"` | Redacted dry-run rehearsal result from child `python -P -m keeper_manifest.cli apply --dry-run`. |
| `keeper-manifest.list_families` | *(none)* | Sorted `list[str]` of all canonical manifest family IDs from `FAMILY_DESCRIPTORS`. |
| `keeper-manifest.describe_family` | `family_id` | Canonical descriptor metadata (`schema_resource`, `lane`, `public_tier`, `operations`, `discover_mode`, `enforcement`, `schema_title`, optional `example_path`). |
| `keeper-manifest.propose_keeper_ss_migration` | `findings_path`, `*, app_name="my-app"`, `require_liveness_verified=True` | Proposed KSM migration manifest YAML and summary from Keeper Secrets Scanner SARIF findings. |
| `keeper-manifest.propose_cyberark_import` | `pvwa_host`, `*, username="admin"`, `folder=""`, `safes=""` | Sanitized offline CyberArk rehearsal preview and safe operator CLI command proposal (never executes live PVWA calls). |
| `keeper-manifest.nhi_audit` | `manifest_path=""`, `*, tier_limit=0` | Non-human identity inventory, credential-tier posture, and license-optimization summary. |

### Policy check states and provenance

`keeper-manifest.policy_check(manifest_path)` evaluates the offline `baseline-2026` refusal pack and, when explicitly configured, bridges to OPA (`opa`) or Cedar (`cedar`) without importing `keepercommander` or enabling mutations (`mutation: false`, `APPLY_BLOCKED = True`):

- **4-state `decision` (`status`)**:
  - `allowed` (`ok`): All evaluated baseline predicates (and any configured external policy) passed.
  - `refused` (`refused`): One or more baseline refusal predicates or configured external policy rules denied the manifest.
  - `unavailable` (`unavailable`): An external policy was configured via `KEEPER_MANIFEST_POLICY_PATH`, but the required `opa` or `cedar` binary is not installed (`evaluated: false`).
  - `error` (`error`): Policy path validation failed, the external engine timed out, exited non-zero, or returned malformed output (`evaluated: false`).
- **Unconfigured external policy**: When `KEEPER_MANIFEST_POLICY_PATH` is unset, `external_policy` reports `{"configured": false, "evaluated": false, "decision": "unavailable"}` and never claims external OPA or Cedar execution occurred; top-level `decision` reflects the offline baseline evaluation (`allowed` or `refused`).
- **Configured external policy (`KEEPER_MANIFEST_POLICY_PATH` / `KEEPER_MANIFEST_POLICY_ENGINE`)**: External results aggregate fail-closed using strict precedence `error > unavailable > refused > allowed`.
- **Provenance & scrubbing**: `provenance` records canonical SHA-256 digests (`input_sha256`, `policy_sha256`, `engine`, and measured `engine_version` or `null`), and all violations and engine diagnostics are scrubbed before leaving the MCP boundary.

## Security

- `APPLY_BLOCKED` is fixed to `True`; no write or `apply` tool is registered, and there is no configuration flag to enable live writes over MCP.
- `assert_no_apply()` verifies before and after every tool invocation that `keepercommander` has not been imported into the MCP server process.
- Family discovery (`keeper-manifest.list_families`, `keeper-manifest.describe_family`) reads pure-Python `FAMILY_DESCRIPTORS` and packaged JSON schemas without loading provider SDK modules.
- All structured tool outputs pass through the MCP redactor before returning over stdio.
- Applying changes to a live tenant always requires a human operator or approved CI pipeline running `keeper-manifest apply` directly.
