# DD Native km_* Tools Summary — 2026-05-14

## Overview

5 native km_* tools added to `keeper-manifest-mcp-server` in Wave 2 (DD dispatch).
All 5 registered in `server.py` TOOL_SPECS. All 5 pass TDD tests (25/25 GREEN).
Total server tools after Wave 2: **14** (9 Wave-1 + 5 Wave-2).

## Tool Registry

| server.py tool name | Python function | Module | Description |
|---|---|---|---|
| `keeper-manifest.validate_manifest` | `km_validate` | `tools/km_validate.py` | Validate a keeper-manifest YAML (read-only) |
| `keeper-manifest.plan_manifest` | `km_plan` | `tools/km_plan.py` | Run plan verb against a YAML (read-only) |
| `keeper-manifest.apply_manifest_dry` | `km_apply_dry` | `tools/km_apply_dry.py` | Dry-run apply — shows proposed changes, never mutates |
| `keeper-manifest.list_families` | `km_list_families` | `tools/km_list_families.py` | List all 52 registered manifest family IDs |
| `keeper-manifest.describe_family` | `km_describe_family` | `tools/km_describe_family.py` | Describe a family: schema path, example, description |

## Implementation approach

All 5 tools invoke the CLI path:
- `km_validate`, `km_plan`, `km_apply_dry`: use `subprocess.run(sys.executable -m keeper_manifest.cli.main ...)`
- `km_list_families`, `km_describe_family`: use `from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY` directly (no subprocess)

## Safety invariants maintained

- `km_apply_dry` calls `assert_no_apply()` from `safety.py` as belt+suspenders guard
- `km_apply_dry` always uses `--dry-run` flag on CLI invocation
- `km_apply_dry` always returns `applied: False`
- No tool accepts an `apply=True` or `dry_run=False` bypass
- All tools return `dict` on any error (no exception propagation)

## Parameters

| Tool | Parameters | Defaults |
|---|---|---|
| `km_validate(manifest_path)` | `manifest_path: str` | — |
| `km_plan(manifest_path, provider)` | `manifest_path: str`, `provider: str` | `provider="mock"` |
| `km_apply_dry(manifest_path, provider)` | `manifest_path: str`, `provider: str` | `provider="mock"` |
| `km_list_families()` | none | — |
| `km_describe_family(family_id)` | `family_id: str` | — |

## Test coverage

25 TDD tests across 5 test files. RED→GREEN cycle completed.

| Test file | Tests | Status |
|---|---|---|
| `tests/test_km_validate.py` | 5 | GREEN |
| `tests/test_km_plan.py` | 5 | GREEN |
| `tests/test_km_apply_dry.py` | 5 | GREEN |
| `tests/test_km_list_families.py` | 5 | GREEN |
| `tests/test_km_describe_family.py` | 5 | GREEN |

Full suite: 38/38 PASSED (25 new km_* + 13 existing).

## Governance facade (CC) — unchanged

CC's 23/23 tests confirmed unaffected:
`tests/test_governance_facade.py` + `tests/test_governance_facade_per_family.py` → 23/23 PASSED.

## Protocol compliance update

`test_protocol_compliance.py::test_server_exposes_nine_tools` — updated to:
- `EXPECTED_TOOLS` set: 9 → 14 (added 5 new Wave-2 tool names)
- `len(metadata["tools"]) == 9` → `== 14`
- Comment preserved for history; docstring updated to note "14 tools"

## Surprises

1. `test_protocol_compliance.py` hardcoded `len == 9` and exact tool name set — needed updating
2. `km_describe_family` uses `_REPO_ROOT = Path(__file__).resolve().parents[4]` to find examples/
   (4 levels up from `keeper_manifest_mcp_server/tools/km_describe_family.py`)
3. `SCHEMA_RESOURCE_BY_FAMILY` already registered both MCP families — schemas just needed the
   JSON files to land in the right directories

## Parent-gated changes proposed

None. All changes are self-contained within `keeper-manifest-mcp-server/`.
No `cli/main.py` modifications needed.
