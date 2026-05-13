# EE Summary: `[mcp]` optional-dependency extra

**Subagent**: EE  
**Date**: 2026-05-14  
**Branch**: `chore/initial-drop`

---

## What Changed

Added `mcp` entry to `[project.optional-dependencies]` in root `pyproject.toml`, and added `mcp` to the `full` extra.

### Diff (pyproject.toml)

```diff
-full = ["keeper-manifest[integrations,hcl,spiffe,slack,langchain,ksm]"]
+mcp = [
+    "mcp[cli]>=1.0.0",
+    "keeper-manifest-mcp-server @ file:./keeper-manifest-mcp-server",
+]
+full = ["keeper-manifest[integrations,hcl,spiffe,slack,langchain,ksm,mcp]"]
```

---

## Install Story

```bash
pip install -e ".[mcp]"
```

**Result**: **SUCCESS** — exit 0, no errors.

Packages installed (selected):
- `keeper-manifest 0.1.0` (editable, this repo)
- `keeper-manifest-mcp-server 0.1.0` (from `./keeper-manifest-mcp-server` local path)
- `mcp 1.27.1` (with CLI extras: uvicorn, typer, sse-starlette, starlette)
- All core deps (keeper-commander 18.0.0, pydantic 2.13.4, etc.)

---

## Smoke Test Results

| Command | Result |
|---|---|
| `keeper-manifest --version` | `keeper-manifest, version 0.1.0` — exit 0 ✓ |
| `keeper-manifest mcp serve --help` | Full help text shown — exit 0 ✓ |

---

## Architecture Notes

1. **Build backend**: `setuptools>=77.0` — supports PEP 508 `file:` direct references in `[project.optional-dependencies]`.
2. **Local path dep syntax used**: `keeper-manifest-mcp-server @ file:./keeper-manifest-mcp-server` — relative path from repo root. Works with pip ≥ 21.3 and setuptools ≥ 64. CONFIRMED WORKING.
3. **`mcp[cli]` resolves**: `mcp 1.27.1` (latest as of 2026-05-14) with `[cli]` extras (uvicorn, typer, starlette, sse-starlette, python-multipart). The mcp-server itself depends on `mcp>=1.0.0` (without `[cli]`); the root extra adds CLI tools for the `keeper-manifest mcp serve` launcher.
4. **No in-tree `keeper_manifest/mcp/` package created** — canonical architecture is SIBLING DISTRIBUTION at `keeper-manifest-mcp-server/`. The `file:` path dep wires it into the install without merging trees.
5. **`full` extra updated** to include `mcp`, so `pip install keeper-manifest[full]` gives everything.

---

## Caveats

- None. Local path dep resolved cleanly. No network-only packages; `mcp` was in the pip cache.
- Evidence log 341 has the full pip install output.
- Evidence log 342 has the smoke test output.

---

## Files Changed

| File | Change |
|---|---|
| `pyproject.toml` | +5 lines: `mcp` extra + updated `full` extra |
| `LLM_SCAFFOLD.md` | Migration section updated (Wave 2 table + install story + arch decisions) |
| `.internal/evidence/msp-lab/340-ee-pyproject-mcp-extra-2026-05-14.log` | Diff + rationale |
| `.internal/evidence/msp-lab/341-ee-venv-install-2026-05-14.log` | Full pip install log |
| `.internal/evidence/msp-lab/342-ee-venv-smoke-2026-05-14.log` | Smoke test output |
| `.internal/evidence/msp-lab/343-ee-pyproject-summary-2026-05-14.md` | This file |
