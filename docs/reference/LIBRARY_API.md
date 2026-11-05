# Library API reference (Python)

This page gives the user-facing summary of the Python library API. The canonical contract - including the full signature list, deprecation policy, and stability guarantees - lives at [`LIBRARY_API.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/docs/reference/LIBRARY_API.md) and is the source of truth.

## How to import

Preferred:

```python
from keeper_manifest import api

manifest = api.load("path/to/manifest.yaml")
plan = api.plan(manifest, provider="mock")
```

Backward-compatible alias (Tier 1 stable):

```python
from keeper_manifest import shim
```

Both expose the same symbols; new code should prefer `keeper_manifest.api`.

## Stability tiers

| Tier | Surface | Contract |
|---|---|---|
| **Tier 1 - Stable** | `keeper_manifest.api`, `keeper_manifest.shim`, exports listed in `keeper_manifest.__all__` | SEMVER per [`SEMVER.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/docs/reference/SEMVER.md). No breaking changes within a major. |
| **Tier 2 - Best-effort** | Importable modules outside `__all__` (e.g. `keeper_manifest.core.*`, `keeper_manifest.providers.*`) | May change between minor releases. `CHANGELOG.md` documents material changes. |
| **Tier 3 - Internal** | Underscore-prefixed names, test helpers, MCP implementation modules | No stability guarantees. Subject to change without notice. |

Anything not in Tier 1 should be treated as internal unless you've accepted the cost of pinning to a specific minor version.

## Top-level stable exports

`keeper_manifest.__all__` is intentionally narrow:

```python
[
    "shim",
    "api",
    "VaultManifestV1",
    "SharingManifestV1",
    "KsmManifestV1",
    "PolicyManifestV1",
    "__version__",
]
```

Other modules remain importable by their full module path, but only the names above carry the Tier-1 stability promise.

## Common entry points

| Function | Purpose |
|---|---|
| `api.load(path)` | Parse a manifest file into a typed model (family-dispatched). |
| `api.validate(manifest)` | Run the validation stages described in [`VALIDATION_STAGES.md`](./VALIDATION_STAGES.md). |
| `api.plan(manifest, provider=...)` | Build a `Plan` against the configured provider. |
| `api.apply(plan, provider=..., dry_run=False)` | Apply a previously-built plan. |
| `api.diff(manifest, provider=...)` | Field-level diff between manifest and provider state. |
| `api.export(provider=..., scope=...)` | Snapshot provider state into a YAML manifest. |

The full signature list, parameter semantics, and return shapes are at [`LIBRARY_API.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/docs/reference/LIBRARY_API.md).

## Adjacent surfaces

- **CLI:** see [`CLI_REFERENCE.md`](./CLI_REFERENCE.md) - every `keeper-manifest` subcommand maps to a Tier-1 or Tier-2 API call.
- **JSON output:** see [`docs/api/stability.md`](../api/stability.md) - lifecycle commands use stable raw payloads; report/evidence commands use envelopes.
- **MCP server:** see [`docs/mcp/MCP_SERVER.md`](../mcp/MCP_SERVER.md) - the read+propose MCP tool surface is a separate stable contract.

## Deprecation policy

Tier-1 names follow standard deprecation: announce in `CHANGELOG.md` under "Deprecated", keep one minor release of overlap with a `DeprecationWarning`, remove in the following major. Tier-2 names get one minor of warning where practical. Tier-3 names may disappear in any release.
