# Typing Strict Mode Prep

Status: prep only; `mypy --strict` is not a CI gate yet.

## Active gate

```bash
python3 -m mypy keeper_manifest/
```

This runs with `disallow_untyped_defs = true` and `strict_equality = true`. The
suite is clean.

The full strict set was tried but rolled back because two flags exceeded the
"new errors per flag" threshold for this codebase:

- `warn_return_any` — fails inside Commander dynamic adapters.
- `warn_unused_ignores` — fails on optional-dependency ignore comments.

Both stay queued behind a typed-helper / typed-parser refactor.

## Strict run baseline

```bash
python3 -m mypy --strict keeper_manifest/
```

Latest result: 110 errors across 28 files.

## Top 10 current strict-mode violations

1. `keeper_manifest/cli/_live/runbook.py:163` — function parameter missing type annotation.
2. `keeper_manifest/cli/_live/runbook.py:177` — function parameter missing type annotation.
3. `keeper-manifest-drift-watch (sibling package):28` — bare `dict` needs type arguments.
4. `keeper-manifest-drift-watch (sibling package):226` — returns `Any` where `str | None` is declared.
5. `keeper-manifest-drift-watch (sibling package):232` — bare `dict` needs type arguments.
6. `keeper_manifest/cli/cmd_discover.py:13` — bare `dict` needs type arguments.
7. `keeper_manifest/cli/cmd_discover.py:24` — returns `Any` where `list[dict[Any, Any]]` is declared.
8. `keeper_manifest/cli/cmd_discover.py:52` — bare `dict` needs type arguments.
9. `keeper_manifest/cli/cmd_discover.py:103` — bare `dict` needs type arguments.
10. `keeper_manifest/cli/cmd_discover.py:104` — bare `dict` needs type arguments.

## Harder remaining work

The harder items are broader than one-line casts:

- `webui/server.py` and `webui/stream.py`: FastAPI decorators are untyped, so strict
  mode marks every endpoint untyped. Fix needs a local decorator-typing pattern or
  a targeted mypy override.
- `keeper_manifest.providers.commander_cli` controlled re-export pattern: mixins import helper
  attributes that are not explicit exports, causing `attr-defined` plus unused-ignore
  errors. Fix needs a typed helper module or explicit `__all__` / protocol cleanup.
- Commander mixins return `Any` through dynamic subprocess / Commander SDK adapters.
  Fix should introduce typed parser helpers instead of sprinkling casts.
- `keeper_manifest/core/schema.py`, `keeper_manifest/core/manifest.py`, and CLI JSON loaders
  return `Any` from `json.loads` / YAML parsing. Fix should centralize typed narrowing.
- `keeper_manifest/integrations/langchain.py` subclasses `BaseTool` imported as `Any` when
  LangChain stubs are absent. Fix needs an optional-dependency typing strategy.

## Adoption path

1. Keep current non-strict `python3 -m mypy keeper_manifest` gate.
2. Add `python3 -m mypy --strict` as an informational CI job allowed to fail.
3. Fix leaf modules until remaining errors are only web UI and Commander dynamic
   adapter families.
4. Add targeted mypy overrides for optional-framework modules where strict typing
   is not worth runtime complexity.
5. Flip the strict job to required only after the count is zero or the remaining
   overrides are explicitly documented.

## See also

- [Testing](../operations/testing.md) for the current mypy gate.
- [Dependency hygiene](dependency-hygiene.md) for type-checker dependency policy.
- [API stability](../api/stability.md) for public/internal typing expectations.
