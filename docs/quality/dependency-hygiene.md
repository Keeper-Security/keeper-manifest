# Dependency Hygiene

Scope:

- `keeper-manifest`
- `keeper-manifest-mcp-server`

Commands:

```bash
python3 -m pip list --outdated --format=json
make deptry
```

## Summary

| Repo | Ecosystem | Updates Applied | Removed | Notes |
|---|---|---:|---:|---|
| `keeper-manifest` | Python | 0 | 0 | Project deps already ranged except intentional pins. No unverified major bumps. |
| `keeper-manifest-mcp-server` | Python | 0 | 0 | Project deps already ranged (`mcp<2`, `pydantic<3`, `pyyaml<7`, dev `mypy<3`, `ruff<1`). |

## Compatible / patch updates within current ranges

The following updates are allowed by current version ranges; no project file
changes are required:

- `click` `8.3.2 -> 8.3.3`
- `certifi` `2026.2.25 -> 2026.4.22`
- `idna` `3.11 -> 3.13`
- `mcp` `1.27.0 -> 1.27.1`
- `pydantic` `2.13.1 -> 2.13.4`
- `pydantic_core` `2.46.1 -> 2.46.4`
- `types-jsonschema` `4.26.0.20260408 -> 4.26.0.20260508`
- `types-PyYAML` `6.0.12.20260408 -> 6.0.12.20260508`

## Intentional pins

- `keeper-manifest`: `keepercommander>=18.0,<19` — bounded for Commander
  contract compatibility.
- `keeper-manifest`: `ruff==0.15.10` — pinned to stabilize the self-hosted CI
  formatting gate.

## Queued major bumps

Trial branches are required before any of these merge:

| Package | Installed | Latest | Trial branch | Result |
|---|---:|---:|---|---|
| `cbor2` | 5.9.0 | 6.0.1 | `chore/bump-cbor2-6` | PASS — `pytest --benchmark-disable`, ruff, mypy all green. Awaits review. |
| `cryptography` | 46.0.7 | 48.0.0 | `chore/bump-cryptography-48` | PASS — same gates green. Awaits security review. |
| `mypy` | 1.20.1 | 2.0.0 | `chore/bump-mypy-2` | PASS — same gates green. Awaits typing review. |
| `paramiko` | 4.0.0 | 5.0.0 | `chore/bump-paramiko-5` | PASS after a related production audit-log fail-open fix. Investigate splitting that fix from the dependency bump. |

Other minor / zero-major updates queued behind changelog review:

- `librt` `0.9.0 -> 0.10.0`
- `ruff` `0.15.10 -> 0.15.12`
- `urllib3` `2.6.3 -> 2.7.0`

## Unused-dependency sweep

```bash
make deptry
```

Both repos are clean.

- `keeper-manifest`: direct runtime imports declared via core deps or named
  optional extras (`spiffe`, `slack`, `langchain`, `service`). Python 3.11+
  removed the `importlib_metadata` fallback; package-local `webui/tests` is
  excluded from the production-root scan.
- `keeper-manifest-mcp-server`: `pydantic` no longer declared directly; deptry
  treats both `dev` and `test` extras as development-only dependency groups.

The only deptry suppression is the existing `mcp` runtime-registration ignore.
A warn-only GitHub Actions workflow at `.github/workflows/deptry.yml` runs
`make deptry` with `continue-on-error: true` until the first review baseline.

## See also

- [Testing](../operations/testing.md) — main pytest, coverage, and performance commands.
- [API stability](../api/stability.md) — public/internal typing expectations.
