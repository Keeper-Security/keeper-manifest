# Typing Gate

Status: **measured gate with tracked regressions**. Active gate:
`python3 -m mypy keeper_manifest/`. Strict mode stays informational until this
gate is clean again.

## Active Gate

```bash
python3 -m mypy keeper_manifest/
```

Configuration source: `pyproject.toml`.

| Setting | Value |
|---|---|
| `python_version` | `3.11` |
| `check_untyped_defs` | `true` |
| `disallow_untyped_defs` | `true` |
| `strict_equality` | `true` |

## Typing Delta

| Checkpoint | Error count | Evidence |
|---|---:|---|
| Baseline | 34 | `QUAL-002`: migrate transformers, governance policy checks, enterprise API key model, integrations diffs, Commander mixin contracts, CLI Click typing. |
| Cleanup checkpoint | 0 | Commit `41abd9f`: `mypy 0 errors (304 source files clean)`. |
| Current verification | 18 | Local run on 2026-05-17: Python 3.14.5, mypy 2.0.0, 304 source files checked. |

T26 fix categories:

| Category | Result |
|---|---|
| **Transformer annotations** | `keeper_manifest/migrate/transformers/*` carries concrete return and parameter types for `build_file_plan` paths. |
| **Integration narrowing** | Events and identity diffs use typed casts instead of object-shaped tuples. |
| **Governance policy check** | `validate_policy` call shapes are narrowed before invocation. |
| **Enterprise API key model** | Literal/default typing mismatch is removed. |
| **Commander mixin contracts** | Cross-mixin references use `TYPE_CHECKING` protocols to avoid circular imports while keeping mypy aware of helper methods. |
| **CLI Click typing** | `keeper_manifest/cli/main.py` uses targeted ignore/narrowing around Click callback symbols. |

## Current Regressions

Current command output is **18 errors across 7 files**:

| File | Count | Bucket |
|---|---:|---|
| `keeper_manifest/cli/main.py` | 12 | `_PLAN_EMPTY_STATE_ATTRS` annotation, `PlanLoadBundle` family narrowing in `_dispatch_plan_changes`, and one optional callable path. |
| `keeper_manifest/providers/_commander_mixins/keeper_drive.py` | 1 | Optional Drive folder UID fallback assigned into a `str` variable. |
| `keeper_manifest/core/connection_profile_diff.py` | 1 | `int()` receives an optional port value before narrowing. |
| `keeper_manifest/core/enterprise_diff.py` | 1 | Email secondary-key path assigns `str | None` into `str`. |
| `keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py` | 1 | Optional TOTP record payload needs mapping narrowing before `.get`. |
| `keeper_manifest/providers/_commander_mixins/gateway_ha.py` | 1 | Dictionary comprehension key needs non-`None` narrowing. |
| `keeper_manifest/providers/_commander_mixins/workflow_epm.py` | 1 | `int()` receives an optional port value before narrowing. |

## Strict Mode

```bash
python3 -m mypy --strict keeper_manifest/
```

Strict mode is **deferred behind the active gate**. Re-measure strict after the
18 active-gate errors return to zero; otherwise the strict count mixes real
strict debt with baseline regressions.

## Next Closure Order

1. Narrow `PlanLoadBundle` members in `cli/main.py` with local asserts or typed
   dispatch helpers.
2. Fix the two optional-port conversions in connection-profile paths.
3. Normalize optional record payloads in Drive, enterprise diff, and MSP target
   admin bootstrap.
4. Re-run `python3 -m mypy keeper_manifest/` and update this page with the new
   count.

## See Also

- [Testing](../operations/testing.md) for the current gate list.
- [Dependency hygiene](dependency-hygiene.md) for type-checker dependency policy.
- [API stability](../api/stability.md) for public/internal typing expectations.
