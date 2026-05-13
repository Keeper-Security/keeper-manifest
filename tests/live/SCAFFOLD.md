# SCAFFOLD — `tests/live/`

## Purpose
Opt-in live tests for KSM, enterprise, SCIM, SPIFFE, workflow, EPM, SaaS rotation, and vault sharing paths.

## Files
| File | Role |
|---|---|
| `__init__.py` | Live test package marker. |
| `conftest.py` | Live markers, skips, and credential preflight fixtures. |
| `helpers.py` | Shared live-test helpers and cleanup utilities. |
| `test_*.py` | Opt-in live coverage modules; each must follow the live runbook cleanup rules. |

## Where new work lands
| Change | Land here |
|---|---|
| New live coverage | `test_<area>_live.py`; require explicit live marker and cleanup. |
| Shared helper | `helpers.py`; never echo credentials. |
| Fixture/preflight | `conftest.py`; default CI must skip without creds. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../_fakes/SCAFFOLD.md`](../_fakes/SCAFFOLD.md), [`../../scripts/smoke/SCAFFOLD.md`](../../scripts/smoke/SCAFFOLD.md), `docs/live-proof/` (regenerated against a live tenant; not in this initial drop)

