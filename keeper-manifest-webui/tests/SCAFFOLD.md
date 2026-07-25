# SCAFFOLD — `webui/tests/`

## Purpose
Web UI unit tests for server guardrails, streaming behavior, and route responses.

## Files
| File | Role |
|---|---|
| `__init__.py` | Test package marker. |
| `test_server.py` | Server, SSE token, DNS rebind, and manifest write hardening coverage. |
| `test_static_assets.py` | Static UI contract checks for Keeper branding, theme CSS, a11y names, empty/error states, and module entrypoint. |

## Where new work lands
| Change | Land here |
|---|---|
| Server regression | `test_server.py`; keep tests offline and temp-dir scoped. |
| Static UI regression | `test_static_assets.py`; prefer parser/string checks over browser dependencies. |
| New web module | Add sibling `test_<area>.py` only after behavior leaves `server.py`. |

## Offline / dogfood expectations

- WebUI pytest uses **mock** provider + faked ``_run_keeper_manifest`` (or real CLI only in ``test_integration_full.py`` when ``keeper-manifest`` is installed). No live tenant.
- ``POST /api/plan`` and structured ``POST /api/diff`` treat CLI **exit code 2** as success-with-deltas (changes pending), not a product failure — see ``test_create_app_char.py::test_lifecycle_endpoints_return_current_command_result_shape``.
- Root ``scripts/smoke/smoke.py`` is **live vault/PAM** matrix only; it is not a WebUI dogfood wrapper. Do not expect smoke scenarios to exercise Graph/Ops/Coverage views.

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../keeper_manifest_webui/static/SCAFFOLD.md`](../keeper_manifest_webui/static/SCAFFOLD.md), [`../../tests/SCAFFOLD.md`](../../tests/SCAFFOLD.md)
