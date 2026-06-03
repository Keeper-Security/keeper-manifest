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

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../keeper_manifest_webui/static/SCAFFOLD.md`](../keeper_manifest_webui/static/SCAFFOLD.md), [`../../tests/SCAFFOLD.md`](../../tests/SCAFFOLD.md)
