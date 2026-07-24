# SCAFFOLD — `keeper-manifest-webui/keeper_manifest_webui/`

## Purpose

Implementation package for the local browser-based front-end. A FastAPI app that subprocesses the `keeper-manifest` CLI and renders its JSON output in a Keeper-styled UI. The CLI remains the single source of truth for exit codes, redaction, and provider selection.

## Files

| File | Role |
|---|---|
| `__init__.py` | Re-exports `create_app` and `run` from `server`. |
| `__main__.py` | `python -m keeper_manifest_webui` entry; thin wrapper around `run`. |
| `server.py` | FastAPI app factory, timeouts, plan cache, CLI subprocess wiring. |
| `stream.py` | SSE streaming + local `/api/webui/history`. |
| `routers/` | Split route modules: lifecycle, manifests, migrate, cli, ops, assistant, metadata. |
| `routers/ops.py` | Blast-radius / graph / capability-dashboard / discover / export / adopt / vault-spec / capability-matrix. |
| `server.py` in-process | Opt-in `KEEPER_MANIFEST_WEBUI_INPROCESS=1` → Click CliRunner for blocking CLI calls. |
| `static/` | Vendored CSS/JS/images. See [`static/SCAFFOLD.md`](static/SCAFFOLD.md). |

## Public surface

| Symbol | Notes |
|---|---|
| `create_app()` | FastAPI factory; used by ASGI servers and tests. |
| `run()` | Convenience launcher used by `keeper-manifest webui` and the `keeper-manifest-webui` console script. |

## Where to land new work

| Change | Land here |
|---|---|
| New CLI invocation | Prefer `routers/*.py` + `server._run_keeper_manifest`; do not re-implement. |
| Offline analysis (blast/graph/families) | `routers/ops.py` may call pure `keeper_manifest.governance` / schema registry (no network). |
| New streaming view | `stream.py` + matching route; cover with `tests/test_stream*.py`. |
| New static asset / SPA view | `static/{index.html,app.js,styles.css}`; keep VIEW_TITLES honest. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| All Keeper interactions go through the CLI subprocess | available | no provider imports in `server.py`. |
| No raw secrets rendered to the browser | available | redaction handled by the CLI; tests assert the boundary. |
| Single port, single bind by default (localhost) | available | `run()` defaults; documented in `keeper-manifest-webui/README.md`. |
| CLI exit codes are surfaced unchanged | available | `server.py` route handlers reflect non-zero exit as HTTP 4xx/5xx with the original code. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Tests: [`../tests/SCAFFOLD.md`](../tests/SCAFFOLD.md)
- Static assets: [`static/SCAFFOLD.md`](static/SCAFFOLD.md)
- WebUI overview: [`../README.md`](../README.md)

## Reasoning notes

The "subprocess the CLI" rule is load-bearing: it's why the WebUI inherits redaction, capability gating, and provider selection for free. Resist the temptation to call `keeper_manifest.*` Python APIs directly from this package; doing so creates a second source of truth for the contract.
