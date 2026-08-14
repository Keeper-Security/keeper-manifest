# SCAFFOLD - webui

This scaffold explains what this directory contains and where related work should land.

## Purpose

This top-level package is the optional browser UI for Keeper Manifest. It is the `keeper-manifest-webui` sibling distribution and a thin FastAPI/static frontend around the `keeper-manifest` CLI so interactive users can validate, plan, diff, apply, import, and run reports without duplicating lifecycle semantics.

## Key files

| File | Role |
|---|---|
| `server.py` | FastAPI app factory, auth/host checks, manifest file APIs, CLI subprocess endpoints, and app runner. |
| `stream.py` | SSE subprocess streaming, cancellation, per-run tokens, and concurrency limits. |
| `static/index.html` | Browser shell. |
| `static/app.js` | Client router, API calls, rendering, and event handlers. |
| `static/styles.css` | Keeper-aligned theme tokens (`--brand-gold`, charcoal ink/sidebar, off-white/dark surfaces, gold focus ring) and responsive layout. |
| `static/img/logo.svg` | Gold "M" on charcoal square, used by the sidebar brand block and favicon. |
| `tests/test_server.py` | FastAPI factory and safety smoke tests. |
| `tests/test_static_assets.py` | Static HTML/CSS/JS branding, accessibility, and UX-state contract checks. |
| `README.md` | Operator runbook and web UI behavior notes. |

## Relationships

**Imported by:** `keeper-manifest webui`, `keeper-manifest-webui` console script, `python -m keeper_manifest_webui`, tests, and optional webui installs.

**Imports from:** FastAPI/uvicorn, `keeper_manifest.core.resource_limits`, and the `keeper-manifest` CLI via subprocess.

## Entry points for agents

When you need backend behavior -> start at `server.py:create_app`.

When you need streaming behavior -> start at `stream.py:register_streaming_routes`.

When you need frontend interaction -> start at `static/app.js:init`.

When you need styling -> start at `static/styles.css` variables.

When you need logo/brand mark behavior -> start at `static/img/logo.svg`.

## Do NOT touch without review

- Host-header and loopback/token gates - these prevent unsafe network exposure.
- Apply acknowledgement logic - live mutation must require explicit operator intent.
- Manifest path resolution - traversal defenses are part of the safety boundary.
- Streaming cancellation/reaping - orphaned subprocesses can mutate or leak output.

## Design requirements check

| Requirement | Status | Notes |
|---|---|---|
| Thin wrapper over CLI contract | PASS | Backend shells out to `keeper-manifest` instead of reimplementing semantics. |
| Safe default bind/auth posture | PASS | Non-loopback requires opt-in and token. |
| Interactive long-run support | PASS | SSE streaming and cancel are implemented. |
| Keeper-aligned local theme | PASS | CSS variables use gold accent, charcoal sidebar, off-white surfaces, and dark-mode overrides without external frameworks. |
| Multi-user hosted readiness | PARTIAL | README says hosted use would need deeper design. |

## Test coverage (as of deep-audit v0.2.2)

| Module | Before audit | After audit | Δ |
|---|---|---|---|
| `stream.py` | 98% | **100%** | +2% |
| `server.py` | 91% | **100%** | +9% |
| `__init__.py` | 100% | **100%** | — |
| **Total** | **93%** | **100%** | **+7%** |

Tests added: 29 new tests (154 total in webui test suite, excluding integration tests).

## Frontend audit (deep-audit v0.2.2)

| Feature | Status | Evidence |
|---|---|---|
| Apply ack dialog — "I understand" literal required | PRESENT | `app.js:667-669`; `index.html #applyAckInput` |
| Cancel button — visible during streaming, calls `POST /api/run/{id}/cancel` | PRESENT | `app.js:752-856` (`cancelBtn.hidden`, `cancelBtn.onclick`) |
| Error toast on 500/timeout | PRESENT | `app.js:11,102-104` — `api()` surfaces non-2xx as toast |
| Dark mode toggle — `data-theme` on `<html>` | PRESENT | `app.js:275-278`; `index.html:102 #themeToggle` |

No frontend gaps found. No fixes required.

## Reasoning notes

The UI is intentionally convenience, not a new automation authority. Keeping it CLI-backed means exit codes, redaction, and provider behavior stay aligned with the command surface that agents and operators already trust.
