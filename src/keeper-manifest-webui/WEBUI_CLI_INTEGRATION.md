# WebUI ↔ CLI integration

> Every button in the WebUI is a subprocess. This page is the map from UI intent to the exact `keeper-manifest … --json` argv the backend invokes - read it when a click doesn't match what you'd type in your terminal.

## Overview

The Keeper Manifest WebUI provides a browser front-end for the `keeper-manifest` CLI.
WebUI ↔ CLI integration covers three things: how the WebUI authenticates operators via
bearer token (`KEEPER_MANIFEST_WEBUI_TOKEN`), how it streams long-running CLI operations
over Server-Sent Events (SSE), and where the boundary is between what the WebUI
can do today and what requires a live Commander session.

---

## Bearer Token Flow

The WebUI secures every `/api/*` endpoint with an optional bearer token. Configure
it before launch; operators then supply it through the login form, an
`Authorization: Bearer ...` header, or an explicit `?token=` launch URL when an
RBI flow needs per-launch bootstrap.

### Server-side setup (operator)

```bash
# Loopback (laptop) - bearer token is optional but recommended:
KEEPER_MANIFEST_WEBUI_TOKEN="$(openssl rand -hex 32)" keeper-manifest webui

# Networked (behind a reverse proxy) - bearer token is mandatory:
keeper-manifest webui \
  --host 0.0.0.0 \
  --insecure-bind \
  --token "$(openssl rand -hex 32)"
```

### How the token reaches the browser

When `KEEPER_MANIFEST_WEBUI_TOKEN` is set, the server requires bearer auth for
protected `/api/*` endpoints but does **not** inject the master bearer into the
HTML shell. Operators can enter the token in the login form, send it via an
`Authorization: Bearer <token>` header, or use an explicit `?token=` launch URL
when a tightly-scoped RBI bookmark must bootstrap the session.

`app.js` stores any operator-supplied token in `sessionStorage` (not
`localStorage`, so it never persists across sessions). Every subsequent
`/api/*` fetch carries:

```
Authorization: Bearer <token>
```

The master bearer never appears in unauthenticated HTML. If a launch URL uses
`?token=`, the app strips that query param from the address bar after it seeds
`sessionStorage`. The SSE stream URL uses a separate per-run token (see below).

### Request flow

```
Browser                      FastAPI (server.py)          keeper-manifest CLI
  │                               │                              │
  ├── GET /api/orient ────────────►                              │
  │    Authorization: Bearer xxx  │                              │
  │                    _require_token() → 401 if wrong/missing   │
  │                               │                              │
  │                    ◄──────────┤ 200 CommandResult            │
  │                               ├── subprocess.run(...) ──────►│
  │                               │◄── stdout/stderr/exit_code ──┤
```

### Constant-time comparison

`_require_token()` in `server.py` uses `hmac.compare_digest` for bearer (and
Basic-password) token checks so comparison time does not leak prefix matches.
This prevents timing-oracle attacks that would let an attacker enumerate the
token one byte at a time.

---

## Streaming endpoint (SSE)

Long-running operations (plan on a large tenant, apply, validate --online) block
the browser for tens of seconds if run synchronously. The streaming layer avoids
this with three endpoints:

| Endpoint | Method | Auth |
|---|---|---|
| `/api/run` | POST | master bearer (`Authorization: Bearer`) |
| `/api/run/{id}/stream` | GET | per-run `stream_token` query param (or master bearer in header) |
| `/api/run/{id}/cancel` | POST | master bearer |

### Why a separate stream token?

`EventSource` (the browser's SSE API) cannot send custom headers. Putting the
master `KEEPER_MANIFEST_WEBUI_TOKEN` in the URL query string would expose it in:
- uvicorn / nginx access logs
- browser developer-tools network history
- reverse-proxy request logs

Instead, `POST /api/run` returns a single-use `stream_token` (64 hex chars,
32 bytes of `secrets.token_hex`). That token gates only this run's SSE stream
and is valid only as long as the run is in the registry (up to 5 minutes after
exit). The master bearer is never in any URL.

### What the streaming argv builder does

`server._km_streaming_args_for(kind, payload)` is the central argv builder for
streaming operations. It accepts a kind string (`"validate"`, `"plan"`, `"diff"`,
`"apply"`, `"import"`) and the request body, validates them through the same
Pydantic models as the blocking endpoints, resolves the manifest path through
the same traversal guard, and returns the `keeper-manifest <subcommand> ...` argv
ready for `subprocess.Popen`. Both blocking endpoints and the streaming endpoint
route through this function, so the argument logic cannot drift between the two
modes.

```python
# server.py - registered in create_app():
_stream.register_streaming_routes(
    app,
    auth=auth,
    run_km_args=_km_streaming_args_for,   # < - the dispatch builder
    registry=_runs,
    timeout_for=_timeout_for,
)
```

### Streaming lifecycle

```
POST /api/run  {"kind": "plan", "body": {...}}
  │
  ├── _km_streaming_args_for("plan", body)  → argv
  ├── subprocess.Popen([keeper-manifest, --provider, mock, plan, ...])
  ├── asyncio.create_task(_pump_process(run))
  └── returns {"run_id": "...", "stream_token": "..."}

GET /api/run/{id}/stream?stream_token=<per-run-token>
  │
  ├── _stream_events(run, request) [async generator]
  │   ├── SSE: event: status  data: {"status": "started"}
  │   ├── SSE: event: line    data: {"stream": "stdout", "text": "..."}   (repeated)
  │   ├── SSE: event: line    data: {"stream": "stderr", "text": "ERR ..."}  (repeated)
  │   ├── SSE: event: status  data: {"status": "heartbeat"}  (every 10s, while running)
  │   └── SSE: event: result  data: {"exit_code": 0, "duration_ms": ...}
  └── stream closes when subprocess exits or client disconnects

POST /api/run/{id}/cancel
  └── SIGTERM → wait 5s → SIGKILL if still running
```

### Concurrency cap

A process-global `asyncio.Semaphore` (default 4, override via
`KEEPER_MANIFEST_WEBUI_MAX_ACTIVE_RUNS=N`) prevents spawning more `keeper-manifest`
subprocesses than Commander can handle. `POST /api/run` returns HTTP 429 when
the cap is saturated. Permits are released when `_pump_process` finishes or when
`/api/run/{id}/cancel` is called.

---

## Commander Capabilities Used via the Streaming Endpoint

Every streaming kind maps to a `keeper-manifest` subcommand that may call Commander:

| Stream kind | CLI subcommand | Commander session |
|---|---|---|
| `validate` | `keeper-manifest validate <path> --json` | offline (schema only) or online (`--online`) |
| `plan` | `keeper-manifest plan <path> --json` | required for `commander` provider |
| `diff` | `keeper-manifest diff <path>` | required for `commander` provider |
| `apply` | `keeper-manifest apply <path> [--auto-approve\|--dry-run]` | required for `commander` provider |
| `import` | `keeper-manifest import <path> [--auto-approve\|--dry-run]` | required for `commander` provider |

With `provider=mock`, all operations run fully offline - no Commander credentials
are needed. This is the default in the UI and the right choice for plan/validate
previews and CI pipelines.

---

## Current WebUI ↔ CLI integration status

The WebUI covers the full operator loop:

- validate → plan → diff → apply → import
- Streaming output with live stdout/stderr, heartbeats, and cancellation
- Bearer-token auth with server-side preseeding (no manual copy-paste)
- Per-run stream tokens (master bearer never in any URL)
- DNS-rebinding mitigation via Host header allow-list
- Constant-time token comparison

---

## Gaps That Remain

These are gaps between what the WebUI provides today and what a full Keeper Manifest
operator deployment would want. They are tracked as future work in the README
roadmap.

### No live Commander session reuse

Each `keeper-manifest` subprocess starts a fresh Commander session. On large
tenants this means:

- ~700 ms Python interpreter startup per call
- A new Keeper login handshake per call (TOTP + device verify round-trip)
- No shared in-memory record cache across calls

**Fix:** Call the SDK directly from inside the FastAPI process (see README roadmap,
"Native SDK calls"). This is a bigger lift because it rewires the redaction and
capability-gating contract path.

### CLI surfaces - wired vs experimental

**Wired as dedicated routes:** `export`, `discover`, migrate `scan`/`plan`/`apply`
(apply is dry-run by default and requires the same `"I understand"` ack as
`/api/apply` for `--no-dry-run`), `adopt` (always dry-run), graph/blast/coverage,
vault-spec, capability dashboard.

**Still CLI-primary / experimental in OpenAPI:** `drift-watch`, `refusal`,
`panic-revoke`, `spiffe-verify`, `bootstrap-ksm`, and full `mcp` serve. Some can
be reached via Interactive CLI or `/api/run` when allowed; mutating interactive
verbs `apply`/`import`/`run` stay blocked.

### No multi-user / per-session auth

The WebUI is designed for a single operator. All authenticated requests share
one `KEEPER_MANIFEST_WEBUI_TOKEN`. There is no per-user session, no role-based
access control, and no audit log at the WebUI layer. For multi-user deployment,
put the WebUI behind a reverse proxy with SSO and per-user audit logging (see
README, security posture table).

### In-browser manifest editor

`PUT /api/manifest` is implemented (atomic write, traversal guard, extension
allow-list). The SPA Manifests view can Save when writes are enabled **and** a
bearer token is configured (`KEEPER_MANIFEST_WEBUI_ENABLE_WRITES=1` alone is
rejected at startup without `KEEPER_MANIFEST_WEBUI_TOKEN`). Monaco remains a
future enhancement; the current editor is a textarea.

---

## Operator Quick-Start Checklist

1. Install: `pip install keeper-manifest-webui`
2. Generate a token: `TOKEN=$(openssl rand -hex 32)`
3. Launch (loopback): `KEEPER_MANIFEST_WEBUI_TOKEN="$TOKEN" keeper-manifest webui`
4. Open `http://127.0.0.1:8765` - the token is pre-seeded; no manual entry needed.
5. For networked deployment: add `--host 0.0.0.0 --insecure-bind --token "$TOKEN"`,
   then put a TLS-terminating reverse proxy in front and set
   `KEEPER_MANIFEST_WEBUI_HOST_ALLOWLIST=your.proxy.hostname`.
6. Verify the Dashboard shows all green checks in the doctor panel.
7. Pick a manifest from the Manifests view, run Plan, review, then Apply with the
   `I understand` confirmation.
