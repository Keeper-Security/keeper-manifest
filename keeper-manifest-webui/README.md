# Keeper Manifest web UI

`keeper-manifest-webui` is the sibling distribution that provides the local
browser front-end for Keeper Manifest. Install it with
`pip install keeper-manifest-webui`; launch it with `keeper-manifest webui`,
`keeper-manifest-webui`, or `python -m keeper_manifest_webui`.

The UI is a *thin* wrapper around the `keeper-manifest` CLI: each action shells
out to the CLI and displays the redacted JSON or Rich output it already
produces. The bundled theme is Keeper-aligned: gold accent, charcoal sidebar,
off-white surfaces, and a dark-mode toggle. No external CSS or JavaScript
framework is used.

## Why a thin wrapper?

The CLI is the source of truth. Re-implementing the validate / plan / diff /
apply / import / report flows in a separate Python module would
duplicate exit-code semantics, redaction, capability gating, and provider
selection — and quietly drift. (Note: `keeper-manifest export`,
`keeper-manifest discover`, `keeper-manifest scan`,
`keeper-manifest drift-watch`, `keeper-manifest refusal`,
`keeper-manifest panic-revoke`, `keeper-manifest spiffe-verify`,
`keeper-manifest bootstrap-ksm`, and `keeper-manifest mcp` are deliberately NOT yet wired through the
web UI — see the roadmap section below.) Instead, the FastAPI backend invokes
`keeper-manifest <subcommand> --json`, parses the output, and forwards stdout /
stderr / exit code to the browser unchanged. Everything you see in the UI you can
reproduce on the shell.

The trade-off is honest: every action pays a Python interpreter
startup + import cost (≈700 ms minimum), and we cannot reuse a Commander
session across calls. For an operator running Keeper Manifest on their laptop
this is fine. For a hosted multi-user surface, calling the SDK directly from
inside the FastAPI process would be the right next step. See *Roadmap*.

## How does this relate to the Backstage plugin?

The repository also ships [`backstage-plugin-keeper-manifest/`](../backstage-plugin-keeper-manifest/) and [`backstage-plugin-keeper-manifest-backend/`](../backstage-plugin-keeper-manifest-backend/).
They are different surfaces with non-overlapping audiences:

| Surface | Audience | Hosted by | Auth | Best for |
|---|---|---|---|---|
| `keeper-manifest` CLI | operators, agents, CI | local shell | environment | the source of truth |
| `keeper-manifest-webui` | a single operator on their laptop | `keeper-manifest webui` (or systemd unit) | loopback or bearer token | quick interactive sessions; demo / training |
| `backstage-plugin-keeper-manifest` | dev teams, platform org | a Backstage instance | Backstage auth | a software-catalogue context tied to a service manifest |

Pick whichever fits the operator's day. The CLI is the contract; the other
two are convenience wrappers that **must not** drift from it.

## Install

```bash
pip install keeper-manifest-webui
```

This pulls in Keeper Manifest plus FastAPI and uvicorn.

## Run

Two equivalent entry points:

```bash
keeper-manifest webui --host 127.0.0.1 --port 8765
# or:
keeper-manifest-webui                                 # console script
# or:
python -m keeper_manifest_webui                       # module form
```

Open `http://127.0.0.1:8765` in your browser.

### Network exposure

By default the server **refuses** to bind to a non-loopback host. To expose
the UI to a network you must opt in twice:

```bash
keeper-manifest webui --host 0.0.0.0 --insecure-bind --token "$(openssl rand -hex 32)"
```

Without `--insecure-bind` the bind is rejected with a clear error. Without
`--token` (or `KEEPER_MANIFEST_WEBUI_TOKEN`) network exposure is also rejected — the
UI runs an authenticated session against your tenant, and unauthenticated
network exposure of `apply` is unacceptable. Even with both flags set, you
should put a reverse proxy with TLS in front.

### Workspace root

Manifest paths in the UI are resolved relative to the *workspace root*. By
default this is the directory you launched the server from. Override with:

```bash
KEEPER_MANIFEST_WEBUI_WORKSPACE=/path/to/checkout keeper-manifest webui
```

Path traversal is rejected; only `*.yaml` / `*.yml` / `*.json` files are
addressable.

### Per-endpoint timeouts

The blanket 120 s timeout on the v0.1 release was a sore spot for real
plans. Defaults are now:

| Endpoint | Default | Override |
|---|---|---|
| `validate` | 240 s | `KEEPER_MANIFEST_WEBUI_TIMEOUT_VALIDATE` |
| `plan` / `diff` | 600 s | `KEEPER_MANIFEST_WEBUI_TIMEOUT_PLAN`, `..._DIFF` |
| `apply` / `import` | 1800 s | `KEEPER_MANIFEST_WEBUI_TIMEOUT_APPLY`, `..._IMPORT` |
| `report` | 600 s | `KEEPER_MANIFEST_WEBUI_TIMEOUT_REPORT` |
| `doctor` | 30 s | `KEEPER_MANIFEST_WEBUI_TIMEOUT_DOCTOR` |
| `orient` | 15 s | `KEEPER_MANIFEST_WEBUI_TIMEOUT_ORIENT` |

For genuinely long runs against a busy tenant, prefer the **stream output**
checkbox on each view: SSE streaming has no fixed deadline and emits a
heartbeat every 10 s.

## Features

- **Dashboard** — structured `keeper-manifest doctor` (real status discs, not a Rich
  table dumped into a `<pre>`), workspace + auth state, quick-action cards,
  collapsible exit-code reference.
- **Manifests** — recursive list of `*.yaml` / `*.yml` / `*.json` under the
  chosen subtree (default `examples/`), live filter, family pill, file-size
  + size-formatted. Picking a manifest persists across views as the
  *Active manifest* topbar chip.
- **Validate** — `keeper-manifest validate <path> --json [--online] [--emit-canonical]`.
  Renders summary tiles (family / mode / uid_refs / online) and a row of
  green stage pills.
- **Plan** — `keeper-manifest plan <path> --json [--allow-delete]`. Coloured chips are
  clickable filters over the changes table. The `cached` flag surfaces a
  pill in the meta row when the result came from the 60 s plan cache.
- **Diff** — `keeper-manifest diff <path> [--allow-delete]`.
- **Apply** / **Import** — defaults to `--dry-run`. Live mutation requires
  the operator to (a) uncheck dry-run, (b) type the literal string
  `I understand`, *and* (c) the backend independently revalidates that
  literal before adding `--auto-approve`.
- **Reports** — `keeper-manifest report <kind> --json --sanitize-uids ...` covering the
  eight commander-provider reports. Disabled with a precondition banner
  when `provider != commander` (was: silent rewrite).
- **Streaming** — every long-running view exposes a *stream output*
  checkbox that pivots the call to SSE. Live stdout/stderr lines, an
  elapsed-time counter, and a Cancel button (SIGTERM, then SIGKILL after
  5 s). Closing the page reaps the subprocess.
- **Dark mode toggle** — header button. Honors `prefers-color-scheme` on
  first load and persists the explicit choice in `localStorage`. Honors
  `prefers-reduced-motion` for animations.
- **Hash routing** — every view is bookmarkable; refresh restores
  context. Cmd/Ctrl+Enter triggers the active view's primary action.

## Style language

Keeper-aligned tokens, all defined as CSS variables in
[`keeper_manifest_webui/static/styles.css`](keeper_manifest_webui/static/styles.css):

| Token | Light | Dark |
|-------|-------|------|
| Brand gold (primary action / focus) | `#ffc700` | `#ffc700` |
| Charcoal (sidebar / ink) | `#1a1a2e` | `#0a0a14` |
| Surface | `#ffffff` | `#181828` |
| Background | `#f6f7fa` | `#0e0e1a` |
| Link | `#1f3aa5` | `#ffd84a` |

The bundled SVG (`static/img/logo.svg`) is a gold "M" on a charcoal square.
It is brand-adjacent without copying Keeper Security's lock or key glyphs.

## Security posture

Stated honestly:

| Control | Strong against | Weak against |
|---|---|---|
| Loopback-only default + `--insecure-bind` gate | accidental LAN exposure | a deliberately-bound, token-less network deployment (operator footgun, but explicit) |
| Bearer token (`KEEPER_MANIFEST_WEBUI_TOKEN`) | passive sniffing on a single LAN; cross-origin requests | a determined attacker who can read `localStorage` or process env |
| Path-traversal guard + extension allow-list | `../etc/passwd` style probes | symlinked workspaces (caller-controlled) |
| Apply/import "I understand" ack | UI mis-clicks | `curl` users — this is a UX confirmation, not a security control |
| Constant-time token compare | timing oracles | nothing else; tokens are short by convention |
| Plan/diff JSON forwarded as-is | reading raw secrets (CLI redacts upstream) | upstream redaction bugs (the UI cannot detect them) |

For multi-user / production deployment, host this behind a reverse proxy
with TLS, mTLS or SSO, IP allowlists, and per-user audit logging. The
single-binary embedded auth is good enough for one-operator-on-their-laptop;
it is not good enough for a shared service.

## Roadmap (known gaps)

These are tracked as future work:

- **Native SDK calls** instead of subprocess. Would erase the per-call
  ≈700 ms interpreter startup and let us reuse a Commander session. Big
  lift; rewires the redaction + capability-gating contract path.
- **In-browser manifest editor.** A Monaco editor with live validation
  on save. PUT `/api/manifest` is already there server-side; the UI just
  doesn't expose it yet.
- **Per-view run history.** Each card replaces its previous result. A
  side-rail of recent runs (with re-load) would cost very little.
- **Plan-and-apply-from-streamed-output.** Right now streamed plans render
  the chip+table view at completion; we could render incrementally as
  changes arrive.
- **Service-worker offline mode + asset caching.** Cosmetic.

## Layout

```
keeper_manifest_webui/
├── __init__.py
├── server.py          # FastAPI app, subprocess wrapper, blocking endpoints
├── stream.py          # SSE streaming + cancellation
├── static/
│   ├── index.html     # SPA shell (no framework)
│   ├── styles.css     # Theming + components (CSS variables)
│   ├── app.js         # ES module — view router, fetch helpers, renderers
│   └── img/logo.svg   # Gold "M" on charcoal mark
├── tests/
│   └── test_server.py # 19 smoke tests against the FastAPI factory
└── README.md          # this file
```

## Development

The frontend has no build step. Edit `static/index.html`, `static/styles.css`,
and `static/app.js` directly; reload the browser. Use `keeper-manifest webui --reload`
for backend changes.

The Python module is at `keeper_manifest_webui/server.py` (blocking endpoints + factory)
plus `keeper_manifest_webui/stream.py` (SSE + cancellation). Tests live in
`keeper-manifest-webui/tests/test_server.py` and exercise the FastAPI factory via
`fastapi.testclient.TestClient`.
