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
selection — and quietly drift. First-class Ops views now cover
`discover` / `export` / `adopt --dry-run` / `orient`. Still CLI-only:
`drift-watch`, `refusal`, `panic-revoke`, `spiffe-verify`, `bootstrap-ksm`,
and `mcp`. The FastAPI backend invokes `keeper-manifest <subcommand>`
(preferring `--json` when available), parses the output, and forwards stdout /
stderr / exit code to the browser. Everything you see in the UI you can
reproduce on the shell.

### API-Only & Server-Only Endpoints

While the WebUI is primarily designed as a visual companion to the CLI, several endpoints are exposed programmatically but **not yet wired into the SPA frontend**. These are fully supported for automated workflows, third-party scripting, or external dashboard integration:

1. **Workspace Orientation (`GET /api/orient`)**: Returns detailed metadata about the current workspace folder, active provider configuration, environment paths, and Git repository metadata (if applicable).
2. **Advanced Migration Operations**:
   - `POST /api/migrate/apply`: Migration apply phase. **Defaults to dry-run**; live `--no-dry-run` requires the literal ack `"I understand"` (same gate as `/api/apply` and `/api/import`).
   - `POST /api/migrate/inject-sdk`: Injects SDK bootstrap imports/bindings into target repos.
   - `POST /api/migrate/bridge`: Bridges external secret stores into Keeper Manifest skeletons.

These endpoints enforce the exact same Bearer authentication and token checks as the visual SPA views. The CLI pin for Commander mutations remains **`keepercommander==18.0.13`** (parent package).

The trade-off is honest: every action pays a Python interpreter
startup + import cost (≈700 ms minimum), and we cannot reuse a Commander
session across calls. For an operator running Keeper Manifest on their laptop
this is fine. For a hosted multi-user surface, calling the SDK directly from
inside the FastAPI process would be the right next step. See *Roadmap*.

## Public UI Boundary

The repository ships the WebUI as the public interactive surface for v0.1.0.
Backstage plugin work was removed from this review surface until a product-owned plugin exists.

| Surface | Audience | Hosted by | Auth | Best for |
|---|---|---|---|---|
| `keeper-manifest` CLI | operators, agents, CI | local shell | environment | the source of truth |
| `keeper-manifest-webui` | a single operator on their laptop | `keeper-manifest webui` (or systemd unit) | loopback or bearer token | quick interactive sessions; demo / training |

Pick whichever fits the operator's day. The CLI is the contract; the WebUI is a convenience wrapper that **must not** drift from it.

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

### What you see right after boot

Once `keeper-manifest webui` is running on `127.0.0.1:8765` and you open the URL, the dashboard renders without any manifest selected. Only `/api/health` is auto-fetched — Doctor, manifest scan, and every action view are explicit user gestures.

![Dashboard immediately after boot — health card, workspace panel, quick-action cards, theme toggle and provider/folder topbar.](../docs/assets/webui/boot-sequence/01-dashboard-fresh-light.png)

*The dashboard on first paint. Provider defaults to `mock`, the Active Manifest chip is empty, and Doctor has not run yet.*

<details><summary>Dark mode</summary>

![Same dashboard in dark mode showing the gold accent on the Doctor Run button against the charcoal sidebar.](../docs/assets/webui/boot-sequence/01-dashboard-fresh-dark.png)

</details>

Click **Run** on the Doctor card to populate status discs:

![Doctor card after Run, status discs populated, exit-code reference collapsed below.](../docs/assets/webui/boot-sequence/02-dashboard-doctor-run-light.png)

*Doctor invokes `keeper-manifest doctor --json` and renders structured discs — no Rich table dumped into a `<pre>`.*

<details><summary>Dark mode</summary>

![Doctor card populated in dark mode.](../docs/assets/webui/boot-sequence/02-dashboard-doctor-run-dark.png)

</details>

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

## Bearer Token Configuration

The WebUI requires a bearer token for all API requests. This is intentionally
**not auto-seeded** from browser autofill for security reasons.

**Recommended setup:**
1. Store the token in Keeper Secrets Manager under a dedicated record
2. Inject it at container startup via environment variable:
   ```bash
   docker run -e KEEPER_MANIFEST_WEBUI_TOKEN="$(ksm secret get --uid <uid>)" ...
   ```
3. The token is then available to the WebUI server without client-side exposure

**Demo shortcut:** Pass `--dev-token <value>` flag (development only, never production).

### Workspace root

Manifest paths in the UI are resolved relative to the *workspace root*. By
default this is the directory you launched the server from. Override with:

```bash
KEEPER_MANIFEST_WORKSPACE=/path/to/checkout keeper-manifest webui
keeper-manifest webui --workspace /path/to/checkout
```

`KEEPER_MANIFEST_WEBUI_WORKSPACE` is still accepted for older launch scripts.

Path traversal is rejected; only `*.yaml` / `*.yml` / `*.json` files are
addressable.

### CORS

CORS is **off by default**. Same-origin requests from `http://127.0.0.1:8765`
do not need it. Enable only when the static assets are served from a different
origin than the API (uncommon):

```bash
KEEPER_MANIFEST_WEBUI_CORS_ORIGINS=https://ops.example keeper-manifest webui
```

Multiple origins are comma-separated. `Authorization` is **not** in the
default allow-headers list — exposing the master bearer to a CORS-allowed
third-party origin is a footgun. If your reverse-proxy setup genuinely needs
cross-origin authenticated calls, opt in explicitly:

```bash
KEEPER_MANIFEST_WEBUI_CORS_ALLOW_AUTH=1 \
  KEEPER_MANIFEST_WEBUI_CORS_ORIGINS=https://ops.example keeper-manifest webui
```

### Host header allow-list (DNS-rebinding mitigation)

The server rejects any request whose `Host` header is not in the loopback
allow-list (`127.0.0.1`, `localhost`, `::1`). This is a DNS-rebinding
mitigation: a malicious page that resolves its domain to `127.0.0.1` cannot
make authenticated cross-origin requests against the WebUI.

When the WebUI sits behind a reverse proxy, add the proxy's hostname:

```bash
KEEPER_MANIFEST_WEBUI_HOST_ALLOWLIST=ops.internal,manifest.corp.example \
  keeper-manifest webui --host 0.0.0.0 --insecure-bind --token "$TOKEN"
```

### Concurrent run cap

The streaming endpoint (`/api/run`) is limited to 4 concurrent
`keeper-manifest` subprocesses by default. Exceeding the cap returns HTTP 429.
Raise the cap for larger teams:

```bash
KEEPER_MANIFEST_WEBUI_MAX_ACTIVE_RUNS=8 keeper-manifest webui
```

Lower it to 1 if you share a single Keeper tenant across multiple WebUI
instances and want to serialise Commander sessions.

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


## AI Assistant

The WebUI now ships an **AI Assistant** view with two modes:

- **Mode A — in-app chat**: server-side LLM call using read-only assistant tools. It can inspect manifests, validate, plan, explain refusals, list families, and run **dry-run apply only**. It never performs a live apply or any other mutating action.
- **Mode B — connect your own MCP client**: no server LLM key required. The UI renders Keeper Manifest MCP tool availability, lists the exposed tools, and shows a copy-paste `mcpServers` snippet for Cursor or Claude Desktop.

### Assistant environment variables

```bash
KEEPER_MANIFEST_WEBUI_LLM_KEY=...              # required for Mode A only
KEEPER_MANIFEST_WEBUI_LLM_PROVIDER=anthropic   # or openai
KEEPER_MANIFEST_WEBUI_LLM_MODEL=claude-3-5-sonnet-latest
KEEPER_MANIFEST_WEBUI_LLM_BASE_URL=https://api.anthropic.com
```

Defaults:

- Provider defaults to `anthropic`
- Model defaults to `claude-3-5-sonnet-latest` for Anthropic and `gpt-4o` for OpenAI
- Base URL defaults to the provider's public API endpoint

If `KEEPER_MANIFEST_WEBUI_LLM_KEY` is unset, **Mode A stays disabled without error** and the assistant returns a friendly message pointing the operator to set the key or use **Mode B**.

### Assistant safety boundary

Mode A is intentionally constrained to:

- manifest inspection
- refusal and policy explanation
- validate
- plan
- dry-run apply
- family discovery / schema help

It does **not** register or call any live-apply or other mutating MCP / CLI path.

## Features

- **Dashboard** — structured `keeper-manifest doctor` (real status discs, not a Rich
  table dumped into a `<pre>`), workspace + auth state, quick-action cards,
  collapsible exit-code reference.
- **Manifests** — recursive list + in-browser editor. Save uses
  `PUT /api/manifest` and requires `KEEPER_MANIFEST_WEBUI_TOKEN` or
  `KEEPER_MANIFEST_WEBUI_ENABLE_WRITES=1`. Validate-on-save jumps to Validate.
- **AI Assistant** — natural-language manifest help. Mode A is server-side in-app chat with read/validate/plan/dry-run tools only; Mode B exports MCP client config for Cursor / Claude Desktop without any server LLM key.
- **Validate** — `keeper-manifest validate <path> --json [--online] [--emit-canonical]`.
  Renders summary tiles (family / mode / uid_refs / online) and a row of
  green stage pills. (No dependency-graph canvas on this view.)
- **Plan** — `keeper-manifest plan <path> --json [--allow-delete]`. Coloured chips are
  clickable filters; rows open a before/after drawer.
- **Diff** — structured field-level view from `plan --json` (CLI `diff` is
  text-only). Inline field tables + drill-down drawer.
- **Graph** — uid_ref edges extracted from plan JSON (not a live tenant graph).
- **Blast** — offline `governance.blast_radius` for one `uid_ref` in the active manifest.
- **Ops** — Discover / Export / Adopt dry-run / Orient against workspace paths.
- **Coverage** — installed schema families from `SCHEMA_RESOURCE_BY_FAMILY`.
- **History** — local streamed-run history (`GET /api/webui/history`).
- **Apply** / **Import** — defaults to `--dry-run`; live mutation gates — see [Apply (dry-run default)](#apply-dry-run-default).
- **Interactive CLI** — plan-class allowlist only; `apply` / `import` / `run` blocked (use Apply/Import views).
- **Migrate** — codebase credential scan — see [Migrate](#migrate).
- **Timeline** — workspace audit timeline — see [Timeline](#timeline).
- **Reports** — Commander-backed analytics with provider precondition — see [Reports](#reports).
- **Streaming** — long-running views expose a *stream output*
  checkbox that pivots the call to SSE. Live stdout/stderr lines, an
  elapsed-time counter, and a Cancel button (SIGTERM, then SIGKILL after
  5 s). Closing the page reaps the subprocess.
- **Dark mode toggle** — header button. Honors `prefers-color-scheme` on
  first load and persists the explicit choice in `localStorage`. Honors
  `prefers-reduced-motion` for animations.
- **Hash routing** — every view is bookmarkable; refresh restores
  context. Cmd/Ctrl+Enter triggers the active view's primary action.

### Boot sequence walkthrough

![Manifests tab after Scan completes, listing YAML and JSON manifests discovered recursively under the workspace examples subtree.](../docs/assets/webui/boot-sequence/03-manifests-scan-light.png)

*After you click **Scan** on `#manifests`, the UI lists every `*.yaml`, `*.yml`, and `*.json` found recursively under the workspace (defaulting to `examples/`).*

<details><summary>Dark mode</summary>

![Manifests scan results in dark theme with sidebar navigation visible.](../docs/assets/webui/boot-sequence/03-manifests-scan-dark.png)

</details>

![Manifests tab with acme-pam-baseline.yaml selected, YAML preview open, and Active Manifest chip pinned in the header.](../docs/assets/webui/boot-sequence/04-manifests-preview-active-light.png)

*Choosing `acme-pam-baseline.yaml` opens the preview pane and pins the Active Manifest chip in the top bar so later views reuse the same path.*

<details><summary>Dark mode</summary>

![Active manifest preview with syntax-highlighted YAML in dark mode.](../docs/assets/webui/boot-sequence/04-manifests-preview-active-dark.png)

</details>

![Validate tab after Validate finishes, showing summary tiles for family, mode, uid_refs, and online plus green stage pills.](../docs/assets/webui/boot-sequence/05-validate-result-light.png)

*`#validate` after **Validate** runs shows summary tiles for family, mode, uid_refs, and online, plus a row of green stage pills.*

<details><summary>Dark mode</summary>

![Validate summary tiles and stage pills rendered on the dark theme surface.](../docs/assets/webui/boot-sequence/05-validate-result-dark.png)

</details>

![Plan tab showing the changes table with coloured chip filters along the summary row.](../docs/assets/webui/boot-sequence/06-plan-result-light.png)

*`#plan` renders the changes table with coloured chip filters; a `cached` pill appears in the meta row when the 60-second plan cache serves the response.*

<details><summary>Dark mode</summary>

![Plan changes table with chip filters in dark mode.](../docs/assets/webui/boot-sequence/06-plan-result-dark.png)

</details>

### Apply (dry-run default)

![Apply tab in dry-run mode showing CLI-parity controls before live mutation is enabled.](../docs/assets/webui/views/08-apply-dry-run-light.png)

*Live mutation stays gated behind two acknowledgements — typing the literal `I understand` and a backend revalidation pass — before `--auto-approve` is appended.*

<details><summary>Dark mode</summary>

![Apply dry-run controls on dark surfaces with gold-accent primary actions.](../docs/assets/webui/views/08-apply-dry-run-dark.png)

</details>

### Migrate

![Migrate tab form for scanning a source tree path and generating migration outputs.](../docs/assets/webui/views/09-migrate-form-light.png)

*`#migrate` scans a path for hardcoded credentials and generates an output dir plus app-name plan; apply / inject-sdk / bridge remain server-side only today.*

<details><summary>Dark mode</summary>

![Migrate form fields and helper copy rendered in dark mode.](../docs/assets/webui/views/09-migrate-form-dark.png)

</details>

### Timeline

![Timeline tab showing audit entries with manifest filter chips and days-range slider.](../docs/assets/webui/views/10-timeline-empty-or-default-light.png)

*`#timeline` is an audit-log timeline over the workspace, with optional manifest filter and a days slider.*

<details><summary>Dark mode</summary>

![Timeline audit strip with filters on dark charcoal panels.](../docs/assets/webui/views/10-timeline-empty-or-default-dark.png)

</details>

### Reports

![Reports tab displaying the commander precondition banner above disabled inputs while mock provider is active.](../docs/assets/webui/views/11-reports-precondition-light.png)

*Mock provider triggers the precondition banner — reports require `provider=commander`. The form is intentionally non-actionable until the operator switches provider in the Settings drawer.*

<details><summary>Dark mode</summary>

![Reports precondition banner and muted form controls in dark mode.](../docs/assets/webui/views/11-reports-precondition-dark.png)

</details>

### Diff

![Diff tab presenting field-level deltas between manifest declarations and provider readback.](../docs/assets/webui/views/07-diff-result-light.png)

*`#diff` renders field-level diff between the manifest and the provider's current view.*

<details><summary>Dark mode</summary>

![Diff table highlighting additions and removals on dark surfaces.](../docs/assets/webui/views/07-diff-result-dark.png)

</details>

### Settings drawer

![Dashboard with Settings drawer open surfacing provider, folder UID, bearer token fields, and persistence hints.](../docs/assets/webui/views/12-settings-drawer-light.png)

*The Settings drawer is the only place the master bearer is exposed in the UI; provider, folder UID, and token live here and persist in `sessionStorage` (not `localStorage`).*

<details><summary>Dark mode</summary>

![Settings drawer fields overlaid on the dark dashboard chrome.](../docs/assets/webui/views/12-settings-drawer-dark.png)

</details>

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

## P2 platform flags

| Env | Effect |
|---|---|
| `KEEPER_MANIFEST_WEBUI_INPROCESS=1` | Blocking `/api/*` lifecycle calls use Click CliRunner in-process (no new Python process). Streaming `/api/run` still subprocesses. Dashboard health shows `CLI path: in-process`. |
| `KEEPER_MANIFEST_WEBUI_ENABLE_WRITES=1` or token | Enables Manifest editor Save (`PUT /api/manifest`). |

Vault Spec view: scan `keeper-manifest-spec.v1`, inspect entries, `pull --json` (default `--no-write`), jump to Plan.

Coverage view: family × dispatch / live-proof matrix from packaged schemas + repo `capability_audit` when available.

## Roadmap (known gaps)

These are tracked as future work:

- **Persistent Commander session** across in-process calls (today each invoke
  still bootstraps provider state; in-process mainly removes interpreter spawn).
- **Monaco / CodeMirror** editor (textarea editor ships; richer UX later).
- **Plan-and-apply-from-streamed-output.** Streamed plans render the
  chip+table view at completion; incremental rows would help large tenants.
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
│   ├── test_server.py         # blocking endpoint contract tests
│   ├── test_stream.py         # streaming + SSE endpoint tests
│   ├── test_static_assets.py  # bundled HTML/CSS/JS contract tests
│   ├── test_integration_smoke.py  # 10 smoke tests (mocked subprocess)
│   └── test_integration_full.py   # end-to-end tests (real CLI, @pytest.mark.integration)
└── README.md          # this file
```

## CLI integration (how clicks become argv)

Every button in the WebUI is a subprocess. [`WEBUI_CLI_INTEGRATION.md`](WEBUI_CLI_INTEGRATION.md) is the map from UI intent to the exact `keeper-manifest … --json` argv the backend invokes — read it when a click doesn't match what you'd type in your terminal. That doc walks through:

- The bearer-token flow (server-side preseeding → sessionStorage → Authorization header)
- The per-run stream-token design that keeps the master bearer out of access logs
- What Commander capabilities are exercised per stream kind
- The current gap list (no Commander session reuse, no multi-user, no manifest editor UI)
- The operator quick-start checklist for networked deployment

## Development

The frontend has no build step. Edit `static/index.html`, `static/styles.css`,
and `static/app.js` directly; reload the browser. Use `keeper-manifest webui --reload`
for backend changes.

The Python module is at `keeper_manifest_webui/server.py` (blocking endpoints + factory)
plus `keeper_manifest_webui/stream.py` (SSE + cancellation). Tests live in
`keeper-manifest-webui/tests/`. Run the normal suite with:

```bash
python3 -m pytest keeper-manifest-webui/tests/ -q
```

Run the full end-to-end suite (requires `keeper-manifest` CLI in PATH):

```bash
python3 -m pytest -m integration keeper-manifest-webui/tests/ -v
```
