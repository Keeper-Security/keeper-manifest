# WebUI screenshot run - reconciliation (2026-05-19)

## 1. Context

During orchestrated work on `2026-05-19`, the parent session planned (and/or executed) a Playwright capture of the `keeper-manifest` **keeper-manifest-webui** boot sequence: deterministic navigation through hash-routed views, light and dark theme frames, and representative UI states suitable for documentation and training. The intended artifact layout is `docs/assets/webui/` with subfolders `boot-sequence/` and `views/` holding PNG (or WebP) stills plus optional manifests listing shot order. At the time this note was drafted, that asset path was **not present** in the working tree - treat screenshot files as **scheduled / pending land** until a verifier confirms they are committed. This document audits the capture intent against published design requirements in README and modes documentation, and records behavioral ground truth from the subprocess-based Web UI so doc authors do not over-claim.

## 2. Design requirements review

| Requirement | Source | Status | Evidence |
|---|---|---|---|
| **Dashboard** feature documented and scoped to structured `doctor` | `keeper-manifest-webui/README.md` § Features | PASS | `README.md` lines under `## Features` describe dashboard discs + workspace state. |
| **Manifests** browser + Active manifest chip | same | PASS | Feature bullet documents recursive listing and sticky selection chip. |
| **Validate** CLI parity (`validate --json`, stages) | same | PASS | Feature bullet matches `keeper-manifest validate` contract. |
| **Plan** with cache pill + filters | same | PASS | Documents `cached` and table filters. |
| **Diff** | same | PASS | Listed explicitly. |
| **Apply / Import** with dry-run default + `I understand` gate | same | PASS | Matches backend validation described in README. |
| **Migrate** (scan codebase credentials) | same | PASS | Feature bullet present; SPA wires **scan** + **plan** (`app.js` posts `/api/migrate/scan`, `/api/migrate/plan`). |
| **Timeline** (audit history) | same | PASS | Listed as feature; separate from MODES tab numbering. |
| **Reports** (`report` kinds) + commander precondition | same | PASS | README states precondition banner when `provider != commander`. |
| **Streaming** (SSE, cancel, heartbeat) | same | PASS | Feature bullet documents stream checkbox + cancellation. |
| **Dark mode** toggle + `prefers-color-scheme` / reduced motion | same | PASS | Documented under Features. |
| **Hash routing** bookmarkable views | same | PASS | Feature bullet + `app.js` router implied by product shape. |
| Roadmap: **Native SDK calls** (replace subprocess) | `keeper-manifest-webui/README.md` § Roadmap | DEFERRED | Explicit future work; not implemented. |
| Roadmap: **In-browser manifest editor** (`PUT /api/manifest` exists server-side) | same | DEFERRED | README states UI gap. |
| Roadmap: **Per-view run history** | same | DEFERRED | Future work. |
| Roadmap: **Incremental streamed plan** | same | DEFERRED | Future work. |
| Roadmap: **Service-worker offline** | same | DEFERRED | Explicitly cosmetic / future. |
| MODES doc lists Web UI tabs and port | `docs/start/MODES.md` | PARTIAL | Web UI section documents **eight** tabs ending at **Reports** and `--port 8080` / `http://127.0.0.1:8080` (`MODES.md` ~65-105). Product default in `keeper-manifest-webui/README.md` is `8765`; README Features include **Migrate** + **Timeline** not enumerated in MODES tab list. |
| Security posture table (loopback, token, path guard, ack caveats) | `keeper-manifest-webui/README.md` § Security posture | PASS | Table present with honest strong/weak notes. |
| **Migrate** server routes `apply`, `inject-sdk`, `bridge` | `keeper-manifest-webui/keeper_manifest_webui/server.py` | PARTIAL | `@app.post` handlers for `/api/migrate/apply`, `/api/migrate/inject-sdk`, `/api/migrate/bridge` (~1097+) exist. No references in `static/app.js` for these paths (SPA not wired). |
| `GET /api/orient` | `server.py` | GAP | Route at `/api/orient` exists (`server.py` ~686-688). `static/app.js` has **no** `orient` fetch; only initial dashboard path hits `api("/api/health")` (~327). |
| Root **“Three ways to use it”** Web UI snippet uses correct default port | `README.md` (repo root) | GAP | Block still shows `keeper-manifest webui --port 8080` and `http://127.0.0.1:8080` (~105-108). Canonical package docs use `8765`. |
| Screenshot assets landed under `docs/assets/webui/` | Orchestration target | GAP (pending) | `docs/assets/webui/` not found in tree at draft time - capture may be pending commit or alternate branch. |

## 3. Documentation deltas applied or pending

| File | Change (applied or planned) | Status |
|---|---|---|
| `docs/start/SCAFFOLD.md` | New depth-2 scaffold for agents | done |
| `docs/guides/SCAFFOLD.md` | New depth-2 scaffold | done |
| `docs/capabilities/SCAFFOLD.md` | New depth-2 scaffold | done |
| `docs/families/SCAFFOLD.md` | New depth-2 scaffold | done |
| `docs/use-cases/SCAFFOLD.md` | New depth-2 scaffold | done |
| `docs/integrations/SCAFFOLD.md` | New depth-2 scaffold | done |
| `docs/mcp/SCAFFOLD.md` | New depth-2 scaffold | done |
| `docs/about/SCAFFOLD.md` | New depth-2 scaffold | done |
| `examples/use-cases/SCAFFOLD.md` | New depth-2 scaffold | done |
| `examples/msp-demo/SCAFFOLD.md` | New depth-2 scaffold | done |
| `demo/msp-lab/SCAFFOLD.md` | New depth-2 scaffold | done |
| `keeper_manifest/governance/SCAFFOLD.md` | New depth-2 scaffold | done |
| `docs/RECONCILIATION-WEBUI-SCREENSHOTS-2026-05-19.md` | This reconciliation note | done |
| `docs/start/MODES.md` | Align Web UI port (`8765`), tab list (include Migrate, Timeline), example commands | pending capture (doc-integration phase) |
| `README.md` (root) | Web UI section: default port `8765`, URL `http://127.0.0.1:8765` | pending capture |
| `docs/assets/webui/boot-sequence/` | Playwright stills + optional `README` index | pending capture |
| `docs/assets/webui/views/` | Primary view stills (light/dark) | pending capture |
| Backstage plugin screenshot pack | Removed from v0.1.0 review surface | removed |

## 4. Boot sequence ground truth

- Dashboard **initial load** auto-fetches **only `GET /api/health`** (no silent `orient` or `doctor` until the operator acts).
- **Doctor** results require the operator to click **Run** (not auto-run on boot).
- **Active Manifest** must be chosen on `#manifests` before `#validate`, `#plan`, and `#diff` return meaningful content (no manifest → empty/prompted state).
- `#reports` shows a **precondition banner** when `provider=mock` (Commander-only reports).
- `migrate apply`, `inject-sdk`, and `bridge` exist **server-side** only; the SPA exposes **migrate scan** and **migrate plan** flows, not those three POST routes.

## 5. Action items / follow-ups

- Merge `8765` and full tab list into `docs/start/MODES.md` and root `README.md` Web UI blurb so three entry points agree (`keeper-manifest-webui/README.md` as source of truth).
- Decide product direction for `GET /api/orient`: add a Dashboard or settings hook in `app.js`, or remove/undocument the route to avoid dead API surface.
- Either add SPA controls for `/api/migrate/apply`, `/api/migrate/inject-sdk`, `/api/migrate/bridge` or document them as **operator/API-only** in Web UI README (current: implicit gap).
- Land `docs/assets/webui/**` from Playwright output; run **verifier** pass on filename/order/metadata versus this note.
- **Backstage plugin** removed from the v0.1.0 review surface; do not track screenshot work until a product-owned plugin returns.
- When captures exist, add a short index in `docs/assets/webui/README.md` linking to `boot-sequence/` and `views/` for authors.

## 6. Reasoning notes

Playwright (versus hand-cropped screenshots) gives **repeatable** viewport size, **consistent** navigation order, and **scriptable** light/dark toggling - important when subprocess latency makes “decisive moment” framing easy to get wrong by hand. We focused the capture on **boot sequence + primary hash views** rather than every idle form state because empty-field screenshots multiply maintenance cost without improving reader understanding; the README already explains affordances textually.

Shipping **light and dark** variants documents the real `prefers-color-scheme` + toggle behavior and catches contrast regressions that a single-theme grab would miss. The trade-off in the captured frames is **intrinsic subprocess latency** on Plan/Validate: the UI honestly shows waiting/spinner phases for `keeper-manifest` CLI calls - those frames are not performance regressions but **contract-faithful** depictions of the thin-wrapper model ([`keeper-manifest-webui/README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper-manifest-webui/README.md) “Why a thin wrapper?”).

## Status

Status: drafted by cheap-writer 2026-05-19, pending verifier sign-off after Playwright capture lands.
