# Keeper Manifest v0.1.0 — Reviewer Guide

**Maintained by Keeper Security Engineering** · Pre-release · MIT License

You have fifteen minutes and a laptop — that's enough to prove Keeper Manifest isn't slides.

Pick a review path below, run the mock loop first (no vault login, no Keeper Commander session), then optionally point `--provider commander` at the lab tenant we used for the live proofs. The same three commands — `validate`, `plan`, `apply` — drive both paths; the only thing that changes is whether `apply` mutates anything.

---

## What this is

Keeper Manifest is a declarative control plane for Keeper tenants. Operators write YAML describing the desired state of their vault records, PAM environments, KSM apps, enterprise structure, MSP topology, and the other registered manifest families — **58** total (see [`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) for the authoritative list). The tool validates, diffs, and applies those declarations through Keeper Commander **18.0.13** (published pin) — with every change starting as a human-readable plan. Post-tag `upstream/release` surfaces (tree JSON share ACLs, etc.) are probe-gated; see [`docs/capabilities/COMMANDER_RELEASE_BRANCH_DELTA.md`](docs/capabilities/COMMANDER_RELEASE_BRANCH_DELTA.md).

```
YAML manifest  →  validate  →  plan (diff)  →  apply (via Commander)
```

**It is not a Terraform competitor.** It wraps Commander. The Terraform provider is read-only KSM; this is operator-facing GitOps for the entire Keeper surface.

---

## Five-minute orientation

```bash
# Install
pip install -e ".[dev]"

# Validate a manifest (offline)
keeper-manifest validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml

# Preview changes (mock provider — no network required)
keeper-manifest plan examples/use-cases/pam-administrator/acme-pam-baseline.yaml --provider mock

# Apply against live tenant
keeper-manifest apply manifests/pam-baseline.yaml --provider commander --folder-uid <UID>

# Launch local WebUI
keeper-manifest webui
# → http://127.0.0.1:8765  (bearer token printed to stderr)
```

Health check:
```bash
keeper-manifest doctor
```

---

## High-Scale Optimization & API Defense Layer

Commander-backed tenants hit **Keeper Enforcement API throughput on the order of ~100–200 calls per minute**, enforced with sliding windows and tighter **sub-bucket** limits around mutation bursts (notably **10 mutations per 10-second** slices). Keeper Manifest treats that curve as part of its contract—not an edge case—to avoid **403 throttling**, SDK thread starvation, and “death by subprocess.”

Four mechanisms compose the defensive layer:

1. **Unified batch queue processor.** Compatible mutating operations (`share-folder`, `share-record`, `rm`, and others that share the same batch contract) are **coalesced** and streamed into **one long-lived `keeper --batch-mode` subprocess** via **stdin**. That amortizes interpreter startup and per-invocation Commander **auth/handshake overhead** versus one OS process per discrete CLI verb.

2. **Cooperative, bucket-aware cooldowns.** Flush boundaries insert **≈1.1s pacing** tuned to stay under the mutation micro-bucket so batches **do not trip server-side denies** or trigger **client-side Commander SDK thread-lock** stalls when large sharing graphs drain in tens of mutations.

3. **Multi-tenant Managed Company (MC) context caching.** Consecutive Commander operations targeting the **same Managed Company** **reuse an active switched session context** held in-process. That collapses redundant nested **`switch_mc` / resolver round-trips** from **multi-second latency** band to **milliseconds** for steady-state MCP and apply loops—without weakening isolation between tenants.

4. **Drift-history adaptive polling (`keeper-manifest-drift-watch`).** Watch loops that find **no manifest drift** back off exponentially—**multiply the sleep interval by 1.5×** each clean cycle, capped at **10×** the configured base interval **or one hour**, whichever is smaller. **The instant drift is detected the scheduler resets to the base interval**, preserving snappy corrective applies after silent periods.

Together, these behave as **an API defense envelope**: predictable throughput, predictable latency, fewer failed applies.

---

## What's in this PR

Captured from the `chore/initial-drop` release snapshot. Run `git log` for exact commit metadata.

### Numbers

| Metric | Value |
|--------|-------|
| Tests | **4,441 non-live tests passing** |
| Live tests | Opt-in lab PAM smoke: **7/7** scenarios (create/verify/NOOP re-plan/destroy) |
| Manifest families | **58** registered (see matrix) — 21 Commander-backed, 17 partial, 2 REST/env, 2 external CLI shim, 16 upstream-gap |
| Commander pin | **`keepercommander==18.0.13`** (PyPI + GitHub Latest `v18.0.13`) |
| Dogfood | `bash scripts/dogfood/run_dogfood.sh` (offline + alignment probes + WebUI migrate ack) |
| CLI commands | **28** |
| New capabilities | **24** (W17–W21 — none require Keeper platform changes) |
| Bugs closed | **17** (BUG-04 through BUG-37) |
| Security findings resolved | **6** (1 CRITICAL, 3 HIGH, 2 MEDIUM) |
| Lines of Python | **89,585** across `keeper_manifest/` |
| Test files | **401** |
| ruff | ✅ clean |
| mypy | ✅ clean |
| bandit | ✅ clean |

---

## Review paths

Each path takes 5–15 minutes. All run offline (mock provider) unless noted. Example manifests live under `examples/` in this repository; the full interactive showcase ships separately from the open-source tree.

### Path 1 — Core validate → plan → apply (10 min)

Shows the fundamental contract: YAML describes desired state; `plan` shows what changes; `apply` writes through Commander.

```bash
MANIFEST=examples/use-cases/pam-administrator/acme-pam-baseline.yaml

keeper-manifest validate "$MANIFEST"
keeper-manifest plan "$MANIFEST" --provider mock
keeper-manifest plan "$MANIFEST" --provider mock --explain
keeper-manifest apply "$MANIFEST" --provider mock --dry-run

KEEPER_MANIFEST_WEBUI_WORKSPACE=examples/use-cases keeper-manifest webui
# Open http://127.0.0.1:8765 — browse Manifests, Plan, Diff tabs
```

![Manifests tab with acme-pam-baseline.yaml selected and YAML preview pinned as the active manifest.](docs/assets/webui/boot-sequence/04-manifests-preview-active-light.png)

*Active manifest preview after the operator picks `acme-pam-baseline.yaml` from the Manifests scan — this is the demo's anchor screen for the WebUI path.*

<details><summary>Dark mode</summary>

![Active manifest preview for acme-pam-baseline.yaml rendered in dark mode.](docs/assets/webui/boot-sequence/04-manifests-preview-active-dark.png)

</details>

**What to look for:** Field-level diff table, ownership markers, exit codes in terminal, YAML redaction on sealed fields.

### Path 2 — Developer workflow (5 min)

```bash
keeper-manifest fmt examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest lint examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest ci-check examples/use-cases/pam-administrator/
keeper-manifest generate-workflow --output /tmp/keeper-manifest-ci.yml
keeper-manifest plan examples/use-cases/pam-administrator/acme-pam-baseline.yaml --provider mock --explain
```

Covers: `fmt`, `lint`, `ci-check`, `generate-workflow`, and `plan --explain`.

### Path 3 — Secret lifecycle (5 min)

```bash
keeper-manifest staleness-report examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest orphan-detect examples/use-cases/pam-administrator/acme-pam-baseline.yaml --provider mock
keeper-manifest audit-refs examples/use-cases/
keeper-manifest rotation-coverage examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest snapshot examples/use-cases/pam-administrator/acme-pam-baseline.yaml --format spdx
```

Covers: staleness, orphan detection, ref audit, rotation coverage, and SBOM export.

### Path 4 — Migration (5 min)

```bash
keeper-manifest migrate scan examples/use-cases/pam-administrator/
keeper-manifest migrate scan examples/use-cases/pam-administrator/ --format sarif
```

Covers: `migrate scan` and SARIF output. See `docs/start/MIGRATION.md` for compose and Kubernetes generators.

### Path 5 — MSP multi-customer example (15 min, requires MSP credentials)

```bash
keeper-manifest validate examples/msp-demo/00-msp-universe.yaml
keeper-manifest plan examples/msp-demo/00-msp-universe.yaml --provider mock
```

Covers: MSP topology manifests under `examples/msp-demo/`.

### Path 6 — MCP server (5 min, requires AI host)

```bash
keeper-manifest mcp serve
# Register with Claude Desktop or Cursor via mcp.json
# 14 read/propose-only tools; apply is structurally blocked
```

**What to look for:** `assert_no_apply()` in `keeper-manifest-mcp-server/keeper_manifest_mcp_server/server.py` — verify `keepercommander` is not even imported in the MCP process. The block is structural, not conditional.

### Path 7 — WebUI Migrate and Timeline tabs

```bash
keeper-manifest webui
```

1. Open **Migrate** tab → enter a source path → **Scan** → review severity-badged findings table
2. Open **Timeline** tab → run an apply → refresh → see the operation timeline

---

## Architecture highlights

### Provider abstraction

Three modes share one `Provider` protocol:

| Mode | When | Notes |
|------|------|-------|
| `mock` | Default (safe) | In-memory; full plan/diff/validate offline; 3,313-line mock covers all 55 families |
| `commander` | Live writes | Imports `keepercommander` in-process; pin `>=18.0,<19`. **High-scale applies** coalesce mutation verbs into stdin-fed `keeper --batch-mode`, apply ~1.1 s bucket pacing (10 mutations / 10 s), reuse MC contexts, and obey the Enforcement API envelopes described above. |
| `service` | Remote daemon | HTTPS to a hosted Commander daemon |

`--provider` defaults to `mock`. Pass `--provider commander` for live writes. The CLI warns to stderr when running in a CI environment without an explicit `--provider` flag.

### Layered dependency direction

```
cli/       →  providers/  →  core/
                              ↑
               auth/       ──┘   (core/ has zero imports from cli/ or providers/)
```

`core/` is the safe zone for AI agents and library consumers. `SCAFFOLD.md` in every subdirectory states the hard import rules.

### Ownership marker contract

Every managed resource gets `keeper_declarative_manager: keeper-pam-declarative` as a label. `compute_diff(adopt=False)` emits `CONFLICT` for unmanaged resources that match by title — no silent overwrites.

### Trust split across sibling distributions

| Distribution | Can apply? | Why |
|---|---|---|
| `keeper-manifest` | ✅ Yes | Full CLI; requires explicit `--provider commander` |
| `keeper-manifest-mcp-server` | ❌ Never | `APPLY_BLOCKED = True`; `assert_no_apply()` verifies Commander not loaded |
| `keeper-manifest-drift-watch` | Preview-gated | Requires `preview-gate: keeper-manifest-drift-watch` substring in manifest |
| `keeper-manifest-webui` | Requires `"I understand"` ack | Body literal gate before `--auto-approve` is appended |

### Credential handling — three tiers

```yaml
# Tier 0: provider mints at apply time — never in YAML
password:
  generate: true

# Tier 1: sealed — explicit ack required, gitignore patterns catch *-sealed.yaml
password:
  sealed: "AQICAHi..."
  # requires --ack-sealed flag

# Tier 2: steady state — resolved in-memory only
vault_credential_ref: "UID:record-field"
```

---

## Security posture

Full reports: `docs/SECURITY_RED_TEAM_REPORT.md`, `docs/SECURITY_BLUE_TEAM_REPORT.md`.

### Resolved findings

| Severity | Finding | Fix |
|----------|---------|-----|
| CRITICAL | LangChain ApplyTool defaulted to `--auto-approve` unconditionally | `dry_run=True` default; `_validate_manifest_path()` |
| HIGH | `MIN_SECRET_LENGTH=16` — short OTP tokens leaked through redaction | Lowered to 4; double-redaction guard |
| HIGH | SSRF via IMDS — all URL validators accepted `169.254.169.254` | `core/url_guard.py` blocks link-local/IMDS hosts |
| HIGH | OPA `policy_path` passed to `opa eval` without validation | `_validate_policy_path()`: extension + existence check |
| MEDIUM | `_consteq` timing oracle via early-exit on length mismatch | `hmac.compare_digest` |
| MEDIUM | WebUI missing security headers | `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` injected |

### Active controls (verified)

- Zero `shell=True` in production code (AST-verified)
- `yaml.safe_load` everywhere; YAML alias-bomb cap (max 100 aliases, pre-parse)
- WebUI: loopback-only bind by default; DNS-rebinding guard; path-traversal guard; bearer via `hmac.compare_digest`; concurrent run cap (HTTP 429); in-memory IP rate limiter (20 req/60s pre-auth, 120 req/60s post-auth)
- `detect-secrets` CI gate; `.secrets.baseline` committed
- SBOM generation via CycloneDX in Makefile

### Known-open (pre-GA, tracked)

| ID | Severity | Item |
|----|----------|------|
| ARCH-1 | HIGH (multi-host only) | Distributed apply lock — `core/lock.py` is single-host |
| P2-11/12 | LOW | `/api/health`, `/docs` unauthenticated (accepted for loopback default) |

---

## Capability matrix — live vs schema-only

Run `python3 scripts/coverage/capability_audit.py` for the authoritative current state.

### Commander-backed apply (21 families)

See `docs/capabilities/CAPABILITY_STATUS.md` / capability audit for the live list
(PAM, vault, sharing, KSM, enterprise, MSP, workflow, rotation, SIEM, EPM, etc.).

### Partial — apply path exists, field limits apply (17 families)

Connection profiles, Drive, privileged access, PAM extended, JIT, Gateway HA,
integrations, compliance evidence, scanner/CSPM bridges, and related rows retain
explicit field or readback limits. See `docs/capabilities/CAPABILITY_STATUS.md`.

### Upstream-gap — validate and mock-plan only (16 families)

NHI agent, AI agent, cloud-JIT, DB access policy, MCP allowlist, MCP secrets binding,
PQC policy, CSPM, CSPM remediation, secret scanner bridge, Keeper Bridge, ARAM, and others.
Schemas ship today as forward-compatible declarations. Apply paths land when Commander APIs land.
See `docs/capabilities/COMMANDER_ROADMAP.md` for the Commander version dependency per family.

---

## Key files for reviewers

| What to look at | File |
|-----------------|------|
| Full API contract | `AGENTS.md` |
| Code walk map | `CODE_REVIEW_OVERVIEW.md` |
| Stability tiers and Tier-1 surface | `docs/reference/LIBRARY_API.md` |
| Capability support contract | `docs/capabilities/CAPABILITY_STATUS.md` |
| Commander pin + release-tip delta | `docs/capabilities/COMPATIBILITY.md`, `COMMANDER_RELEASE_BRANCH_DELTA.md` |
| Alignment registry | `docs/capabilities/ALIGNMENT_REGISTRY.md` |
| WebUI CLI / ack / token | `keeper-manifest-webui/WEBUI_CLI_INTEGRATION.md` |
| Dogfood | `scripts/dogfood/README.md` |
| Commander API roadmap (upstream-gap) | `docs/capabilities/COMMANDER_ROADMAP.md` |
| Portfolio fit — overlap analysis | `keeper-alignment/overlap-and-orthogonal.md` |
| Security red-team report | `docs/SECURITY_RED_TEAM_REPORT.md` |
| Security blue-team / controls | `docs/SECURITY_BLUE_TEAM_REPORT.md` |
| Code quality report | `docs/CODE_QUALITY_REPORT.md` |
| Independent code review | `REVIEW.md` |
| Pre-release checklist | `docs/RELEASE_PREP.md` |
| Versioning and pre-1.0 policy | `SEMVER.md` |

---

## What is not yet done

| Item | Notes |
|------|-------|
| Push to `Keeper-Security/keeper-manifest` | Squash commit `4e8d032` ready; operator-gated |
| PyPI publish | `publish.yml` present; needs TestPyPI smoke run first |
| SaaS rotation live test | 19 `pamUser` records in lab; none linked to rotation target — lab config gap, not code |
| Long function refactors (7 functions, 500–829 lines) | Planned post-GA; tracked in `docs/CODE_QUALITY_REPORT.md` |
| Distributed apply lock | Post-GA; single-host sufficient for all current use cases |

---

## Open questions for the review

1. **Commander 18.1 timeline.** Sixteen upstream-gap families unlock when Commander APIs land. Each is a prepared wave of ~2h work. What's the 18.1 ship target?

2. **GA support tier.** README says "Keeper Security Engineering pre-release." When this moves to GA — is it an officially supported Keeper product with SLA, or a Keeper-published community tool?

3. **PR strategy.** The repo has one squash commit against the initial release. Recommend opening as a single PR to `Keeper-Security/keeper-manifest` with this review document attached. Or split into logical phases — schema work, security hardening, new capabilities — for a staged review.

4. **`keeper-manifest run --` as a standalone tool.** Decision is to keep it bundled. If the agent-broker pattern gains traction outside Keeper, revisit.

---

## Running the full test suite

```bash
# Offline (default)
pytest -q tests/ -k "not live"

# With live tenant (lab)
KEEPER_LIVE_TENANT=1 \
KEEPER_MANIFEST_LOGIN_HELPER=ksm \
KEEPER_MANIFEST_KSM_CREDS_RECORD_UID=REPLACE_WITH_YOUR_KSM_RECORD_UID \
KEEPER_MANIFEST_KSM_CONFIG=~/.config/keeper-manifest/profiles/lab/ksm-config.json \
KEEPER_MANIFEST_SMOKE_PAM_CONFIG_UID=REPLACE_WITH_YOUR_PAM_CONFIG_UID \
pytest -q tests/live/
```

Live-suite results depend on your tenant configuration; `test_saas_config_and_remove` skips unless a `pamUser` record is linked to the rotation target.

---

*Run `python3 scripts/coverage/capability_audit.py` for the current live family counts.*
