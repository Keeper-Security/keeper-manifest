# Keeper Manifest Reviewer Guide

**Maintained by Keeper Security Engineering**, v1.0, MIT License

You have fifteen minutes and a laptop - that's enough to prove Keeper Manifest isn't slides.

Pick a review path below, run the mock loop first (no vault login, no Keeper Commander session), then optionally point `--provider commander` at the lab tenant we used for the live proofs. The same three commands - `validate`, `plan`, `apply` - drive both paths; the only thing that changes is whether `apply` mutates anything.

---

## What this is

Keeper Manifest is a declarative control plane for Keeper tenants. Operators write YAML describing the desired state of their vault records, PAM environments, KSM apps, enterprise structure, MSP topology, and the other registered manifest families - **58** total (see [`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) for the authoritative list). The tool validates, diffs, and applies those declarations through the pinned Keeper Commander release (see `pyproject.toml`, pinned to **18.2.2**) - with every change starting as a human-readable plan. Post-tag `upstream/release` surfaces (tree JSON share ACLs, etc.) are probe-gated; see `docs/capabilities/COMPATIBILITY.md` and `docs/capabilities/COMMANDER_18.2.2_DELTA.md`.

```
YAML manifest  →  validate  →  plan (diff)  →  apply (via Commander)
```

**It is not a Terraform competitor.** It wraps Commander. The Terraform provider is read-only KSM; this is operator-facing GitOps for the entire Keeper surface.

---

## Five-minute orientation

```bash
# Install
uv sync --all-packages --extra dev

# Validate a manifest (offline)
keeper-manifest validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml

# Preview changes (mock provider - no network required)
keeper-manifest plan examples/use-cases/pam-administrator/acme-pam-baseline.yaml --provider mock

# Apply against live tenant (saved-plan flow with pinned folder UID)
keeper-manifest --provider commander --folder-uid <UID> plan --json --out plan.json manifests/pam-baseline.yaml
keeper-manifest --provider commander --folder-uid <UID> apply --plan plan.json --expected-plan-sha256 <plan_sha256> manifests/pam-baseline.yaml

```

> **Running against a live Keeper tenant (`--provider commander`):**
>
> - Pin your 22-char owned folder UID via `KEEPER_DECLARATIVE_FOLDER` or `--folder-uid` (accepted before or after `validate`, `plan`, `diff`, and `apply`).
> - Commander autodiscovers `~/.keeper/config.json` when `KEEPER_CONFIG` is unset. To point elsewhere:
>   - POSIX: `export KEEPER_CONFIG="/abs/path/to/config.json"`
>   - Windows `cmd.exe`: `set "KEEPER_CONFIG=D:\path\to\config.json"`
>   - Windows PowerShell: `$env:KEEPER_CONFIG = "D:\path\to\config.json"`
> - Always use the saved-plan flow for non-mock unattended applies: `apply --plan plan.json --expected-plan-sha256 <plan_sha256>`.
> - `--provider` is accepted after `validate`, `plan`, `apply`, `diff`, `audit` / `audit nhi`, and `report`, but **must precede `keeper-run`**. `drift-watch` runs live without `--provider`.

Health check:
```bash
keeper-manifest doctor
```

---

## High-Scale Optimization & API Defense Layer

Commander-backed tenants hit **Keeper Enforcement API throughput on the order of ~100-200 calls per minute**, enforced with sliding windows and tighter **sub-bucket** limits around mutation bursts (notably **10 mutations per 10-second** slices). Keeper Manifest treats that curve as part of its contract - not an edge case - to avoid **403 throttling**, SDK thread starvation, and "death by subprocess."

Four mechanisms compose the defensive layer:

1. **Unified batch queue processor.** Compatible mutating operations (`share-folder`, `share-record`, `rm`, and others that share the same batch contract) are **coalesced** and streamed into **one long-lived `keeper --batch-mode` subprocess** via **stdin**. That amortizes interpreter startup and per-invocation Commander **auth/handshake overhead** versus one OS process per discrete CLI verb.

2. **Cooperative, bucket-aware cooldowns.** Flush boundaries insert **≈1.1s pacing** tuned to stay under the mutation micro-bucket so batches **do not trip server-side denies** or trigger **client-side Commander SDK thread-lock** stalls when large sharing graphs drain in tens of mutations.

3. **Multi-tenant Managed Company (MC) context caching.** Consecutive Commander operations targeting the **same Managed Company** **reuse an active switched session context** held in-process. That collapses redundant nested **`switch_mc` / resolver round-trips** from **multi-second latency** band to **milliseconds** for steady-state MCP and apply loops - without weakening isolation between tenants.

4. **Drift-history adaptive polling (`keeper-manifest-drift-watch`).** Watch loops that find **no manifest drift** back off exponentially - **multiply the sleep interval by 1.5×** each clean cycle, capped at **10×** the configured base interval **or one hour**, whichever is smaller. **The instant drift is detected the scheduler resets to the base interval**, preserving snappy corrective applies after silent periods.

Together, these behave as **an API defense envelope**: predictable throughput, predictable latency, fewer failed applies.

---

## What's in this PR

Captured from the `chore/initial-drop` release snapshot. Run `git log` for exact commit metadata.

### Numbers

| Metric | Value |
|--------|-------|
| Tests | **4,441 non-live tests passing** |
| Live tests | Opt-in lab PAM smoke: **7/7** scenarios (create/verify/NOOP re-plan/destroy) |
| Manifest families | Current registry; see the canonical capability matrix for per-family behavior |
| Commander pin | `keepercommander==18.2.2` (see `pyproject.toml`; verify runtime with `keeper-manifest doctor`) |
| Dogfood | `bash scripts/dogfood/run_dogfood.sh` (offline + alignment probes) |
| CLI commands | **28** |
| New capabilities | **24** (W17-W21 - none require Keeper platform changes) |
| Bugs closed | **17** (BUG-04 through BUG-37) |
| Security findings resolved | **6** (1 CRITICAL, 3 HIGH, 2 MEDIUM) |
| Lines of Python | **89,585** across `keeper_manifest/` |
| Test files | **401** |
| ruff | clean |
| mypy | clean |
| bandit | clean |

---

## Review paths

Each path takes 5-15 minutes. All run offline (mock provider) unless noted. Example manifests live under `examples/` in this repository; the full interactive showcase ships separately from the open-source tree.

### Path 1 - Core validate → plan → apply (10 min)

Shows the fundamental contract: YAML describes desired state; `plan` shows what changes; `apply` writes through Commander.

```bash
MANIFEST=examples/use-cases/pam-administrator/acme-pam-baseline.yaml

keeper-manifest validate "$MANIFEST"
keeper-manifest plan "$MANIFEST" --provider mock
keeper-manifest plan "$MANIFEST" --provider mock --explain
keeper-manifest apply "$MANIFEST" --provider mock --dry-run

```



**What to look for:** Field-level diff table, ownership markers, exit codes in terminal, YAML redaction on sealed fields.

### Path 2 - Developer workflow (5 min)

```bash
keeper-manifest validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest ci-check --provider mock examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest generate-workflow --platform github \
  --manifest examples/use-cases/pam-administrator/acme-pam-baseline.yaml \
  --output /tmp/keeper-manifest-ci.yml
keeper-manifest plan examples/use-cases/pam-administrator/acme-pam-baseline.yaml --provider mock --explain
```

(`ci-check` exits `2` when pending creates/updates are detected against the mock tenant.)

Covers: `validate`, `ci-check`, `generate-workflow`, and `plan --explain`.

### Path 3 - Secret lifecycle (5 min)

```bash
keeper-manifest audit-refs examples/use-cases/
keeper-manifest snapshot --format spdx

# Live Commander queries (requires an authenticated Commander session):
keeper-manifest staleness-report
keeper-manifest orphan-detect --manifest-dir examples/use-cases/pam-administrator/
keeper-manifest rotation-coverage
```

Covers: staleness, orphan detection, ref audit, rotation coverage, and SBOM export.

### Path 4 - Migration (5 min)

```bash
keeper-manifest migrate scan examples/use-cases/pam-administrator/
keeper-manifest migrate scan examples/use-cases/pam-administrator/ --format sarif
```

Covers: `migrate scan` and SARIF output. See `docs/start/MIGRATION.md` for compose and Kubernetes generators.

### Path 5 - MSP multi-customer example (15 min, requires MSP credentials)

```bash
keeper-manifest validate examples/msp-demo/00-msp-universe.yaml
keeper-manifest plan examples/msp-demo/00-msp-universe.yaml --provider mock
```

Covers: MSP topology manifests under `examples/msp-demo/`.

### Path 6 - MCP server (5 min, requires AI host)

```bash
keeper-manifest mcp serve
# Register with Claude Desktop or Cursor via mcp.json
# Current read/propose-only tool registry; apply is structurally blocked
```

**What to look for:** `assert_no_apply()` in `src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/server.py` - verify `keepercommander` is not even imported in the MCP process. The block is structural, not conditional.



---

## Architecture highlights

### Provider abstraction

Three modes share one `Provider` protocol:

| Mode | When | Notes |
|------|------|-------|
| `mock` | Default (safe) | In-memory; full plan/diff/validate offline; mock behavior varies by family; see the canonical matrix |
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

Every managed resource gets `keeper_declarative_manager: keeper-pam-declarative` as a label. `compute_diff(adopt=False)` emits `CONFLICT` for unmanaged resources that match by title - no silent overwrites.

### Trust split across sibling distributions

| Distribution | Can apply? | Why |
|---|---|---|
| `keeper-manifest` | Supported | Full CLI; requires explicit `--provider commander` |
| `keeper-manifest-mcp-server` | Gap | `APPLY_BLOCKED = True`; `assert_no_apply()` verifies Commander not loaded |
| `keeper-manifest-drift-watch` | Preview-gated | Requires `preview-gate: keeper-manifest-drift-watch` substring in manifest |

### Credential handling - three tiers

```yaml
# Tier 0: provider mints at apply time - never in YAML
password:
  generate: true

# Tier 1: sealed - explicit ack required, gitignore patterns catch *-sealed.yaml
password:
  sealed: "AQICAHi..."
  # requires --ack-sealed flag

# Tier 2: steady state - resolved in-memory only
vault_credential_ref: "UID:record-field"
```

---

## Security posture

Security posture is summarized in [`SECURITY.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/SECURITY.md), with the resolved findings below kept as the reviewer-facing audit trail.

### Resolved findings

| Severity | Finding | Fix |
|----------|---------|-----|
| CRITICAL | LangChain ApplyTool defaulted to `--auto-approve` unconditionally | `dry_run=True` default; `_validate_manifest_path()` |
| HIGH | `MIN_SECRET_LENGTH=16` - short OTP tokens leaked through redaction | Lowered to 4; double-redaction guard |
| HIGH | SSRF via IMDS - all URL validators accepted `169.254.169.254` | `src/keeper_manifest/core/boundaries/net.py` blocks link-local/IMDS hosts |
| HIGH | OPA `policy_path` passed to `opa eval` without validation | `_validate_policy_path()`: extension + existence check |
| MEDIUM | `_consteq` timing oracle via early-exit on length mismatch | `hmac.compare_digest` |

### Active controls (verified)

- Zero `shell=True` in production code (AST-verified)
- `yaml.safe_load` everywhere; YAML alias-bomb cap (max 100 aliases, pre-parse)
- `detect-secrets` CI gate; `.secrets.baseline` committed
- SBOM generation via CycloneDX in Taskfile.yml

### Known-open (pre-GA, tracked)

| ID | Severity | Item |
|----|----------|------|
| ARCH-1 | HIGH (multi-host only) | Distributed apply lock - `src/keeper_manifest/core/lock.py` is single-host |
| P2-11/12 | LOW | `/api/health`, `/docs` unauthenticated (accepted for loopback default) |

---

## Capability matrix - live vs schema-only

Run `python3 scripts/coverage/capability_audit.py` for the authoritative current state.

### Current capability posture

Use [CAPABILITY_STATUS.md](capabilities/CAPABILITY_STATUS.md) and the generated capability matrix for the current family registry and operation-level support. Command-backed operations require a real session and explicit scope. Policy artifact persistence/readback does not imply native enforcement. Schema-only or roadmap operations fail closed for live apply. Offline tests and mock convergence do not establish current live-tenant proof.

---

## Key files for reviewers

| What to look at | File |
|-----------------|------|
| Full API contract | `CLAUDE.md` |
| Code walk map | `docs/architecture/overview.md` |
| Stability tiers and Tier-1 surface | `docs/reference/LIBRARY_API.md` |
| Capability support contract | `docs/capabilities/CAPABILITY_STATUS.md` |
| Commander pin + release-tip delta | `docs/capabilities/COMPATIBILITY.md` |
| Alignment and support status | `docs/capabilities/CAPABILITY_STATUS.md` |
| Dogfood | `scripts/dogfood/README.md` |
| Commander API roadmap (upstream-gap) | `docs/capabilities/COMPATIBILITY.md` |
| Portfolio fit and maturity framing | `docs/concepts/family-maturity.md` |
| Security posture and controls | `SECURITY.md` |
| Architecture and data flow | `docs/architecture/data-flow.md` |
| Threat model | `docs/security/threat-model.md` |
| Release operations | `docs/operations/RELEASING.md` |
| Versioning and 1.x compatibility | `docs/reference/SEMVER.md` |

---

## What is not yet done

| Item | Notes |
|------|-------|
| Push to `Keeper-Security/keeper-manifest` | Squash commit `4e8d032` ready; operator-gated |
| PyPI publish | `publish.yml` present; needs TestPyPI smoke run first |
| SaaS rotation live test | 19 `pamUser` records in lab; none linked to rotation target - lab config gap, not code |
| Long function refactors (7 functions, 500-829 lines) | Modularized across CLI and provider handlers |
| Distributed apply lock | Post-GA; single-host sufficient for all current use cases |

---

## Open questions for the review

1. **Commander API timeline.** Sixteen upstream-gap families unlock when Commander APIs land. Each can be implemented once the upstream Commander API ships. What is the ship target for those surfaces?

2. **Support scope.** These Keeper-published tools use the Community OSS model described in [SUPPORT.md](https://github.com/Keeper-Security/keeper-manifest/blob/main/SUPPORT.md).

3. **PR strategy.** The repo has one squash commit against the current release line. Recommend opening as a single PR to `Keeper-Security/keeper-manifest` with this review document attached. Or split into logical phases - schema work, security hardening, new capabilities - for a staged review.

4. **`keeper-manifest run --` as a standalone tool.** Decision is to keep it bundled. If the agent-broker pattern gains traction outside Keeper, revisit.

---

## Running the full test suite

```bash
# Offline (default)
pytest -q src/tests/ -k "not live"

# With live tenant (lab)
KEEPER_LIVE_TENANT=1 \
KEEPER_MANIFEST_LOGIN_HELPER=ksm \
KEEPER_MANIFEST_KSM_CREDS_RECORD_UID=REPLACE_WITH_YOUR_KSM_RECORD_UID \
KEEPER_MANIFEST_KSM_CONFIG=~/.config/keeper-manifest/profiles/lab/ksm-config.json \
KEEPER_MANIFEST_SMOKE_PAM_CONFIG_UID=REPLACE_WITH_YOUR_PAM_CONFIG_UID \
pytest -q src/tests/live/
```

Live-suite results depend on your tenant configuration; `test_saas_config_and_remove` skips unless a `pamUser` record is linked to the rotation target.

---

*Run `python3 scripts/coverage/capability_audit.py` for the current live family counts.*
