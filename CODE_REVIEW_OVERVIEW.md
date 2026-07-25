# Keeper Manifest — Code Review Overview

A map for walking a developer through the codebase. Read top to bottom; it follows the data flow.

## What it is (one paragraph)

Keeper Manifest is a declarative control plane for Keeper tenants: the Terraform model applied to Keeper. You write YAML describing desired state (`schema: keeper-vault.v1`, etc.), and the tool runs **validate → plan → apply**. `plan` diffs desired vs. live and prints a field-level delta; `apply` executes it and stamps *ownership markers* so it only ever touches resources it created or explicitly adopted. It talks to the tenant by driving **Keeper Commander** (subprocess + in-process Python), so most of the risk and complexity lives in that provider layer, not in the core.

## Size and shape (for scoping the review)

| Area | Files | Lines | What lives here |
|---|---|---|---|
| `core/` | 268 | ~31k | Models, diff engine, planner, graph, normalize, redaction — pure, I/O-free |
| `providers/` | 96 | ~40k | Commander CLI/service/library providers, mock provider — the risk concentration |
| `cli/` | 89 | ~20k | Click commands, plan/apply flow, credential handling |
| `secrets/` | 4 | ~2k | Credential-ref resolution, KSM bus |
| `integrations/` | 9 | ~1.2k | Ticket gates, SIEM/webhook, SPIFFE |
| `auth/` | 3 | ~0.8k | Login helpers, Commander config probing |
| `policy/` | 2 | ~0.35k | OPA/Cedar policy engine |
| tests | 439 | — | Offline unit + property + smoke; live tests gated behind `--lab` |

Sibling packages (separate deploy units): `keeper-manifest-webui` (FastAPI + vanilla-JS SPA), `keeper-manifest-mcp-server` (read/plan-only MCP), `keeper-manifest-drift-watch` (daemon).

## The pipeline (follow the data)

```
YAML manifest
  → cli/ (Click command, e.g. cmd_plan.py / cmd_apply.py)
      → core/manifest.py         load + schema-validate (jsonschema)
      → core/normalize.py        raw dict → normalized model shape
      → core/graph.py            build dependency DAG over uid_refs (networkx)
      → provider.discover()      read live tenant state
      → core/diff.py             compute_diff(desired, live) → Plan[Change]
  → plan: render the Plan (field-level diff) and STOP
  → apply: provider.apply_plan(Plan) → mutate tenant → write ownership markers
```

Four concepts to anchor on before reading code:

1. **`uid_ref`** — a stable manifest-side handle (`rec.db-admin`). Resources reference each other by `uid_ref`; the graph resolves them to live Keeper UIDs at apply time. `core/graph.py`, `core/credential_refs.py`.
2. **Ownership marker** — a hidden field stamped on managed records (`core/metadata.py`, `encode_marker`). The diff engine's safety rule: *no marker → SKIP, never mutate*. This is why the tool can point at a live tenant full of hand-made records and only manage its own.
3. **The `Change` / `Plan`** — `core/diff.py`. One `Change` per resource with `kind` (CREATE/UPDATE/DELETE/NOOP/SKIP/CONFLICT), `before`/`after` normalized dicts, `keeper_uid`. Everything downstream consumes this.
4. **Providers are swappable backends** — `mock` (in-memory, default, CI-safe), `commander` (real tenant), `service` (Commander Service Mode over HTTP). Same `Plan`, different executor. Interface in `core/interfaces.py`.

## Where to focus the review (by risk)

### 1. The Commander provider layer — `providers/_commander_handlers/` (highest risk)
This is where 5 of the 7 largest files live and where every real mutation happens. Per-family handlers: `ksm.py` (2.3k lines), `pam_core.py` (2.0k), `enterprise.py` (1.8k), `vault.py` (1.7k), `integrations.py`, `sharing.py`. Transport (subprocess + in-process Commander calls, batch-mode stdin) is in `providers/_commander_mixins/transport.py`.

What to scrutinize:
- **argv construction** — every `_run_cmd([...])` list. This is where Commander flag drift bites (see the recent `--expire-at` UTC/`never` bug in `sharing.py`). Argv is list-form (no `shell=True`) — good.
- **The giant apply functions** — `apply_plan` (pam_core, CC≈119), `apply_ksm_plan` (CC≈104), `apply_enterprise_plan_inner` (CC≈140). These are the least-auditable code in the repo; a refactor plan exists (REMEDIATION_PLAN.md Phase 5).
- **`except Exception` handlers** — 21 in enterprise.py, 17 in transport.py. Ask which are intentional swallows vs. masking.
- **Capability gating** — `providers/commander_version.py`. Runtime probes decide which features are wired vs. exit-5 "capability gap". Good pattern; verify probes match the pinned Commander (`==18.0.13` / `.commander-pin` = tag `v18.0.13`). Release-tip surfaces (e.g. `tree --format=json` share ACLs in `tree_share_discovery.py`) stay probe-gated until the next tag.

### 2. The diff engine — `core/diff.py` + `core/domains/*/`*_diff.py* (highest correctness stakes)
A false diff means either failing to converge or clobbering something. Two homes exist (mid-migration): legacy `core/*_diff.py` and newer `core/domains/<family>/`. The sharing diff (`core/domains/vault/sharing_diff.py`, 1.3k lines) is the most intricate and the one about to be stressed by the Nested Shared Folders initiative. Look at: normalization symmetry (does `discover()` produce the same shape the manifest normalizes to?), and the ownership-marker SKIP logic.

### 3. Credential safety — `cli/_credentials.py`, `core/redact.py`, `core/sealed.py`, `secrets/`
The product promise is "secrets never in YAML/Git/output." Verify: redaction is applied at every output boundary (plan render, logging, tool results); resolved plaintext credentials live only in short-lived temp files (recently hardened to private dirs); `--allow-plaintext-credentials` is the one escape hatch. Redaction is deny-list based (`_SECRET_TOKENS`) — a known drift risk worth noting.

### 4. Auth — `auth/helper.py`
Config autodiscovery (`~/.keeper/*.json`), env-var login helper that executes a user-supplied Python file (`load_helper_from_path` — now permission-checked), KSM-backed login. Small but security-sensitive.

## What's genuinely good (don't re-litigate)

Zero `yaml.load`/`shell=True`/`eval`/`pickle`/`verify=False` anywhere; argv-list subprocesses throughout; SSRF guard (`core/url_guard.py`); resource-limited readers; pure minisign verification; the `core/` layer is I/O-free and cleanly separable; average cyclomatic complexity is A (4.6) — the pain is concentrated in a dozen apply functions, not spread everywhere. Test suite is large (439 files) with property tests and smoke.

## Known weak spots (already catalogued — reference, don't rediscover)

- **`REMEDIATION_PLAN.md`** — full security/maintainability findings + Haiku-executable fixes. Phase 5 covers the complexity refactors (split the giant apply functions; `sharing_diff.py` / `ksm.py` first, ahead of NSF and KSM-V2 churn).
- **`COMPATIBILITY_ACTION_PLAN.md`** — living pin facts (published **18.0.13**); obsolete 18.0.8/18.0.10 bump phases archived.
- **`docs/capabilities/COMMANDER_RELEASE_BRANCH_DELTA.md`** — post-tag `upstream/release` (+8) wiring (tree JSON ACL, KC-1361, service 429).
- Half-finished `core/` → `core/domains/` migration: two homes for some diff concepts. Decide direction before adding families.
- Manual sync between `redact.py` `_SECRET_TOKENS` and `sealed.py` sensitive-field set.

## WebUI review focus (`keeper-manifest-webui/`)

- Mutating routes require bearer + `"I understand"` ack; **`POST /api/migrate/apply` defaults to dry-run** (same gate as apply/import) — see `WEBUI_CLI_INTEGRATION.md`.
- Writes (`ENABLE_WRITES`) without token refuse to start; Host allowlist / DNS-rebinding guard; RBI `?token=` bootstrap strips query after `sessionStorage` seed.
- Prefer in-process CLI only when `KEEPER_MANIFEST_WEBUI_INPROCESS=1`; streaming stays subprocess.

## Dogfood / lab pin

```bash
bash scripts/dogfood/run_dogfood.sh   # offline examples + alignment pytest + WebUI migrate ack
```

Lab mirrors: `~/.config/keeper-manifest/lab-pin.json` + DSK `{lab,msplab}` `keeper_manifest_sha` + smoke profiles `repo_sha`.

## Suggested review order for the session

1. `core/interfaces.py` + `core/diff.py` (the `Change`/`Plan` contract) — 20 min, everything hangs off this.
2. `core/metadata.py` (ownership markers) — the safety model.
3. One clean provider path end-to-end: `cli/cmd_apply.py` → `providers/commander_cli.py` → `_commander_handlers/vault.py` — see how a `Plan` becomes argv.
4. Sharing path: `sharing_diff.py` + KC-1361 helper + `tree_share_discovery.py` (release-tip probe).
5. WebUI: migrate/apply ack + writes/token harden (`test_server.py` migrate tests).
4. `providers/_commander_mixins/transport.py` — how commands actually run.
5. Pick the family the developer owns and read its `*_diff.py` + handler together.
6. Skim `providers/commander_version.py` for the capability-gating pattern.

## Questions worth asking the developer

- Which `except Exception` handlers in the handler layer are deliberate? Can we narrow them?
- What's the plan to finish the `core/domains/` migration — or should it be reverted?
- How is Commander flag drift caught today (the `--expire-at` bug slipped an offline review)? Is there a golden-argv snapshot test per family?
- Is the mock provider's behavior kept in lockstep with commander, or does it drift?
- When NSF lands, what's the blast radius on `sharing_diff.py`, and is there test coverage for nested cases yet?
