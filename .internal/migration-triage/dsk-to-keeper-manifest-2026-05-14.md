# DSK → keeper-manifest migration plan (Wave 2 dispatch input)

**Author:** subagent BB (DSK source inventory + migration map)
**Date:** 2026-05-14
**Operator directive:** keeper-manifest is the canonical surface; DSK is the prototype being absorbed; full migration lands by Friday EOD; force-push to `Keeper-Security/keeper-manifest` follows. DSK repo will be deleted by operator post-migration. We absorb the **source** (file-level), not the git history.

---

## Section A — Executive summary

DSK (`declarative-sdk-for-k`, PyPI `dsk` 2.21.0, dormant since 2026-05-12 on
`feat/cap-sprint-2026-05-12`) was the prototype. **keeper-manifest** is the
canonical surface, owned by Keeper, target for force-push to
`Keeper-Security/keeper-manifest:main`.

**Headline finding (surprise — see Section J):** the source-file migration is
already ~95% complete. `keeper_manifest/` is a near line-for-line port of
`dsk/` with the namespace renamed and four extra files added (the
`msp_target_admin_bootstrap` family). The 9 MCP tools have been ported into a
sibling distribution (`keeper-manifest-mcp-server/`). The CLI subcommand
`keeper-manifest mcp serve` already exists and delegates to the sibling.

What remains for Friday EOD is therefore not a "raw absorption" but an
**alignment + reconciliation** wave:

1. Reconcile the small set of files that diverge between DSK and keeper-manifest
   today (engine modules, mock provider, server.py — all line-by-line drift).
2. Decide whether to keep the MCP server as a sibling distribution (current) or
   collapse it into `keeper_manifest/mcp/` (parent's stated intent). **Open
   question for parent — Section J.**
3. Add the new `keeper-manifest govern <verb>` CLI subcommand surface.
4. Add optional `propose:` / `policy_check:` thin verbs into the 52 schema
   families (behavior-additive — existing CRUD unchanged).
5. pyproject.toml: add the `[mcp]` extra and the new entry-points.
6. README / LLM_SCAFFOLD / DEMO_SCRIPT polish for Craig-grade first impression.

### LOC delta estimate

| Source tree | .py LOC (today) | After Wave 2 | Delta |
|---|---:|---:|---:|
| `declarative-sdk-for-k/dsk/` | 58,446 | n/a (dormant + deleted) | n/a |
| `declarative-sdk-for-k/dsk-mcp-server-equiv` (separate repo) | 935 | n/a | n/a |
| `keeper-manifest-staging/keeper_manifest/` | 60,659 | ~61,500 (+ governance facade + family verbs) | ~+850 |
| `keeper-manifest-staging/keeper-manifest-mcp-server/` | ~735 | ~735 (parity sync only) | ~0 |
| **Total absorbed** | **n/a** | **~62,200** | **+850 net new code** |

The "net new code" delta is small precisely because the source absorption
already happened. Most Wave 2 work is reconciliation, structuring, and
documentation.

### Dependency delta estimate

DSK has 8 optional-dependency groups; keeper-manifest has 6 today. The deltas
parent will land in Wave 2F:

- **`mcp` extra (NEW):** `mcp[cli]>=1.0.0` (currently provided by the sibling
  distribution's hard dependency; a `keeper-manifest[mcp]` extra makes the
  single-package install path work).
- **`webui` extra (deferred):** keeper-manifest already ships its WebUI in a
  separate `keeper-manifest-webui/` sibling distribution; a `[webui]` extra is
  a small future polish, not a Wave 2 blocker.
- All other DSK dependencies (`click`, `cryptography`, `pydantic`, `networkx`,
  `pyyaml`, `rich`, `jsonschema`, `keepercommander`, `protobuf`, `pyotp`) are
  **already pinned identically** in keeper-manifest's pyproject.toml. **Zero
  conflicts.**

---

## Section B — Module-by-module migration table

The vast majority of DSK source has already landed in keeper-manifest. The
table below summarises the **delta** — what still needs work and how.

Wave assignments:

- **Wave 2A** (parallelizable, no inter-dep): governance engine consolidation.
- **Wave 2B** (depends on 2A): MCP server architecture decision + server.py wiring.
- **Wave 2C** (parallelizable with 2A/2B): CLI entry-point additions.
- **Wave 2D** (depends on 2A): family-level `propose:` / `policy_check:` thin wrappers.
- **Wave 2E**: tests (port + adapt + parity sweep).
- **Wave 2F**: pyproject.toml + install + entry-points.

Status legend:

- **PORTED** — already at parity in `keeper_manifest/`, no delta.
- **DRIFT** — exists in both; line-level diff present; needs reconciliation.
- **NEW** — does not exist in keeper-manifest yet; net-new code.
- **N/A** — DSK-only, intentionally out of scope (e.g. PyPI metadata for the prototype).

| DSK source path | DSK key symbols | LOC | Target keeper-manifest path | Migration shape | Wave |
|---|---|---:|---|---|---|
| `dsk/__init__.py` | `__version__`, `KsmManifestV1`, `SharingManifestV1`, `VaultManifestV1`, `PolicyManifestV1` | 46 | `keeper_manifest/__init__.py` | PORTED (PolicyManifestV1 hardened — no fallback stub) | done |
| `dsk/cli/main.py` | Click `main` group + ~80 subcommands | 4951 | `keeper_manifest/cli/main.py` | DRIFT — keeper-manifest version has the `mcp serve` subcommand DSK lacks; expect bidirectional drift accumulation; reconcile + add `govern` group | 2C |
| `dsk/cli/cmd_*.py`, `dsk/cli/_run/`, `dsk/cli/_report/`, `dsk/cli/_live/`, `dsk/cli/_precommit/` | per-command implementations | 17,010 (cli+providers) | `keeper_manifest/cli/...` | PORTED (line-by-line parity verified for all but `main.py`) | done |
| `dsk/core/refusal.py` | `RefusalRow`, `evaluate_refusal_pack`, baseline-2026 rules | 310 | `keeper_manifest/core/refusal.py` | DRIFT — needs parity check; canonical home for `refusal_explain` engine | 2A |
| `dsk/core/diff.py` | `Change`, `Plan`, blast-radius graph helpers | 1016 | `keeper_manifest/core/diff.py` | DRIFT — canonical home for `blast_radius` engine | 2A |
| `dsk/core/sharing_diff.py` | sharing graph diff + propose helpers | 1313 | `keeper_manifest/core/sharing_diff.py` | PORTED (largest single file in DSK source) | done |
| `dsk/core/manifest.py` | manifest loader, multi-doc YAML, schema dispatch | 1006 | `keeper_manifest/core/manifest.py` | PORTED | done |
| `dsk/core/vault_diff.py` | vault record diff + propose helpers | 876 | `keeper_manifest/core/vault_diff.py` | PORTED | done |
| `dsk/core/models_*.py` (~50 files) | per-family pydantic models | ~7000 | `keeper_manifest/core/models_*.py` | PORTED | done |
| `dsk/core/*_diff.py` (~40 files) | per-family diff/proposal generators | ~6000 | `keeper_manifest/core/*_diff.py` | PORTED — these are the existing per-family proposal generators that the `govern` CLI surface and family-verb wrappers will reach into | done |
| `dsk/core/schema.py` | `SCHEMA_RESOURCE_BY_FAMILY` (51 families), validator dispatch | 552 | `keeper_manifest/core/schema.py` | PORTED — 51 families confirmed live | done |
| `dsk/core/agent_broker.py` | agent-identity broker | 377 | `keeper_manifest/core/agent_broker.py` | PORTED | done |
| `dsk/core/personal_shared_analyzer.py` | shared-credential analyzer | 412 | `keeper_manifest/core/personal_shared_analyzer.py` | PORTED | done |
| `dsk/policy/engine.py` | `validate_policy`, `validate_with_opa`, `validate_with_cedar` (OPA/Cedar policy-as-code) | 161 | `keeper_manifest/policy/engine.py` | DRIFT — files differ; reconcile + verify Cedar stub stays evaluated=False | 2A |
| `dsk/providers/*` | mock + Commander + service providers (10 files) | ~6500 | `keeper_manifest/providers/*` | PORTED — keeper-manifest adds 1 extra mixin (`msp_target_admin_bootstrap`); otherwise parity | done |
| `dsk/integrations/*` | Slack, ticket, ESO, CSPM, secret-scanner, langchain (10 files) | ~1500 | `keeper_manifest/integrations/*` | PORTED — file count parity (10 = 10) | done |
| `dsk/secrets/*` | KSM bootstrap + bus | ~600 | `keeper_manifest/secrets/*` | PORTED | done |
| `dsk/auth/*` | KSM login helper + protocol | ~150 | `keeper_manifest/auth/*` | PORTED | done |
| `dsk/security/*` | minisign + keeper_pubkey | ~400 | `keeper_manifest/security/*` | PORTED | done |
| `dsk/shim/*` | stable shim layer for keeper-migrate | ~1200 | `keeper_manifest/shim/*` | PORTED | done |
| `dsk/crossplane/*` | Crossplane provider boundary | ~250 | `keeper_manifest/crossplane/*` | PORTED | done |
| `dsk/_obs/__init__.py` | structured logging + correlation IDs | 100+ | `keeper_manifest/_obs/__init__.py` | PORTED | done |
| (none — DSK-only) | n/a | n/a | `keeper_manifest/__main__.py` | NEW (already exists in keeper-manifest; supports `python -m keeper_manifest`) | done |
| (none — DSK-only) | n/a | n/a | `keeper_manifest/core/models_msp_target_admin_bootstrap.py` | NEW (keeper-manifest-only family) | done |
| (none — DSK-only) | n/a | n/a | `keeper_manifest/core/msp_target_admin_bootstrap_diff.py` | NEW (keeper-manifest-only family) | done |
| (none — DSK-only) | n/a | n/a | `keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py` | NEW (keeper-manifest-only mixin) | done |
| (none — DSK-only) | n/a | n/a | `keeper_manifest/governance/__init__.py` | NEW — façade re-exporting `core.refusal`, `core.diff`, `policy.engine`, `core/*_diff.py` proposal helpers under one stable namespace | **2A** |
| `dsk-mcp-server/` (separate repo, 16 files) | FastMCP app + 9 tools + safety + redact + receipt + mock_provider | 935 | `keeper-manifest-mcp-server/` (sibling distribution) | DRIFT — files differ; namespace renamed + branding swapped; reconcile parity | **2B** |
| (parent's intent) | n/a | n/a | `keeper_manifest/mcp/server.py` (in-tree alternative) | **OPEN — Section J** — collapse sibling into in-tree, or keep both | **2B** |
| `dsk/extras/`, `dsk/formats/`, `dsk/daemon/`, `dsk/mcp/` (excluded from wheel per pyproject) | (empty source-tree placeholders) | 0 | (n/a) | N/A — DSK pyproject excludes these from the wheel; no .py files actually present at HEAD | done |
| DSK pyproject.toml `[project.scripts]` | `dsk`, `dsk-mcp`, `dsk-webui`, `pamform` (deprecated alias), `keeper-sdk` (deprecated alias) | n/a | keeper-manifest pyproject.toml `[project.scripts]` | DRIFT — keeper-manifest only has `keeper-manifest`; add `keeper-manifest-mcp-server` (already in sibling pyproject) and decide on deprecated-alias forwarding | **2F** |
| DSK `keeper_sdk/` (deprecation alias) | re-export shim | small | (none) | DISCARD — keeper-manifest has no equivalent because it is the new canonical name; no need to ship a `dsk` or `keeper_sdk` re-export from keeper-manifest. (Open: do we want a temporary `dsk` → `keeper_manifest` re-export wheel for old automation? Section J.) | **2F** |
| DSK `tests/*` (244 files) | 246 .py test files across `_fakes`, `security`, `integration`, `properties`, `perf`, `live` | n/a | `tests/*` (261 files in keeper-manifest) | PORTED — keeper-manifest already has more tests than DSK (15 net new); parity sweep + delete-dead-tests pass | **2E** |
| DSK `examples/*` (66 entries) | 5 numbered tutorials + per-family examples + raw YAMLs | n/a | `examples/*` (66 entries) | PORTED — top-level identical | done |
| DSK `docs/*` (126 files) | extensive design + ops + capability docs | n/a | `docs/*` (111 files in keeper-manifest) | DRIFT — DSK has 15 docs keeper-manifest is missing; reconcile (most are likely stale/internal — list in Wave 2 dispatch) | **2F** (FF) |
| DSK `LICENSE`, `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` | community-health | n/a | already present in keeper-manifest with Keeper-branded text | DRIFT — verify keeper-manifest LICENSE wording matches Keeper open-source policy (FF) | **2F** |
| DSK `.github/` | CI workflows (separate from Keeper-Security org) | n/a | keeper-manifest `.github/` | DRIFT — keeper-manifest already has its own .github; do NOT port DSK's workflows verbatim because they target the prototype org | **2F** |

---

## Section C — MCP tool port table

All 9 DSK MCP tools live in `dsk-mcp-server/dsk_mcp_server/tools/` across 4
files. They are **already ported** to `keeper-manifest-mcp-server/` with the
namespace renamed and minor branding/docstring deltas. Wave 2B is therefore a
**parity sync** rather than a fresh port.

| DSK MCP tool | DSK impl path (function in file) | keeper-manifest impl path | API-shape changes | Family integration |
|---|---|---|---|---|
| `dsk.list_records` → renamed `keeper-manifest.list_records` | `dsk-mcp-server/dsk_mcp_server/tools/manifest_inspect.py:list_records` | `keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/manifest_inspect.py:list_records` | verbatim | optional `keeper-vault.v1`, `keeper-pam.v1` filters |
| `dsk.inspect_record` → `keeper-manifest.inspect_record` | `manifest_inspect.py:inspect_record` | `manifest_inspect.py:inspect_record` | verbatim | per-record family detection |
| `dsk.list_principals` → `keeper-manifest.list_principals` | `manifest_inspect.py:list_principals` | `manifest_inspect.py:list_principals` | verbatim | enterprise + MSP family |
| `dsk.blast_radius` → `keeper-manifest.blast_radius` | `tools/blast_radius.py:blast_radius` | `tools/blast_radius.py:blast_radius` | verbatim | sharing graph (`core/sharing_diff.py`) |
| `dsk.refusal_explain` → `keeper-manifest.refusal_explain` | `tools/refusal_explain.py:refusal_explain` | `tools/refusal_explain.py:refusal_explain` | verbatim | refusal pack baseline-2026 |
| `dsk.policy_check` → `keeper-manifest.policy_check` | `tools/refusal_explain.py:policy_check` | `tools/refusal_explain.py:policy_check` | verbatim | refusal pack + optional OPA bridge |
| `dsk.propose_rotation` → `keeper-manifest.propose_rotation` | `tools/plan_propose.py:propose_rotation` | `tools/plan_propose.py:propose_rotation` | verbatim | rotation-policy.v1 |
| `dsk.propose_revoke` → `keeper-manifest.propose_revoke` | `tools/plan_propose.py:propose_revoke` | `tools/plan_propose.py:propose_revoke` | verbatim | jit-access.v1, sharing |
| `dsk.propose_offboard` → `keeper-manifest.propose_offboard` | `tools/plan_propose.py:propose_offboard` | `tools/plan_propose.py:propose_offboard` | verbatim | enterprise + sharing cascade |

### Plus a new "keeper-manifest-native" tool group (Wave 2B — net new)

| Tool | Wraps | Notes |
|---|---|---|
| `keeper-manifest.plan_manifest(path)` | `keeper-manifest plan` | offline `plan_object` returned in JSON |
| `keeper-manifest.apply_manifest(path)` | `keeper-manifest apply` | **gated** — MCP read-only contract forbids mutating tools by default. Recommend a `--enable-apply` server flag and `mutation: True` in `meta`. Default OFF. |
| `keeper-manifest.validate_manifest(path)` | `keeper-manifest validate` | exits 0/2; returns refusal/schema rows |
| `keeper-manifest.list_families()` | `keeper_manifest.core.schema.SCHEMA_RESOURCE_BY_FAMILY` | static introspection — 51 families today |
| `keeper-manifest.discover_state(target_mc)` | `keeper-manifest discover` (existing CLI command) | wraps existing discovery providers; live tenant call |

**Architectural tension to surface (Section J):** the existing
`keeper-manifest-mcp-server` is hard-coded to **read + propose only, never
apply** (`assert_no_apply()` is called in `create_server()`). Adding
`apply_manifest` violates that invariant. Two options:

1. Keep `apply_manifest` OUT of the offline MCP server; add it to a separate
   `keeper-manifest-mcp-server-live` distribution.
2. Add the tool but require an explicit `--enable-mutations` server flag plus
   `mutation: True` annotation; default refuses.

**Recommendation:** option 2 (gated single distribution).

---

## Section D — Dependency migration

DSK's runtime dependencies match keeper-manifest's existing pins **exactly**.
There are zero version conflicts. Work is purely additive (the `[mcp]` extra)
and the deprecated `[webui]` and integration extras decision.

### Runtime dependencies (parity check)

| DSK dep | DSK pin | keeper-manifest pin | Conflict? |
|---|---|---|---|
| click | `>=8.1` | `>=8.1` | none |
| cryptography | `>=42,<49` | `>=42,<49` | none |
| pydantic | `>=2.0` | `>=2.0` | none |
| networkx | `>=3.0` | `>=3.0` | none |
| pyyaml | `>=6.0` | `>=6.0` | none |
| rich | `>=13.0` | `>=13.0` | none |
| jsonschema | `>=4.21` | `>=4.21` | none |
| keepercommander | `>=18.0,<19` | `>=18.0,<19` | none |
| protobuf | `>=4.25,<7` | `>=4.25,<7` | none |
| pyotp | (unpinned) | (unpinned) | none |

### Optional dependencies

| DSK extra | DSK pins | Target keeper-manifest extra | Conflict / decision |
|---|---|---|---|
| `dev` | identical pins (pytest/mypy/ruff==0.15.10/bandit/build/twine/types-PyYAML/types-jsonschema/hypothesis/pytest-benchmark/mutmut/deptry/mkdocs/mkdocs-material/cyclonedx-bom) | already at parity | none |
| `ksm` | `keeper-secrets-manager-core>=17.2.0,<18` | already present | none |
| `mcp` | `mcp[cli]>=1.0.0` | **NEW — Wave 2F** | Adds `mcp[cli]>=1.0.0` to keeper-manifest pyproject; auto-installs sibling distribution OR collapses it in-tree per Section J decision |
| `hcl` | `python-hcl2>=4.0.0` | already present | none |
| `spiffe` | `PyJWT>=2.8,<3`, `requests>=2.31,<3` | already present | none |
| `slack` | `requests>=2.31,<3` | already present | none |
| `langchain` | `langchain>=0.3,<2` | already present | none |
| `service` | `cryptography>=42,<49` | already present | none |
| `webui` | `fastapi>=0.110`, `uvicorn[standard]>=0.27` | **deferred** — already provided by sibling `keeper-manifest-webui/` dist; future polish | none |
| `integrations` | `[]` | already present (also empty placeholder) | none |
| `full` | rolls everything up | reconcile to include `[mcp,webui]` after Section J decision | none |

---

## Section E — CLI entry-point + console-script changes

### Already present in keeper-manifest

- `keeper-manifest = "keeper_manifest.cli:main"` — primary CLI entry-point.
- `keeper-manifest mcp serve` subcommand — already wired (line 4874 of
  `keeper_manifest/cli/main.py`); delegates to the sibling
  `keeper-manifest-mcp-server` distribution.
- `keeper-manifest-mcp-server` — separate console-script in the sibling
  distribution (`keeper_manifest_mcp_server.server:main`).
- `keeper-manifest webui` — delegates to sibling `keeper-manifest-webui`.
- `keeper-manifest drift-watch` — delegates to sibling
  `keeper-manifest-drift-watch`.

### Wave 2C additions (NEW)

```
keeper-manifest govern blast-radius <record_uid>
keeper-manifest govern policy-check <manifest.yaml>
keeper-manifest govern propose-rotation --record-uid <uid> --reason <text>
keeper-manifest govern propose-revoke   --principal-uid <uid> --reason <text>
keeper-manifest govern propose-offboard --principal-uid <uid>
keeper-manifest govern refusal-explain <manifest.yaml>
```

These thin wrappers call the same engine functions used by the MCP tools, so
the MCP layer and the CLI layer stay in lock-step. They sit alongside (not
replacing) the existing `keeper-manifest refusal` command (line 4904).

### Wave 2F: install story

Single-package install (canonical):

```bash
pip install keeper-manifest[mcp]   # NEW extra; pulls in mcp[cli] + sibling
keeper-manifest mcp serve
```

Or sibling-only install (current path):

```bash
pip install keeper-manifest keeper-manifest-mcp-server
keeper-manifest mcp serve
```

Both should keep working through Wave 2.

---

## Section F — Tests migration

Test counts:

- DSK: 246 `.py` test files (`tests/`, `tests/_fakes/`, `tests/security/`,
  `tests/integration/`, `tests/properties/`, `tests/perf/`, `tests/live/`).
- keeper-manifest: 261 `.py` test files (15 net new, mostly the
  `msp_target_admin_bootstrap` family and additional security regressions).

The absorption is essentially complete. Wave 2E is a **parity sweep**:

| DSK test path | Coverage area | Target keeper-manifest test path | Shape |
|---|---|---|---|
| `tests/test_t0_security_hardening.py` | T0 security gates | `tests/test_t0_security_hardening.py` | PORTED — verify newer hardening rounds (round-1-rerun MEDIUMs, round-3 HIGHs, round-4 verdict) are reflected |
| `tests/test_dsk_run.py` | `dsk run` agent broker | `tests/test_keeper_manifest_run.py` (rename) | RENAME if present; else PORT |
| `tests/test_dsk_hooks_coverage.py` | dsk integration hooks | `tests/test_keeper_manifest_hooks_coverage.py` (rename) | RENAME if present; verify `dsk_hooks` preserved-name allowance still in `LLM_SCAFFOLD.md` |
| `tests/test_red_team_r23.py` | adversarial parser | `tests/test_red_team_r23.py` | PORTED |
| `tests/test_msp_planner.py` | MSP planner | `tests/test_msp_planner.py` | PORTED |
| `tests/test_perf.py` | perf baselines | `tests/test_perf.py` | PORTED |
| `tests/security/*` (8 files) | crypto + adversarial | `tests/security/*` | PORTED |
| `tests/integration/*` | e2e | `tests/integration/*` | PORTED |
| `tests/live/*` | live tenant smoke | `tests/live/*` | PORTED — gated on env vars (`KEEPER_LIVE=1`) |
| `dsk-mcp-server/tests/*` (4 files) | MCP server tests | `keeper-manifest-mcp-server/tests/*` | PORTED — exact mirror with namespace rename |
| (none in DSK) | n/a | `tests/test_msp_target_admin_bootstrap_*.py` | NEW (keeper-manifest-only family — already present) |

### Wave 2E specific tasks

1. Diff every `tests/*.py` filename — flag any DSK-only test that needs porting
   (current count suggests few-to-none, since keeper-manifest has more tests).
2. Symbol-rename audit: any test that imports `from dsk import ...` or
   `from dsk.* import ...` must now import `from keeper_manifest import ...`.
   Catch with `rg "from dsk" tests/`.
3. Live tenant smoke gates: confirm `KEEPER_LIVE=1` and `KEEPER_CONFIG` paths
   match keeper-manifest's `~/.keeper/msp-commander-config.json` canonical
   target.

---

## Section G — Demo narrative reframe (Craig-grade first impression)

The brief: Craig opens the repo. In 5 minutes he should land on the same
story the in-flight `.internal/docs/msp-internal/mcp-demo-climax-design-2026-05-14.md` (subagent
AA) is staging.

### README opening paragraph (Wave 2F)

The current keeper-manifest README opening is already strong (Kubernetes /
GitOps / Terraform analogy). Wave 2F should add **one** paragraph after
"What you actually do" describing the MCP + governance climax:

> Beyond the validate/plan/apply loop, Keeper Manifest exposes a **governance
> engine** — blast-radius graphs, refusal-pack explainers, and unsigned
> rotation/revoke/offboard proposals — through both a CLI (`keeper-manifest
> govern`) and an MCP server (`keeper-manifest mcp serve`) so AI coding agents
> can reason about your tenant before suggesting changes. The MCP server is
> read-only by default; mutating tools are off until you opt in.

### LLM_SCAFFOLD.md placement of governance + MCP layers (Wave 2F)

Already mostly there (the "Sibling Distributions" table lists the MCP server).
Wave 2F should add an **engine map** showing where the governance pieces live:

```
keeper_manifest/
├── governance/    # NEW — façade re-exporting the engine
├── core/refusal.py            # refusal_explain engine
├── core/diff.py               # blast_radius graph engine
├── core/*_diff.py             # per-family proposal generators
└── policy/engine.py           # OPA / Cedar bridge
```

### Examples reorder (Wave 2F)

Current order: `01-verify-existing-rundir` first. Recommended new order:

1. `01-verify-existing-rundir` (keep — fastest "I see a result" path).
2. `05-mcp-server-local-dev` (PROMOTE — Craig's primary interest is MCP).
3. `02-import-from-keepercmd` (existing).
4. `03-rehearse-vs-apply` (existing).
5. The 52 family-specific examples remain in alpha order under their dirs.

### `docs/DEMO_SCRIPT.md` reframe (Wave 2F, coordinated with subagent AA)

Existing (per the doc survey, the file is in `docs/`). Wave 2F adds a
"Climax" section after the `apply` walkthrough:

1. Open Cursor.
2. `keeper-manifest mcp serve` in one terminal.
3. Cursor settings → MCP Servers → keeper-manifest-mcp.
4. Ask Cursor: "What records does `cdRTPxRf-xxx` blast through?" — Cursor calls
   `keeper-manifest.blast_radius` — graph rendered.
5. Ask Cursor: "Propose offboarding for `user@acme.com`." — Cursor calls
   `keeper-manifest.propose_offboard` — receipt + plan rendered. **Not
   applied.**
6. Operator reviews → runs `keeper-manifest apply` manually.

This is the AA dispatch's deliverable. Wave 2F (FF) merges the two into a
single `docs/DEMO_SCRIPT.md` revision and validates against the in-flight
`.internal/docs/msp-internal/mcp-demo-climax-design-2026-05-14.md`.

---

## Section H — Friday EOD timeline

Estimated hour-by-hour. Times are local to current session start
(Thu 2026-05-14 ~16:00 UTC+1).

| Time | Track | Owner |
|---|---|---|
| **T+0** (now) | BB returns with this plan + inventory. | BB (this dispatch) |
| **T+0** | AA finishes MCP demo climax design. | AA (in flight) |
| **T+0** | Z finishes teardown-orphan-invites helper. | Z (in flight) |
| **T+0** | W finishes parallel-mc-apply.sh + design doc. | W (in flight) |
| **T+0** | X finishes manifests 04/05/06 + design doc. | X (in flight) |
| **T+0** | Y already done. | Y |
| **T+1h** | Wave 2A dispatch: governance facade + reconcile drift in `core/refusal.py`, `core/diff.py`, `policy/engine.py`. | CC |
| **T+1h** | Wave 2B dispatch: MCP server parity sync + Section J decision execution. | DD |
| **T+1h** | Wave 2C dispatch: `keeper-manifest govern` CLI subcommand group. | EE (part 1) |
| **T+1h** | Wave 2F dispatch: pyproject.toml `[mcp]` extra + entry-point additions + README/LLM_SCAFFOLD/DEMO_SCRIPT polish. | FF |
| **T+overnight** | Subagents work; parent on standby for halts. | parent |
| **T+morning Friday** | Wave 2 returns. | (all) |
| **T+morning Friday** | Wave 2D dispatch: 52-family `propose:` / `policy_check:` thin wrappers. (Can be subset if time-boxed.) | a Wave 3 subagent |
| **T+midday Friday** | Wave 3: live MCP smoke + AA harness rerun + dogfood matrix governance verb exercise. | parallel subagents |
| **T+afternoon Friday** | Wave 2E parity sweep: tests rename `dsk_*` → `keeper_manifest_*`, drift catch. | a Wave 3 subagent |
| **T+EOD Friday** | Force-push to `Keeper-Security/keeper-manifest:main`. | operator (gated) |

### Tracks at risk of slipping past EOD Friday

1. **Wave 2D — 52-family `propose:` / `policy_check:` thin wrappers.** Even at
   ~10 LOC per family, that is 520 LOC × pydantic model edits + per-family
   tests. **Recommendation:** time-box to a high-value subset (the 7 families
   the MCP tools actually exercise: `keeper-vault.v1`, `keeper-pam.v1`,
   `rotation-policy.v1`, `jit-access.v1`, `enterprise.v1`, `msp.v1`,
   `nhi.v1`). Defer the other 45 to a post-launch "Wave 4 — family verb
   completion" sprint. Parent decision needed.

2. **Wave 2E test parity sweep.** With 246 → 261 tests already present, the
   real cost is the symbol-rename audit and live-tenant smoke gating. ~2-3h
   estimated; should land Friday midday.

3. **README + DEMO_SCRIPT polish (Wave 2F / FF).** Coordinated with subagent
   AA's MCP demo climax design — depends on AA returning and on Section J
   resolution. **Most external-visible track.** If under time pressure,
   ship-quality wording matters more than completeness.

---

## Section I — Risk register

| # | Risk | Surface area | Mitigation | Fallback |
|---|---|---|---|---|
| 1 | MCP protocol version compat | `mcp[cli]>=1.0.0` may have moved minor breaking changes between releases. The current sibling distribution has a `FastMCPStub` fallback for network-blocked installs. | Pin to a tested version (`mcp[cli]>=1.0.0,<2`); add a `tests/test_protocol_compliance.py` regression in the sibling. (Already exists — verify still green.) | Roll back to last-known-green pin; ship a release note. |
| 2 | DSK API breakage in port | DSK's symbol surface is consumed by `dsk-demo` (the "dsk demo" sibling repo, dormant 2026-05-08). If keeper-manifest changes module paths, dsk-demo breaks. | dsk-demo is **dormant** and the operator plan is to delete the prototype repo post-migration. Backward-compat is therefore not required. **However**, the absorption-API `__all__` set (`shim`, `VaultManifestV1`, `SharingManifestV1`, `KsmManifestV1`, `PolicyManifestV1`, `__version__`) is a stable contract — keep it identical. | Ship a one-version `dsk` re-export wheel (`pip install dsk-compat`) that imports from `keeper_manifest`. Adds 30 mins of build work. |
| 3 | pyproject.toml dependency conflict | None today (see Section D parity check). Risk only emerges if Wave 2F touches a pin. | Lock pins in Wave 2F to exact DSK values. | Revert the pyproject change and pin floor-only. |
| 4 | Tests porting cost | DSK-specific fixtures may live in `tests/_fakes/` or `tests/conftest.py`. The 246 → 261 delta suggests parity is good, but the CONFTEST itself may drift. | Wave 2E starts with a `diff -r tests/_fakes/` and `diff tests/conftest.py` check. | Adapt fixtures one-by-one as failures surface during the parity-sweep test run. |
| 5 | Force-push hygiene | Force-push to `Keeper-Security/keeper-manifest:main` is destructive of any history that org's branch already had. The chore branch (`chore/initial-drop`) is the staging branch; main may have a baseline commit from when the repo was created. | Operator (not this subagent) handles force-push. Pre-flight: `git fetch` from the Keeper-Security remote and inspect `main` HEAD before any push. | If `main` has commits not in our staging branch, rebase or merge first; do NOT force-push without operator sign-off. |
| 6 | MCP `apply_manifest` violates read-only invariant | `keeper-manifest-mcp-server/server.py` calls `assert_no_apply()` on startup; adding a mutating tool breaks the invariant. | Section J — gate behind `--enable-mutations` flag with `mutation: True` annotation; default OFF. | Don't ship `apply_manifest` in Wave 2; defer to a separate `keeper-manifest-mcp-server-live` distribution post-launch. |
| 7 | Sibling vs in-tree MCP architectural drift | Parent's directive says `keeper_manifest/mcp/server.py`; current ships as a sibling `keeper-manifest-mcp-server/`. If we add in-tree without removing sibling, we have two implementations to maintain. | Section J — pick one. **Recommendation:** keep sibling distribution (current architecture), add only a `keeper_manifest.mcp` shim that imports from the sibling for in-process callers. | Collapse sibling into in-tree (more work, single artefact); requires updating sibling pyproject + entry-points. |
| 8 | Documentation drift | DSK has 126 docs; keeper-manifest has 111. Some of the 15-doc gap is likely intentional (dropped prototype-only docs); some may be stale-but-useful. | Wave 2F (FF) inventories the 15-doc delta and decides per file: PORT, DROP, MERGE. | Ship Friday with the gap; fix in a Monday `docs/` polish pass. |
| 9 | `keeper_sdk` deprecation alias | DSK ships `keeper_sdk` as a deprecation re-export of `dsk`. keeper-manifest does not have an analog. External users importing `keeper_sdk` will break post-migration. | The `keeper_sdk` alias is itself a deprecation shim; users were already warned. Ship a `pip install keeper-sdk-compat` empty-shell wheel that raises `DeprecationWarning` and imports from `keeper_manifest`. | Document in CHANGELOG and let the import error speak for itself. |
| 10 | "dsk demo" → "keeper-manifest-demo" rename | The sibling demo repo (`/Users/martin/Downloads/Cursor tests/dsk demo/`, dormant 2026-05-08) imports `dsk` and references `../declarative-sdk-for-k/`. If kept post-migration, those references break. | Operator plan: delete prototype + demo repos post-migration. | If dsk-demo must be retained as a regression check, point its requirements.txt at the legacy `dsk-compat` shim from risk #2. |

---

## Section J — Open questions for parent

The following choices surfaced during the survey and exceed what BB (read-only
survey subagent) should resolve autonomously. Each requires parent decision
before Wave 2 dispatches.

### J.1 — In-tree MCP vs sibling distribution

**Parent directive:** "MCP server: `keeper_manifest/mcp/server.py` + CLI
entry `keeper-manifest mcp serve`."

**Current reality:** the MCP server lives in a sibling distribution
(`keeper-manifest-mcp-server/`) with its own pyproject, hatchling build, and
console-script. The CLI subcommand `keeper-manifest mcp serve` already exists
and dispatches to the sibling.

**Options:**

- **(a) Keep sibling, add in-tree shim only.** Add
  `keeper_manifest/mcp/__init__.py` that does `from keeper_manifest_mcp_server
  import *`. Single source of truth; supports `from keeper_manifest.mcp import
  ...` for in-process callers. **Recommendation.**
- **(b) Collapse sibling into in-tree.** Move all 16 files from
  `keeper-manifest-mcp-server/keeper_manifest_mcp_server/` to
  `keeper_manifest/mcp/`. Add `mcp[cli]` to the main package's `[mcp]` extra.
  Delete the sibling distribution. Single artefact, slightly heavier install.
- **(c) Keep both.** Maintain parity manually. Highest maintenance burden.
  **Not recommended.**

**Decision required by Wave 2B dispatch (T+1h).**

### J.2 — Family-verb scope (52 vs subset)

**Parent directive:** "each existing family in `SCHEMA_RESOURCE_BY_FAMILY`
gains optional `propose:` / `policy_check:` verbs."

**Current reality:** 51 families. ~10 LOC per family for thin wrappers, plus
tests. ~520-1000 LOC delta for the full sweep.

**Options:**

- **(a) Full 52-family sweep.** Ships a uniform surface; high LOC cost; risk
  of slipping past Friday EOD.
- **(b) High-value subset (7 families) + auto-stub for others.** Ships the
  subset the MCP tools actually exercise (`keeper-vault.v1`, `keeper-pam.v1`,
  `rotation-policy.v1`, `jit-access.v1`, `enterprise.v1`, `msp.v1`,
  `nhi.v1`). Other 45 families auto-stub to "not yet implemented" with a
  clear next-action message. **Recommendation.**
- **(c) Defer entirely to post-launch.** Ship Friday without family verbs;
  governance only available through `keeper-manifest govern <verb>` and the
  MCP tools.

**Decision required by Wave 2D dispatch (T+morning Friday).**

### J.3 — `dsk` and `keeper_sdk` deprecation aliases

**Current reality:** DSK pyproject ships `dsk` (canonical), `keeper_sdk`
(deprecation alias), `pamform` (deprecation alias), `dsk-mcp` (mcp entry),
`dsk-webui` (webui entry).

**Options:**

- **(a) No aliases.** keeper-manifest is the new canonical name. External
  users get an `ImportError: No module named 'dsk'` and migrate manually.
- **(b) Shim wheel.** Ship `pip install keeper-sdk-compat` — empty-shell
  wheel that does `from keeper_manifest import *` and emits
  `DeprecationWarning`. ~30 minutes of build work. **Recommendation if any
  external production callers exist.**
- **(c) Bundle aliases inside keeper-manifest.** Ship `keeper-manifest`
  package with sub-packages `dsk` and `keeper_sdk` as deprecation re-exports.
  Polluttes the namespace.

**Decision required by Wave 2F dispatch (T+1h).**

### J.4 — `docs/` 15-file gap

**Current reality:** DSK has 126 doc files; keeper-manifest has 111. The
15-file delta needs per-file triage.

**Action required:** parent dispatches a quick `diff <(ls dsk/docs) <(ls
keeper-manifest/docs)` pass and decides: PORT, DROP, MERGE per file. This is
~15 minutes of operator/parent work, not a subagent dispatch.

### J.5 — `apply_manifest` MCP tool

**Parent directive:** "MCP server: ... ports the 9 DSK MCP tools + adds
keeper-manifest-native tools (`plan_manifest`, `apply_manifest`,
`validate_manifest`, `list_families`)."

**Current reality:** the MCP server hard-asserts `assert_no_apply()` on
startup. Adding `apply_manifest` violates the read-only invariant the demo
narrative depends on ("MCP server is read-only by default; mutating tools
are off until you opt in").

**Recommendation:** ship `apply_manifest` behind a `--enable-mutations`
server flag, with `mutation: True` in the tool meta. Default OFF so the demo
script stays "read-only by default". Operator ships separate
`keeper-manifest-mcp-live` only if/when a customer asks.

**Decision required by Wave 2B dispatch (T+1h).**

---

## End of plan

Companion source inventory:
[`docs/migration/source-inventory-dsk-2026-05-14.md`](./source-inventory-dsk-2026-05-14.md).

---

## Wave 2 closure note (2026-05-14, Sibling-M)

Wave 2 completed as of 2026-05-14T17:00 UTC+1. All 4 subagents returned.

### What landed

- **CC** (`7e572a7`): `keeper_manifest/governance/` engine façade — `blast_radius`, `policy_check`, `propose_rotation`, `propose_revoke`, `propose_offboard`, `evaluate_refusal_pack`, `build_audit_entry`. Five live per-family wrappers (keeper-vault.v1, keeper-enterprise.v1, msp-environment.v1, keeper-pam-extended.v1, rotation-policy.v1). Two stubs pending Sibling-D Y₁/Y₂ (keeper-ksm.v1, msp-target-admin-bootstrap.v1). 23/23 tests passing.
- **DD** (`c6cf41d`): MCP server 9→14 tools (5 native `km_*` added). Schema gaps M-1 (`mcp-secrets-binding.v1`) and M-3 (`mcp-server-allowlist.v1`) closed. Five per-MC MCP view manifests in `demo/msp-lab/manifests/07-mc-mcp-views/`. `demo/msp-lab/scripts/with-mcp-view.sh` helper. 38/38 tests passing (includes CC's 23).
- **EE** (`c540d10`): Root pyproject `[mcp]` extra added. `pip install -e ".[mcp]"` confirmed exit 0. `keeper-manifest mcp serve --help` exit 0. LLM_SCAFFOLD updated with Wave 2 table.
- **FF** (this commit): README rewritten Craig-grade (247→195 lines). `docs/DEMO_SCRIPT.md` replaced with 7-minute Craig EOD demo script. `docs/migration/docs-triage-2026-05-14.md` written (26 DSK-only items triaged: 6 PORT / 5 MERGE / 15 DROP).

### What remains

- `keeper-ksm.v1` + `msp-target-admin-bootstrap.v1` governance wrappers: stubs in CC's commit, pending Sibling-D Y₁/Y₂ landing.
- Wave 3 (GG: live MCP smoke tests; HH: governance verb live tests): gates on parent GO for ZZ admins.
- `docs/` PORT items (6 files from DSK triage): need a porting pass; not Friday-blocking.

### Open questions for parent

- Confirm Wave 3 GO once ZZ admins are bootstrapped for the augenblik.eu tenant.
- Sibling-T: request tripwire tests for any `x-keeper-live-proof.status` bumps in governance families.
- PORT items from triage: assign porting pass to Wave 3 or a follow-on agent.

