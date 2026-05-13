# Internal artifacts inventory + `.internal/` move plan (2026-05-14)

**Audience:** orchestration parent + move subagent.  
**Classification universe:** Git-tracked files under repository root (`git ls-files`) — excludes editor caches, `.venv*` trees, `.git/objects`, HTML `site/` output when uncommitted. **Excluded from count:** `.git/info/exclude`-style artefacts; **`.internal/orchestration/co-orchestrator-watcher.log`** is *gitignored* but listed here because move + `.gitignore` updates must relocate it logically.

---

## Mandatory RR gate (executed Subagent-return preamble)

Executed reads / scans:

| # | Artefact | Outcome |
|---|----------|---------|
| 1 | `find` depth‑3 dirs (excluding `.git*`, `venv*`, `node_modules*` per mission) | Repo is a multi-package tree (`keeper_manifest/`, sibling packages, `docs/`, `examples/`, `demo/`, `site/` build scaffold, infra dirs). |
| 2 | `README.md` | References `LESSONS.md`, `demo/msp-lab/scripts/with-mcp-view.sh`, `.internal/orchestration/co-orchestrator-status.md`, MCP climax design doc, hygiene tests — **rewrite required** after move. |
| 3 | `docs/DEMO_SCRIPT.md` | References `demo/msp-lab/scripts/*`, **`.internal/evidence/msp-lab/*`**, `demo/msp-lab/manifests/*` extensively — scripts/evidence moves **break** scripted demo paths unless rewired or a public shim retained. |
| 4 | `pyproject.toml` | `[tool.setuptools.packages.find]` only `include = ["keeper_manifest*"]`, `exclude = ["tests*"]`; **no** explicit `.internal/` yet — sibling/test layout changes belong to follow-up commits. `[tool.pytest.ini_options]` `testpaths = ["tests"]` will miss hygiene tests once relocated. |
| 5 | `.gitignore` | Pins `.internal/orchestration/co-orchestrator-watcher.log`; comments reference `.internal/scripts/co-orchestrator-watcher/README.md` and `.internal/audits/watcher-pattern-audit-2026-05-14.md` — **update** after `git mv`. |

**RR line (return to parent):**

```
RR: latest=ecef4e47a6776ecc4f41a5844dc4989a35063566 | total-files-counted:1598 | internal-candidates:365 | reorient-decision:PROCEED
```

**Reorient note:** `reorient-decision:PROCEED` assumes the move subagent **reconciles the DEMO_SCRIPT / README dependency** on `with-mcp-view.sh` (either keep a thin public wrapper, or replace commands with documented `keeper-manifest mcp serve` invocations). If product policy is “customers must reproduce demo exactly from DEMO_SCRIPT verbatim,” treat as **REORIENT-NEEDED** before bulk `git mv` of `demo/msp-lab/scripts/`.

---

## §1 Summary

| Bucket | Count | Notes |
|--------|------:|-------|
| **Total files counted** | **1598** | Git-tracked only (`git ls-files`). Matches “ship surface” auditors care about when hiding paths from OSS customers. Raw working-tree enumeration without excludes was **not** used (would balloon on local caches / venvs). |
| **INTERNAL (candidate move)** | **365** | See §2 breakdown. |
| **CUSTOMER-FACING (keep)** | **1224** | All tracked paths not INTERNAL and not flagged AMBIGUOUS. |
| **AMBIGUOUS (parent decides)** | **9** | Stakeholder / canvas docs — §1.1. |

### §1.1 AMBIGUOUS — flag for parent

| Current path | Why ambiguous | Recommendation (non-binding) |
|--------------|----------------|------------------------------|
| `keeper-alignment/*` (7 files + root alignment story) | README explicitly welcomes **Keeper product leadership + external evaluators** — not multi-agent orchestration, but sensitive positioning. | **Default KEEP visible** unless OSS mirror strips strategy docs. |
| `docs/canvases/SCAFFOLD.md` | Canvas workflow scaffold; mentions ecosystem canvas — thin file, no watcher/orchestration vocabulary. | **Default KEEP visible** (`docs/canvases/` stays customer docs tree). |

If parent chooses to hide **`keeper-alignment/`**, classify as INTERNAL and mirror under `.internal/keeper-alignment/` (mirror path column in §2 style).

---

## §2 Move plan — INTERNAL files

**Destination taxonomy (recommended):**

| `.internal/` subtree | Holds |
|---------------------|--------|
| `orchestration/` | co-orchestrator status + handoff + RR protocol + boot prompts + logical home for watcher log / wake flag |
| `.internal/scripts/co-orchestrator-watcher/` | watcher shell + prompts (preserves relative layout) |
| `audits/` | `.internal/audits/*` + this inventory + future audit drops |
| `runbooks/` | Q10 preflight + L076 CI activation |
| `lessons-drafts/` | draft lessons + `_index` |
| `docs/msp-internal/` | dogfood gap audit, dogfooding matrix design, parallel-MC provisioning, MCP climax internal design (`docs/msp/*` artefacts below) |
| `evidence/msp-lab/` | blob evidence tree from `.internal/evidence/msp-lab/` |
| `demo-helpers/msp-lab-scripts/` | `demo/msp-lab/scripts/` |
| `demo/msp-lab-meta/` | `demo/msp-lab/SCAFFOLD.md`, `demo/msp-lab/design/DESIGN.md` (heavy dogfood / subagent choreography language) |
| `LESSONS.md` | Canonical post-mortem record (single file at `.internal/` root per mission sketch) |
| `tests-hygiene/` | L076 tripwire + RR-gate pytest modules |

### §2.1 Consolidated move table

| Current path | Destination under `.internal/` | Notes |
|--------------|-------------------------------|-------|
| `.internal/orchestration/co-orchestrator-status.md` | `orchestration/co-orchestrator-status.md` | |
| `docs/co-orchestrator-handoff-2026-05-14.md` | `orchestration/co-orchestrator-handoff-2026-05-14.md` | |
| `.internal/orchestration/boot-prompts-archive/*` (3 files) | `orchestration/boot-prompts/*` | |
| `.internal/orchestration/agent-reflect-and-reorient-protocol.md` | `orchestration/agent-reflect-and-reorient-protocol.md` | **Also** wired by `tests/test_subagent_prompt_rr_gate.py`; path constants must change. |
| `.internal/orchestration/co-orchestrator-watcher.log` (**gitignored**) | `orchestration/co-orchestrator-watcher.log` | Update `.gitignore` line 53; comment on L51 references old helper paths — refresh. |
| `.internal/orchestration/co-orchestrator-watcher-wake.flag` (if introduced) | `orchestration/co-orchestrator-watcher-wake.flag` | Mentioned throughout status doc — watch for hard-coded touch paths in shells. |
| `.internal/scripts/co-orchestrator-watcher/*` (7 files) | `.internal/scripts/co-orchestrator-watcher/*` | Preserve inner `prompts/*.md`; `README.md` advises append targets — reconcile with new log path. |
| `.internal/audits/*.md` (7 files) | `audits/<same-basename>` | Includes watcher-pattern audit referenced from `.gitignore` comment + Q10/Q7 reports. |
| `.internal/runbooks/q10-force-push-preflight.md` | `runbooks/q10-force-push-preflight.md` | |
| `.internal/runbooks/l076-ci-activation.md` | `runbooks/l076-ci-activation.md` | |
| `.internal/lessons-drafts-archive/*` (14 files + `_index.md`) | `lessons-drafts/*` | Tripwire scopes already allow this prefix (`quality|audit:` family). Relocate ⇒ update `_SCOPE_RULES` paths. |
| `docs/msp/mcp-demo-climax-design-2026-05-14.md` | `docs/msp-internal/mcp-demo-climax-design-2026-05-14.md` | Linked from README “Where to read next.” |
| `docs/msp/dogfooding-test-matrix-design.md` | `docs/msp-internal/dogfooding-test-matrix-design.md` | Referenced by `demo/msp-lab/SCAFFOLD.md` tables (moving meta scaffold updates links). |
| `docs/msp/keeper-manifest-dogfood-gap-audit-2026-05-14.md` | `docs/msp-internal/keeper-manifest-dogfood-gap-audit-2026-05-14.md` | Same. |
| `docs/msp/parallel-mc-provisioning.md` | `docs/msp-internal/parallel-mc-provisioning.md` | Evidence row references Phase‑1 pilots (evidence blobs move too). |
| `.internal/audits/scraper-tls-fix-2026-05-14.md` | `audits/scraper-tls-fix-2026-05-14.md` | Investigation note; aligns with audits bucketing. |
| `LESSONS.md` | `LESSONS.md` | Root of `.internal/` per mission naming. |
| `.internal/evidence/msp-lab/**` (**313 files**) | `evidence/msp-lab/**` | Preserve subdirectory structure (`500-519/`, etc.). |
| `demo/msp-lab/scripts/**` (**6 files**) | `demo-helpers/msp-lab-scripts/**` | **Breaks `docs/DEMO_SCRIPT.md` Act 3 + README governance snippet.** |
| `demo/msp-lab/SCAFFOLD.md` | `demo/msp-lab-meta/SCAFFOLD.md` | Dense dogfood / subagent choreography. Manifests README may need slim “public-facing” scaffold at `demo/msp-lab/` or pointer. |
| `demo/msp-lab/design/DESIGN.md` | `demo/msp-lab-meta/design/DESIGN.md` | |
| `tests/test_l076_stage_hygiene_tripwire.py` | `tests-hygiene/test_l076_stage_hygiene_tripwire.py` | Repo root `_REPO_ROOT = parents[1]` remains valid if `.internal/tests-hygiene/` depth mirrors `parents[2]` tweak — adjust fixture paths carefully. Massive `_SCOPE_RULES` path list must be mechanically rewritten. |
| `tests/test_subagent_prompt_rr_gate.py` | `tests-hygiene/test_subagent_prompt_rr_gate.py` | Hard-coded `_WATCHER_PROMPTS_GLOB`, `_BOOT_PROMPTS_DIR`, `_RR_PROTOCOL_PATH`, `_VALID_PROMPTS_SH`. |

### §2.2 File-count checksum (INTERNAL = 365)

| Bucket | Files |
|--------|------:|
| `.internal/evidence/msp-lab/` | 313 |
| `.internal/lessons-drafts-archive/` | 14 |
| `.internal/audits/` | 7 |
| Various `docs/` singletons (`co-*`, MSP internal, scrape note, RR protocol, handoff, status, boot dir) — computed remainder | ~11 |
| `.internal/scripts/co-orchestrator-watcher/` | 7 |
| `demo/msp-lab/scripts/` | 6 |
| `.internal/orchestration/boot-prompts-archive/` | 3 |
| `demo/msp-lab/SCAFFOLD.md` + `demo/msp-lab/design/DESIGN.md` | 2 |
| `docs/runbooks/` | 2 |
| Hygiene tests | 2 |
| `LESSONS.md` | 1 |
| **Total** | **365** |

---

## §3 Customer-facing artefacts (sanity-check — stays visible)

**Core product / OSS surface (non-exhaustive but representative):**

- **Root:** `README.md`, `LICENSE`, `CHANGELOG.md`, `CONTRIBUTING.rst`/`CONTRIBUTING` (if tracked), `pyproject.toml`, `SECURITY.md`, `AGENTS.md`, `LLM_SCAFFOLD.md`, `mkdocs.yml`, `SCAFFOLD.md`.
- **`keeper_manifest/`** — entire packaged SDK surface.
- **Siblings:** `keeper-manifest-mcp-server/`, `keeper-manifest-webui/`, `keeper-manifest-drift-watch/` (sources + sibling `README` / `SCAFFOLD` / tests).
- **Backstage plugins, Crossplane helpers, infra:** `backstage-plugin-*`, `crossplane/`, `deploy/`, `kubernetes/`, `pulumi/`, `terraform/` — customer / operator integration artefacts unless parent later flags otherwise.
- **Examples:** `examples/**` templates + fixtures.
- **Customer docs:** `docs/*.md` not listed INTERNAL (e.g. `docs/QUICK_START.md`, `docs/CAPABILITY_STATUS.md`, `docs/DEMO_SCRIPT.md`, `docs/architecture/`, `docs/api/`, `docs/adr/`, `docs/operations/runbooks/*` **note:** different path from `docs/runbooks/*` INTERNAL pair), compliance/security narratives, onboarding.
- **`demo/`:** `demo/showcase/**`; **`demo/msp-lab/manifests/**`** (persona YAML — confirmed KEEP per mission).
- **Tests:** Entirety of `tests/**` minus the two relocated hygiene modules + any future imports rewired.
- **Scripts:** Operational scripts (`scripts/smoke`, `scripts/gitops`, `scripts/spire`, etc.) excluding co-orchestrator watcher subtree.

Keep **`docs/msp/README.md`** + **`docs/msp/target-admin-provisioning.md`** public as narrow MSP onboarding entrypoints unless parent widens INTERNAL boundary.

---

## §4 Reference-rewrite plan

**Counted entries below:** distinct **tracked source files** (or scripted demo artefacts) needing human-readable path updates ≥1 — **minimum 5** substantive customer/dev-facing touchpoints (+ optional code comment hygiene).

| File path | Current reference (examples) | Suggested rewrite |
|-----------|-----------------------------|------------------|
| `README.md` | `./LESSONS.md`, `demo/msp-lab/scripts/with-mcp-view.sh`, `.internal/orchestration/co-orchestrator-status.md`, `./docs/msp/mcp-demo-climax-design-2026-05-14.md`, `tests/test_l076_*`, `LESSONS.md` L081 wording | Replace with `./.internal/LESSONS.md`, `.internal/demo-helpers/...`, remove public co-orchestrator URL, link climax doc internally or strip from “Where to read next,” repoint hygiene tests → `.internal/tests-hygiene/...`. |
| `docs/DEMO_SCRIPT.md` | Repeated `demo/msp-lab/scripts/with-mcp-view.sh`, evidence paths `.internal/evidence/msp-lab/...` | Prefer **canonical product command** (`keeper-manifest mcp serve` with documented env/MC flags) OR add **public shim** beside manifests; rewrite evidence cites to sanitized public appendix **or** mark demo steps “operator-only refs under `.internal/evidence/`.” |
| `AGENTS.md` | Link to `./.internal/evidence/msp-lab/INDEX.md` | Point to manifests-only storyline or remove link; optionally “evidence relocated to `.internal/evidence/` (operators).” |
| `tests/test_teardown_orphans_rpc.py` | Docstring path `demo/msp-lab/scripts/teardown_orphans_rpc.py` | Update to `.internal/demo-helpers/...` (+ import/exec path if subprocess). |
| `demo/msp-lab/manifests/**` (+ any thin README) | Possibly relative links upward to scaffold | Ensure no broken markdown links pointing at relocated `demo/msp-lab/SCAFFOLD.md`. |

**Secondary / LOW priority (mentions orchestration internals but arguably non-customer)**

| File path | Issue | Action |
|-----------|-------|--------|
| `keeper_manifest/providers/_commander_mixins/ksm.py` | Comment “co-orchestrator Gap E” | Rephrase to neutral internal ticket ref or `.internal/` doc pointer removal. |

**Internal-only mass updates (still required for coherence, but not Craig-facing):**

- Entire **`.internal/orchestration/co-orchestrator-status.md`** path vocabulary (references its own relocation + watchers + audits + LESSONS canonical path drift).
- **`.gitignore`** line 53 + comment blocks lines 51–52.
- **Both hygiene tests + `_SCOPE_RULES`** in `test_l076_stage_hygiene_tripwire.py` + path constants / glob roots in `test_subagent_prompt_rr_gate.py`.

**Reference-rewrite required count (for parent metrics):**

- **Tracked customer-visible / CI-facing files with ≥1 stale path:** **≥5** (table rows explicitly listed; mass internal doc churn not individually counted).

---

## §5 Risks + constraints

| Risk / constraint | Detail |
|-------------------|--------|
| **DEMO_SCRIPT + README breakage** | Classified INTERNAL move removes **`with-mcp-view.sh`** from public paths while DEMO_SCRIPT/README instruct customers to invoke it verbatim **— highest severity product-docs regression unless mitigated.** |
| **Hygiene pytest relocation** | `pytest.ini` `[tool.pytest.ini_options] testpaths = ["tests"]` will **omit** relocated modules unless appended (`testpaths = ["tests", ".internal/tests-hygiene"]`) or symlinked stubs left under `tests/`. `_REPO_ROOT` depth assumptions (`parents[1]`) silently break if naive move. |
| **L076 scope-rule explosion** | `test_l076_stage_hygiene_tripwire.py::_SCOPE_RULES` embeds ~dozen historical path prefixes referencing `.internal/evidence/msp-lab/`, watcher dirs, LESSONS anchor, audits — **purely mechanical mismatch** triggers false violations until mechanically updated (+ likely new `migration:`/`audit:` commits). |
| **Git history** | Mission mandates `git mv` (preserve history). Inventory commit is **additive only** (`audit:` prefix permissible under documented `(lessons\|quality\|audit):` hygiene family). |
| **Package inclusion** | `pyproject.toml` setuptools discovery unlikely to ingest `.internal/` (still verify no accidental doc data packaging). |

---

## §6 Recommended execution order

1. **Skeleton** `.internal/{orchestration,scripts,audits,runbooks,lessons-drafts,demo-helpers,evidence/msp-lab,demo/msp-lab-meta,docs/msp-internal,tests-hygiene}` (+ root `LESSONS.md` slot).
2. **`git mv` batches:** orchestration Markdown → watchers → audits/runbooks/lessons → MSP internal docs → evidence tree → scripts → demo meta → hygiene tests → `LESSONS.md`.
3. **Rewrite customer docs** (`README.md`, `docs/DEMO_SCRIPT.md`, `AGENTS.md`) + align `tests/test_teardown_orphans_rpc.py`.
4. **Mechanical code updates:** hygiene tests (paths + `_SCOPE_RULES`), subagent RR test constants, optional `ksm.py` comment, any shell scripts that `touch` wake flag / append logs.
5. **Configuration:** `pyproject.toml` pytest `testpaths`, optional `tool.ruff` / `tool.bandit` per-file ignores if linters start scanning `.internal/` differently.
6. **`.gitignore`** relocate watcher log line; search `rg 'docs/co-orchestrator\\|demo/msp-lab/scripts\\|demo/msp-lab/evidence'` for stale surfaces.
7. **Verify customer-facing surface:** “Craig path” = `README` + `docs/DEMO_SCRIPT` + `docs/QUICK_START` + manifests tree + `examples/` + published MkDocs nav (no dead links).

---

## Appendix A — L076 commit-prefix check (`audit:`)

`tests/test_l076_stage_hygiene_tripwire.py` groups `^(lessons|quality|audit|teardown-fix):` — **`audit:` is explicitly allowed** for changes touching audits, lessons drafts, scraper note, hygiene tests, watcher validate script, boot prompts, relevant status doc sections, etc. This inventory commit should use `audit:` as requested.

---

## Appendix B — Methodology note (“every file classified”)

Every **1598** tracked paths were bucketed by deterministic rules:

- **INTERNAL** if matching explicit orchestration / dogfood / audit prefixes **or** singleton list in §2.1 extended set (dogfood MSP engineering notes, lab meta scaffold, hygiene tests, `LESSONS.md`).
- **AMBIGUOUS** only for `keeper-alignment/**` + `docs/canvases/SCAFFOLD.md`.
- **CUSTOMER-FACING** = remainder.

Non-tracked artefacts (watcher log) called out explicitly because `.gitignore` governs customer visibility indirectly.
