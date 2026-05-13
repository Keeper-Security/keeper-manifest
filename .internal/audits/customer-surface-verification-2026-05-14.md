# Customer-facing surface verification — 2026-05-14

Pre-force-push quality gate. Repository: `keeper-manifest-staging` (HEAD at audit time). Scope: read-only verification except this file; no product fixes applied in this pass.

**RR record**

```
RR: latest=4d4f694259407535b1fd1f06f9c01458d123508b | working-tree-clean:yes | repo-root-clean:yes | reorient-decision:PROCEED
```

_Rationale:_ Working tree was clean (`git status --short` empty). Repo root has no stray tracked orchestration artifacts (e.g. no `LESSONS.md` at root); `build/`, `dist/`, `site/`, `.coverage` are gitignored—expected local noise only. Proceed to document findings (RED verdict).

---

## §1 Executive summary

**VERDICT: RED (not ship-ready on customer-facing cleanliness)**

The core README structure, CLI table (38 leaves), MCP offline test claim (42 passed), and most linked paths are in good shape. However, **multiple customer-visible surfaces still expose internal orchestration, rehearsal codenames, hygiene lesson IDs, dogfooding language, and lab evidence paths.** The most severe concentration is under **`docs/migration/`**, which reads as operator/subagent dispatch notes (force-push, sibling tracks, DSK deletion)—not appropriate next to public product docs without relocation to `.internal/` or heavy redaction.

**Top findings**

1. **`docs/migration/`** — Contains “Sibling-M/T/D”, subagent authorship, force-push narrative, and Wave dispatch language; should not ship as ordinary `docs/` material for external customers.
2. **`README.md`** — Public Contributing section references **L076** tripwire and **Reflect-and-Reorient** gate tests; “What shipped” references **L073–L085** and “internal rehearsals”; opening paragraph still anchors on **DSK prototype** absorption.
3. **`docs/DEMO_SCRIPT.md`** — Uses **dogfood** framing twice; checklist embeds **Sibling-T** cleanup; **Act 4c** expects **`37 passed`** while README documents **42 passed** for the same MCP offline slice (post G-001/G-002); hardcoded **`cd "/Users/martin/Downloads/..."`** path breaks clones; governance test count line mixes **35/35** with other numbers inconsistently.
4. **`keeper_manifest/**`** — Several comments reference **`demo/msp-lab/evidence/...`** (internal rehearsal artifacts) and one **`co-orchestrator`** Gap note—customers reading source see rehearsal breadcrumbs.
5. **`examples/templates/nhi-governance.yaml`** — **`keeper-manifest validate`** fails (missing packaged `nhi-agent.v1` schema)—undermines “templates just work” narrative.

---

## §2 Dimensional scorecard

| # | Dimension | Result | Notes |
|---|-----------|--------|-------|
| 1 | Repo root listing | ⚠️ | Expected dirs present (`README.md`, `LICENSE`, `pyproject.toml`, `keeper_manifest/`, `keeper-manifest-mcp-server/`, `tests/`, `examples/`, `demo/`, `docs/`, `.gitignore`). Plain `ls` also shows monorepo satellites (`backstage-*`, `deploy/`, `kubernetes/`, `pulumi/`, `terraform/`, `scripts/`, etc.)—fine for Keeper but beyond a minimal “starter layout”. With `ls -a`, dev caches (`.pytest_cache`, `.ruff_cache`, `.venv-e2e`, `.coverage`) appear—gitignored, not a clone concern. |
| 2 | `docs/` directory | ❌ | ~115 entries; customer-facing topics abound, but **`docs/migration/`** contains explicit internal orchestration/migration dispatch content (Sibling-*, subagent, force-push). **FLAG:** relocate or quarantine under `.internal/docs/` (or delete pre-publish). |
| 3 | Customer-facing reference scan | ❌ | Hits in `README.md`, `docs/DEMO_SCRIPT.md`, and shipped Python sources (see §3). Examples YAML matches on “orchestrator” are domain-appropriate where part of trust-chain / AI act manifests. |
| 4 | README quality | ⚠️ | Strong narrative, install/quickstart, 38-command table, MCP section with 42-pass note, license + contributing present, links verified on disk. **Issues:** internal lesson IDs / CI hygiene jargon / DSK prototype wording (§4). |
| 5 | DEMO_SCRIPT quality | ⚠️ | Coherent 7-minute arc; referenced demo paths exist. **Issues:** developer-local path, dogfood + sibling checklist, stale MCP pytest expectation (§4). |
| 6 | Example manifests | ⚠️ | All **`examples/templates/*.yaml`** validate **except** `nhi-governance.yaml` (packaging/schema gap). Others OK with sensible industrial scenarios. |
| 7 | Test surface | ✅ | `python3 -m pytest --collect-only -q` → **3265 tests collected**. `python3 -m pytest -q -k 'not live'` → **3090 passed, 63 skipped, 112 deselected** (differs from older “~3191 passing” folklore—likely marker/collection drift; gate still green functionally). |
| 8 | MCP sibling | ⚠️ | `keeper-manifest-mcp-server/README.md` exists; **`python3 -m pytest tests/ -k 'not live'`** → **42 passed, 1 deselected**. No wheel committed under package dir (build via `python -m build` as usual). MCP README tool table lists fewer tools than the live 14-tool server—doc drift vs main README. |
| 9 | Brand consistency | ⚠️ | `pyproject.toml` description uses **“Keeper Manifest”** + concise capability line—good. **`README.md`** title uses **“Keeper Manifest”** but body repeatedly explains **DSK** absorption; risk of mixed external messaging. DEMO opening line matches **keeper-manifest** focus. |

---

## §3 Leakage scan results

**Command (as specified; excluding `LLM_SCAFFOLD.md`):**

```bash
PATTERNS='\.internal/|LESSONS\.md|docs/co-orchestrator|docs/audits/|docs/runbooks/|docs/lessons-drafts/|demo/msp-lab/evidence|sibling-[MDT]|co-orchestrator|orchestrator|watcher|dogfood|RR gate|Reflect-and-Reorient|BOOT-RR|L076|L084|L085|L086'
grep -rEn "$PATTERNS" README.md docs/DEMO_SCRIPT.md keeper_manifest/**/*.py keeper-manifest-mcp-server/**/*.py examples/**/*.yaml 2>/dev/null | grep -v "^\.internal/"
```

**Full stdout:**

```
README.md:124:- **Design lessons (L073–L085)** captured for the delivery push (engineering retrospective; kept out of the public quickstart path ahead of Craig’s demo).
README.md:249:Contributions are welcome. For larger or structural changes, open an Issue first so scope stays aligned before a big pull request. Before opening a PR, run **`pytest`** with **`KEEPER_MANIFEST_CI_HYGIENE=1`** so the **L076** scope-history tripwire executes; **`pyproject.toml`** lists collected test roots. Multi-agent orchestration prompt authors should also run the Reflect-and-Reorient gate tests in the same collection.
docs/DEMO_SCRIPT.md:7:**Fixture layout:** the **10 personas** from the dogfood matrix live under `demo/msp-lab/manifests/`
docs/DEMO_SCRIPT.md:106:**Say:** "This isn't a toy tenant. The augenblik.eu lab is our own dogfood environment — 5 managed
docs/DEMO_SCRIPT.md:150:- [ ] **Sibling-T follow-up (cosmetic):** MCP server still exposes **14** tools, but `keeper-manifest-mcp-server/tests/test_protocol_compliance.py` retains the legacy symbol `test_server_exposes_nine_tools` — rename to match current tool-count naming in a sibling-T cleanup (not required for Friday narrative).
keeper_manifest/cli/main.py:3452:        # ``demo/msp-lab/evidence/12-phase-d-plan-summary-2026-05-14.md``).
keeper_manifest/core/diff.py:146:        The function is deliberately a thin orchestrator: the three hard
keeper_manifest/core/models_msp_target_admin_bootstrap.py:24:See ``demo/msp-lab/evidence/33-create-user-admin-bootstrap-investigation-2026-05-14.md``
keeper_manifest/core/models_trust_chain.py:4:Solves the unsolved problem: orchestrator agent → sub-agent trust without
keeper_manifest/core/models_trust_chain.py:5:sharing the orchestrator's full credential set.
keeper_manifest/core/models_trust_chain.py:18:    attenuation = "attenuation"  # sub-agent gets subset of orchestrator's access
keeper_manifest/core/models_trust_chain.py:25:    signed_jwt = "signed_jwt"  # sub-agent must present signed JWT from orchestrator
keeper_manifest/core/models_trust_chain.py:47:        description="Permission scopes: read, execute, write (subset of orchestrator's)",
keeper_manifest/core/models_trust_chain.py:54:    orchestrator_uid_ref: str = Field(
keeper_manifest/core/models_trust_chain.py:56:        description="uid_ref of the nhi-agent.v1 orchestrator identity",
keeper_manifest/core/models_trust_chain.py:66:    revoke_on_orchestrator_exit: bool = Field(
keeper_manifest/core/models_trust_chain.py:68:        description="Auto-revoke all sub-agent delegations when orchestrator session ends",
keeper_manifest/core/msp_target_admin_bootstrap_diff.py:36:See ``demo/msp-lab/evidence/33-create-user-admin-bootstrap-investigation-2026-05-14.md``
keeper_manifest/providers/_commander_mixins/ksm.py:79:# implemented offline now (decoupled; see co-orchestrator Gap E / Y₁.7 notes).
keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py:31:See ``demo/msp-lab/evidence/33-create-user-admin-bootstrap-investigation-2026-05-14.md``.
keeper_manifest/providers/_commander_mixins/pam_core.py:426:        ``demo/msp-lab/evidence/12-phase-d-plan-summary-2026-05-14.md``:
examples/ai_act/acme-ai-act-profile.yaml:12:  - uid_ref: mcp.acme-ai-orchestrator
examples/ai_act/acme-ai-act-profile.yaml:28:    ai_system_uid_ref: mcp.acme-ai-orchestrator
examples/ai_act/acme-ai-act-profile.yaml:62:      Human override gate implemented for AI orchestrator. Legacy batch AI job
examples/trust-chain/acme-trust-chain.yaml:9:    orchestrator_uid_ref: nhi.langchain-supervisor
examples/trust-chain/acme-trust-chain.yaml:23:    revoke_on_orchestrator_exit: true
examples/trust-chain/acme-trust-chain.yaml:25:  - name: ci-orchestrator-to-deploy-agent
examples/trust-chain/acme-trust-chain.yaml:26:    description: "CI pipeline orchestrator delegates deploy credentials to deploy sub-agent"
examples/trust-chain/acme-trust-chain.yaml:27:    orchestrator_uid_ref: nhi.ci-pipeline-orchestrator
examples/trust-chain/acme-trust-chain.yaml:39:    revoke_on_orchestrator_exit: true
```

**Per-hit classification**

| Location | Classification | Recommendation |
|----------|----------------|----------------|
| `README.md:124` | **TRUE LEAK** | Remove or relocate lesson IDs; avoid “engineering retrospective” framing in top-level README. |
| `README.md:249` | **TRUE LEAK** | Replace L076 / Reflect-and-Reorient with neutral CI guidance (“enable hygiene env var”) or link to contributor doc under `.internal/`. |
| `docs/DEMO_SCRIPT.md:7` | **TRUE LEAK** | Replace “dogfood matrix” with “lab persona matrix” / “reference fixtures”. |
| `docs/DEMO_SCRIPT.md:106` | **TRUE LEAK** | Replace “dogfood environment” with “internal lab tenant” or “reference MSP lab”. |
| `docs/DEMO_SCRIPT.md:150` | **TRUE LEAK** | Delete Sibling-T checklist from customer demo script; track in `.internal/` only. |
| `keeper_manifest/cli/main.py` comment | **TRUE LEAK** | Drop `demo/msp-lab/evidence/...` pointer or replace with issue/doc ID in `.internal/`. |
| `keeper_manifest/core/diff.py:146` “orchestrator” | **FALSE POSITIVE** | Normal software term (thin orchestrator pattern). |
| `keeper_manifest/core/models_trust_chain.py` (“orchestrator”, fields) | **INTENTIONAL** | Domain model for NHI trust delegation—customer-appropriate. |
| `models_msp_target_admin_bootstrap*.py`, `pam_core.py`, `msp_target_admin_bootstrap.py` mixin | **TRUE LEAK** | Evidence path pointers belong in `.internal/` tickets, not source comments. |
| `keeper_manifest/providers/_commander_mixins/ksm.py` “co-orchestrator Gap E…” | **TRUE LEAK** | Rename reference to product-facing gap doc or internal tracker; strip codename. |
| `examples/ai_act/*.yaml`, `examples/trust-chain/*.yaml` | **INTENTIONAL / domain** | “Orchestrator” identifies workload roles—not dogfooding jargon. |

**Additional scan (not in narrow file glob):** `rg 'Sibling-|co-orchestrator|Reflect-and-Reorient|L076' docs/` finds **`docs/migration/dsk-to-keeper-manifest-2026-05-14.md`** and **`docs/migration/docs-triage-2026-05-14.md`** — **TRUE LEAK** cluster for any external reader.

**True-positive leakage count (distinct customer-visible defects worth fixing):** **11**  
_Grouped:_ README (2), DEMO_SCRIPT (3), `docs/migration/` subtree (≥2 files), Python evidence-path comments (4 sites), `co-orchestrator` comment (1). (_Examples YAML excluded from count._)

---

## §4 README + DEMO_SCRIPT quality findings

**README.md**

- Opening paragraph clearly explains the validate/plan/apply loop and positioning—good first impression.
- Install uses `pip install -e ".[mcp]"`; quickstart commands align with repo paths—good.
- CLI section documents **38** leaves—matches stated polish target.
- MCP offline slice documented as **42 passed**—matches executed verification on HEAD.
- **Issues:** “DSK prototype” absorption narrative (lines ~5, ~125); lesson bullets **L073–L085**; “internal rehearsals”; Contributing section **L076** + **Reflect-and-Reorient**; “multi-agent orchestration prompt authors” reads internal.
- No `TODO`/`FIXME`/`coming soon`/`dogfood` literals in README (spot grep).
- Relative links tested on disk: `docs/QUICK_START.md`, `CAPABILITY_STATUS.md`, `DEMO_SCRIPT.md`, `msp/README.md`, `AGENTS.md`, `LLM_SCAFFOLD.md`, `LICENSE`, `SECURITY.md` — **all exist**.

**docs/DEMO_SCRIPT.md**

- Story arc Acts 1–5 / timing: mostly coherent; Act 4 adds scripted beats—acceptable if narrator trims Act 3.
- Paths **`examples/templates/minimal-lab.yaml`**, **`demo/msp-lab/manifests/00-msp-environment.yaml`**, **`demo/msp-lab/scripts/with-mcp-view.sh`**, **`.../acme-pam.mcp-view.yaml`** — **verified present**.
- **Issues:** Hard-coded **`cd "/Users/martin/Downloads/Cursor tests/keeper-manifest-staging"`** (clone-hostile); **dogfood** language (§3); **Sibling-T** internal checklist item; MCP pytest tail expects **`37 passed`** — **stale vs README (42)** and contradicts “post-G-001/G-002” reality; mixed Wave/CC/DD/GG/HH/II codenames and receipt tags read like rehearsal bookkeeping.

**Quality issue count (combined substantive doc defects):** **12** bullets (internal jargon + stale numbers + path + migration docs elsewhere).

---

## §5 Test/build verification results

| Check | Result |
|-------|--------|
| `python3 -m pytest --collect-only -q` (tail) | **3265 tests collected** |
| `python3 -m pytest -q -k 'not live'` (workspace) | **3090 passed**, **63 skipped**, **112 deselected**, ~35s wall clock |
| `cd keeper-manifest-mcp-server && python3 -m pytest tests/ -k 'not live' -q` | **42 passed**, **1 deselected** |
| `python3 -m keeper_manifest.cli validate examples/templates/*.yaml` | **9/10 OK**; **`nhi-governance.yaml` FAIL** (missing packaged `nhi-agent.v1` schema) |
| Wheel artifacts | **None** under `keeper-manifest-mcp-server/` dist glob; root `dist/` gitignored (empty in workspace)—expect **`python3 -m build`** at release time |

---

## §6 Recommended follow-ups

**BLOCKER (before external force-push positioning as “customer-clean”)**

- Move or redact **`docs/migration/*`** internal dispatch notes out of public `docs/` tree.
- Scrub **`README.md`** public sections of lesson IDs (**L073–L085**, **L076**), Reflect-and-Reorient naming, and “internal rehearsals” / heavy **DSK** framing—or consolidate into a neutral “prior prototype absorbed” sentence without codenames.
- Scrub **`docs/DEMO_SCRIPT.md`** of dogfood + Sibling-T + hardcoded developer path; align MCP offline expectation with **42 passed**.
- Remove **`demo/msp-lab/evidence/...`** pointers and **`co-orchestrator`** Gap references from shipped `keeper_manifest/**` comments (relocate to `.internal/`).

**NICE-TO-HAVE**

- Refresh **`keeper-manifest-mcp-server/README.md`** tool table to reflect **14** tools / governance verbs consistent with main README.
- Fix **`examples/templates/nhi-governance.yaml`** validation (ship schema or drop template until GA).
- Normalize governance test messaging (“35/35” vs other counts) in DEMO_SCRIPT for a single cited number.

---

## §7 Force-push GO/NO-GO recommendation

**NO-GO** for claiming a scrubbed external customer surface without further edits: although tests are healthy and core docs read well at a glance, **public `docs/` still hosts migration dispatch prose, the README and demo script expose rehearsal vocabulary and CI hygiene codenames, and source comments still point at lab evidence filenames.** Operators should treat this audit as a blocker list for a quick scrub pass (mechanical string/doc moves—no behavioral risk) before positioning the tree as externally pristine.

---

_Audit artifact committed under `.internal/audits/` per L076-CLEAN staging discipline._
