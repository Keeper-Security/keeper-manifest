# Q7 Demo Dry-Run Pre-Flight Audit — 2026-05-14

**Repo HEAD**: `375996477aa384a0e536be2384969781495380c4`  
**Mode**: READ-ONLY (no live Keeper writes; no `apply` against tenants).  
**Working tree note** (reporting only): branch `chore/initial-drop` ahead of origin; **untracked** files present (`tests/test_teardown_orphans_rpc.py`, Sibling-T audits, `.internal/lessons-drafts-archive/`, etc.). Not staged per L076.

---

## Executive Summary

**Status: AT RISK** — code paths largely work; **script and runbook** need fixes before a literal rehearsal.

The arc (validate → mock plan exits → MSP convergence → MCP governance → dogfood) is coherent. Offline checks passed: `examples/templates/minimal-lab.yaml` validates; `keeper_manifest.governance` imports; **14** MCP tools in `keeper-manifest-mcp-server`; `evidence/INDEX.md` rows **04**/**08** cite **`00-msp-environment.yaml`**.

**Before Craig**: `docs/DEMO_SCRIPT.md` points at **`01-msp-environment.yaml`** (missing); use **`00-msp-environment.yaml`**. The script expects JSON **`"status":"changes_pending"`**; mock `--json` output uses **`summary` / `changes`** instead — update expectations or the CLI. The MCP line names **`pam-rotator`** vs a **deploy token**; **`acme-pam-mcp-view.yaml`** has KSM/PAM records only — align prompt or fixture.

**Pre-demo** `pytest tests/ keeper-manifest-mcp-server/tests/ -k 'not live'` **failed collection** here: untracked broken **`test_teardown_orphans_rpc.py`** plus MCP **`assert_no_apply`** after **`keepercommander`** import (see Gaps).

**Gap counts (this audit)** — BLOCKER: 2 · HIGH: 5 · MEDIUM: 6 · LOW: 4 · **Total**: 17

---

## RR gate

**RR line**:

```
RR: latest=375996477aa384a0e536be2384969781495380c4 | demo-script-present:yes | demo-blockers:2 | reorient-decision:PROCEED
```

(`demo-blockers` = **static BLOCKER**-severity issues in `DEMO_SCRIPT.md` / primary runbook that break literal execution; **PROCEED** = RR mandated reads succeeded — no ABORT condition.)

**Five-file read confirmation** (in order):

| # | Path | Result |
|---|------|--------|
| 1 | `docs/DEMO_SCRIPT.md` | Read — 7-min script, Acts 1–4 + checklist |
| 2 | `.internal/orchestration/co-orchestrator-status.md` (SIBLING-M + PARENT) | Read — Wave 3 complete; Q7 dry-run authorized; live lanes operator-gated |
| 3 | `README.md` | Read — Craig landing; links to `DEMO_SCRIPT.md` |
| 4 | `LESSONS.md` | Read — **L073–L083 present** (11 lessons) |
| 5 | `examples/` | Listed — 174 files; includes `templates/minimal-lab.yaml` |

---

## Storyline walkthrough

Steps track `docs/DEMO_SCRIPT.md` sections.

### Act 1 — The problem (1 min)

| Step | Ref / command | File or artifact exists? | Offline verify | Notes |
|------|----------------|--------------------------|----------------|-------|
| 1 | `cd` + `.venv` + `keeper-manifest --version` | N/A | Partial | This checkout: **no** `.venv/bin/keeper-manifest`; **`python3 -m keeper_manifest.cli --version`** → `0.1.0` **OK** |
|  | Expected console output | N/A | — | Demo assumes editable install in venv |

### Act 2 — The families (2 min)

| Step | Ref / command | Exists | Offline verify | Notes |
|------|---------------|--------|----------------|-------|
| 2 | `keeper-manifest validate examples/templates/minimal-lab.yaml` | Yes | **PASS** | Output: `ok: corp-lab-minimal (4 uid_refs)` exit 0 |
| 3 | `keeper-manifest --provider mock plan … --json` | Yes | **PASS** (exit 2) | JSON has `summary` / `changes`; **no** `"status":"changes_pending"` as written — **BLOCKER** script drift |
| 4 | `keeper-manifest plan demo/msp-lab/manifests/01-msp-environment.yaml` | **No** | N/A | Path **missing** — canonical file is `00-msp-environment.yaml` (**BLOCKER**). `validate` on **00** → **PASS** offline |
| 5 | Evidence `.internal/evidence/msp-lab/INDEX.md` rows 04, 08 | Yes | Read-only | INDEX references **`00-msp-environment.yaml`**, not `01-…` — script typo |

**Dialogue bug**: Act 2 says *“Exit code 0 on a plan with changes pending is exit code 2, not 0”* — intent is clear but phrasing is **self-contradictory**; should read e.g. *“Changes pending → exit 2, not 0.”*

### Act 3 — Governance climax (2 min)

| Step | Ref | Exists | Verify | Notes |
|------|-----|--------|--------|-------|
| 6 | `demo/msp-lab/scripts/with-mcp-view.sh acme-pam` | Yes | Read-only | **LIVE-ONLY** for real stdio demo in Cursor; script sets `KEEPER_MANIFEST_MCP_MANIFEST` |
| 7 | MCP tools `keeper-manifest.blast_radius`, `keeper-manifest.propose_revoke` | Yes | Read-only | Registered in `keeper_manifest_mcp_server/server.py` |
| 8 | Agent prompt (pam-rotator / deploy token) | N/A | Fixture gap | **acme-pam** view has **no “deploy token”** record — MEDIUM narrative/fixture skew |
| 9 | `keeper-manifest apply <plan-file-from-agent> --auto-approve` | CLI exists | **LIVE-ONLY** | Mutates tenant if real plan; do not run in dry-run |

### Act 4 — Dogfood proof (2 min)

| Step | Ref | Exists | Offline verify | Notes |
|------|-----|--------|----------------|-------|
| 10 | `keeper-manifest plan demo/msp-lab/manifests/01-msp-environment.yaml` | **No** | — | Same **wrong path** as Act 2 |
| 11 | Python import `keeper_manifest.governance` | Yes | **PASS** | Docstrings print |
| 12 | `pytest -q keeper-manifest-mcp-server/tests/ -k 'not live'` | Yes | **PASS** | **37 passed, 1 deselected** (~1.36s) — not 38 / “61+” as checklist claims (count drift) |
| 13 | Pre-demo full suite `pytest … tests/ keeper-manifest-mcp-server/tests/` | — | **FAIL** (this tree) | Collection errors — **HIGH** |

### Pre-demo checklist (DEMO_SCRIPT.md)

| Item | Status |
|------|--------|
| venv + `keeper-manifest mcp serve --help` | **`python3 -m keeper_manifest.cli mcp serve --help`** exit **0** ✓ |
| Mock plan exit 2 | ✓ |
| `with-mcp-view.sh` executable | File present ✓ (execute bit not audited) |
| Full suite 61+ | Not reproduced; MCP-only 37; combined run **broken** |

---

## Storyline coherence (brief)

- **Flow**: Problem → offline validation + plan semantics → MSP convergence → MCP governance climax → dogfood — **logical**.
- **Timing**: ~7 min is **tight** if Act 3 includes live Cursor agent turns and Act 4 runs pytest; **risk of overrun** unless narration is clipped or pytest tail is pre-run.
- **Day-1 strengths**: Three-verb loop, exit-code contract, MCP, multi-tenant MSP lab — **well highlighted**.
- **Roadmap teasers**: README still lists **two governance stubs**; status doc says Wave 3 closed those — **mixed message** (see Gaps).

---

## Persona fidelity

- **Design source**: `docs/msp/dogfooding-test-matrix-design.md` defines **10 personas** across **5 MCs**; manifests live under **`demo/msp-lab/manifests/`** (tiers 04/05/06), not under `examples/`.
- **`examples/`**: No requirement for 10 persona-named standalone files; **persona fidelity is in `demo/msp-lab`**, consistent with the design doc.
- **DEMO_SCRIPT** cites **`pam-rotator`** (matches matrix **#4**). Not a missing persona; **fixture wording** (“deploy token”) is the mismatch.

---

## Gaps found

Severity-ordered table (BLOCKER → LOW).

| Severity | File / surface | Description | Suggested fix |
|----------|----------------|-------------|----------------|
| BLOCKER | `docs/DEMO_SCRIPT.md` | MSP plan path `demo/msp-lab/manifests/01-msp-environment.yaml` **missing** (Acts 2 & 4); repo uses **`00-msp-environment.yaml`** | Glob search/replace `01-` → `00-` + align spoken line with `INDEX.md` |
| BLOCKER | `docs/DEMO_SCRIPT.md` | Expected JSON `"status": "changes_pending"` **absent** from mock `--json` plan output | Document actual keys (`summary.create`, `changes`, …) or extend CLI to emit status (product decision) |
| HIGH | `docs/DEMO_SCRIPT.md` | Act 2 closing sentence garbled (“Exit code 0 on a plan with changes pending…”) | Rewrite for clarity |
| HIGH | `docs/DEMO_SCRIPT.md` §Pre-demo checklist | Claims **61+** tests for combined command; **not verified**; MCP slice alone **37 passed / 1 deselected** | Re-count on CI HEAD; update checklist |
| HIGH | Pre-demo + hygiene | `pytest -q tests/ keeper-manifest-mcp-server/tests/ -k 'not live'` **errors at collection**: untracked **`tests/test_teardown_orphans_rpc.py`** (imports **broken** `teardown_orphans_rpc` with dataclass error); importing `tests/` before MCP trips **`RuntimeError: … keepercommander`** in `assert_no_apply()` | Track/commit **or** exclude from collection; document run order (`mcp` first) or isolate env for MCP tests; fix script import pattern |
| HIGH | `README.md` | **Stale**: “Two governance stubs pending upstream Sibling-D” vs co-orchestrator **Wave 3 / II** “stubs → live” | Refresh “What shipped” bullets vs `.internal/orchestration/co-orchestrator-status.md` |
| HIGH | Operator environment | DEMO assumes `keeper-manifest` on PATH after `activate`; this sandbox used **`python3 -m keeper_manifest.cli`** | README + DEMO: show **`python -m`** fallback for fresh clones |
| MEDIUM | `docs/DEMO_SCRIPT.md` Act 3 | “deploy token” **not** in `acme-pam-mcp-view.yaml` | Change prompt to e.g. **PAM Rotator KSM** / **`rec.pam-rot-ksm`** or add a `deploy-token` record to the view |
| MEDIUM | `docs/msp/mcp-demo-climax-design-2026-05-14.md` | **Historical**: still says **M-1** schema missing — DD closed per README/status | Add banner “superseded” or one-line refresh |
| MEDIUM | Narrative / evidence | “5 NOOP” commander `plan` on MSP root | **LIVE-ONLY** verification (credentials + network); offline `plan` default provider behavior not exercised here |
| MEDIUM | `keeper-manifest apply` in script | Shown as expected success with audit hash | **LIVE-ONLY**; proposal format must match CLI expectations |
| MEDIUM | Act 4 timing | Repeats MSP `plan` + governance imports + pytest | Consider one **or** the other for **7 min** |
| LOW | `README.md` | **L081** notes sibling MCP distribution; no `keeper_manifest/mcp/` package on disk (expected) | None — already accurate |
| LOW | `examples/` vs demo | Cross-links: demo matrix not under `examples/` | Point readers to `demo/msp-lab/manifests/` in DEMO intro |
| LOW | MCP tool count narrative | “14 tools” ✓; test name `test_server_exposes_nine_tools` is legacy | Optional rename (cosmetic) |
| LOW | `pyproject.toml` **vs** MCP sibling | `[mcp]` extra pins **`file:./keeper-manifest-mcp-server`** @ **0.1.0**; aligns with server metadata **0.1.0** | None critical |
| LOW | Git / evidence | Branch **ahead 79** commits vs origin | Operator sync decision (out of dry-run scope) |

---

## Live-only verification needed

Steps **only** provable with tenant + operator credentials (Friday or lab):

1. `keeper-manifest plan demo/msp-lab/manifests/00-msp-environment.yaml` (**commander** default) → **5× NOOP**, exit **0**, as claimed after convergence.
2. Cursor agent live round-trip: `with-mcp-view.sh acme-pam` + **`blast_radius`** / **`propose_revoke`** against real stdio session.
3. `keeper-manifest apply <agent proposal> --auto-approve` → real revocation / audit hash on tenant.
4. Any “this morning’s live apply” claims — re-verify against current tenant state + fresh auth.

---

## Recommended parent actions

1. **Patch `docs/DEMO_SCRIPT.md`**: fix **`01-msp-environment` → `00-msp-environment`** (Acts 2, 4, checklist cross-refs); fix **JSON expectation** or document real schema; fix **exit-code sentence**; align **MCP prompt** with **`acme-pam-mcp-view.yaml`**.
2. **Unblock pre-demo pytest**: resolve **untracked** / broken **`test_teardown_orphans_rpc.py`** + document **import-order** for MCP safety (`keepercommander` loaded before `keeper_manifest_mcp_server`).
3. **Refresh `README.md` “What shipped”**: remove stale **“two stubs pending”** if Wave 3 closed them.
4. **Reconcile test counts** in DEMO checklist (**37** vs **38** vs **61+**) against CI.
5. **Optional**: add **`python -m keeper_manifest.cli`** to demo primary path so fresh laptops match CI-less environments.

---

## Verification log (dry-run machine)

| Command | Result |
|---------|--------|
| `python3 -m keeper_manifest.cli validate examples/templates/minimal-lab.yaml` | exit **0**, `ok: corp-lab-minimal` |
| `python3 -m keeper_manifest.cli validate demo/msp-lab/manifests/00-msp-environment.yaml` | exit **0** |
| `python3 -m keeper_manifest.cli --provider mock plan examples/templates/minimal-lab.yaml --json` | exit **2**, JSON without top-level `status` |
| `python3 -m keeper_manifest.cli plan demo/msp-lab/manifests/01-msp-environment.yaml` | **fails**: path does not exist |
| `python3 -m keeper_manifest.cli mcp serve --help` | exit **0** |
| `python3 -m pytest -q keeper-manifest-mcp-server/tests/ -k 'not live'` | **37 passed**, 1 deselected |
| Governance import snippet (Act 4) | **OK** |

---

*End of audit — Q7 dry-run pre-flight subagent, 2026-05-14.*
