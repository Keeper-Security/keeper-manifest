# L076 stage-hygiene tripwire — CI activation pathway

This runbook completes **Sibling-T-track-L076-CI**: how to execute `tests/test_l076_stage_hygiene_tripwire.py` reliably (local, hooks, CI) without editing the tripwire itself. Operators gate whether GitHub Actions is switched on — this document only proposes YAML.

Canonical human/process guidance is in [`LESSONS.md`](../../LESSONS.md) (root) — section **L076 — Multi-flight commit-race staging hygiene**.

---

## 1. Context

### Why L076 exists

[L076](../../LESSONS.md) codifies staging discipline when siblings and subagents share one working tree under time pressure: broad `git add` sweeps unrelated WIP into a commit meant for another scope (“stage-bleed”). The staged tripwire converts that lesson into **repeatable regression signal** aligned with LESSONS § L076 “Audit method”.

### Historical incidents

Session 2026-05-14 recorded **four** prominent multi-flight / stage-bleed events (parent + status doc narratives). **`_KNOWN_VIOLATIONS`** in the tripwire file intentionally lists **merged SHAs whose path footprints would retroactively trip the auditor** once rules exist — today that set is `{3751bd1, ddce3c9, cfc31b8}` (short prefixes match full SHAs):

| Incident | SHA (short) | In `_KNOWN_VIOLATIONS`? | Narrative |
|----------|-------------|--------------------------|-----------|
| 1 — `keeper-ksm:` message carried parent helper + retry tests | `3751bd1` | yes | Mis-scoped staging (`git add -A` swept parent WIP); see tripwire header comment. |
| 2 — `docs: Sibling-D status` swept PARENT section edits | `ddce3c9` | yes | Whole-file `git add .internal/orchestration/co-orchestrator-status.md` raced parent’s staged-but-uncommitted PARENT block. Path-only rules cannot see *which section* moved; separate process discipline applies. |
| 3 — `migration:` touched Sibling-T’s “Latest update” line inside status doc | `b2abed7` | no | Same whole-file staging pattern (`.internal/orchestration/co-orchestrator-status.md`); recorded in PARENT “L076 stage-hygiene incident #3”. Not every incident needs an allowlist entry — only merges that violate path-prefix rules relative to `_HYGIENE_START_SHA` auditing. |
| 4 — `keeper-ksm:` Y₃.1 swept L083 enterprise apply + framing tests | `cfc31b8` | yes | L083 mixin + tests landed alongside Y₃.1 staging; caught by tripwire on first CI-style run (Parent section “L083 LANDED + L076 incident #4”). |

Together these show **cross-flight interference** (“commit races”) mixing unrelated files under a plausible subject line — the tripwire narrows detection to **file path footprints vs declared prefix**, not prose review of Markdown sections.

### What the tripwire catches

Within the audited SHA window (recent history from **`de25bf8`** per test module):

- **`keeper-ksm:`**, **`bootstrap:`**, **`dogfood:`**, **`migration:`**, **`lessons|quality|audit|teardown-fix:`**, **`co-orchestrator:`**, **`cli:`**, **`demo/msp-lab:`** commits are checked: every changed path must lie under one of that prefix rule’s allowed path prefixes.

- **`co-orchestrator:`** commits get an explicit second pass enforcing that only orchestration-touching paths appear.

Commits whose subject lines **don’t match** any `_SCOPE_RULES` regex are skipped (they are intentionally not yet bound to scopes — see § 6 gaps).

Violations imply **mixed-scope staging**, not inherently bad product code.

---

## 2. How the tripwire works

### High-level behaviour (`tests/test_l076_stage_hygiene_tripwire.py`)

- **`TestScopeRulesStaticCoverage`** — always-on unit tests validating regex prefixes, `_file_is_allowed`, and documenting why **`3751bd1`** and **`ddce3c9`** were violations (“would be flagged”) without asserting live git history state.

- **`TestGitHistoryHygiene`** — uses `git log` / `git diff-tree` relative to **`_HYGIENE_START_SHA`**, iterating recent commits. For each in-scope prefix, collects changed paths and fails if any path is outside allowed prefixes.

- **`_KNOWN_VIOLATIONS`** — exempts merged SHAs (short-hash prefix match) so **historically unclean** commits do not permanently fail CI once absorbed.

Tripwire header documents activation intent: **`KEEPER_MANIFEST_CI_HYGIENE=1`** is the documented contract for treating “hygiene auditing” as an explicit CI concern. **Implementation note:** on current tree, git-history tests run whenever this file is invoked by pytest — there is no `skipif`-style gate on that env var in code yet; operators should still export it in CI and hooks so activating stricter semantics later stays a YAML-only toggle.

### Scope rules (`_SCOPE_RULES`)

Each tuple is **`(regex_on_commit_subject_first_line , list_of_allowed_path_prefixes_or_exact_files)`**. A changed file passes if **`filepath.startswith(any_allowed_entry)`**.

| Prefix (subject) | Typical intent | Paths covered (conceptual) |
|------------------|----------------|----------------------------|
| `keeper-ksm:` | Sibling-D KSM schema/model/providers/CLI/evidence/status | `keeper_manifest/.../ksm*` surfaces, CLI `main.py` for dispatcher wire, demo MSP lab manifests/evidence folders, sibling status doc |
| `bootstrap:` | Admin bootstrap manifests + provider mixin + tests | `msp-target-admin-bootstrap` schema tree, models, mixin, bootstrap tests, demo manifests, status doc |
| `dogfood:` | Dogfood manifest edits | Tier manifests under MSP lab demo, status doc |
| `migration:` | Sibling-M migration façade / MCP sibling / scaffolding | Governance package subtree, MCP server dir, docs paths for migration/demo script, repo meta files (`pyproject`, README), evidence band `.internal/evidence/msp-lab/3*` |
| `lessons \| quality \| audit \| teardown-fix:` | Sibling-T lessons, audits, tripwires | `LESSONS.md`, lesson and audit dirs, assorted tripwire and teardown-related tests/scripts, teardown evidence ranges, status doc |
| `co-orchestrator:` | Orchestration-only commits | Status doc + watcher artifacts + watcher scripts + boot prompts + RR protocol doc (no unrelated product churn) |
| `cli:` | CLI surface tests and implementation | CLI package subtree, CLI tests subtree, optional status bump |
| `demo/msp-lab:` | ZZ-tier demo MSP lab recovery bundles | Demo lab directory + coordinated status bumps |

Whenever you extend product surface so a justified commit **must** touch new paths**, update the owning prefix tuple** (§ 4) rather than weakening review.

### Known-violations allowlist (`_KNOWN_VIOLATIONS`)

**When to add**

- Landed merges that **truthfully violate** `_SCOPE_RULES` versus their subject prefix, discovered after merge, and remediation is acknowledgement + forward-only discipline (matches incidents 1, 2, 4 patterns).

**What to record**

- **`full SHA` abbreviated to 7 characters** consistent with sibling docs; rationale comment one line referencing incident number.

**Anti-pattern**

- **Never** tack new SHAs on to bury *fresh* misconduct — CI should remain red until staging is repaired or scopes are consciously widened via `_SCOPE_RULES` updates with review.

Tripwire edits stay out of THIS runbook branch — allowlist churn is separate L076-clean commits coordinated with parent/Sibling-T.

---

## 3. Activation pathways

### Manual run (local)

```bash
cd /path/to/keeper-manifest
KEEPER_MANIFEST_CI_HYGIENE=1 python3 -m pytest tests/test_l076_stage_hygiene_tripwire.py -v
```

Requires a **full (or sufficiently deep)** git checkout; shallow clones omit parents `git log` needs for **`de25bf8`** ancestry.

### CI activation (GitHub Actions) — **proposal only**

**Operator-gated.** Two patterns:

**(A)** Dedicated workflow **`/.github/workflows/hygiene.yml`** (every PR pushes hygiene signal even when `.github/workflows/ci.yml` would ignore Markdown-only edits — tripwire ignores docs-only exemptions if staged here):

```yaml
name: L076 hygiene tripwire

on:
  pull_request:
    branches: [main, 'cursor/**', 'codex/**']

permissions:
  contents: read

jobs:
  l076-stage-hygiene:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
          cache: pip
      - run: pip install -e ".[dev]"
      - name: L076 stage-hygiene tripwire
        env:
          KEEPER_MANIFEST_CI: "1"
          KEEPER_MANIFEST_CI_HYGIENE: "1"
        run: pytest -q tests/test_l076_stage_hygiene_tripwire.py -v
```

**(B) Optional**: extend **`ci.yml`** `test` job — today `pytest --cov …` implicitly includes this module; to **elevate hygiene** explicitly (dual signal), propose:

```yaml
       - run: pytest -q --cov=keeper_manifest --cov-report=term-missing --cov-fail-under=70
         env:
           # Offline-only; live-smoke against a real tenant runs via
           # scripts/smoke/smoke.py in a separate, credential-bearing
           # workflow (not in public CI).
           KEEPER_MANIFEST_CI: "1"

+      - name: L076 stage hygiene (explicit)
+        env:
+          KEEPER_MANIFEST_CI: "1"
+          KEEPER_MANIFEST_CI_HYGIENE: "1"
+        run: pytest -q tests/test_l076_stage_hygiene_tripwire.py -v
```

⚠️ The stock `checkout` step in **`ci.yml` uses default depth (~1)**. If `git log` cannot reach **`de25bf8`**, history tests may skip or under-audit — for a dedicated hygiene job always set **`fetch-depth: 0`** (shown in proposal A).

### Pre-commit hook (optional)

Repository `.git/hooks/pre-commit` (local-only; not tracked):

```bash
#!/usr/bin/env bash
set -euo pipefail
if git diff --cached --name-only | grep -qx 'tests/test_l076_stage_hygiene_tripwire\.py'; then
  KEEPER_MANIFEST_CI_HYGIENE=1 python3 -m pytest tests/test_l076_stage_hygiene_tripwire.py -q
fi
chmod +x .git/hooks/pre-commit
```

Tight variant: remove the grep guard and **always** run the module before every commit (~seconds).

### Pre-push hook (optional)

Fast failure before remote:

```bash
#!/usr/bin/env bash
set -euo pipefail
KEEPER_MANIFEST_CI_HYGIENE=1 python3 -m pytest tests/test_l076_stage_hygiene_tripwire.py -q
chmod +x .git/hooks/pre-push
```

---

## 4. Adding a new scope rule

Assume a new habitual prefix **`runbook:`** for MSP operator docs lives under **`docs/runbooks/`**.

### Steps

1. **TDD-first** — add a parametrized case to `test_prefix_matching` expecting **`True`** for `runbook: …` BEFORE expanding `_SCOPE_RULES` (`TestScopeRulesStaticCoverage` RED).

2. **Extend `_SCOPE_RULES`** with `r"^runbook:"` and allowed prefixes `docs/runbooks/`, **`.internal/orchestration/co-orchestrator-status.md`** if sibling coordination requires it — mirror precedent from other prefixes.

3. GREEN — pytest class passes.

4. **History audit implication** — from next merge, commits titled `runbook:` must obey new paths unless exempted historically.

Example failing assertion message before dict entry: **`No scope rule for prefix in: 'runbook: add ZZ playbook'`**.

---

## 5. Adding to the allowlist (merged incidents only)

### Steps

1. Confirm violation is **retroactive hygiene debt** (`git show <sha>` shows out-of-scope files vs `$SUBJECT`).
2. **Parent / Sibling-T** approval narrative (status doc ACK pattern used for **`cfc31b8`**).
3. Amend **`_KNOWN_VIOLATIONS`** frozen set with **`"abcdef0"`**, comment: incident id + one-line RCA.
4. Single-purpose commit (**L076-clean** pairing: allowlist ONLY or allowlist + related doc).
5. **Never** preemptively exempt future commits — staging fix or scope widen instead.

Timeline rationale example: **“2026-05-14 keeper-ksm staging swept L083 — product correct; absorption via allowlist avoids blocking suite on forensic SHA.”**

---

## 6. Maintenance

### Quarterly `_KNOWN_VIOLATIONS` review

- For each SHA: unchanged history means entry remains harmless; **removal** is only justified if rewriting history is impossible anyway — practically **never** on `main`; treat set as amortized inventory.
- If reverts + clean replacement commits fully supersede an incident *and* team policy allows `git filter-repo` (rare), revisit — default **keep** for audit trail.

### Coverage gaps — prefixes **not** in `_SCOPE_RULES` (TODO)

Hygiene does **not** currently bind subjects like (non-exhaustive):

- `docs:` (intentionally absent — too generic; risk of false confidence on status-doc content bleed)
- Conventional / generic prefixes: `feat:`, `fix:`, `chore:`, `refactor:`, `test:`, `style:`, `perf:`, `ci:`, `build:`, `deps:`, `revert:`
- Session-ad hoc prefixes seen in logs: `watcher-pattern:`, `hygiene:`, `governance:`, `demo:` (without `msp-lab/`), `lessons` variants outside regex
- Merge commits / automated messages without configured prefixes

**Action:** when a prefix becomes high-frequency for a sibling track, add it to `_SCOPE_RULES` (§ 4) instead of relying on human review alone.

### Pytest configuration reference

`pyproject.toml` → **`[tool.pytest.ini_options]`** — `testpaths = ["tests"]`, markers `integration`, `benchmark`, `property`, `slow`. L076 module uses default markers (none required).

---

## 7. Operator / parent handoff

Enable **`KEEPER_MANIFEST_CI_HYGIENE=1`** in the GitHub Actions job that runs `tests/test_l076_stage_hygiene_tripwire.py` (dedicated workflow **or** extended `ci.yml`), and ensure **`actions/checkout` uses `fetch-depth: 0`** for that job so `git log` reaches **`de25bf8`**. Until merged, local + hook paths above keep subagents honest. This document marks **Sibling-T-track-L076-CI** deliverable **complete** from the documentation side; workflow merge remains operator discretion.

---

## Related

- Tripwire source: `tests/test_l076_stage_hygiene_tripwire.py`
- Session narrative: `.internal/orchestration/co-orchestrator-status.md` (SIBLING-T + PARENT L076 / L083 sections)
- Draft depth: `.internal/lessons-drafts-archive/L076-multi-flight-commit-race-staging-hygiene.md`
