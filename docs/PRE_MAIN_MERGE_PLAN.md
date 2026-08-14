# Pre-main hardening plan

Branch: `chore/pre-main-hardening` (forked from `feature/webui-ai-assistant` @ 334e9ef)
Target: merge to `main` after review and completion of all waves below.
Created: 2026-07-27

## Why this plan exists

All substantive work on `keeper-manifest` lives on `feature/webui-ai-assistant`.
`origin/main` holds a single `Initialize repository` commit with an **empty tree**
and **no common ancestor** with the work branch (`git merge-base HEAD origin/main`
returns nothing). Merging is therefore a repository-population event, not a
routine feature merge - and it should not happen until the code-health and
documentation debt below is closed, because that merge is what a Keeper
absorption reviewer will read first.

### Baseline facts (measured 2026-07-27)

| Metric | Value |
|---|---|
| Core package | 528 files / 103,866 lines (`keeper_manifest/`) |
| Tests collected | 5,148 (`tests/`) |
| Docs | 235 markdown files; 261 example manifests |
| Manifest families | 58 registered / 63 schema files |
| Commander pin | `18.0.13` (published) + `upstream/release` tip probes |
| Newest live-proof artefact | Commander `18.0.11` (2026-07-08) |
| Ruff (project config) | clean (0 errors) |
| Ruff (extended ruleset) | 30,403 findings at --select ALL, ungated |
| Bandit | 1,022 findings (15 Medium, 1,007 Low) across 108,036 LOC |
| Radon | 85 blocks graded D/E/F; 22 files at maintainability grade C |
| Test coverage | 82.09% (floor set at 81) |
| Coverage gate | none configured |

## Executor rules

1. One task per commit. Reference the task ID in the commit subject.
2. Run the task's **Verify** command after each task. If it fails, revert and
   mark the task BLOCKED with a note - do not improvise a different fix.
3. Full gate before any wave is declared complete:
   `bash scripts/local_gates/run_local_gates.sh`
4. Never use a narrow pytest selector to decide a change is safe to land.
5. Update the Status column in this file as tasks land.

---

## GATE 0 - human decision required (blocks Wave 5 only)

### PM-000 · Choose the `main` reconciliation strategy

`main` and the work branch have unrelated histories. Three options:

| Option | Mechanics | Trade-off |
|---|---|---|
| **A. Force-update `main`** | `git push --force origin chore/pre-main-hardening:main` | Cleanest history. Discards the empty placeholder commit. Requires force-push to a default branch - destructive, needs explicit owner approval. |
| **B. Unrelated-histories merge** | `git merge --allow-unrelated-histories` | Preserves the placeholder commit. Produces a merge commit joining two unrelated roots - confusing to read forever. |
| **C. Re-point default branch** | Rename work branch to `main` in GitHub settings, delete old `main` | Same net result as A without a force-push, but the branch protection / default-branch settings must be re-applied. |

**Owner:** Martin. **Status:** OPEN.
Recommendation: **C** if branch protection is not yet configured, otherwise **A**
with a pre-push backup tag on the current `main` SHA (`8769aae`).

Do not execute any of these until Waves 1-4 are complete and reviewed.

---

## WAVE 1 - release-truth and CI gates

Highest value: these keep the repository honest as Commander moves.

### PM-101 · HIGH · Regenerate live-proof on Commander 18.0.13

The pin is `18.0.13`; the newest live-proof artefacts under `docs/live-proof/`
are `18.0.11` (2026-07-08) and `18.0.9`. Support claims currently rest on a
Commander two patch releases behind the pin.

Fix: re-run the live smoke suite against the lab tenant on `18.0.13`, write new
sanitized artefacts, and update `docs/live-proof/README.md` with the new dates.

Verify: `ls docs/live-proof/ | grep 18.0.13` returns artefacts; `pytest tests/live/ -q`
passes with `KEEPER_MANIFEST_LIVE_TENANT=1`.

Status: OPEN

### PM-102 · HIGH · Un-skip the two live-proof-gated schema tests

`tests/test_keeper_ksm_schema.py:47` and `tests/test_keeper_vault_sharing_schema.py:291`
are skipped with `reason="docs/live-proof/ artefacts not yet regenerated"`.
Depends on PM-101.

Fix: remove the `pytest.mark.skip` decorators; adjust assertions to the
regenerated artefacts.

Verify: `pytest tests/test_keeper_ksm_schema.py tests/test_keeper_vault_sharing_schema.py -q`
reports zero skips.

Status: OPEN (blocked by PM-101)

### PM-103 · HIGH · Schedule the live-smoke workflow

`.github/workflows/live-smoke.yml` triggers on `workflow_dispatch` only. Nothing
detects upstream Commander drift automatically - this is how the pin fell two
releases behind.

Fix: add a weekly `schedule:` trigger (e.g. `cron: "0 6 * * 1"`), keeping
`workflow_dispatch` for manual runs.

Verify: `grep -A3 '^on:' .github/workflows/live-smoke.yml` shows both triggers.

Status: OPEN

### PM-104 · MEDIUM · Gate the capability audit in CI

`scripts/coverage/capability_audit.py --fail-on-drift` exists and runs clean
locally, but no workflow enforces it. Capability claims across 235 docs can
silently drift from the 58 registered families.

Fix: add a job to `.github/workflows/ci.yml` running the audit with
`--fail-on-drift`.

Verify: `python scripts/coverage/capability_audit.py --fail-on-drift; echo $?`
returns 0, and the job appears in `ci.yml`.

Status: OPEN

### PM-105 · LOW · Decide and record the deptry posture

`.github/workflows/deptry.yml` is warn-only. Either promote it to blocking or
record in the workflow file why it stays advisory.

Verify: workflow contains either a failing exit path or a comment stating the
warn-only decision and its owner.

Status: OPEN

### PM-106 · MEDIUM · Triage the 15 bandit Medium findings

The 2026-07-27 bandit run reports 15 Medium-severity findings, up from 1 (B310)
in the July baseline. Some of that rise is the broader scan scope, but Medium
findings are actionable and must each be either fixed or annotated with
`# nosec <code>  # <reason>`.

Verify: `.venv-e2e/bin/python -m bandit -r keeper_manifest -ll` reports zero
un-annotated Medium findings.

Status: OPEN

---

## WAVE 2 - code health

### PM-201 · HIGH · Split `load_declarative_manifest_string` (CC 122)

`keeper_manifest/core/manifest.py:420`. Cyclomatic complexity 122, grade F - the
single worst block in the repository and the first thing a reviewer will open.

Fix: extract per-family parsing branches into module-level helpers. Behaviour
must not change; this is a pure structural split.

Verify: `radon cc keeper_manifest/core/manifest.py -s` shows no block above
grade C; `pytest tests/ -q` unchanged pass count.

Status: OPEN

### PM-202 · HIGH · Split the remaining F-grade blocks

One commit per function:

| Function | CC | Location |
|---|---|---|
| `build_graph` | 45 | `core/graph.py:58` |
| `compute_enterprise_diff` | 44 | `core/domains/enterprise/enterprise_diff.py:34` |
| `from_pam_import_json` | 43 | `core/normalize.py:239` |

Verify per commit: `radon cc <file> -s` shows the target block at grade C or
better; full `pytest -q` unchanged.

Status: OPEN

### PM-203 · MEDIUM · Split the E-grade diff blocks

`compute_policy_diff` (38, `core/domains/policy/models_policy.py:412`),
`apply_enterprise_plan_to_state` (37, `providers/mock_enterprise_msp.py:389`),
`_pam_resource_settings_equivalent` (33, `core/diff.py:295`),
`_classify_desired` (32, `core/diff.py:893`).

Verify: `radon cc keeper_manifest -nE` returns no blocks.

Status: OPEN

### PM-204 · MEDIUM · Break up the oversized Commander handlers

`_commander_handlers/ksm.py` (2,264 lines), `enterprise.py` (2,120),
`pam_core.py` (2,086), `vault.py` (1,670). All four sit at maintainability
grade C (MI 0.00). The handler split pattern already exists in this package -
apply it again rather than inventing a new layout.

Constraint: preserve the `_route_X` → `_X` seam. Do not introduce seam bypasses.

Verify: no file in `_commander_handlers/` exceeds 1,200 lines;
`bash scripts/local_gates/run_local_gates.sh` passes.

Status: OPEN

### PM-205 · MEDIUM · Audit broad exception handlers

25 `except Exception` in `enterprise.py`, 15 in `_commander_mixins/transport.py`,
14 in `ksm.py`. Each is a place where a Commander API change fails silently
instead of surfacing a `CapabilityError`.

Fix: for each, either narrow to the specific exception type, or re-raise as
`CapabilityError` with a `next_action`, or annotate with a one-line comment
stating why swallowing is correct. No bare pass-through without a reason.

Verify: `ruff check --select BLE001 keeper_manifest/providers/` findings either
resolved or each carries an inline justification.

Status: OPEN

### PM-206 · MEDIUM · Produce the `core/domains/` migration inventory

`keeper_manifest/core/` holds ~90 `models_*.py` / `*_diff.py` files alongside a
newer `core/domains/` hierarchy. Concepts have two homes (e.g. `core/models_mcp.py`
vs `core/domains/integrations/models_mcp.py`). New contributors will guess wrong.

Fix: produce `docs/architecture/domains-migration-inventory.md` - a table of
`old path → domains path → importer count`. **Do not move files** as part of this
task; the inventory is the deliverable and the decision input.

Verify: file exists, row count matches `ls keeper_manifest/core/models_*.py | wc -l`,
`mkdocs build --strict` passes with the page in nav.

Status: OPEN

### PM-207 · LOW · Record the extended-ruff posture

Project ruff config is clean; the extended ruleset reports 30,403 findings at
`--select ALL` with no gate. That may be a deliberate decision, but nothing records it as one - it
reads as neglect.

Fix: add a short section to `CONTRIBUTING.md` (or `AGENTS.md`) stating which
rule families are intentionally out of scope and why, or select a subset to
promote into the project config.

Verify: the statement exists and names specific rule codes.

Status: OPEN

---

## WAVE 3 - testing

### PM-301 · HIGH · Establish a coverage floor

5,148 tests with no `fail_under` and no `--cov` in `addopts`. Test count is not
coverage; there is currently no way to answer "did this refactor lose coverage?"
 - which Wave 2 makes urgent.

Fix: measure current coverage, set `fail_under` at that measured level (do not
aim high initially), and wire `--cov=keeper_manifest` into CI.

Verify: `pytest --cov=keeper_manifest --cov-fail-under=<measured> -q` passes;
the threshold is committed in `pyproject.toml`.

Status: OPEN - must land BEFORE Wave 2 refactors to be useful

### PM-302 · MEDIUM · Split `tests/test_commander_cli.py`

4,218 lines in one file: slow to navigate and a merge-conflict magnet during
Wave 2.

Fix: split by handler domain, mirroring `_commander_handlers/` module names.

Verify: no test file exceeds 1,500 lines; collected test count unchanged at 5,148.

Status: OPEN

### PM-303 · MEDIUM · Assess sibling package coverage

`keeper-manifest-webui` has 7 test files against a 1,035-line `server.py`;
`keeper-manifest-mcp-server` has 12; `keeper-manifest-drift-watch` has 3.
`test_server.py` alone is 2,508 lines, so coverage may be adequate - measure
before adding tests.

Fix: run coverage per sibling package, record the numbers, add tests only where
coverage is genuinely thin.

Verify: coverage numbers recorded in each sibling's `SCAFFOLD.md`.

Status: OPEN

---

## WAVE 4 - documentation and hygiene

### PM-401 · HIGH · Add a status column to `REMEDIATION_PLAN.md`

~40 SEC/COR/MNT items with no status field. Spot-checks show several are already
fixed (CSP header, Origin allow-list, host-header allow-list are all present in
`keeper-manifest-webui/keeper_manifest_webui/server.py`), but the plan does not
say so. Open cannot be distinguished from closed.

Fix: audit each item against current code; add `Status: DONE | OPEN | BLOCKED |
SUPERSEDED` with the resolving commit SHA where applicable.

Verify: every task heading in the file has a Status line.

Status: OPEN

### PM-402 · HIGH · Commit or delete `remediation-appendix/`

`REMEDIATION_PLAN.md` cites `remediation-appendix/*.txt` in five places. Those
files are untracked - a fresh clone gets five dead links.

Fix: either commit the appendix (regenerating it first, since the baseline is
dated 2026-07-02 and the codebase has moved), or remove the references.

Verify: `git ls-files remediation-appendix/ | wc -l` is non-zero, OR
`grep -c remediation-appendix REMEDIATION_PLAN.md` is 0.

Status: OPEN

### PM-403 · HIGH · Resolve Phase-0 human items H-001 and H-002

Both are still open on paper in `REMEDIATION_PLAN.md`:

- **H-001** - decide the fate of the on-disk Commander device credential.
- **H-002** - lab identifiers (`acme-demo.com`, `msawczyn+lab`, `10.16.9.34`)
  still appear in `docs/live-proof/*`, `docs/capabilities/GAP_ANALYSIS.md`, and
  `docs/capabilities/CAPABILITY_STATUS.md`. Harmless while the repo is PRIVATE;
  a leak the moment it is not.

Fix: scrub or explicitly accept each identifier. If accepted, record the decision
in `SECURITY.md` so the next reviewer does not re-raise it.

Verify: `rg -c "acme-demo.com|msawczyn|10\.16\.9\.34" docs/` returns 0, or
`SECURITY.md` documents the accepted exposure.

Status: OPEN

### PM-404 · MEDIUM · Triage untracked repo-root scratch

Untracked at the root: `keeper-manifest-docs.zip`, `km-docs-v2.zip`,
`km-missing-pages.zip`, `craig-architecture-tldr.md`, `craig-cto-demo.md`,
`customer-docs-pack/`, `missing-pages/`, `da-review-final.md`,
`demo-cheat-sheet.md`, `docs-keeper-io-setup-guide.md`, `gitbook-page-review.md`,
`keeper-manifest-architecture.svg`, `CODE_REVIEW_OVERVIEW.md`.

These are invisible to every other contributor. For each: commit, gitignore, or
delete. Zips should not be committed - extract or drop them.

Verify: `git status --short` shows no untracked entries at the repo root.

Status: OPEN

### PM-405 · MEDIUM · Reconcile stale counts across docs

The family count and Commander pin appear in many of the 235 doc files. Sweep for
stale values (e.g. "55 families" where 58 is correct, `18.0.9`/`18.0.11` pins
where `18.0.13` is correct).

Verify: `rg -n "55 famil|18\.0\.(8|9|10|11|12) pin" docs/ *.md` returns only
intentional historical references (live-proof artefacts and changelog entries).

Status: OPEN

---

## WAVE 5 - release mechanics (requires GATE 0)

### PM-501 · Cut a version

All four distributions sit at `0.1.0` with a single `v0.1.0` tag (2026-06-03) and
a 123-line `[Unreleased]` changelog covering months of work.

Fix: decide `0.2.0` versus deferring versioning until absorption; if versioning,
bump all four `pyproject.toml` files, close the `[Unreleased]` section, tag.

Verify: `grep -h '^version' pyproject.toml */pyproject.toml` shows the agreed
version; `CHANGELOG.md` has a dated release heading.

Status: OPEN

### PM-502 · Execute the GATE 0 decision and merge

Only after Waves 1-4 are complete, reviewed, and the full gate passes.

Verify: `bash scripts/local_gates/run_local_gates.sh` green; `main` contains the
work tree; default branch protection re-applied if option C was chosen.

Status: OPEN (blocked by GATE 0 + Waves 1-4)

---

## Suggested order

1. **PM-301** (coverage floor) - first, so Wave 2 refactors are measurable.
2. **Wave 1** - release truth and CI gates; independent of the refactors.
3. **Wave 4** - documentation and hygiene; independent, and cheap.
4. **Wave 2** - code health; the long pole.
5. **Wave 3** remainder - test structure.
6. **GATE 0** decision, then **Wave 5**.

## Exit criteria

- [ ] Every task above is DONE, BLOCKED with a note, or SUPERSEDED
- [ ] `bash scripts/local_gates/run_local_gates.sh` passes
- [ ] `python scripts/coverage/capability_audit.py --fail-on-drift` returns 0
- [ ] `python -m mkdocs build --strict` passes
- [ ] `git status --short` is clean
- [ ] Live-proof artefacts match the pinned Commander version
- [ ] GATE 0 decision recorded by the owner
