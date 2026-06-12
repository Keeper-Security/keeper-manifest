# Execution plan for the next session (Sonnet) — 2026-06-11

Author-only working document. Delete (or move into the daybook) after all tasks land.
Written by the Opus re-review session at HEAD `1777889`. Read this whole file before
editing anything.

## 0. Bootstrap (do this first, no exceptions)

1. Read `~/.cursor-daybook-sync/JOURNAL.md` — at minimum the three `[keeper-manifest-staging]`
   entries dated 2026-06-11 — and the 2026-06-11 entries in `LESSONS.md`. They contain the
   conversion pattern, the gate-selector-drift incident, and the seam-bypass audit recipe this
   plan builds on.
2. Read `IMPROVEMENT_PLAN.md` sections "Re-review — 2026-06-11" and "Open work".
3. Confirm starting state: working tree clean at `1777889` or later;
   `bash scripts/local_gates/run_local_gates.sh` exits 0 (expect ~4,808 passed).
   If it does not, STOP and investigate before any task below.

### Environment facts you must respect

- Gates require Python 3.11+ with the project installed; the host Mac has
  `/usr/local/bin/python3` (3.14) with everything installed. Any sandbox/VM with only
  Python 3.10 CANNOT run the suite — run gates on the host.
- If `keeper`/`python3` resolve wrong, ~57 tests fail spuriously. Always
  `export PATH="/Users/martin/Library/Python/3.14/bin:/usr/local/bin:$PATH"` first.
- **The only landing gate is `scripts/local_gates/run_local_gates.sh`** (full root pytest
  config). Never judge a slice by `pytest tests/ -k "not live"` or any other ad-hoc
  selector — that exact drift hid two regressions on 2026-06-11.
- Never edit test-asserted error strings. Grep `tests/` for any reason text before touching
  a raise site.
- Handler conversions use late-binding lambdas over `self`; provider state stays on the
  provider; module gates stay as wrapper-module proxies. Template: `_commander_mixins/vault.py`
  + `_commander_handlers/vault.py`, and `SharingHandler._route_*` (commit `f39d3da`) for
  provider-routed seams.
- Do not touch `.internal/`, do not push anywhere, do not rotate lab keys, transport mixin
  stays a mixin, don't re-add the `ModuleType` isinstance check to `_commander_facade.py`.

### Working rhythm (applies to every task)

One task per commit (Task 2 may be several commits, one per batch). After each task:
run the full gate script → fix → commit with the message prefix given in the task →
tick the task off in `IMPROVEMENT_PLAN.md` "Fresh recommendations". At session end:
daybook journal entry + lessons (per the daybook skill), and update this file's checklist.

---

## Task 1 — Pin the gate definition (HIGH, ~30 min)

Problem: `scripts/local_gates/run_local_gates.sh` is already correct (full `pytest -q`,
root config) but sessions kept inventing ad-hoc runners (`.km_gates.sh` with a narrow
selector). Make the canonical script unavoidable.

1. Extend `scripts/local_gates/run_local_gates.sh`: after the pytest line, add
   `python3 scripts/coverage/capability_audit.py --fail-on-drift` and
   `python3 -m mkdocs build --strict --site-dir /tmp/km-mkdocs-gate`. Keep `set -euo pipefail`.
2. Replace the body of the untracked root `.km_gates.sh` with a two-line wrapper that
   execs `scripts/local_gates/run_local_gates.sh` (keep its sentinel-pattern comment block —
   the osascript/nohup/poll recipe is how a Cowork session drives the host Mac).
   Do not commit `.km_gates.sh` itself; add `.km_gates.sh` and `.km_*.sh` to `.gitignore`.
3. In `CONTRIBUTING.md` (and `AGENTS.md` if it documents gates), state: "The only
   accepted pre-commit gate is `scripts/local_gates/run_local_gates.sh`. Narrow pytest
   selectors are for debugging only, never for landing."
4. Acceptance: script exits 0 locally; docs updated; mkdocs strict still green.
   Commit prefix: `chore(gates): ...`

## Task 2 — Finish #16: physical domain file moves with shims (HIGH, the big one)

Goal: move the ~105 flat `keeper_manifest/core/models_*.py`, `*_diff.py` (and any
`*_normalize.py` the aggregators reference) into `keeper_manifest/core/domains/<domain>/`,
leaving import shims at the old paths. 412 test modules import the old paths — zero
breakage allowed.

The domain→file mapping is already encoded: each `keeper_manifest/core/domains/<d>/__init__.py`
imports from the flat files it owns. Derive the move list from those aggregators; if a flat
file is claimed by two domains, leave it flat and note it (don't force it).

Protocol, one domain per batch (suggested order: smallest first — `spiffe`, `jit`, `spec`,
then `ai`, `automation`, `compliance`, `integrations`, `policy`, `workflow`, `msp`, `ksm`,
`enterprise`, `vault`, `pam` last):

1. `git mv keeper_manifest/core/models_X.py keeper_manifest/core/domains/<d>/models_X.py`
   for each owned file.
2. Create a shim at the old path:
   ```python
   """Import shim — moved to keeper_manifest.core.domains.<d>.models_X (P2 #16)."""
   from keeper_manifest.core.domains.<d>.models_X import *  # noqa: F401,F403
   from keeper_manifest.core.domains.<d>.models_X import (  # noqa: F401
       <every private/underscore name any other module or test imports>,
   )
   ```
   Find those private names with `grep -rn "from keeper_manifest.core.models_X import" keeper_manifest tests`
   BEFORE writing the shim. `import *` does not re-export underscore names — the explicit
   second import is mandatory wherever privates are consumed.
3. Update the domain `__init__.py` to import from the new location (it currently points at
   the flat path).
4. Fix intra-file relative imports in moved files (`from keeper_manifest.core.X import` style
   absolute imports — the codebase already uses absolute imports, so most files move clean;
   check each moved file's imports compile).
5. Check side contracts that may reference module paths as strings: mypy per-module
   overrides in `pyproject.toml`, `scripts/coverage/capability_audit.py`, schema loaders
   (`core/schema.py` loads JSON schemas from a directory — should be untouched, verify),
   and `mkdocs`/docs references.
6. Run the full gate script. Green → commit `refactor(core): move <d> domain files (#16)`.

After all batches: add `tests/test_domain_shim_completeness.py` that (a) imports every
old flat module path via `importlib`, (b) asserts every name in the moved module's `__all__`
(and the grep-derived private list) is importable from the old path, and (c) asserts every
`keeper_manifest.core.domains.<d>` package imports in isolation. Commit it with the last batch.

Do NOT delete the shims in this pass. Removing them is a separate future decision.

## Task 3 — Seam-bypass audit and fixes (MED, ~1-2 h)

The sharing bug (`f39d3da`) generalizes. Audit recipe (run on the host or sandbox —
it's just grep):

```bash
for h in keeper_manifest/providers/_commander_handlers/*.py; do
  n=$(basename "$h"); w="keeper_manifest/providers/_commander_mixins/$n"; [ -f "$w" ] || continue
  for m in $(grep -o "def _[a-z_0-9]*" "$h" | sed 's/def //' | sort -u); do
    if grep -q "    def $m(" "$w"; then  # provider METHOD in wrapper (indented def)
      c=$(grep -c "self\.$m(" "$h"); [ "$c" -gt 0 ] && echo "$n: $m x$c"
    fi
  done
done | grep -v "_route_"
```

Triage rules:
- Only **provider methods** on the wrapper matter (indented `def` inside the mixin class).
  Module-level functions with the same name are false positives — e.g. `automator.py`'s
  module-level `_run_command` at `_commander_mixins/automator.py:78` vs the handler's
  method at `_commander_handlers/automator.py:216`. Verify each hit by reading both defs.
- A true positive = handler calls `self._X(...)` internally AND the wrapper exposes `_X`
  as a provider method that tests or subclasses could override.
- Known candidates to verify: `automator.py` `_run_command` (6 internal sites),
  `msp_target_admin_bootstrap.py` `_try_enrol_totp_via_auth_as_user` +
  `_write_totp_to_stash_record` (1 each). The remaining `sharing.py` hits are top-level
  dispatch methods — fix them too if the wrapper exposes them as provider methods
  (`_sharing_apply_create_or_update`, `_sharing_apply_delete`, `_sharing_upsert_sidecar`,
  `_sharing_delete_sidecar`, `_sharing_sidecar_for`, `_discover_sharing_sidecars*`,
  `_share_record_to_user`, `_revoke_record_share_from_user`, `_apply_sharing_plan_paced`,
  ACL row discovery) — same `*_route` pattern, optional ctor params defaulting to the
  local implementation.
- Fix shape (copy from `SharingHandler`): optional `<name>_route` ctor param (default
  `None`), `_route_<name>` helper that prefers the route, wrapper passes a late-binding
  lambda over `self`. Behavior with no route injected must be byte-identical.

Acceptance: audit output contains only verified false positives (document them in a
comment block at the top of the audit section of this file or in the commit message);
full gates green. Commit prefix: `fix(providers): route handler-internal seams ...`

## Task 4 — Conversion-contract test (MED, ~1-2 h)

Lock the seam contract so Task 3's class of bug can't recur silently.

Create `tests/test_handler_seam_contract.py`:

1. Build a registry: for each handler family, a list of
   `(wrapper_entrypoint, [provider_seam_methods], minimal_plan_or_args)` —
   start with the seams that exist today: sharing (the six `*_route` seams via
   `_sharing_apply_share_folder_acl` / revoke), vault (`_write_marker` grafting +
   `apply_vault_plan` internal seams), ksm (`_ksm_app_rows`, `_ksm_app_share_rows`),
   plus whatever Task 3 adds.
2. For each entry: construct `CommanderCliProvider.__new__(CommanderCliProvider)`-style or a
   minimal provider instance (mirror how existing tests like
   `tests/test_t8_provider_core_gaps.py` build providers with monkeypatched `_run_cmd`),
   `monkeypatch.setattr(provider, seam, recorder)`, drive the wrapper entrypoint with the
   minimal args, assert every recorder fired (or at least that no handler-local
   implementation executed — e.g., recorder returns sentinel consumed downstream).
3. Keep it cheap: no Commander imports, mock everything at the seam level. Parametrize with
   ids = `family:seam` so failures name themselves.
4. Acceptance: the test FAILS if you revert `f39d3da` locally (try it once:
   `git stash` the revert after confirming), passes on HEAD. Full gates green.
   Commit prefix: `test(providers): seam contract ...`

## Task 5 — CommanderCliProvider slimming (LOW, optional, do only if time remains)

`providers/commander_cli.py` is ~2,013 lines of mostly wiring now. Move the handler
factory methods and any pure glue into a `providers/_handler_wiring.py` (or per-handler
factory functions on the wrappers, which is where the rest already live). Hard constraints:
MRO unchanged, characterization test (`tests/characterization/test_commander_mixin_surface_char.py`)
untouched and passing, no behavior change. Target <1,200 lines. If anything fights back,
stop — this is cosmetic. Commit prefix: `refactor(providers): slim commander_cli ...`

## Task 6 — Hygiene batch (LOW, ~1 h)

In one commit:

1. Rename test files/functions still saying "mixin" where they now exercise handlers
   (`grep -rln "mixin" tests/ | head`) — names only, zero assertion changes. Leave
   `test_commander_mixin_surface_char.py` alone (it genuinely pins the mixin surface).
2. Add a short comment on `VaultHandler.for_marker_writes`'s `_unavailable` explaining the
   fail-closed stub pattern (if not already present).
3. Move the remaining non-handler keepercommander touchpoints onto the facade if trivial:
   `providers/rest_provider_base.py`, `providers/_commander_pace.py` (verify first —
   IMPROVEMENT_PLAN says these are deliberate lazy imports; if converting changes any
   test-visible error text, skip and note why).
4. Add a CI-friendly test that imports each of the 14 `core/domains/*` packages in a
   subprocess (`python -c "import keeper_manifest.core.domains.<d>"`) so aggregator breakage
   is caught in isolation (fold into Task 2's shim-completeness test if cleaner).

Commit prefix: `chore: hygiene batch ...`

## Task 7 — Upstream Commander issue drafts (independent, ~45 min)

Write three sanitized issue drafts as markdown under `docs/upstream/` (create the dir;
add to mkdocs nav under an "Upstream" section, or leave out of nav if you prefer — but
keep mkdocs strict green either way):

1. **Service Mode worker: `pam project list --format=json` returns "Invalid JSON response"** —
   repro, expected vs actual, evidence pointer to
   `docs/live-proof/2026-06-11-service-mode-transport-smoke.md`, version 18.0.7.
2. **Service Mode worker: `whoami` → HTTP 500 `'NoneType' object is not iterable`** — same shape.
3. **Service Mode policy matching is first-token-only** (`service/decorators/auth.py::policy_check`
   compares `command.split(" ")[0]`) — request prefix-path matching so read-only `pam project list`
   can be allowed without granting all `pam` writes. Include the fourth observation as a note in
   issue 1 or its own draft if substantial: `service_config.json` writer/reader device-key
   divergence (daemon re-saves under in-memory rotated key → `Failed to decrypt configuration file`
   on next restart / external read).

Rules: no tenant names beyond the sanitized lab labels already public in `docs/live-proof/`,
no API keys, no internal hostnames (use "lab host"). The operator files these manually —
do NOT post anywhere. Commit prefix: `docs(upstream): ...`

---

## Final wrap-up checklist

- [ ] Task 1 gate pinning
- [ ] Task 2 domain moves + shims + completeness test (all batches)
- [ ] Task 3 seam audit + fixes
- [ ] Task 4 seam-contract test
- [ ] Task 5 provider slimming (optional)
- [ ] Task 6 hygiene batch
- [ ] Task 7 upstream drafts
- [ ] `bash scripts/local_gates/run_local_gates.sh` exits 0 at final HEAD
- [ ] `IMPROVEMENT_PLAN.md` "Fresh recommendations" items ticked with commit SHAs
- [ ] Daybook: journal entry (what landed, what's open, surprises) + lessons; per the
      daybook skill, write it as a letter to the next session
- [ ] Delete this file (`SONNET_EXECUTION_PLAN.md`) in the final commit, or move its
      remaining content into the daybook if tasks remain
