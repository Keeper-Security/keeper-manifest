# Release Preparation - keeper-manifest v0.1.0

> Generated: wave 9 pre-push review  
> Squash baseline: `086fe5f`  
> HEAD (wave 8): `27907ea`

---

## 1. Commit inventory (086fe5f → HEAD)

12 commits total on the branch since the squash baseline.

| SHA | Type | Subject | Action |
|-----|------|---------|--------|
| `27907ea` | feat | wave8 - doc sync (historical family count), shared_folders gate, BUG-12, drift-watch | **keep** |
| `28bf0cd` | feat | wave7 - drift webhook, secret-scanner rotation loop, BUG-14 fix | **keep** |
| `ab2c370` | feat | wave6 - keeper-automator.v1, BUG-16 mock warning, BUG-18/21 safety fixes | **keep** |
| `81b1544` | chore | wave5 tail - pytest markers, mock round-trip, Bandit fixes | **keep** |
| `4123417` | chore | wave5 JOURNAL.md - T32/T33/T34 results | **SQUASH** - JOURNAL.md removed from project; touches only JOURNAL.md |
| `6e812f6` | feat | T33+T34 - stub→CapabilityError, dispatch registry extraction | **keep** |
| `2f82078` | feat | T32 - NOOP readback hardening for rotation/workflow/enterprise-api-key/scim | **keep** |
| `ede02c4` | chore | wave4 - live E2E proof, upstream-gap tests, capability-audit | **keep** |
| `2473616` | chore | update JOURNAL.md with wave3/wave4 session notes | **SQUASH** - JOURNAL.md removed from project; touches only JOURNAL.md |
| `4480f18` | chore | wave4 T30 - low-hit family tests, schema fixes | **keep** |
| `bc94146` | chore | wave3 T27/T28/T29 - discover stubs, mixin test coverage | **keep** |
| `41abd9f` | chore | wave2+wave3 - live E2E proof, capability gates, typing fixes | **keep** |

**Squash candidates: 2**
- `4123417` - only modifies `JOURNAL.md` (daybook removed from project; no JOURNAL.md in tree)
- `2473616` - only modifies `JOURNAL.md` (same reason)

Both are safe to drop via `git rebase -i 086fe5f` → `drop` these two SHAs. They have no code
changes and removing them leaves the history clean for a public release.

---

## 2. Files to verify before push

### Internal-ish markers found (docs - review only, not blockers)

| File | Match | Assessment |
|------|-------|------------|
| `docs/about/POSITIONING.md` | "Do not claim live support..." | **OK** - internal guidance comment, normal for operator docs |
| `docs/about/PITCH_EXEC_SUMMARY.md` | "Do not treat preview-gated..." | **OK** - same pattern, not a credential or key |
| `docs/start/MIGRATION.md` | "It does not commit anything." | **OK** - refers to git commit operation, not a secret |

**No credentials, test keys, or secrets found.** The matches are prose instructions to operators,
not internal-only artifacts.

### Files added in wave 9 (this PR)

| File | Status |
|------|--------|
| `keeper_manifest/cli/cmd_snapshot.py` | New - compliance snapshot command |
| `tests/test_cmd_snapshot.py` | New - snapshot tests (11 tests) |
| `tests/test_msp_bugs_05_06_07.py` | New - BUG-05/06/07 regression tests (7 tests) |
| `tests/test_drift_watch_auto_apply.py` | New - drift-watch auto-apply tests (8 tests) |
| `docs/RELEASE_PREP.md` | New - this file |

---

## 3. Pre-push checklist

### Code quality

- [ ] `python3 -m ruff check keeper_manifest/ tests/ --fix` - must exit 0
- [ ] `python3 -m pytest -q --tb=line --no-header -p no:benchmark` - must show 0 failed
- [ ] No new `INTERNAL` / credential markers in committed files

### Commit hygiene (optional interactive rebase before push)

```bash
git rebase -i 086fe5f
# Drop: 4123417  (chore: wave5 JOURNAL.md)
# Drop: 2473616  (chore: update JOURNAL.md wave3/wave4)
```

After rebase, verify:
```bash
git log --oneline 086fe5f..HEAD | wc -l  # should be 10
python3 -m pytest -q --tb=line --no-header -p no:benchmark 2>&1 | tail -3
```

### Smoke check - new commands

```bash
python3 -m keeper_manifest snapshot --help
python3 -m keeper_manifest drift-watch --help | grep -E "auto-apply|require-clean"
```

### New commands in help output

- `snapshot` - should appear in `keeper-manifest --help`
- `drift-watch --auto-apply` / `--require-clean-git` - should appear in `drift-watch --help`

---

## 4. Version bump

Current version: `0.1.0` (set in `pyproject.toml` / `__init__.py`).  
No version bump required for this wave - wave 9 is a polish/hardening release.  
For the public release candidate, bump to `0.1.0rc1` or `0.2.0` depending on scope decision.
