# Compatibility Action Plan — Commander pin, matrix corrections, new supportable surface

> **Status 2026-07-25:** Published pin is `keepercommander==18.0.13` (PyPI + GitHub Latest tag `v18.0.13`, SHA `040221b0`). CMP pin-bump phases targeting 18.0.9/18.0.10 are **superseded**. KC-1342 (Quartz CRON seconds) is **Done** upstream — keep CMP-103 normalization until the fix is confirmed in the pinned release notes / live readback. See `docs/capabilities/ALIGNMENT_REGISTRY.md`.


Generated: 2026-07-03. Source: review of docs/capabilities/*, pyproject.toml, PyPI/GitHub upstream state, and Keeper Jira (KC-1230, KC-1342, KC-1290).
Executor: any coding agent. Same rules as REMEDIATION_PLAN.md: one task at a time, run each Verify, mark BLOCKED instead of improvising, locate code by pattern if line numbers drifted.

## Facts established by this review (do not re-derive)

| Fact | Evidence |
|---|---|
| Repo pins `keepercommander==18.0.9` | `pyproject.toml:46`, `deploy/requirements-pinned.txt:42` |
| PyPI latest is **18.0.10**; 18.0.0 released 2026-05-01, 18.0.8 2026-06-13 | `pip index versions keepercommander` |
| `.commander-pin` = `8372b86d21c52e7d2e67d03ddbdf8b81ea3e59c9` | repo root |
| `pam rotation info --format=json` SHIPPED (Commander 18.0.3; commit `186507f1`, PR #2003) | Jira KC-1230 (Done, 2026-05-19); `docs/capabilities/COMMANDER_COVERAGE.md:295` |
| `secrets-manager token add` shipped 18.0.3 (PR #2004) | `COMMANDER_COVERAGE.md:296` |
| Runtime probes already exist: `supports_rotation_info_json()` at `keeper_manifest/providers/commander_version.py:163`, `pam connection ai` probe (18.0.9+) at `:191` | source |
| Open upstream bug: `pam config list` drops seconds from 6-part Quartz CRON | Jira KC-1342 (Done) |
| New Commander surface in progress: `pam cnapp` command tree (config + queue, `--format json`) | Jira KC-1290 (In Progress) |
| Still upstream-blocked: standalone JIT policy lifecycle; KSM config-output redemption; `allow_supply_user` post-import edit; RBI protocol tunability | `docs/capabilities/COMMANDER.md` gap table |

---

## PHASE A — Documentation corrections (no behavior change)

### CMP-001 · Fix the self-contradictory Commander table in COMPATIBILITY.md §2
File: `docs/capabilities/COMPATIBILITY.md:27-33`
Problem: rows simultaneously claim floor 18.0.0, "17.2.x Expected", "<18.0.0 Not supported", and "18.x Blocked — hard upper ceiling `<18`", while pyproject pins `==18.0.9`.
Fix: replace the five table rows with:

```markdown
| Commander version | Keeper Manifest v2.0.0 | Notes |
|------------------|-----------|-------|
| 18.0.9 (pinned) | yes Tested | Exact pin in `pyproject.toml`; required for `pam connection ai` probe |
| 18.0.3 – 18.0.8 | yes Expected | Base floor 18.0.0 gate passes; rotation-info JSON, token add, native project export all present from 18.0.3 |
| 18.0.0 – 18.0.2 | warning Degraded | Runtime probes disable rotation-info JSON readback, `secrets-manager token add`, native `pam project export` |
| <18.0.0 (all 17.x) | no Not supported | Missing `pam gateway list --format json`, `pam config list --format json`, in-process `PAMProjectImportCommand` signatures |
| 19.x | no Blocked | `<19` ceiling per lockstep policy in COMMANDER.md; expect in-process class renames on major bump |
```

Verify: table renders (`python3 -c "print(open('docs/capabilities/COMPATIBILITY.md').read().count('| 18.0.9'))"` ≥ 1); no remaining string `ceiling <18` or `17.2.x (>16)` in the file.

### CMP-002 · Fix the dependency floor table ceiling
File: `docs/capabilities/COMPATIBILITY.md:115`
Fix: change the `keepercommander` row from `| 18.0.0 | <18 |` to `| 18.0.0 | <19 (pinned ==18.0.9) |` and update the Notes cell to `Exact pin in pyproject.toml; runtime gate in CommanderCliProvider; 18.0.9+ required for pam connection ai`.
Verify: `grep -n "<18" docs/capabilities/COMPATIBILITY.md` returns no keepercommander row.

### CMP-003 · Move the resolved rotation-info gap out of the gap tables
Files: `docs/capabilities/COMPATIBILITY.md:67` (§2 gap table row) and `:132` (§7 bullet); `docs/capabilities/COMMANDER.md:294` (gap table row)
Fix:
1. COMPATIBILITY.md §2 table: replace the `pam rotation info --format=json` row with `| ~~pam rotation info --format=json~~ | **Resolved** — ships in Commander 18.0.3 (PR #2003); runtime probe supports_rotation_info_json() enables JSON readback automatically | — |`.
2. COMPATIBILITY.md §7: change the bullet `- \`pam rotation info --format=json\` — not available in any Commander 17.x` to `- \`pam rotation info --format=json\` — resolved in Commander 18.0.3; probe-gated (17.x installs keep the human-readable fallback)`.
3. COMMANDER.md "Known Commander gaps" table, first row: change the Impact cell to `**Resolved for 18.0.3+** — probe-gated JSON readback; discovery/readback diff active. 17.x installs keep the exit-5 path.` Keep the Workaround cell for pre-18.0.3 installs.
Verify: `grep -rn "not available in any" docs/capabilities/` returns nothing about rotation info.

### CMP-004 · Correct the stale KSM gap wording
Files: `docs/capabilities/COMPATIBILITY.md:70` and `:134`
Fix: change the KSM gap row/bullet so only config-output redemption is claimed as blocked: `| KSM config-output redemption | Console-owned by design; token add (18.0.3+, PR #2004), app create/update/delete, and share update are wired and probe-gated | Use Secrets Manager console for config-output redemption |`.
Verify: file no longer claims token add is unavailable.

### CMP-005 · Record the still-blocked upstream items with Jira references
File: `docs/capabilities/COMPATIBILITY.md` §7
Fix: append bullets:
```markdown
- Standalone JIT policy lifecycle — no Commander writer/readback contract (as of 18.0.9)
- `pam connection edit` flag for `allow_supply_user`; RBI protocol tunability — no flags in 18.0.9
- `pam config list` drops seconds from 6-part Quartz CRON (upstream bug KC-1342) — SDK normalizes before diff (see CMP-103)
- Upcoming: `pam cnapp` command tree (KC-1290, in progress upstream) — candidate future manifest family
```
Verify: `grep -n "KC-1342" docs/capabilities/COMPATIBILITY.md` matches.

---

## PHASE B — Commander pin bump 18.0.9 → 18.0.10 (patch bump per pin-churn policy)

### CMP-101 · Bump the pin
Files: `pyproject.toml:46`, `deploy/requirements-pinned.txt:42`
Fix: change `keepercommander==18.0.9` to `keepercommander==18.0.10` in both files.
Then refresh the capability mirror per `docs/capabilities/COMMANDER.md` §"Automated capability mirror":
1. In a local `Keeper-Security/Commander` checkout: `git fetch && git checkout <SHA of the v18.0.10 tag or release-branch HEAD>`.
2. `echo <new-sha> > .commander-pin`
3. `python scripts/sync_upstream.py`
4. Commit `.commander-pin` + regenerated `docs/capabilities/CAPABILITY_MATRIX.md` together.
If no Commander checkout is available in the environment, do steps for pyproject/requirements only and mark the mirror refresh BLOCKED with a note.
Verify: `pip install keepercommander==18.0.10 --dry-run` resolves; `grep -rn "18\.0\.9" pyproject.toml deploy/requirements-pinned.txt` returns nothing.

### CMP-102 · Re-run the smoke gate against 18.0.10
Per pin-churn policy (patch bump → smoke only): in a clean venv, `pip install -e .[dev] keepercommander==18.0.10`, then run the project's smoke suite (`scripts/smoke/` — use the mock-provider scenarios if no lab credentials are available; live `--lab` scenarios are optional).
Also run: `python -m pytest tests -q -m "not slow and not lab"`.
Verify: suite passes. If any Commander import path broke, revert CMP-101 and mark BLOCKED citing the failing symbol.

---

## PHASE C — Capability lifts (SDK-side, Commander already supports)

### CMP-103 · Normalize Quartz CRON comparison in the diff (defensive fix for KC-1342)
File: `keeper_manifest/core/diff.py:458-462` (the `if slug == "cron":` branch)
Problem: upstream `pam config list` drops the seconds field from 6-part Quartz CRON, so desired `0 0 2 * * ?` vs live `0 2 * * ?` produces a false diff.
Fix: normalize both sides before comparison — add a helper in the same module:
```python
def _normalize_cron(expr: str) -> str:
    parts = expr.split()
    if len(parts) == 6 and parts[0] in {"0", "*"}:
        parts = parts[1:]  # drop Quartz seconds field for comparison
    return " ".join(parts)
```
and change the return to `return ("CRON", _normalize_cron(str(cron or "").strip()))`. Add a unit test: 6-part with leading `0` equals its 5-part form; 6-part with non-trivial seconds (e.g. `30 0 2 * * ?`) does NOT equal the 5-part form.
Verify: new test passes; `python -m pytest tests -q -k cron`.

### CMP-104 · Verify rotation-readback gate is actually lifted on 18.0.3+ and update status docs
Files: `keeper_manifest/providers/commander_version.py:163` (`supports_rotation_info_json`), `keeper_manifest/providers/_commander_handlers/rotation.py`
Steps:
1. Confirm `supports_rotation_info_json()` is called on the rotation discover/readback path (grep `supports_rotation_info_json\|v18_rotation_info_json` in `providers/`); if any rotation readback still unconditionally exits 5, wire the probe in so 18.0.3+ uses JSON readback.
2. Add/extend a unit test that mocks the probe True and asserts the readback path parses a sample `pam rotation info --format=json` payload.
3. Update `docs/capabilities/CAPABILITY_MATRIX.md:162-165` (the "does not exist in Commander 18.0.0 … ships in the next tag" paragraph) to state it ships in 18.0.3+ and the warning is lifted automatically.
Verify: rotation tests pass; grep shows probe used on the readback path.

### CMP-105 · RBI list-native readback — reconcile docs with the model, then close the loop
Files: `keeper_manifest/core/models.py:245` (`allowed_url_patterns: list[str] | None`), `keeper_manifest/core/normalize.py`, `keeper_manifest/core/diff.py`; doc rows at `docs/capabilities/COMMANDER.md:235,237,238`
Problem: COMMANDER.md marks `autofill_targets`, `allowed_url_patterns`, `allowed_resource_url_patterns` as `edit-supported-dirty` with the note "current manifest model is scalar", but models.py already declares list types — either the docs are stale or readback/round-trip is incomplete.
Steps:
1. Check all three fields are list-typed in models.py (grep each name).
2. Check `discover()` readback populates them as lists (grep the field names in `providers/_commander_handlers/` and `core/normalize.py`); confirm `pam rbi edit` argv builder emits one repeated flag per list element.
3. If round-trip is complete: write a unit test proving desired==live produces no diff for a two-element list, then flip the three doc rows to `edit-supported-clean (list-native)`.
4. If readback is missing: extend the RBI readback merge (`_merge_pam_remote_browser_from_get_payload` / `_enrich_pam_remote_browser_dag_options` in the commander provider) to lift the typed list values, then do step 3.
Verify: new unit test passes; the three COMMANDER.md rows no longer say "manifest model is scalar".

### CMP-106 · Add typed RBI audio-control fields
Files: `keeper_manifest/core/models.py` (RBI connection settings model, near line 245), corresponding JSON schema under `keeper_manifest/core/schemas/`, argv builder for `pam rbi edit` in `providers/_commander_handlers/` (locate via `--allow-url-navigation`), `docs/capabilities/COMMANDER.md:244`
Fix: add optional fields `disable_audio: bool | None`, `audio_bit_depth: int | None`, `audio_channels: int | None`, `audio_sample_rate: int | None` to the RBI connection-settings model + schema; map them to `pam rbi edit --disable-audio/--audio-bit-depth/--audio-channels/--audio-sample-rate` in the argv builder (booleans map to `on`/`off` like the neighboring flags); mark the doc row `edit-supported-dirty` until a readback proof exists (Commander `get` payload key unknown — do NOT claim clean).
Verify: schema validates a manifest using the new fields; argv unit test asserts the four flags; `python -m pytest tests -q -k rbi`.

### CMP-107 · (Optional, needs maintainer sign-off) Share-folder expiration fields
Commander 17.2.11+ added `path`, `userId`, `expiration` to `share folder`. Scope a manifest extension for the vault-sharing family (`keeper_manifest/core/domains/vault/sharing_diff.py`) to model share expiration. Executor action: produce a one-page design note at `docs/families/SHARE_EXPIRATION_PROPOSAL.md` (fields, diff semantics, Commander argv, readback source) — do NOT implement without approval.
Verify: proposal file exists.

---

## PHASE D — Verification gate

```bash
ruff check .
python -m pytest tests -q -m "not slow and not lab"
python -m mypy keeper_manifest
python scripts/sync_upstream.py --check   # only after CMP-101 mirror refresh
grep -rn "ceiling <18\|not available in any Commander 17" docs/capabilities/ ; test $? -eq 1
```

Success criteria: all commands pass; CMP-102 smoke green on 18.0.10; every task done or BLOCKED with a note.

## Explicitly out of scope (upstream-blocked — do not attempt)

- Standalone JIT policy lifecycle (no Commander writer)
- KSM config-output redemption (console-owned by design)
- `allow_supply_user` post-import edit / RBI protocol tunability (no Commander flags in 18.0.x)
- `pam cnapp` manifest family (wait for KC-1290 to ship in a tagged Commander release)

## Jira references

- KC-1230 — pam rotation info --format=json (Done): https://keeper.atlassian.net/browse/KC-1230
- KC-1342 — pam config list drops Quartz seconds (Backlog): https://keeper.atlassian.net/browse/KC-1342
- KC-1290 — pam cnapp command tree (In Progress): https://keeper.atlassian.net/browse/KC-1290
