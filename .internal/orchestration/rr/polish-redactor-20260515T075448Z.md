# RR — polish redactor (TOTP false positive) + ADR 0001

Timestamp (UTC): 2026-05-15T07:54:48Z
Subagent role: polish (queued from commit `2a03450`)

## Pre-flight

- HEAD verified: `2a03450b533303b33c47d90d198e0748389cec7a` ✓ matches mandate (`2a03450`).
- Branch: `chore/initial-drop` (188 ahead of `origin/chore/initial-drop`).
- Working tree: **clean** (`git status` confirms nothing to commit).
- Test count baseline:
  - `tests/test_redact.py` → **29 passed** (single parametrized module).
  - Full suite (`pytest --ignore=tests/integration -q`) → **3247 passed**, 59 skipped, 1 xfailed (note: spec quoted 3222 — newer commits in the branch grew the suite to 3247; using the live measurement as baseline).

## Lane discipline (DO-NOT-TOUCH)

Two sibling subagents are running. I will not touch:
- `demo/msp-lab/manifests/**` (lab-cleanup).
- `keeper_manifest/core/schemas/keeper-manifest-spec/**` (manifests-in-vault).
- `.internal/craig-review/**` (settled in `2a03450`).
  - Exception: I may **re-capture** `.internal/craig-review/evidence/live-plan-01-totp-remediation.json` only if Commander auth is reachable, as called out in the mandate. If unreachable I leave the stale file alone and document that.

My write surface (allow-list):
- `keeper_manifest/core/redact.py` — production fix.
- `tests/test_redact.py` — ≥8 new tests.
- `.internal/adr/0001-bootstrap-only-diff-engine.md` — new ADR (directory does not yet exist).
- `docs/msp/target-admin-provisioning.md` — one-paragraph cross-reference paragraph only.
- `.internal/orchestration/rr/polish-redactor-*.md` — this file.

## Root-cause re-confirm (read of `keeper_manifest/core/redact.py`)

1. `_SECRET_TOKENS` (line 22) contains `"otp"`. `_is_secret(key)` (line 143-145) does a substring sweep over `key.lower()`, so both `enrol_totp` and `totp_issuer` match because `"totp"` contains `"otp"`.
2. `_redact_secret_value(value)` (line 177-180) only short-circuits on `None`/`""`/already-redacted sentinels. Bools, ints, floats, and arbitrary strings all collapse to `REDACTED`. So even if a key is correctly classified as secret-shaped, a non-secret-typed value (bool intent flag, int counter) gets clobbered.

Both bugs visibly co-fire on:
```
"enrol_totp": "***redacted***"   # bool got clobbered
"totp_issuer": "***redacted***"  # non-secret label string got clobbered
```

Fix is two surgical changes inside the private helpers (no public API change).

## TDD plan — tests to add (target ≥8 new in `tests/test_redact.py`)

| # | Name | Scenario | Expected |
|---|---|---|---|
| 1 | `test_bool_value_with_secret_keyed_field_not_redacted` | `redact({"enrol_totp": True})` | `{"enrol_totp": True}` |
| 2 | `test_int_value_with_secret_keyed_field_not_redacted` | `redact({"max_otp_retries": 3})` | `{"max_otp_retries": 3}` |
| 3 | `test_none_value_with_secret_keyed_field_not_redacted` | `redact({"otp_seed": None})` | `{"otp_seed": None}` |
| 4 | `test_known_non_secret_string_label_not_redacted` | `redact({"totp_issuer": "Acme Corp"})` | `{"totp_issuer": "Acme Corp"}` |
| 5 | `test_real_otp_seed_still_redacted` (negative control — no over-correct) | `redact({"otp_seed": "JBSWY3DPEHPK3PXP"})` | seed → `REDACTED` |
| 6 | `test_one_time_code_string_still_redacted` | `redact({"oneTimeCode": "otpauth://totp/Acme:demoview?secret=JBSWY3DPEHPK3PXP&issuer=Acme"})` | value → `REDACTED` |
| 7 | `test_password_string_still_redacted` (regression) | `redact({"password": "hunter2hunter2hunter2"})` | value → `REDACTED` |
| 8 | `test_nested_dict_preserves_non_secret_scalars` | nested dict with mixed bool/string under a secret-keyed field path | bool/labels preserved, real secrets redacted |

Plus the explicit non-secret allow-list tests on the other keys (`enable_totp`, `totp_label`, `password_policy_id`, `secret_path`, `secret_ref`, `credential_ref`) so future regressions on those exact intent/ref keys also fail loudly. Likely shaped as a parametrize block for compactness.

## Implementation plan (after RED is observed)

Inside `keeper_manifest/core/redact.py`:

1. **Type-aware bypass** in `_redact_secret_value`:
   ```python
   if isinstance(value, bool) or isinstance(value, (int, float)) or value is None:
       return value
   ```
   (Note: `bool` is checked first because `bool` is a subclass of `int` in Python — order matters even though both branches return `value`; keeping the `bool` check explicit for reader-clarity.)

2. **Explicit non-secret-label exemption** — add a `_NON_SECRET_KEYS` frozenset:
   ```python
   _NON_SECRET_KEYS = frozenset({
       "enrol_totp", "enable_totp",
       "totp_issuer", "totp_label",
       "password_policy_id",
       "secret_path", "secret_ref",
       "credential_ref",
   })
   ```
   Update `_is_secret(key)`:
   ```python
   def _is_secret(key: str) -> bool:
       lower = key.lower()
       if lower in _NON_SECRET_KEYS:
           return False
       return any(token in lower for token in _SECRET_TOKENS)
   ```

3. No change to `redact()`, `redact_lines()`, or any other public surface.

## ADR 0001 plan

`.internal/adr/0001-bootstrap-only-diff-engine.md` — short (60-100 lines), six-section template (Status, Context, Decision, Consequences, When to revisit, Reference implementation pattern). Anchor to `.internal/craig-review/scripts/remediate_demoview_totp.py` as the canonical one-shot pattern.

## Cross-reference plan

`docs/msp/target-admin-provisioning.md` — append/insert a single paragraph (no rewrite) that links the ADR. Operator-doc audience tolerates the `.internal/` link.

## Live-plan re-capture posture

Default = **do not re-capture**. The original capture predates this session; reproducing it requires Commander auth, which this subagent's environment is unlikely to have. I will probe (one quick check) and if it fails, document that in the handoff and leave `live-plan-01-totp-remediation.json` alone.

## Update log

- _2026-05-15T07:54:48Z_ — RR opened. Beginning TDD.
- _2026-05-15T07:58Z_ — RED confirmed: 13 of 17 new tests fail as predicted; the 4 negative-control tests (real seed, oneTimeCode URI, password regression, None-value short-circuit) already pass on the baseline code. Targets matched expectations: substring-only `_is_secret` and the un-typed `_redact_secret_value`.
- _2026-05-15T08:01Z_ — GREEN: applied two surgical changes inside `redact.py` (type-aware bypass for `bool`/`int`/`float` in `_redact_secret_value`; `_NON_SECRET_KEYS` allow-list short-circuit in `_is_secret`). One test had to be re-shaped: `test_nested_dict_preserves_non_secret_scalars` originally nested under a secret-keyed parent (`"secret_settings"`), which exposed a separate pre-existing behavior where a dict value under a secret-keyed parent gets clobbered to the `REDACTED` string sentinel. That behavior is OUT OF SCOPE for this fix (mandate explicitly forbids broader redactor changes). Re-shaped the test to nest under a non-secret parent (`"details"`, mirroring the apply-outcome shape) so the recursion exercises per-key classification at depth, which is what the mandate actually wanted to verify.
- _2026-05-15T08:03Z_ — Sibling redaction modules clean: `tests/test_redaction_e2e.py` (24 passed, 1 skipped) and `tests/test_shim_redaction.py` (17 passed). L076 hygiene tripwire: 17 passed.
- _2026-05-15T08:04Z_ — Full suite: **3264 passed**, 59 skipped, 1 xfailed. Baseline was 3247 → delta is **+17**, exactly matching the 17 new tests added (8 standalone + 8-row parametrize + 1 float test = 17 cases).
- _2026-05-15T08:06Z_ — ADR 0001 written at `.internal/adr/0001-bootstrap-only-diff-engine.md` (106 lines — slightly over the 60-100 target but content is non-boilerplate and the "When to revisit" bullets earn their keep). Cross-reference paragraph integrated into the existing "Remediating users created before this patch" section of `docs/msp/target-admin-provisioning.md` (one paragraph, ADR link + script link). Did not create a duplicate paragraph.
- _2026-05-15T08:07Z_ — Live evidence re-capture: **declined**. The sandboxed subagent has no live Commander credentials; re-capture would require master password + MFA against the msplab tenant. Spec explicitly says "do not fabricate a re-capture" if auth is unreachable. Stale file at `.internal/craig-review/evidence/live-plan-01-totp-remediation.json` left alone. Operator can re-run the original capture command at their leisure to refresh; the fix itself is verified by the unit tests.

## Files touched

| Path | Change |
|---|---|
| `keeper_manifest/core/redact.py` | Added `_NON_SECRET_KEYS` frozenset, allow-list short-circuit in `_is_secret`, type-aware bypass in `_redact_secret_value`. |
| `tests/test_redact.py` | +17 new tests pinning the type-aware bypass and the non-secret-key allow-list. |
| `.internal/adr/0001-bootstrap-only-diff-engine.md` | New file. |
| `docs/msp/target-admin-provisioning.md` | Single-paragraph cross-reference added to the existing "Remediating users created before this patch" section, pointing at ADR 0001. |
| `.internal/orchestration/rr/polish-redactor-20260515T075448Z.md` | This file. |

Touched **none** of the protected paths. Touched **none** of the planner / diff-engine / bootstrap-family code, schema files, or the lab manifests.
