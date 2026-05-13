# 47 — EnvLoginHelper TOTP auto-retry parity (L063 §codify item 2)

**Date:** 2026-05-14
**Scope:** `keeper_manifest/auth/helper.py` — `EnvLoginHelper` only
**Lesson:** L063 — TOTP rotation race in sequential applies
(`/Users/martin/.cursor-daybook-sync/LESSONS.md`)
**Predecessor:** evidence/27-ksm-totp-autoretry-summary-2026-05-14.md
(KSM helper, commit 379cade)
**Audit trigger:** subagent f1ad6ca7 (2026-05-14) flagged auth-helper
asymmetry — KSM helper had retry, env helper did not.

## Pattern parity statement

`EnvLoginHelper.keeper_login` now mirrors `KsmLoginHelper.keeper_login`
**exactly**: same `_do_login` extraction, same `try/except Exception`
envelope, same `_is_totp_rotation_error` detector, same
`_totp_rotation_sleep_seconds()` calculation, same INFO log line, same
single-retry contract. The only difference between the two methods is
the class they live on — by design, so the retry semantics for sequential
applies cannot diverge based on which credential source the operator
chose.

Both helpers funnel through `_perform_commander_login`, which wraps any
inner `KeeperApiError` as `CapabilityError(...) from exc`. The
detector walks the `__cause__` / `__context__` chain by design (see
docstring at `helper.py:36-70`), so the wrap surface does not affect
either helper's recovery path.

## Why the asymmetry was real, not illusory

The audit's hypothesis: env-mode login goes through the same
`_AutoLoginUi.on_two_factor` callback that KSM-mode login does, because
both helpers share `_perform_commander_login` (`helper.py:110-`). I
confirmed this: `EnvLoginHelper.keeper_login` (pre-change) called
`_perform_commander_login` directly, with the same `totp_secret` arg, the
same `_AutoLoginUi`, and therefore the same exposure to the 30 s
rotation race. The asymmetry was real — env-based applies were hit by
the same flake as KSM-based ones, but only KSM-based ones recovered.

## RED → GREEN evidence

### Block 1 — RED

`tests/test_env_login_helper_totp_retry.py` — 9 tests added
(8 mirroring KSM 1:1 + 1 explicit `CapabilityError` wrap test as
mandated by the dispatch). Initial run, before any source change:

```
9 failed in 0.46s
AttributeError: <keeper_manifest.auth.helper.EnvLoginHelper object …>
  has no attribute '_do_login'
```

All 9 tests fail at the `monkeypatch.setattr(helper, "_do_login", …)`
line because the method does not yet exist on `EnvLoginHelper`. This is
the expected RED state — the test contract requires the extracted
`_do_login` method that the GREEN block introduces.

Three representative RED → GREEN pairs:

| # | Test | RED state | GREEN state |
|---|------|-----------|-------------|
| 1 | `test_totp_invalid_triggers_single_retry` | AttributeError: no `_do_login` | calls=2, slept=[12], result is sentinel ✓ |
| 2 | `test_totp_invalid_retry_uses_next_rotation_window_sleep` | AttributeError: no `_do_login` | slept == [27] ✓ |
| 7 | `test_capability_error_with_totp_cause_triggers_retry` | AttributeError: no `_do_login` | calls=2, slept=[12], CapabilityError wrap detected via `__cause__` chain ✓ |

### Block 2 — GREEN

Source change in `keeper_manifest/auth/helper.py` (single hunk, +32/-1):

1. **Added** `EnvLoginHelper._do_login(self, email, password, totp_secret, **kwargs)` — single, un-retried Commander login. Body identical to the
   pre-change `keeper_login` body (delegates to `_perform_commander_login`).
2. **Wrapped** `EnvLoginHelper.keeper_login` with the retry envelope:

```python
# Mirrored in KsmLoginHelper.keeper_login (and vice versa) — keep aligned.
try:
    return self._do_login(email, password, totp_secret, **kwargs)
except Exception as exc:
    if not _is_totp_rotation_error(exc):
        raise
    sleep_seconds = _totp_rotation_sleep_seconds()
    logger.info(
        "Retrying login after TOTP rotation race (waited %ds)",
        sleep_seconds,
    )
    time.sleep(sleep_seconds)
    return self._do_login(email, password, totp_secret, **kwargs)
```

3. **Reused** the existing `_is_totp_rotation_error` and
   `_totp_rotation_sleep_seconds` helpers — no duplication.
4. **Cross-reference comment** `# Mirrored in KsmLoginHelper.keeper_login
   (and vice versa) — keep aligned.` flags the parallel structure to
   future maintainers.

After the change:

```
9 passed in 0.34s
```

## Block 3 — Test count + lint

| Metric | Before | After | Delta |
|--------|--------|-------|-------|
| Total passed | 2992 | 3001 | +9 |
| Total skipped | 75 | 75 | 0 |
| xfailed | 1 | 1 | 0 |
| New tests in `test_env_login_helper_totp_retry.py` | 0 | 9 | +9 |

```
$ python3 -m pytest tests/ -q --no-header -p no:cacheprovider
3001 passed, 75 skipped, 1 xfailed, 32 warnings in 14.91s

$ python3 -m ruff check keeper_manifest/ tests/test_env_login_helper_totp_retry.py
All checks passed!

$ python3 -m ruff format --check keeper_manifest/ tests/test_env_login_helper_totp_retry.py
249 files already formatted
```

Note: spec called for "`≥ 2992 + 8 = 3000`". Actual delta is +9
(9 tests vs 8 in the spec list) — the spec mirrored 6 KSM tests
explicitly + 2 substitutions; I additionally ported the KSM
`test_retry_logs_info_message_without_leaking_totp` because it carries
the only direct assertion that the retry log line never leaks the
base32 seed. Net effect: stricter coverage, same green outcome.

## Block 4 — Smoke

Live env-mode plan was **not feasible** in this workspace: no
`KEEPER_*` env vars set (`env | grep KEEPER` returned empty). Per the
dispatch's fallback path I ran a standalone smoke at
`/tmp/env_login_retry_smoke.py`:

```
=== smoke result ===
_do_login calls: 2
sleep calls:     1 (values=[29])
result is sentinel: True
log output: 'Retrying login after TOTP rotation race (waited 29s)\n'
TOTP secret leaked in logs?  False
retry log line present?      True

SMOKE: PASS
```

The smoke confirms end-to-end that:

- The retry envelope catches `KeeperApiError("two_factor_code_invalid", …)`.
- `_do_login` is invoked exactly twice (one failure, one success).
- `time.sleep` is invoked once with a value in the valid `(2, 32]` range.
- The INFO log line `"Retrying login after TOTP rotation race (waited Ns)"` is emitted.
- The base32 TOTP seed `JBSWY3DPEHPK3PXP` does **not** appear anywhere in
  the captured log buffer.

## Files changed

| File | Lines | Notes |
|------|-------|-------|
| `keeper_manifest/auth/helper.py` | +32 / -1 | Extracted `_do_login`; wrapped `keeper_login` with retry envelope; cross-reference comment. No change to `_is_totp_rotation_error`, `_totp_rotation_sleep_seconds`, `_perform_commander_login`, `KsmLoginHelper`, or `_AutoLoginUi`. |
| `tests/test_env_login_helper_totp_retry.py` | +297 / -0 (new) | 9 tests mirroring `tests/test_ksm_login_helper_totp_retry.py` for the env path. |
| `.internal/evidence/msp-lab/47-env-login-helper-totp-retry-summary-2026-05-14.md` | +N / -0 (new) | This file. |

`tests/test_ksm_login_helper_totp_retry.py` and `KsmLoginHelper` itself
were **not modified** per the dispatch constraint ("locked at 379cade").
The cross-reference comment was therefore added unidirectionally
(env → ksm); see "Are these still parallel?" below for the trade-off.

## Are these still parallel?

**Right now:** yes. Both helpers carry visually identical retry
envelopes — same `try/except Exception` shape, same `_is_totp_rotation_error`
filter, same `_totp_rotation_sleep_seconds()` sleep, same INFO log
text. A reader can diff the two methods and find only the receiver
class differing.

**Forward risk:** the cross-reference comment `# Mirrored in
KsmLoginHelper.keeper_login (and vice versa) — keep aligned.` was added
only to `EnvLoginHelper.keeper_login`. The KSM side does not yet carry
the reverse breadcrumb because the dispatch locked `KsmLoginHelper` at
commit 379cade. A future maintainer who edits the KSM retry first will
not be told about its env twin. This is a small but real divergence
risk.

**Recommended follow-up (not blocking):** factor a single private
`_keeper_login_with_totp_retry(do_login_callable, *args, **kwargs)`
function (or shared mixin) at module scope, and have both helpers call
it. That eliminates the parallel-structure-by-convention risk entirely
and removes the need for cross-reference comments. The current change
is the minimum-viable parity fix; the refactor is the next-level
cleanup. Worth a small dispatch in a follow-up cycle (probably alongside
any third login helper that ever shows up — at three call sites the
shared method becomes obviously correct rather than tasteful).

## Sign-off

- ✅ Pattern parity: env mirrors KSM exactly.
- ✅ TDD: 9 tests RED → GREEN.
- ✅ Suite: 3001 passed, no regressions.
- ✅ Lint: ruff clean (check + format).
- ✅ Smoke: standalone script PASS.
- ✅ Constraints: KsmLoginHelper untouched; detector + sleep helper
  reused (no duplication); no docs change; local-only.
- ⚠️ Single-line cross-reference comment added unidirectionally
  (env → ksm) due to the locked-at-379cade constraint on KSM. See
  follow-up recommendation above.

**Reference:** evidence/27-ksm-totp-autoretry-summary-2026-05-14.md
(predecessor) · audit f1ad6ca7 (2026-05-14, gap discovery) ·
LESSONS.md L063.
