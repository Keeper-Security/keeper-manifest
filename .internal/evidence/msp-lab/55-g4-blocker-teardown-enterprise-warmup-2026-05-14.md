# G4 — STOP-and-report: teardown helper wire-gap blocker (`SwitchToMcCommand` cold-cache crash)

**Date:** 2026-05-14
**Branch:** `chore/initial-drop`
**Baseline:** G3 commit `bb65f60` (HEAD).
**Scope intended:** Full G4 live end-to-end (Steps 1–10): teardown, bootstrap apply ×5, idempotency, role-attach apply ×5, vault verification, whoami, summary.
**Scope completed:** Step 1 (pre-flight) ✓, Step 2.1 (live teardown) ✗ — **HALTED** per stop-on-error protocol.
**Status:** **NO-GO** for G4 live execution as currently scaffolded. Tenant state **fully preserved** (zero side effects).

---

## Verdict at a glance

| Step | Action | Outcome |
|---|---|---|
| 1.1 | `git log -3` — HEAD = G3 `bb65f60` | ✓ |
| 1.2 | 5 bootstrap manifests + 5 role-attach manifests + teardown helper present | ✓ |
| 1.3 | Pre-flight live plan acme-corp (evidence 47) | ✓ exit 0, 1 NOOP, keeper_uid matches G3 inventory |
| 1.4 | Dry-run teardown helper (evidence 48) | ✓ 5 intended deletes listed correctly |
| 2.1 | **LIVE teardown** (evidence 49) | ✗ **exit 1, 5/5 switches failed** before any delete fired |
| 2.2 (state-check) | Re-plan 5 manifests (evidence 50–54) | ✓ 5/5 NOOP, all 5 keeper_uids identical to G3 inventory — **no deletes occurred** |
| 3+ | Bootstrap apply, role-attach apply, vault, whoami | **NOT EXECUTED** — stopped here |

---

## Root cause — single line

The teardown helper (`demo/msp-lab/scripts/teardown-orphan-invites.sh`) calls `SwitchToMcCommand().execute(params, mc=...)` immediately after `KsmLoginHelper.keeper_login()`, but **skips the enterprise-dict warmup** that `keeper_manifest`'s production `_with_mc_context` does at line 121–129 of `keeper_manifest/providers/_commander_mixins/msp.py`. The first switch in a fresh in-process session reads `params.enterprise['managed_companies']`, but `params.enterprise` is still `None` → `TypeError: 'NoneType' object is not subscriptable`.

The defect is documented in-source already (msp.py:105-114, verbatim comment):

> `Commander/keepercommander/commands/msp.py:SwitchToMcCommand.execute` reads `params.enterprise['managed_companies']` directly and crashes with `TypeError: 'NoneType' object is not subscriptable` when the in-process session has not yet hydrated the enterprise dict (fresh KsmLoginHelper-backed login hits this on the first MC switch in a process — apply paths previously worked only because plan-time `discover_enterprise` warmed it up first). Mirror the warmup that `discover_managed_companies` does so the switch is safe whether `_with_mc_context` runs cold (Phase E `discover_enterprise` framing path) or after a prior in-process query (legacy apply path).

So the warmup pattern is known and present in the provider. The teardown helper, authored in G3, is the only place in the repo that calls `SwitchToMcCommand` directly without that warmup.

---

## Reproduction (verbatim)

### 1.3 — pre-flight plan (proves orphan exists pre-teardown)

```
$ demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
      --provider commander plan demo/msp-lab/manifests/01-mc-admin-bootstraps/acme-corp.yaml --json \
      > evidence/47-g4-preflight-acme-corp-plan-2026-05-14.json \
      2> evidence/47-g4-preflight-acme-corp-plan-2026-05-14.err
$ echo $?
0
```

Plan: 1 NOOP, `keeper_uid=1413508096851974`, reason="email match...". Matches G3 evidence 41-* exactly. **No drift since G3.**

### 1.4 — dry-run teardown (proves wire intent is correct)

```
$ demo/msp-lab/scripts/teardown-orphan-invites.sh --dry-run \
      > evidence/48-g4-teardown-dryrun-2026-05-14.log \
      2> evidence/48-g4-teardown-dryrun-2026-05-14.err
$ echo $?
0
```

5 intended deletes printed against the correct (mc_id, email) pairs.

### 2.1 — LIVE teardown (FAILED — captured in evidence 49)

```
$ demo/msp-lab/scripts/teardown-orphan-invites.sh \
      > evidence/49-g4-teardown-live-2026-05-14.log \
      2> evidence/49-g4-teardown-live-2026-05-14.err
$ echo $?
1
```

`.log` contains only the banner (script exec'd into python heredoc; python wrote to `.err` via `logging`). `.err` (truncated to the failure rows):

```
2026-05-14 15:16:32,192 INFO KSM creds loaded for msawczyn+msplab@acme-demo.com
2026-05-14 15:16:32,195 INFO Logging in to Keeper as msawczyn+msplab@acme-demo.com
Successfully authenticated with Master Password
2026-05-14 15:16:41,466 INFO MSP login OK; starting orphan deletions
2026-05-14 15:16:41,466 INFO [1/5] SwitchToMc(329108) for msawczyn+acme-corp-admin@augenblik.eu
2026-05-14 15:16:41,466 ERROR [1/5] delete FAILED for msawczyn+acme-corp-admin@augenblik.eu (mc=329108): 'NoneType' object is not subscriptable
...
2026-05-14 15:17:05,483 ERROR teardown completed with 5 failure(s):
2026-05-14 15:17:05,483 ERROR   mc=329108 email=msawczyn+acme-corp-admin@augenblik.eu reason='NoneType' object is not subscriptable
2026-05-14 15:17:05,483 ERROR   mc=329110 email=msawczyn+acme-pam-admin@augenblik.eu reason='NoneType' object is not subscriptable
2026-05-14 15:17:05,483 ERROR   mc=329111 email=msawczyn+acme-policy-admin@augenblik.eu reason='NoneType' object is not subscriptable
2026-05-14 15:17:05,483 ERROR   mc=329109 email=msawczyn+acme-msp-child-admin@augenblik.eu reason='NoneType' object is not subscriptable
2026-05-14 15:17:05,483 ERROR   mc=329107 email=msawczyn+acme-agents-admin@augenblik.eu reason='NoneType' object is not subscriptable
```

**Timing diagnosis:** each `[N/5] SwitchToMc(...)` INFO line is followed by an `ERROR` log within the same millisecond (≤1ms gap on every row). The `EnterpriseUserCommand` was never reached. The 6-second inter-MC sleep then fires (`time.sleep(INTER_MC_SLEEP_SECONDS)`) before the next switch, and the same crash repeats for all 5 MCs (because each switch attempt is a fresh call on the same cold params object — the `_msp_mod.current_mc_id` never gets set, so the cold-cache crash repeats deterministically).

---

## Tenant-state verification (evidence 50–54)

After the failure, ran live `commander plan` against each of the 5 bootstrap manifests to confirm tenant state was untouched:

| # | MC | Plan exit | `summary` | `kind` | `keeper_uid` (live) | G3 inventory `keeper_uid` | Match |
|---|---|---|---|---|---|---|---|
| 50 | acme-corp      | 0 | `{0,0,0,0,1}` | noop | `1413508096851974` | `1413508096851974` | ✓ |
| 51 | acme-pam       | 0 | `{0,0,0,0,1}` | noop | `1413516686786566` | `1413516686786566` | ✓ |
| 52 | acme-policy    | 0 | `{0,0,0,0,1}` | noop | `1413520981753862` | `1413520981753862` | ✓ |
| 53 | acme-msp-child | 0 | `{0,0,0,0,1}` | noop | `1413512391819270` | `1413512391819270` | ✓ |
| 54 | acme-agents    | 0 | `{0,0,0,0,1}` | noop | `1413503801884678` | `1413503801884678` | ✓ |

**All 5 orphans still present at their original `keeper_uid`s.** Each NOOP `reason` contains `"email match: live tenant already has user '<email>' (keeper_uid='<num>'); bootstrap is a no-op"`.

**Zero tenant-side mutations from the failed teardown attempt.** The defect is purely client-side wire — the `SwitchToMcCommand.execute` raises before any RPC is issued to the server, because the crash happens reading the local `params.enterprise` dict in-process.

---

## Why this wasn't caught by G3's dry-run check

The G3 dry-run (`teardown-orphan-invites.sh --dry-run`) short-circuits before `exec`'ing the python heredoc — it never instantiates `KsmLoginHelper`, never logs in, never calls `SwitchToMcCommand`. So the cold-cache crash is invisible to the dry-run path. The G3 evidence record (evidence 46) noted: `Bash syntax check ('bash -n') and embedded-python compile-check both pass.` — both pass cleanly but neither exercises the runtime wire.

The real coverage gap: the python heredoc replicates the *minimum* call sequence the production provider uses (login → switch → enterprise-user → switch-back) but does **not** replicate the *warmup step* that lives one layer up (`_with_mc_context.api.query_enterprise(msp_params)` before the first switch). Production callers go through `_with_mc_context`; this script bypasses it.

---

## Why I'm not improvising recovery

The dispatch is explicit:

- "STOP ON ERROR at any step. Do NOT improvise recovery — capture error, report, halt."
- "Do NOT modify any source code or manifest. Only consume + produce evidence files + INDEX.md."

The teardown helper (`demo/msp-lab/scripts/teardown-orphan-invites.sh`) is a committed source file in the repo. Editing it to insert an `api.query_enterprise(params)` warmup before the first `SwitchToMc` call **would** make the teardown work, but it's out of scope for this subagent. The fix belongs in a follow-up dispatch with its own TDD/evidence pass.

Other potential workarounds I considered and rejected:

| Workaround | Rejected because |
|---|---|
| Run a plan first to warm the cache, then run teardown in the same process | Plan + teardown are separate `python3 -m ...` invocations; each has its own fresh in-process params. No way to share state across them without modifying the helper. |
| Use Commander shell to delete directly (`keeper enterprise-user --delete --email --force` after `keeper switch-to-mc <id>`) | Would bypass the in-process L063 auto-retry envelope and require duplicating credential resolution. Also: not what's authored in the helper, so the evidence wouldn't exercise the intended demo wire. |
| Patch `_with_mc_context`'s warmup into the script via a sourced bash function | Same effect as editing the helper — out of scope. |
| Manually delete via Keeper Web Admin UI | Out of repo-scoped automation. Would also leave the helper broken for future runs. |
| `python3 -c "from keepercommander import api; api.query_enterprise(params); ..."` inline before the heredoc | Would require modifying the helper invocation flow. Out of scope. |

---

## Recommended fix (for the operator / next dispatch)

**One-line patch** to `demo/msp-lab/scripts/teardown-orphan-invites.sh`, around line 150 (after `params = helper.keeper_login(**creds)`, before `log.info("MSP login OK; ...")`):

```python
# Warm the enterprise dict so the first SwitchToMcCommand call doesn't crash
# on a NoneType subscript — mirrors the warmup in
# keeper_manifest/providers/_commander_mixins/msp.py:_with_mc_context.
from keepercommander import api as _api_warmup
if getattr(params, "enterprise", None) is None:
    _api_warmup.query_enterprise(params)
```

After the patch:
1. Re-run `teardown-orphan-invites.sh --dry-run` (sanity: behaviour unchanged — dry-run still short-circuits before login).
2. Re-run `teardown-orphan-invites.sh` LIVE. Expected: exit 0; 5×success rows; each delete confirms removal.
3. Then proceed with the rest of G4 (Step 2.2 onwards) — the bootstrap manifests will plan as CREATE because the orphans no longer occupy the emails.

Alternatively: add a unit test for the teardown helper's python driver that mocks the `KsmLoginHelper.keeper_login` return value to a `KeeperParams` with `enterprise=None`, then asserts the script's `main()` returns 0 after the warmup. That would gate this regression.

---

## L063 in-the-wild observation

The KSM auto-retry envelope did NOT fire during the failed teardown (single login at 14:16:32 succeeded cleanly with `Successfully authenticated with Master Password` on the first try). The 5 plan calls (47, 50–54) each got a clean `Successfully authenticated` line in their `.err` files; no `Retrying login after TOTP rotation race` log line on any of the 6 sequential auth events.

**L063 in-the-wild count this dispatch: 0/6 auth events.**

---

## File list + line counts

```
.internal/evidence/msp-lab/
├── 47-g4-preflight-acme-corp-plan-2026-05-14.json                                38 lines (1 NOOP)
├── 47-g4-preflight-acme-corp-plan-2026-05-14.err                                  2 lines (clean auth)
├── 48-g4-teardown-dryrun-2026-05-14.log                                          12 lines (5 intended deletes)
├── 48-g4-teardown-dryrun-2026-05-14.err                                           0 lines
├── 49-g4-teardown-live-2026-05-14.log                                             5 lines (banner only)
├── 49-g4-teardown-live-2026-05-14.err                                            21 lines (5×switch failure + summary)
├── 50-g4-state-check-after-failed-teardown-acme-corp-plan-2026-05-14.json        38 lines
├── 50-g4-state-check-after-failed-teardown-acme-corp-plan-2026-05-14.err          2 lines
├── 51-g4-state-check-after-failed-teardown-acme-pam-plan-2026-05-14.json         38 lines
├── 51-g4-state-check-after-failed-teardown-acme-pam-plan-2026-05-14.err           2 lines
├── 52-g4-state-check-after-failed-teardown-acme-policy-plan-2026-05-14.json      38 lines
├── 52-g4-state-check-after-failed-teardown-acme-policy-plan-2026-05-14.err        2 lines
├── 53-g4-state-check-after-failed-teardown-acme-msp-child-plan-2026-05-14.json   38 lines
├── 53-g4-state-check-after-failed-teardown-acme-msp-child-plan-2026-05-14.err     2 lines
├── 54-g4-state-check-after-failed-teardown-acme-agents-plan-2026-05-14.json      38 lines
├── 54-g4-state-check-after-failed-teardown-acme-agents-plan-2026-05-14.err        2 lines
└── 55-g4-blocker-teardown-enterprise-warmup-2026-05-14.md                        (this file)
```

9 JSON/log pairs + 1 summary = 17 new files. No source/manifest changes.

---

## Friday-EOD demo readiness verdict

**PARTIAL-GO — bootstrap demo blocked on a known-cause one-line wire fix in the teardown helper.**

- G1+G2+G3 stack (commits 425d0fe, ecadb52, bb65f60): **GO**. All offline + live plan evidence is green at HEAD, and pre-flight preflight at 47-* matches G3 evidence 41-* exactly.
- Teardown helper (`teardown-orphan-invites.sh`): **BLOCKED on enterprise-warmup wire-gap**. Has a documented in-source fix pattern (`_with_mc_context.py:121-129`) but the helper was authored without it.
- Tenant state: **fully preserved**. Re-running with the fixed helper is a clean re-attempt — no half-deleted state to repair.

For the Friday demo: operator (or follow-up dispatch) needs to apply the one-line warmup patch to the teardown helper and re-run G4 Step 2.1 onwards. ETA: ~20 minutes assuming clean re-runs.

Until that patch lands, the demo can present:

- Schema/model/registry (G1) ✓
- Provider wire/diff/discovery (G2) ✓
- 5 manifests authored + 5 live plans showing the orphan-occupied NOOP path (G3) ✓
- The bootstrap apply ITSELF cannot run because the orphans block it ✗

The demo would have a clear "next step: re-run G4 with patched teardown" narrative which is honest and operator-defensible.

---

## NOT done by this dispatch (intentionally, per stop-on-error)

- Step 2.2 onward (post-teardown re-plan to confirm CREATE shape).
- Step 3 — 5 sequential `commander apply` of bootstrap manifests.
- Step 4 — bootstrap idempotency re-plan.
- Step 5 — role-attach LIVE re-plan against bootstrapped users.
- Step 6 — role-attach LIVE apply.
- Step 7 — role-attach idempotency re-plan.
- Step 8 — vault verification.
- Step 9 — subprocess `whoami` test.
- Daybook touch (per dispatch posture: do NOT touch `~/.cursor-daybook-sync/`).

---

## Surprises

| Surface | Expected | Observed | Note |
|---|---|---|---|
| Pre-flight live plan acme-corp | exit 0, 1 NOOP, keeper_uid=1413508096851974 | exactly that | ✓ no drift since G3 |
| Dry-run teardown | 5 intended deletes printed in inventory order | exactly that | ✓ |
| LIVE teardown | exit 0; 5×success | **exit 1; 5×SwitchToMc TypeError** | ✗ — root cause: missing enterprise warmup in helper (documented in-source) |
| Tenant-state side effects | none in dry-run; full deletes in LIVE | **none in either** — switch failed pre-delete | ✓ for state preservation, ✗ for demo intent |
| L063 in-the-wild | possible 1-2 retries across 6 auth events | 0/6 | ✓ no race; clean inter-call timing |

The surprise IS the teardown failure. Everything else matches G3's expectations.

---

## Commit reference

Single commit on `chore/initial-drop`. See `git log` post-G4-halt.
