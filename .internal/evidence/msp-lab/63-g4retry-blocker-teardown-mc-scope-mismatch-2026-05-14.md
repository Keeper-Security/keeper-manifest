# G4-retry — STOP-and-report: teardown helper MC-scope mismatch (orphans live in MSP parent, not MC)

**Date:** 2026-05-14
**Branch:** `chore/initial-drop`
**Baseline:** G4-retry Phase A commit `4d164e1` (HEAD before this Phase B halt).
**Scope intended:** Phase A (warmup patch ✓) + Phase B Steps 2.1–10 (LIVE end-to-end bootstrap + role-attach demo).
**Scope completed:** Phase A patch ✓, Phase B Step 2.1 ✗ — **HALTED** per stop-on-error protocol.
**Status:** **NO-GO** for G4 live execution as currently scaffolded. Tenant state **fully preserved** (zero side effects, identical to G4-prior 50-54 inventory).

---

## TL;DR

Phase A's enterprise-warmup patch (commit `4d164e1`) **fixed the prior cold-cache crash** documented in evidence 55. `SwitchToMcCommand` now succeeds cleanly for all 5 MCs. **However**, that fix unmasked a **second**, structural blocker that was hidden behind the first:

> The teardown helper assumes the 5 orphan invites live inside MC-scope enterprise data. They don't. Phase D (evidence 16-*) issued the invites via `enterprise-user --add ... --invite` against the **MSP parent** enterprise — so the orphans are MSP-parent-scoped users, not MC-scoped. After `SwitchToMc`, the per-MC enterprise dict does not list them, and `EnterpriseUserCommand --delete` reports `User <email> is not found: Skipping`.

This is not improvisable. The fix is structural (drop the `SwitchToMc/SwitchToMsp` envelope from the orphan loop, or invert the auth scope). Out of scope for this dispatch.

---

## Verdict at a glance

| Step | Action | Outcome |
|---|---|---|
| A1-A4 | Patch helper with enterprise warmup; `bash -n` clean | ✓ |
| A5 | Dry-run smoke (evidence 56) | ✓ exit 0; identical to evidence 48 |
| A6 | Phase A commit `4d164e1` | ✓ |
| **2.1** | **LIVE teardown** (evidence 57) | ✗ **exit 1** — but for a NEW reason: 5×`User not found: Skipping` (NOT the prior `NoneType` crash) |
| 2.2 | State-check re-plan acme-corp (evidence 58) | NOOP, keeper_uid `1413508096851974` (G3 baseline match) |
| 2.2-extra | State-check re-plan 4 sibling MCs (evidence 59-62) | 5/5 NOOP, all 5 keeper_uids match G3 baseline exactly |
| 3-9 | bootstrap apply / replan / role-attach / vault / whoami | **NOT EXECUTED** — stopped at 2.1 per protocol |

---

## What changed vs. evidence 55 (prior G4 attempt)

| Surface | Prior G4 (evidence 55) | This G4-retry (evidence 63) |
|---|---|---|
| `SwitchToMcCommand.execute` | crashed with `TypeError: 'NoneType' object is not subscriptable` | ✓ succeeds — `Switched to MC '<slug>'` log line printed for all 5 MCs |
| `params.enterprise` warmup | absent | ✓ `api.query_enterprise(params)` runs after login (Phase A patch) |
| `EnterpriseUserCommand --delete` | never reached | reaches the call, returns `User not found: Skipping` for all 5 |
| `SwitchToMspCommand` (cleanup) | never reached | ✓ `Switched back to MSP` for all 5 |
| Tenant mutations | 0 | 0 |
| Orphan keeper_uids post-attempt | 5 unchanged | 5 unchanged (byte-identical to prior) |

**Phase A's patch worked exactly as designed.** It just exposed a separate wire bug.

---

## Reproduction

### A5 — Dry-run smoke post-patch (evidence 56) ✓

```
$ demo/msp-lab/scripts/teardown-orphan-invites.sh --dry-run \
      > evidence/56-g4retry-teardown-dryrun-postpatch-2026-05-14.log \
      2> evidence/56-g4retry-teardown-dryrun-postpatch-2026-05-14.err
$ echo $?
0
```

5 intended deletes printed. Identical to evidence 48. Confirms warmup is gated behind login (dry-run short-circuits before `KsmLoginHelper.keeper_login`).

### 2.1 — LIVE teardown post-patch (evidence 57) ✗

```
$ demo/msp-lab/scripts/teardown-orphan-invites.sh \
      > evidence/57-g4retry-teardown-live-2026-05-14.log \
      2> evidence/57-g4retry-teardown-live-2026-05-14.err
$ echo $?
1
```

`.err` (verbatim, key rows):

```
2026-05-14 15:29:03,882 INFO KSM creds loaded for msawczyn+msplab@acme-demo.com
2026-05-14 15:29:11,795 INFO MSP login OK; starting orphan deletions
2026-05-14 15:29:11,796 INFO [1/5] SwitchToMc(329108) for msawczyn+acme-corp-admin@augenblik.eu
2026-05-14 15:29:16,263 INFO Switched to MC 'acme-corp'
2026-05-14 15:29:16,263 WARNING User msawczyn+acme-corp-admin@augenblik.eu is not found: Skipping
2026-05-14 15:29:16,699 INFO Switched back to MSP
2026-05-14 15:29:16,699 ERROR [1/5] delete FAILED for msawczyn+acme-corp-admin@augenblik.eu (mc=329108): enterprise-user: No such user(s)
... (rows 2-5 identical shape, different MC/email)
2026-05-14 15:30:03,967 ERROR teardown completed with 5 failure(s):
```

The `Switched to MC` lines prove the warmup patch fixed the prior crash. The `User not found: Skipping` then `enterprise-user: No such user(s)` shows the failure mode is now scope mismatch, not cold-cache crash.

`.log` (stdout) contains only the banner plus `Syncing...` spinner output captured from Commander's RPC progress. (Spinner cruft was also visible in evidence 49 .log when piped through Commander — not a defect.)

### 2.2 — Tenant-state re-plan all 5 MCs (evidence 58-62)

| # | MC | Plan exit | `summary` | `kind` | `keeper_uid` (live, post-attempt) | G3/G4-prior `keeper_uid` | Match |
|---|---|---|---|---|---|---|---|
| 58 | acme-corp      | 0 | `{0,0,0,0,1}` | noop | `1413508096851974` | `1413508096851974` | ✓ |
| 59 | acme-pam       | 0 | `{0,0,0,0,1}` | noop | `1413516686786566` | `1413516686786566` | ✓ |
| 60 | acme-policy    | 0 | `{0,0,0,0,1}` | noop | `1413520981753862` | `1413520981753862` | ✓ |
| 61 | acme-msp-child | 0 | `{0,0,0,0,1}` | noop | `1413512391819270` | `1413512391819270` | ✓ |
| 62 | acme-agents    | 0 | `{0,0,0,0,1}` | noop | `1413503801884678` | `1413503801884678` | ✓ |

**Zero tenant mutations.** All 5 NOOP `reason` strings contain `"email match: live tenant already has user '<email>' (keeper_uid='<num>'); bootstrap is a no-op"`. Same as G4-prior evidence 50-54, same as G3 baseline.

The plan path's discovery (`discover_enterprise()` → MSP-parent-scope `enterprise-user --list`) sees the orphans because they live there. The teardown's MC-scope `enterprise-user --delete` does not see them, because they don't live there.

---

## Root cause — full explanation

### Wire model the helper assumes (lines 30-47 of `teardown-orphan-invites.sh`)

```
For each (target_mc_id, email):
  a. SwitchToMcCommand → MC scope (so enterprise-user resolves
     against the right tenant).
  b. EnterpriseUserCommand(email, delete=True, force=True).
  c. SwitchToMspCommand → restore MSP scope.
```

This wire model is correct for **MC-scoped users** — users provisioned with `enterprise-user --add` while in MC scope.

### Wire model Phase D actually used (evidence 16-*)

Phase D apply path: `keeper_manifest`'s `mc_admin_user` provider went through the MSP parent enterprise to issue invites. The 5 invited orphan users are stored as **MSP parent enterprise users**, not as per-MC enterprise users. (Mc-admin-user diff/discovery uses MSP-parent `enterprise-user --list`, then filters by node membership — see `keeper_manifest/providers/_commander_mixins/mc_admin_user.py` and the Phase F `email match` reason format.)

So the orphans live in MSP parent. The helper's `SwitchToMc` puts the session in MC scope, where the per-MC enterprise dict does not include the orphan email. `EnterpriseUserCommand --delete` consults `params.enterprise['users']` (MC-scope copy), can't find the email, logs `User not found: Skipping`, returns "no such user(s)" exit non-zero.

### Why the prior dispatch (G3 author) didn't catch this

G3 wrote the helper from a mental model where MC switching was prerequisite for any MC-targeted operation. This is true for MC tenant content (records, folders, MC-scope users), but NOT for MSP-parent users that have been INVITED to belong to an MC. Those still live at MSP parent scope until they accept the invite and get their account materialised in the MC scope.

The 5 orphans never accepted their invites — they're stuck at the MSP parent's `invited` status. So they never moved into MC scope.

The G3 dry-run + bash syntax check + python compile-check would all pass for this wire too (same as the prior cold-cache blocker) because none of them exercise the actual delete RPC.

---

## Recommended fix (for the operator / next dispatch)

**Structural patch** to the orphan loop in `teardown-orphan-invites.sh` (current lines 165-200):

Drop the `SwitchToMc/SwitchToMsp` envelope. Delete directly from MSP parent scope. Approx 12-line diff:

```python
# Strawman shape — exact wire to be confirmed by next dispatch:
for idx, (mc_id, email) in enumerate(ORPHANS, start=1):
    log.info("[%d/%d] enterprise-user --delete %s (mc tag: %s)",
             idx, len(ORPHANS), email, mc_id)
    try:
        delete_user.execute(
            params,
            email=[email],
            delete=True,
            force=True,
        )
        log.info("[%d/%d] deleted %s", idx, len(ORPHANS), email)
    except Exception as exc:
        log.error("[%d/%d] delete FAILED for %s: %s",
                  idx, len(ORPHANS), email, exc)
        failures.append((mc_id, email, str(exc)))
    if idx < len(ORPHANS):
        time.sleep(INTER_MC_SLEEP_SECONDS)
```

`mc_id` is retained in the log line for audit/traceability but no longer drives a switch.

Alternative wire (preserves the `mc` annotation in the deletion server-side): use a different command. Will need investigation against the production provider's invite-deletion path. The provider's `mc_admin_user` apply has a delete branch — check what scope IT uses. (If it switches first, then this G4-retry blocker also affects production deletes for `mc_admin_user`. If it doesn't, mirror it.)

After the structural patch:
1. Re-run dry-run (sanity).
2. Re-run LIVE. Expected: exit 0, 5×success.
3. Verify each delete actually removes the orphan via post-teardown re-plan (Step 2.2 should now flip from NOOP → CREATE).

A minimal regression test would mock `EnterpriseUserCommand.execute` and assert `SwitchToMcCommand` is NOT invoked between iterations — gates this regression cleanly.

---

## Why I'm not improvising recovery

Identical reasoning to evidence 55:

- Dispatch protocol: "Stop-on-error at every step. Capture state, report, halt. No improvisation."
- The teardown helper is a committed source file. Restructuring its wire model is out of scope for a recovery dispatch — it's a fresh authoring task with its own TDD/evidence pass.
- The Phase A warmup patch was explicit, documented, one-line. The Phase B blocker now needs a structural patch + verification of the production `mc_admin_user` delete path (which may share the same bug). That's a >1 hour authoring effort, not a 5-line fix.

---

## L063 in-the-wild observation

KSM auto-retry did NOT fire across the 6 sequential auth events of this Phase B (1 teardown login + 5 plan logins). Each `.err` shows a clean `Successfully authenticated with Master Password` on the first try. Friendly TOTP rotation timing on the 2026-05-14T15:29-15:35Z window.

**L063 in-the-wild count this dispatch: 0/6 auth events.** (Same as evidence 55.)

---

## File list + line counts (Phase B evidence 56-63)

```
.internal/evidence/msp-lab/
├── 56-g4retry-teardown-dryrun-postpatch-2026-05-14.log              12 lines (5 intended deletes)
├── 56-g4retry-teardown-dryrun-postpatch-2026-05-14.err               0 lines
├── 57-g4retry-teardown-live-2026-05-14.log                           1 line  (banner + spinner cruft)
├── 57-g4retry-teardown-live-2026-05-14.err                          35 lines (5×SwitchToMc OK + 5×User not found + summary)
├── 58-g4retry-post-teardown-acme-corp-plan-2026-05-14.json          ~38 lines + spinner prefix
├── 58-g4retry-post-teardown-acme-corp-plan-2026-05-14.err            2 lines (clean auth)
├── 59-g4retry-post-teardown-acme-pam-plan-2026-05-14.json           ~38 lines + spinner prefix
├── 59-g4retry-post-teardown-acme-pam-plan-2026-05-14.err             2 lines
├── 60-g4retry-post-teardown-acme-policy-plan-2026-05-14.json        ~38 lines + spinner prefix
├── 60-g4retry-post-teardown-acme-policy-plan-2026-05-14.err          2 lines
├── 61-g4retry-post-teardown-acme-msp-child-plan-2026-05-14.json     ~38 lines + spinner prefix
├── 61-g4retry-post-teardown-acme-msp-child-plan-2026-05-14.err       2 lines
├── 62-g4retry-post-teardown-acme-agents-plan-2026-05-14.json        ~38 lines + spinner prefix
├── 62-g4retry-post-teardown-acme-agents-plan-2026-05-14.err          2 lines
└── 63-g4retry-blocker-teardown-mc-scope-mismatch-2026-05-14.md      (this file)
```

8 evidence pairs + 1 summary = 17 new files (Phase A row 56 + Phase B rows 57-63). Note: Phase A's 56 was already committed in commit `4d164e1`; Phase B rows 57-63 land in the next commit.

---

## Friday-EOD demo readiness verdict

**PARTIAL-GO — bootstrap demo blocked on a known-cause structural fix in the teardown helper.**

Stack status:

- G1+G2+G3+G4-Phase-A (commits `425d0fe` → `4d164e1`): **GO**. All offline + live plan evidence is green at HEAD.
- Teardown helper structural wire (`teardown-orphan-invites.sh` orphan loop): **BLOCKED on MC-scope mismatch**. Recommended fix is documented above; ETA ~1-2 hours to author + test + verify.
- Tenant state: **fully preserved**. Re-running with the fixed helper is a clean re-attempt — no half-deleted state to repair.
- Bootstrap apply path itself (provider wire G2): NOT YET EXERCISED LIVE. Pending teardown success.

For the Friday demo, the operator can present:

- Schema/model/registry (G1) ✓
- Provider wire/diff/discovery (G2) ✓
- 5 manifests authored + 5 live plans showing orphan-occupied NOOP path (G3) ✓
- The Phase A warmup patch closes one known wire bug (`evidence/55` → `evidence/63` transition) — useful narrative beat
- The bootstrap apply ITSELF cannot run because the orphans block it ✗

Honest demo narrative: "We unblocked one bug today (`SwitchToMc` cold-cache → patch landed). That exposed a second bug (MC-scope vs MSP-parent scope mismatch). Both are documented; the second has a known structural fix. ETA to clean GO: ~1-2 hours of dispatch work."

---

## NOT done by this dispatch (intentionally, per stop-on-error)

- Phase B Steps 3-9 (bootstrap apply, idempotency, role-attach, vault, whoami).
- INDEX.md update past row 55 (deferred to next dispatch — current Phase B commit only adds the rows 57-63 narratively in the new section header).
- Daybook touch.
- Source modifications outside the warmup patch.

Wait — INDEX.md update IS listed in Step 10. Let me reconcile: Step 10 is per the original happy-path dispatch. On stop-on-error, the dispatch instructs "Capture state, report, halt." Adding INDEX rows for the Phase B evidence files (56-63) is part of that capture/report. Adding them now.

---

## Surprises

| Surface | Expected (per dispatch) | Observed | Note |
|---|---|---|---|
| A5 dry-run post-patch | exit 0; identical to evidence 48 | ✓ identical | clean |
| 2.1 LIVE teardown post-patch | exit 0; 5×success | **exit 1; 5×User not found: Skipping** | NEW root cause (different from evidence 55) |
| `SwitchToMc` execution | unknown (was blocked by prior bug) | ✓ all 5 succeed | Phase A patch validated |
| Tenant mutations | full deletes | **none** — `EnterpriseUserCommand` short-circuited on missing-user | ✓ for state preservation, ✗ for demo intent |
| L063 in-the-wild | possible 1-2 retries / 6 auth events | 0/6 | clean window |
| Step 3+ | apply ×5, role-attach ×5, vault, whoami | NOT EXECUTED | per stop-on-error |

The surprise IS the new wire-design failure surfaced by the Phase A patch. Everything else matches the dispatch's expectations.

---

## Commit references

- Phase A: `4d164e1` (warmup patch + dry-run smoke).
- Phase B: SHA pending — covers Phase B partial execution evidence (57-63) + INDEX rows.
